import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { Env } from "./env";
import { VERSION } from "./version";

/**
 * Tools are a thin proxy over the public EmailVerifyFast API. The API key is
 * the caller's own key (sent directly, or recovered from an OAuth token). It
 * is forwarded as a Bearer header and is never logged.
 */

const MAX_LIST = 500;
const INLINE_RESULT_PAGES = 10;
const POLL_MS = 2500;
const FINAL = new Set(["completed", "cancelled", "failed"]);

class EvfError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

type Json = Record<string, unknown>;

function makeClient(base: string, key: string | null) {
  async function call(method: string, path: string, body?: unknown, extra: Record<string, string> = {}): Promise<Json> {
    if (!key) {
      throw new EvfError(
        401,
        "No EmailVerifyFast API key was supplied. Create one at https://emailverifyfast.com/api-access and connect with the header 'Authorization: Bearer YOUR_KEY', the X-API-Key header, or the URL https://mcp.emailverifyfast.com/mcp?key=YOUR_KEY",
      );
    }
    const res = await fetch(base + path, {
      method,
      headers: {
        Authorization: `Bearer ${key}`,
        Accept: "application/json",
        "User-Agent": `emailverifyfast-mcp/${VERSION}`,
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...extra,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data: Json = {};
    try {
      data = text ? (JSON.parse(text) as Json) : {};
    } catch {
      data = { detail: text.slice(0, 300) };
    }
    if (!res.ok) {
      const detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail ?? data).slice(0, 300);
      throw new EvfError(res.status, explain(res.status, detail));
    }
    return data;
  }
  return { call };
}

function explain(status: number, detail: string): string {
  switch (status) {
    case 401:
      return `EmailVerifyFast rejected the API key (${detail}). Check the key at https://emailverifyfast.com/api-access.`;
    case 402:
      return `${detail} See plans at https://emailverifyfast.com/plans.`;
    case 403:
      return `Not allowed: ${detail}`;
    case 429:
      return `Rate limited by EmailVerifyFast: ${detail} Wait a minute and try again.`;
    default:
      return `EmailVerifyFast API error ${status}: ${detail}`;
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function slimResult(item: Json) {
  return {
    email: item.email,
    status: item.status,
    reason: item.reason ?? null,
    mail_server: item.mx_host ?? item.mail_server ?? null,
    smtp_response: item.response || null,
    checked_at: item.checked_at ?? null,
  };
}

const STATUS_NOTE =
  "Status meanings: valid = the receiving server confirmed the mailbox at check time (not a delivery guarantee); invalid = the server rejected the address; catch_all = the domain accepts any address; accepted = the receiving server accepted the address but catch-all could not be determined (this does not confirm the mailbox exists); unknown = could not be determined right now; pending/processing = still checking. A check never sends email to the address.";

async function waitForJob(api: ReturnType<typeof makeClient>, id: string, waitSeconds: number) {
  const deadline = Date.now() + waitSeconds * 1000;
  let job = await api.call("GET", `/api/lists/${id}`);
  while (!FINAL.has(String(job.status)) && !job.finished_at && Date.now() < deadline) {
    await sleep(POLL_MS);
    job = await api.call("GET", `/api/lists/${id}`);
  }
  return job;
}

async function fetchResults(api: ReturnType<typeof makeClient>, id: string, opts: { status?: string; page?: number; maxPages?: number }) {
  const items: Json[] = [];
  let page = opts.page ?? 1;
  let pages = 1;
  let total = 0;
  const maxPages = opts.maxPages ?? 1;
  for (let n = 0; n < maxPages; n++) {
    const q = new URLSearchParams({ job_id: id, page: String(page) });
    if (opts.status) q.set("status", opts.status);
    const r = await api.call("GET", `/api/results?${q}`);
    const batch = Array.isArray(r.items) ? (r.items as Json[]) : [];
    items.push(...batch.map(slimResult));
    pages = Number(r.pages ?? 1);
    total = Number(r.total ?? items.length);
    if (page >= pages) break;
    page++;
  }
  return { items, total, pages, last_page_returned: page };
}

function text(obj: unknown) {
  return { content: [{ type: "text" as const, text: typeof obj === "string" ? obj : JSON.stringify(obj, null, 2) }] };
}

function fail(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return { content: [{ type: "text" as const, text: msg }], isError: true };
}

function jobSummary(job: Json) {
  return {
    job_id: job.id,
    name: job.name,
    status: job.status,
    total: job.total,
    duplicates_removed: job.duplicates,
    counts: job.counts,
    created_at: job.created_at,
    finished_at: job.finished_at,
    dashboard_url: `https://emailverifyfast.com/lists/${job.id}`,
  };
}

export function createServer(env: Env, key: string | null) {
  const base = (env.EVF_API_BASE || "https://emailverifyfast.com").replace(/\/$/, "");
  const api = makeClient(base, key);
  const server = new McpServer({ name: "emailverifyfast", version: VERSION });

  server.registerTool(
    "verify_email",
    {
      title: "Verify one email address",
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      description:
        "Check whether a single email address is deliverable (syntax, domain/MX, and SMTP mailbox check). Uses one verification credit and creates a verification job. Does not send email to the address. The check contacts the recipient mail server. Waits up to wait_seconds; if it is still running, returns a job_id for get_results. Use only for addresses the account is allowed to check.",
      inputSchema: z.object({
        email: z.string().min(3).max(320).describe("The email address to verify"),
        wait_seconds: z.number().int().min(0).max(45).default(25).describe("How long to wait for the result (0-45 s)"),
      }),
    },
    async ({ email, wait_seconds }) => {
      try {
        const created = await api.call("POST", "/api/verify", { email: email.trim() }, { "Idempotency-Key": crypto.randomUUID() });
        const job = await waitForJob(api, String(created.id), wait_seconds ?? 25);
        const done = FINAL.has(String(job.status)) || !!job.finished_at;
        if (!done) {
          return text({ email, finished: false, ...jobSummary(job), next_step: `Still checking. Call get_results with job_id ${job.id} in a few seconds.` });
        }
        const r = await fetchResults(api, String(created.id), {});
        return text({ finished: true, result: r.items[0] ?? null, job_id: created.id, note: STATUS_NOTE });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "verify_list",
    {
      title: "Verify a list of email addresses",
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      description: `Submit up to ${MAX_LIST} email addresses as one EmailVerifyFast job. Duplicates are removed. Uses one credit per unique address and does not send email to any of them. Mailbox checks contact recipient mail servers. Waits up to wait_seconds; returns results if finished, otherwise a job_id and progress counts for get_results. Separate valid addresses from ones that need review (invalid, catch-all, accepted, unknown). Use only for addresses the account is allowed to check. For larger lists, split into batches or upload a CSV at https://emailverifyfast.com.`,
      inputSchema: z.object({
        emails: z.array(z.string().min(3).max(320)).min(1).max(MAX_LIST).describe(`Email addresses to verify (max ${MAX_LIST})`),
        name: z.string().min(1).max(160).default("MCP list").describe("A name for this list in the EmailVerifyFast dashboard"),
        wait_seconds: z.number().int().min(0).max(45).default(30).describe("How long to wait before returning (0-45 s)"),
      }),
    },
    async ({ emails, name, wait_seconds }) => {
      try {
        const created = await api.call(
          "POST",
          "/api/lists",
          { name: name ?? "MCP list", emails: emails.map((e) => e.trim()) },
          { "Idempotency-Key": crypto.randomUUID() },
        );
        const job = await waitForJob(api, String(created.id), wait_seconds ?? 30);
        const done = FINAL.has(String(job.status)) || !!job.finished_at;
        if (!done) {
          return text({ finished: false, ...jobSummary(job), next_step: `Verification is running. Call get_results with job_id ${job.id} later to fetch results.` });
        }
        const r = await fetchResults(api, String(created.id), { maxPages: INLINE_RESULT_PAGES });
        return text({ finished: true, ...jobSummary(job), results_total: r.total, results: r.items, note: STATUS_NOTE });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "get_results",
    {
      title: "Get results for a verification job",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      description:
        "Read progress and results for a job_id returned by verify_email or verify_list. Does not start a new check, spend credits, or send email. Results are paged (50 per page). Filter by status to separate confirmed addresses from ones that need review.",
      inputSchema: z.object({
        job_id: z.string().uuid().describe("The job_id returned by verify_email or verify_list"),
        status: z.enum(["valid", "invalid", "catch_all", "accepted", "unknown", "pending", "processing", "cancelled"]).optional().describe("Only return results with this status"),
        page: z.number().int().min(1).default(1).describe("Results page (50 per page)"),
      }),
    },
    async ({ job_id, status, page }) => {
      try {
        const job = await api.call("GET", `/api/lists/${job_id}`);
        const r = await fetchResults(api, job_id, { status, page: page ?? 1 });
        return text({
          ...jobSummary(job),
          finished: FINAL.has(String(job.status)) || !!job.finished_at,
          page: page ?? 1,
          pages: r.pages,
          results_total: r.total,
          results: r.items,
          note: STATUS_NOTE,
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "check_credits",
    {
      title: "Check account and usage",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      description:
        "Confirm the EmailVerifyFast API key works and summarise recent usage (lists and addresses submitted). Does not verify addresses, spend credits, or send email. The EVF API does not yet expose an exact remaining-credit balance; free accounts include 100 checks once, and the dashboard shows the exact balance.",
      inputSchema: z.object({}),
    },
    async () => {
      try {
        const r = await api.call("GET", "/api/lists");
        const items = (Array.isArray(r.items) ? r.items : []) as Json[];
        const submitted = items.reduce((s, j) => s + (Number(j.total) || 0), 0);
        const running = items.filter((j) => ["queued", "running", "paused"].includes(String(j.status)));
        return text({
          api_key: "valid",
          recent_lists: items.length,
          addresses_submitted_in_recent_lists: submitted,
          lists_in_progress: running.map((j) => ({ job_id: j.id, name: j.name, total: j.total, done: j.done })),
          latest_lists: items.slice(0, 5).map((j) => ({
            job_id: j.id,
            name: j.name,
            status: j.status,
            total: j.total,
            valid: j.valid,
            invalid: j.invalid,
            created_at: j.created_at,
          })),
          balance:
            "Exact remaining credits are not available through the API yet. Free accounts include 100 checks once; workspaces on a dedicated node verify within their node plan. If you run out, verify calls return a message with the number of free checks remaining. See https://emailverifyfast.com/plans and your dashboard.",
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  return server;
}
