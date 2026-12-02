// Minimal mock of the EmailVerifyFast public API and the MCP connect exchange.
import http from "node:http";
import { pathToFileURL } from "node:url";
const KEY = "evf_test_key_123";
/** Test fixture only. The Worker test passes the same value as MCP_CONNECT_SECRET. */
export const CONNECT_SECRET = "test-connect-secret";
const EXPECTED_REDIRECT = "https://mcp.emailverifyfast.com/oauth/evf-callback";
const jobs = new Map();
const seen = new Map();
const usedCodes = new Set();
const send = (res, code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };

function handleConnect(req, res, body, url) {
  if (req.method === "GET" && url.pathname === "/connect/mcp") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>Sign in with EmailVerifyFast</title><p>Sign in</p>");
    return true;
  }
  if (req.method === "GET" && url.pathname === "/api/connect/mcp/seen") {
    const code = url.searchParams.get("code") || "";
    return send(res, 200, seen.get(code) || { found: false }), true;
  }
  if (req.method !== "POST" || url.pathname !== "/api/connect/mcp/exchange") return false;
  const ua = req.headers["user-agent"] || "";
  const secret = req.headers["x-connect-secret"] || "";
  let parsed = null;
  try { parsed = JSON.parse(body); } catch { parsed = null; }
  const code = parsed && typeof parsed.code === "string" ? parsed.code : "";
  const redirectUri = parsed && typeof parsed.redirect_uri === "string" ? parsed.redirect_uri : "";
  if (code) {
    const prev = seen.get(code);
    seen.set(code, {
      found: true,
      hits: (prev?.hits || 0) + 1,
      user_agent: ua,
      secret_ok: secret === CONNECT_SECRET,
      redirect_uri: redirectUri,
      content_type: req.headers["content-type"] || "",
    });
  }
  if (!ua.startsWith("EmailVerifyFast-MCP/")) return send(res, 403, { error: "1010" }), true;
  if (secret !== CONNECT_SECRET) return send(res, 401, { error: "unauthorized" }), true;
  if (!parsed || typeof parsed !== "object") return send(res, 422, { error: "malformed" }), true;
  if (code === "evfc_unauthor") return send(res, 401, { error: "unauthorized" }), true;
  if (code === "evfc_keylimit") return send(res, 409, { error: "key_limit" }), true;
  if (code === "evfc_downconf") return send(res, 503, { error: "not_configured" }), true;
  if (code === "evfc_ratelimit") return send(res, 429, { error: "rate_limited" }), true;
  if (code === "evfc_badgrant") return send(res, 400, { error: "invalid_grant" }), true;
  if (code === "evfc_malformed") return send(res, 422, { error: "malformed" }), true;
  if (!code.startsWith("evfc_") || redirectUri !== EXPECTED_REDIRECT || usedCodes.has(code)) {
    return send(res, 400, { error: "invalid_grant" }), true;
  }
  usedCodes.add(code);
  send(res, 200, { api_key: KEY, key_id: "key_test_1", scope: "verify", workspace_name: "Test Workspace" });
  return true;
}
const classify = (e) => e.includes("bad") ? ["invalid","mailbox_not_found","550 5.1.1 user unknown"] : e.endsWith("@catchall.test") ? ["catch_all","catch_all",""] : ["valid","mailbox_exists","250 2.1.5 OK"];
const server = http.createServer(async (req, res) => {
  let body = ""; for await (const c of req) body += c;
  const u = new URL(req.url, "http://x");
  if (handleConnect(req, res, body, u)) return;
  const auth = req.headers.authorization || "";
  console.log(req.method, req.url, "auth-ok=" + (auth === "Bearer " + KEY));
  if (auth !== "Bearer " + KEY) return send(res, 401, { detail: "Invalid or revoked API key." });
  if (req.method === "POST" && u.pathname === "/api/verify") {
    const { email } = JSON.parse(body); const id = crypto.randomUUID();
    jobs.set(id, { id, name: email, status: "queued", emails: [email], created: Date.now() });
    return send(res, 202, { id, url: "/lists/" + id });
  }
  if (req.method === "POST" && u.pathname === "/api/lists") {
    const { name, emails } = JSON.parse(body); const uniq = [...new Set(emails)];
    if (uniq.length > 100) return send(res, 402, { detail: "You have 100 free checks remaining. A dedicated node is required for more." });
    const id = crypto.randomUUID();
    jobs.set(id, { id, name, status: "queued", emails: uniq, dups: emails.length - uniq.length, created: Date.now() });
    return send(res, 202, { id, url: "/lists/" + id, duplicates: emails.length - uniq.length });
  }
  if (req.method === "GET" && u.pathname === "/api/lists") {
    return send(res, 200, { items: [...jobs.values()].map(j => ({ id: j.id, name: j.name, status: j.status, total: j.emails.length, done: j.emails.length, valid: 1, invalid: 0, created_at: new Date(j.created).toISOString() })) });
  }
  const m = u.pathname.match(/^\/api\/lists\/([0-9a-f-]+)$/);
  if (req.method === "GET" && m) {
    const j = jobs.get(m[1]); if (!j) return send(res, 404, { detail: "List not found." });
    const done = Date.now() - j.created > 3000; if (done) j.status = "completed";
    const counts = { valid: 0, invalid: 0, catch_all: 0, accepted: 0, unknown: 0, pending: 0, processing: 0, cancelled: 0 };
    for (const e of j.emails) counts[done ? classify(e)[0] : "pending"]++;
    return send(res, 200, { id: j.id, name: j.name, status: j.status, total: j.emails.length, duplicates: j.dups || 0, created_at: new Date(j.created).toISOString(), finished_at: done ? new Date().toISOString() : null, counts, retryable_count: 0 });
  }
  if (req.method === "GET" && u.pathname === "/api/results") {
    const j = jobs.get(u.searchParams.get("job_id")); if (!j) return send(res, 404, { detail: "List not found." });
    const page = +u.searchParams.get("page") || 1; const st = u.searchParams.get("status");
    let items = j.emails.map(e => { const [s, r, resp] = classify(e); return { email: e, status: s, reason: r, response: resp, mx_host: "mx." + e.split("@")[1], checked_at: new Date().toISOString(), evidence: { big: "x".repeat(100) } }; });
    if (st) items = items.filter(i => i.status === st);
    return send(res, 200, { items: items.slice((page - 1) * 50, page * 50), total: items.length, page, pages: Math.max(1, Math.ceil(items.length / 50)) });
  }
  send(res, 404, { detail: "Not found" });
});

export function startMock(port = 0) {
  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const port = Number(process.env.PORT || 8788);
  server.listen(port, "127.0.0.1", () => console.log("mock EVF on :" + port));
}
