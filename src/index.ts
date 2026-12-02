import { createMcpHandler } from "agents/mcp/server";
import type { Env } from "./env";
import { createServer } from "./mcp";
import { authChallenge, canonicalResource, handleOAuthRoute, isAccessToken, requestOrigin, resolveAccessToken } from "./oauth";
import { OAuthStore } from "./oauth-store";
import { landingPage, privacyPage } from "./pages";
import { VERSION } from "./version";

export { OAuthStore };
export type { Env };

const ALLOWED_HOSTS = ["mcp.emailverifyfast.com", "emailverifyfast-mcp.sagebond.workers.dev", "localhost", "127.0.0.1"];

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const oauth = await handleOAuthRoute(request, env);
    if (oauth) return oauth;

    if (url.pathname === "/" && request.method === "GET") {
      return new Response(landingPage(), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" },
      });
    }
    if (url.pathname === "/privacy" && (request.method === "GET" || request.method === "HEAD")) {
      const body = request.method === "HEAD" ? null : privacyPage({ supportEmail: env.SUPPORT_EMAIL?.trim() || null });
      return new Response(body, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } });
    }
    if (url.pathname === "/health") {
      return Response.json({ ok: true, version: VERSION });
    }
    if (url.pathname === "/.well-known/openai-apps-challenge") {
      const token = env.OPENAI_APPS_CHALLENGE?.trim();
      if (!token || request.method !== "GET") return new Response("Not found", { status: 404 });
      return new Response(token, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
    }
    if (url.pathname === "/mcp" || url.pathname === "/mcp/") {
      return handleMcp(request, env, ctx, url);
    }
    return new Response("Not found", { status: 404 });
  },
} satisfies ExportedHandler<Env>;

async function handleMcp(request: Request, env: Env, ctx: ExecutionContext, url: URL): Promise<Response> {
  const origin = requestOrigin(request, env);
  const credential = await resolveCredential(request, url, env, origin);
  if (credential instanceof Response) return credential;

  let body: ArrayBuffer | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    body = await request.arrayBuffer();
    if (body.byteLength > 1_000_000) return new Response("Payload too large", { status: 413 });
    if (!credential.apiKey && callsTool(body)) return authChallenge(origin, 401);
  }

  url.searchParams.delete("key");
  url.searchParams.delete("api_key");
  url.pathname = "/mcp";
  const headers = new Headers(request.headers);
  headers.delete("authorization");
  headers.delete("x-api-key");
  const clean = new Request(url.toString(), {
    method: request.method,
    headers,
    body: body && body.byteLength > 0 ? body : undefined,
  });
  const handler = createMcpHandler(() => createServer(env, credential.apiKey), {
    route: "/mcp",
    allowedHostnames: ALLOWED_HOSTS,
    onerror: (err) => console.error("mcp error:", err?.name || "Error"),
  });
  const res = await handler(clean, env, ctx);
  const out = new Headers(res.headers);
  if (!out.has("cache-control")) out.set("cache-control", "no-store");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: out });
}

/**
 * API keys keep the historical channels. An `evfmcp_at_` bearer is an OAuth
 * access token and is never forwarded to EmailVerifyFast. Query and X-API-Key
 * are always API keys, including if someone pastes an OAuth token there.
 */
async function resolveCredential(request: Request, url: URL, env: Env, origin: string): Promise<{ apiKey: string | null } | Response> {
  const headerKey = request.headers.get("x-api-key")?.trim();
  if (headerKey) return { apiKey: headerKey };
  const queryKey = url.searchParams.get("key")?.trim() || url.searchParams.get("api_key")?.trim();
  if (queryKey) return { apiKey: queryKey };
  const bearer = /^bearer\s+(\S+)/i.exec(request.headers.get("authorization") || "")?.[1] || "";
  if (!bearer) return { apiKey: null };
  if (!isAccessToken(bearer)) return { apiKey: bearer };
  const resolved = await resolveAccessToken(env, bearer, canonicalResource(origin));
  if (!resolved.ok) {
    if (resolved.status === 401) return authChallenge(origin, 401);
    return authChallenge(origin, resolved.status);
  }
  return { apiKey: resolved.apiKey };
}

function callsTool(body: ArrayBuffer): boolean {
  if (body.byteLength === 0) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return false;
  }
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  return messages.some((msg) => !!msg && typeof msg === "object" && (msg as { method?: unknown }).method === "tools/call");
}
