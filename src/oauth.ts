import { base64urlDecode, decryptSecret, encryptSecret, randomToken, s256Challenge, sha256Hex, timingSafeEqual } from "./crypto";
import type { Env } from "./env";
import type { OAuthStore, ClientRecord, GrantRecord, PendingAuth } from "./oauth-store";
import { htmlResponse, infoPage } from "./pages";
import { VERSION } from "./version";

export const ACCESS_PREFIX = "evfmcp_at_";
const REFRESH_PREFIX = "evfmcp_rt_";
const CODE_PREFIX = "evfmcp_ac_";
const CLIENT_PREFIX = "evfmcp_cid_";
const ACCESS_TTL_S = 60 * 60;
const REFRESH_TTL_S = 30 * 24 * 60 * 60;
const CODE_TTL_S = 5 * 60;
/** Long enough to finish a password or Google login. The platform code itself expires in 120s. */
const PENDING_TTL_S = 10 * 60;
const SCOPE_VERIFY = "verify";
const SCOPE_OFFLINE = "offline_access";

const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;
const CONNECT_CODE_RE = /^evfc_[A-Za-z0-9_-]{8,256}$/;
const CONNECT_USER_AGENT = `EmailVerifyFast-MCP/${VERSION}`;

type Store = DurableObjectStub<OAuthStore>;

type ResolvedClient = {
  clientId: string;
  name: string;
  redirects: string[];
  cimd: boolean;
  method: "none" | "client_secret_basic" | "client_secret_post";
  secretHash: string | null;
};

export function isAccessToken(value: string): boolean {
  return value.startsWith(ACCESS_PREFIX) && value.length >= ACCESS_PREFIX.length + 40;
}

export function canonicalResource(origin: string): string {
  return new URL("/mcp", origin).href;
}

export function resourceMetadataUrl(origin: string): string {
  return new URL("/.well-known/oauth-protected-resource/mcp", origin).href;
}

const PUBLIC_HTTPS_HOSTS = new Set(["mcp.emailverifyfast.com", "emailverifyfast-mcp.sagebond.workers.dev"]);

/**
 * Public issuer for this request. Cloudflare custom domains and workers.dev
 * are HTTPS in production. `wrangler dev` still rewrites request.url to
 * http://<route-host>, so those hosts are promoted to https. Loopback stays
 * http so local tests without a custom domain keep working.
 */
export function requestOrigin(request: Request, env?: { PUBLIC_ORIGIN?: string }): string {
  const url = new URL(request.url);
  const pinned = env?.PUBLIC_ORIGIN?.trim().replace(/\/$/, "");
  // wrangler dev rewrites the custom domain to http, sometimes to loopback.
  // Pin the public issuer so discovery, consent, and tool calls agree.
  if (pinned && (url.protocol !== "https:" || isLoopbackHost(url.hostname))) return pinned;
  if (url.protocol === "https:") return url.origin;
  if (isLoopbackHost(url.hostname)) return url.origin;
  const forwarded = (request.headers.get("x-forwarded-proto") || "").split(",")[0].trim();
  if (forwarded === "https" || PUBLIC_HTTPS_HOSTS.has(url.hostname) || url.hostname.endsWith(".workers.dev")) {
    return `https://${url.hostname}`;
  }
  return url.origin;
}

function privacyUrl(origin: string, env: Env): string {
  const configured = env.PRIVACY_POLICY_URL?.trim();
  if (configured) return configured;
  return new URL("/privacy", origin).href;
}

function quote(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[^\u0020-\u007e]/g, " ");
}

export function wwwAuthenticate(origin: string, error: string, description: string, scope: string): string {
  return `Bearer error="${quote(error)}", error_description="${quote(description)}", scope="${quote(scope)}", resource_metadata="${quote(resourceMetadataUrl(origin))}"`;
}

export function unauthorized(origin: string, description: string): Response {
  return Response.json(
    { error: "invalid_token", error_description: description },
    {
      status: 401,
      headers: {
        "WWW-Authenticate": wwwAuthenticate(origin, "invalid_token", "Authentication required", SCOPE_VERIFY),
        "cache-control": "no-store",
      },
    },
  );
}

function insufficientScope(origin: string): Response {
  return Response.json(
    { error: "insufficient_scope", error_description: "The verify scope is required." },
    {
      status: 403,
      headers: {
        "WWW-Authenticate": wwwAuthenticate(origin, "insufficient_scope", "Insufficient scope", SCOPE_VERIFY),
        "cache-control": "no-store",
      },
    },
  );
}

function oauthJson(status: number, error: string, description: string): Response {
  return Response.json(
    { error, error_description: description },
    { status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } },
  );
}

function storeOf(env: Env): Store | null {
  if (!env.OAUTH_STORE) return null;
  return env.OAUTH_STORE.get(env.OAUTH_STORE.idFromName("oauth"));
}

function configured(env: Env): string | null {
  const key = env.OAUTH_ENCRYPTION_KEY?.trim();
  return key || null;
}

export async function handleOAuthRoute(request: Request, env: Env): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
  if (
    path === "/.well-known/oauth-protected-resource" ||
    path === "/.well-known/oauth-protected-resource/mcp" ||
    path === "/.well-known/oauth-authorization-server" ||
    path === "/.well-known/openid-configuration"
  ) {
    return metadataResponse(request, path, env);
  }
  if (path === "/register") return register(request, env);
  if (path === "/authorize") return authorize(request, env);
  if (path === "/oauth/evf-callback") return evfCallback(request, env);
  if (path === "/token") return token(request, env);
  if (path === "/revoke") return revoke(request, env);
  return null;
}

function metadataResponse(request: Request, path: string, env: Env): Response {
  const origin = requestOrigin(request, env);
  const insecure = isLoopbackHost(new URL(origin).hostname);
  if (!insecure && !origin.startsWith("https:")) {
    return oauthJson(400, "invalid_request", "OAuth metadata is only served over HTTPS.");
  }
  const cors = { "access-control-allow-origin": "*", "cache-control": "public, max-age=300" };
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: { ...cors, "access-control-allow-methods": "GET, HEAD, OPTIONS" } });
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(JSON.stringify({ error: "method_not_allowed" }), {
      status: 405,
      headers: { "content-type": "application/json", allow: "GET, HEAD, OPTIONS", ...cors },
    });
  }
  const resource = path.startsWith("/.well-known/oauth-protected-resource");
  const body = resource ? protectedResourceMetadata(origin, env) : authorizationServerMetadata(origin);
  if (request.method === "HEAD") return new Response(null, { status: 200, headers: { "content-type": "application/json", ...cors } });
  return Response.json(body, { headers: cors });
}

function protectedResourceMetadata(origin: string, env: Env) {
  return {
    resource: canonicalResource(origin),
    authorization_servers: [origin],
    scopes_supported: [SCOPE_VERIFY],
    bearer_methods_supported: ["header"],
    resource_name: "EmailVerifyFast",
    resource_documentation: new URL("/", origin).href,
    resource_policy_uri: privacyUrl(origin, env),
  };
}

function authorizationServerMetadata(origin: string) {
  return {
    issuer: origin,
    authorization_endpoint: new URL("/authorize", origin).href,
    token_endpoint: new URL("/token", origin).href,
    registration_endpoint: new URL("/register", origin).href,
    revocation_endpoint: new URL("/revoke", origin).href,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    scopes_supported: [SCOPE_VERIFY, SCOPE_OFFLINE],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
    service_documentation: new URL("/", origin).href,
  };
}

async function register(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return oauthJson(405, "invalid_request", "Use POST.");
  const store = storeOf(env);
  if (!store || !configured(env)) return oauthJson(503, "server_error", "OAuth sign-in is not configured.");
  if (!(await allow(store, request, "register", 30))) return oauthJson(429, "invalid_request", "Too many registration attempts.");
  const body = await readJson(request);
  if (body instanceof Response) return body;
  if (!body || typeof body !== "object") return oauthJson(400, "invalid_client_metadata", "Body must be a JSON object.");
  const meta = body as Record<string, unknown>;
  const redirects = meta.redirect_uris;
  if (!Array.isArray(redirects) || redirects.length === 0 || redirects.length > 16) {
    return oauthJson(400, "invalid_client_metadata", "redirect_uris must be a non-empty list of at most 16 URIs.");
  }
  const redirectUris: string[] = [];
  for (const item of redirects) {
    if (typeof item !== "string") return oauthJson(400, "invalid_client_metadata", "redirect_uris must be strings.");
    const problem = validateRedirectUri(item);
    if (problem) return oauthJson(400, "invalid_client_metadata", `redirect_uri ${problem}.`);
    if (!redirectUris.includes(item)) redirectUris.push(item);
  }
  const methodRaw = meta.token_endpoint_auth_method;
  const method = methodRaw === undefined ? "none" : methodRaw;
  if (method !== "none" && method !== "client_secret_basic" && method !== "client_secret_post") {
    return oauthJson(400, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_basic, or client_secret_post.");
  }
  if (meta.grant_types !== undefined) {
    if (!Array.isArray(meta.grant_types) || meta.grant_types.some((g) => g !== "authorization_code" && g !== "refresh_token")) {
      return oauthJson(400, "invalid_client_metadata", "grant_types must be authorization_code and refresh_token only.");
    }
    if (!meta.grant_types.includes("authorization_code")) {
      return oauthJson(400, "invalid_client_metadata", "authorization_code is required.");
    }
  }
  if (meta.response_types !== undefined) {
    if (!Array.isArray(meta.response_types) || meta.response_types.some((g) => g !== "code")) {
      return oauthJson(400, "invalid_client_metadata", "response_types must be code.");
    }
  }
  const clientId = randomToken(CLIENT_PREFIX, 16);
  let secret: string | null = null;
  let secretHash: string | null = null;
  if (method !== "none") {
    secret = randomToken("", 32);
    secretHash = await sha256Hex(secret);
  }
  const record: ClientRecord = {
    clientId,
    clientName: cleanName(meta.client_name),
    redirectUris,
    tokenEndpointAuthMethod: method,
    secretHash,
    createdAt: Math.floor(Date.now() / 1000),
  };
  await store.saveClient(record);
  const response: Record<string, unknown> = {
    client_id: clientId,
    client_id_issued_at: record.createdAt,
    client_name: record.clientName,
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: method,
  };
  if (secret) {
    response.client_secret = secret;
    response.client_secret_expires_at = 0;
  }
  return Response.json(response, { status: 201, headers: { "cache-control": "no-store" } });
}

async function authorize(request: Request, env: Env): Promise<Response> {
  const origin = requestOrigin(request, env);
  const store = storeOf(env);
  const key = configured(env);
  if (!store || !key || !connectSettings(env)) {
    return page(origin, env, "Sign-in unavailable", "OAuth sign-in is not configured on this server yet.", 503);
  }
  if (request.method === "GET" || request.method === "HEAD") {
    return beginAuthorize(new URL(request.url).searchParams, env, store, origin);
  }
  if (request.method === "POST") {
    const form = await readForm(request);
    if (form instanceof Response) return page(origin, env, "Sign-in stopped", "The sign-in request could not be read.", 400);
    if (form.has("api_key")) {
      return page(
        origin,
        env,
        "Sign-in stopped",
        "This server does not accept an API key here. Start the connection again from your app and sign in with EmailVerifyFast.",
        400,
      );
    }
    return beginAuthorize(form, env, store, origin);
  }
  return oauthJson(405, "invalid_request", "Use GET or POST.");
}

async function beginAuthorize(params: URLSearchParams, env: Env, store: Store, origin: string): Promise<Response> {
  const settings = connectSettings(env);
  if (!settings) return page(origin, env, "Sign-in unavailable", "OAuth sign-in is not configured on this server yet.", 503);
  const clientId = params.get("client_id")?.trim() || "";
  const redirect = params.get("redirect_uri");
  const state = boundedState(params.get("state"));
  const client = clientId ? await resolveClient(clientId, store) : { ok: false as const, error: "Missing client_id." };
  const redirectOk = client.ok && redirect ? redirectMatches(client.redirects, redirect) : false;
  const iss = origin;

  const bounce = (error: string, description: string) =>
    redirect && redirectOk ? redirectError(redirect, iss, error, description, state === false ? null : state) : page(origin, env, "Sign-in stopped", description, 400);

  if (!client.ok) return page(origin, env, "Sign-in stopped", client.error, 400);
  if (!redirect || !redirectOk) {
    return page(origin, env, "Sign-in stopped", "The redirect URI is not registered for this client.", 400);
  }
  if (params.get("response_type") !== "code") return bounce("unsupported_response_type", "response_type must be code.");
  const method = params.get("code_challenge_method") || "";
  const challenge = params.get("code_challenge") || "";
  if (method !== "S256" || !CHALLENGE_RE.test(challenge)) {
    return bounce("invalid_request", "PKCE S256 code_challenge is required.");
  }
  if (state === false) return bounce("invalid_request", "state is too long.");
  const resourceParam = params.get("resource");
  const resource = canonicalResource(origin);
  if (resourceParam && resourceParam.replace(/\/$/, "") !== resource.replace(/\/$/, "")) {
    return bounce("invalid_target", "resource must be this server's MCP URL.");
  }
  const connectRedirectUri = new URL("/oauth/evf-callback", origin).href;
  const connectState = randomToken("", 32);
  const pending: PendingAuth = {
    clientId: client.clientId,
    redirectUri: redirect,
    codeChallenge: challenge,
    scope: selectScope(params.get("scope")),
    resource,
    state: state || null,
    connectRedirectUri,
  };
  await store.savePending(connectState, pending, Date.now() + PENDING_TTL_S * 1000);
  const target = new URL("/connect/mcp", settings.base);
  target.searchParams.set("redirect_uri", connectRedirectUri);
  target.searchParams.set("state", connectState);
  return redirectBrowser(target.href);
}

async function evfCallback(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") return oauthJson(405, "invalid_request", "Use GET.");
  const response = await evfCallbackResult(request, env);
  if (request.method !== "HEAD") return response;
  return new Response(null, { status: response.status, headers: response.headers });
}

async function evfCallbackResult(request: Request, env: Env): Promise<Response> {
  const origin = requestOrigin(request, env);
  const url = new URL(request.url);
  const store = storeOf(env);
  const encKey = configured(env);
  const settings = connectSettings(env);
  if (!store || !encKey || !settings) {
    return page(origin, env, "Sign-in unavailable", "OAuth sign-in is not configured on this server yet.", 503);
  }
  const connectState = url.searchParams.get("state");
  if (!connectState || !/^[\u0020-\u007e]{1,512}$/.test(connectState)) {
    return page(origin, env, "Sign-in stopped", "That sign-in link is not valid. Start the connection again from your app.", 400);
  }
  if (!(await allow(store, request, "evf-callback", 60))) {
    return page(origin, env, "Too many attempts", "Wait a few minutes and start the connection again.", 429);
  }
  const pending = await store.consumePending(connectState);
  if (!pending) {
    return page(origin, env, "Sign-in expired", "Start the connection again from your app.", 400);
  }
  const errorParam = url.searchParams.get("error");
  if (errorParam) {
    if (errorParam === "access_denied") {
      return redirectError(pending.redirectUri, origin, "access_denied", "The account holder cancelled sign-in.", pending.state);
    }
    return page(origin, env, "Sign-in stopped", "EmailVerifyFast did not complete sign-in. Start the connection again from your app.", 400);
  }
  const code = url.searchParams.get("code")?.trim() || "";
  if (!CONNECT_CODE_RE.test(code)) {
    return page(origin, env, "Sign-in stopped", "That sign-in link is not valid. Start the connection again from your app.", 400);
  }
  const exchanged = await exchangeConnectCode(settings, code, pending.connectRedirectUri);
  if (!exchanged.ok) return connectFailurePage(origin, env, exchanged.failure);
  return issueAuthorizationCode(store, encKey, pending, exchanged.apiKey, origin, env);
}

type ConnectFailure =
  | "key_limit"
  | "invalid_grant"
  | "unauthorized"
  | "not_configured"
  | "malformed"
  | "rate_limited"
  | "unreachable"
  | "bad_key";

type ConnectSettings = { base: string; secret: string };

function page(origin: string, env: Env, title: string, message: string, status: number): Response {
  return htmlResponse(infoPage(title, message, privacyUrl(origin, env)), status);
}

function connectSettings(env: Env): ConnectSettings | null {
  const secret = env.MCP_CONNECT_SECRET?.trim() || "";
  const base = normalizeConnectBase(env.EVF_CONNECT_BASE);
  if (!secret || !base) return null;
  return { base, secret };
}

function normalizeConnectBase(raw: string | undefined): string | null {
  const value = (raw?.trim() || "https://emailverifyfast.com").replace(/\/$/, "");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username || url.password || url.search || url.hash) return null;
  if (url.pathname !== "/" && url.pathname !== "") return null;
  if (url.protocol === "https:") return value;
  if (url.protocol === "http:" && isLoopbackHost(url.hostname)) return value;
  return null;
}

function connectFailurePage(origin: string, env: Env, failure: ConnectFailure): Response {
  if (failure === "key_limit") {
    return page(
      origin,
      env,
      "Too many API keys",
      "This workspace already has 10 active API keys. Remove an old API key in API access and try again. Open https://emailverifyfast.com/api-access, delete a key you no longer use, then start the connection again from your app.",
      409,
    );
  }
  if (failure === "invalid_grant") {
    return page(origin, env, "Sign-in expired", "That sign-in expired or was already used. Start the connection again from your app.", 400);
  }
  if (failure === "unauthorized") {
    return page(origin, env, "Sign-in unavailable", "OAuth sign-in is not configured on this server yet.", 503);
  }
  if (failure === "not_configured") {
    return page(origin, env, "Sign-in unavailable", "EmailVerifyFast sign-in is temporarily unavailable. Try again in a few minutes.", 503);
  }
  if (failure === "malformed") {
    return page(origin, env, "Sign-in stopped", "EmailVerifyFast could not complete sign-in. Start the connection again from your app.", 400);
  }
  if (failure === "rate_limited") {
    return page(origin, env, "Too many attempts", "Too many sign-in attempts. Wait a few minutes and start the connection again.", 429);
  }
  if (failure === "bad_key") {
    return page(origin, env, "Sign-in stopped", "EmailVerifyFast did not grant verification access. Start the connection again from your app.", 400);
  }
  return page(origin, env, "Sign-in unavailable", "EmailVerifyFast could not be reached. Try again.", 502);
}

async function exchangeConnectCode(
  settings: ConnectSettings,
  code: string,
  redirectUri: string,
): Promise<{ ok: true; apiKey: string } | { ok: false; failure: ConnectFailure }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(`${settings.base}/api/connect/mcp/exchange`, {
      method: "POST",
      redirect: "manual",
      signal: ctrl.signal,
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "user-agent": CONNECT_USER_AGENT,
        "x-connect-secret": settings.secret,
      },
      body: JSON.stringify({ code, redirect_uri: redirectUri }),
    });
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel();
      console.error(JSON.stringify({ event: "evf_connect_exchange", status: res.status, error: "redirect" }));
      return { ok: false, failure: "unreachable" };
    }
    const textBody = await res.text();
    if (textBody.length > 32768) {
      console.error(JSON.stringify({ event: "evf_connect_exchange", status: res.status, error: "oversize" }));
      return { ok: false, failure: "malformed" };
    }
    const parsed = parseJsonObject(textBody);
    const errorCode = connectErrorCode(parsed?.error);
    if (!res.ok) {
      const failure = failureForStatus(res.status, errorCode);
      const log = JSON.stringify({ event: "evf_connect_exchange", status: res.status, error: errorCode || undefined });
      if (failure === "invalid_grant" || failure === "key_limit" || failure === "rate_limited") console.log(log);
      else console.error(log);
      return { ok: false, failure };
    }
    const apiKey = typeof parsed?.api_key === "string" ? parsed.api_key : "";
    const scope = typeof parsed?.scope === "string" ? parsed.scope : "";
    if (!acceptableApiKey(apiKey) || !scope.split(/\s+/).includes(SCOPE_VERIFY)) {
      console.error(JSON.stringify({ event: "evf_connect_exchange", status: res.status, error: "bad_key" }));
      return { ok: false, failure: "bad_key" };
    }
    return { ok: true, apiKey };
  } catch {
    console.error(JSON.stringify({ event: "evf_connect_exchange", status: 0, error: "unreachable" }));
    return { ok: false, failure: "unreachable" };
  } finally {
    clearTimeout(timer);
  }
}

function failureForStatus(status: number, errorCode: string): ConnectFailure {
  if (status === 409 || errorCode === "key_limit") return "key_limit";
  if (status === 401 || errorCode === "unauthorized") return "unauthorized";
  if (status === 503 || errorCode === "not_configured") return "not_configured";
  if (status === 422 || errorCode === "malformed") return "malformed";
  if (status === 429) return "rate_limited";
  if (status === 400 || errorCode === "invalid_grant") return "invalid_grant";
  return "unreachable";
}

function connectErrorCode(value: unknown): string {
  if (typeof value !== "string" || !/^[a-z0-9_-]{1,64}$/i.test(value)) return "";
  return value;
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  if (!text) return null;
  try {
    const value: unknown = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    return value as Record<string, unknown>;
  } catch {
    return null;
  }
}

function acceptableApiKey(key: string): boolean {
  if (key.length < 8 || key.length > 500) return false;
  if (/[\u0000-\u001f\u007f]/.test(key)) return false;
  if (key.startsWith(ACCESS_PREFIX) || key.startsWith(REFRESH_PREFIX) || key.startsWith(CODE_PREFIX)) return false;
  return true;
}

async function issueAuthorizationCode(
  store: Store,
  encKey: string,
  pending: PendingAuth,
  apiKey: string,
  origin: string,
  env: Env,
): Promise<Response> {
  const grantId = randomToken("g_", 16);
  let packed: string;
  try {
    packed = await encryptSecret(encKey, apiKey, grantId);
  } catch {
    return page(origin, env, "Sign-in unavailable", "OAuth sign-in is not configured on this server yet.", 503);
  }
  const code = randomToken(CODE_PREFIX, 32);
  const codeHash = await sha256Hex(code);
  const now = Date.now();
  const grant: GrantRecord = {
    id: grantId,
    clientId: pending.clientId,
    resource: pending.resource,
    scope: pending.scope,
    encKey: packed,
    userId: "evf_" + (await sha256Hex(apiKey)).slice(0, 32),
    createdAt: now,
    revoked: false,
    accessHashes: [],
    refreshHashes: [],
  };
  await store.issueGrant({
    grant,
    codeHash,
    code: {
      grantId,
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      codeChallenge: pending.codeChallenge,
      resource: pending.resource,
      scope: pending.scope,
    },
    codeExp: now + CODE_TTL_S * 1000,
    grantExp: now + REFRESH_TTL_S * 1000,
  });
  return redirectOk(pending.redirectUri, origin, code, pending.state);
}

async function token(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return oauthJson(405, "invalid_request", "Use POST.");
  const store = storeOf(env);
  const key = configured(env);
  if (!store || !key) return oauthJson(503, "server_error", "OAuth sign-in is not configured.");
  if (!(await allow(store, request, "token", 60))) return oauthJson(429, "invalid_request", "Too many token requests.");
  const form = await readForm(request);
  if (form instanceof Response) return form;
  const authed = await authenticateClient(request, form, store);
  if (!authed.ok) return authed.response;
  const grantType = form.get("grant_type");
  if (grantType === "authorization_code") return exchangeCode(form, authed.clientId, store, key);
  if (grantType === "refresh_token") return refresh(form, authed.clientId, store, key);
  return oauthJson(400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token.");
}

async function exchangeCode(form: URLSearchParams, clientId: string, store: Store, encKey: string): Promise<Response> {
  const code = form.get("code")?.trim() || "";
  const redirectUri = form.get("redirect_uri") || "";
  const verifier = form.get("code_verifier") || "";
  const resource = form.get("resource");
  if (!code || !redirectUri || !verifier) return oauthJson(400, "invalid_request", "code, redirect_uri, and code_verifier are required.");
  if (!VERIFIER_RE.test(verifier)) return oauthJson(400, "invalid_grant", "code_verifier is invalid.");
  const challenge = await s256Challenge(verifier);
  return issueFromCode(code, challenge, clientId, redirectUri, resource, store, encKey);
}

async function issueFromCode(
  code: string,
  challenge: string,
  clientId: string,
  redirectUri: string,
  resource: string | null,
  store: Store,
  encKey: string,
): Promise<Response> {
  const access = randomToken(ACCESS_PREFIX, 32);
  const refreshToken = randomToken(REFRESH_PREFIX, 32);
  const now = Date.now();
  const result = await store.exchange({
    codeHash: await sha256Hex(code),
    challenge,
    clientId,
    redirectUri,
    resource,
    accessHash: await sha256Hex(access),
    refreshHash: await sha256Hex(refreshToken),
    accessExp: now + ACCESS_TTL_S * 1000,
    refreshExp: now + REFRESH_TTL_S * 1000,
  });
  if (!result.ok) return oauthJson(400, result.error, result.error === "invalid_target" ? "resource does not match this token." : "Authorization code is invalid, expired, or was already used.");
  const apiKey = await decryptSecret(encKey, result.encKey, result.grantId).catch(() => null);
  if (!apiKey) return oauthJson(400, "invalid_grant", "Authorization code is invalid, expired, or was already used.");
  return tokenJson(access, refreshToken, result.scope, ACCESS_TTL_S);
}

async function refresh(form: URLSearchParams, clientId: string, store: Store, encKey: string): Promise<Response> {
  const presented = form.get("refresh_token")?.trim() || "";
  if (!presented.startsWith(REFRESH_PREFIX)) return oauthJson(400, "invalid_grant", "refresh_token is invalid.");
  const resource = form.get("resource");
  const access = randomToken(ACCESS_PREFIX, 32);
  const next = randomToken(REFRESH_PREFIX, 32);
  const now = Date.now();
  const result = await store.rotate({
    refreshHash: await sha256Hex(presented),
    clientId,
    resource,
    accessHash: await sha256Hex(access),
    refreshHashNext: await sha256Hex(next),
    accessExp: now + ACCESS_TTL_S * 1000,
    refreshExp: now + REFRESH_TTL_S * 1000,
  });
  if (!result.ok) return oauthJson(400, "invalid_grant", "refresh_token is invalid, expired, or was already used.");
  const apiKey = await decryptSecret(encKey, result.encKey, result.grantId).catch(() => null);
  if (!apiKey) return oauthJson(400, "invalid_grant", "refresh_token is invalid, expired, or was already used.");
  return tokenJson(access, next, result.scope, ACCESS_TTL_S);
}

function tokenJson(access: string, refreshToken: string, scope: string, expiresIn: number): Response {
  return Response.json(
    { access_token: access, token_type: "Bearer", expires_in: expiresIn, refresh_token: refreshToken, scope },
    { headers: { "cache-control": "no-store", pragma: "no-cache" } },
  );
}

async function revoke(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return oauthJson(405, "invalid_request", "Use POST.");
  const store = storeOf(env);
  if (!store || !configured(env)) return oauthJson(503, "server_error", "OAuth sign-in is not configured.");
  const form = await readForm(request);
  if (form instanceof Response) return form;
  const authed = await authenticateClient(request, form, store);
  if (!authed.ok) return authed.response;
  const presented = form.get("token")?.trim() || "";
  if (presented) {
    const hash = await sha256Hex(presented);
    await store.revokeToken(hash);
  }
  return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
}

export async function resolveAccessToken(
  env: Env,
  token: string,
  resource: string,
): Promise<{ ok: true; apiKey: string } | { ok: false; status: 401 | 403 | 503 }> {
  const key = configured(env);
  const store = storeOf(env);
  if (!key || !store) return { ok: false, status: 503 };
  const found = await store.resolveAccess(await sha256Hex(token));
  if (!found.ok) return { ok: false, status: 401 };
  if (found.resource.replace(/\/$/, "") !== resource.replace(/\/$/, "")) return { ok: false, status: 401 };
  if (!found.scope.split(" ").includes(SCOPE_VERIFY)) return { ok: false, status: 403 };
  if (found.exp < Date.now()) return { ok: false, status: 401 };
  try {
    const apiKey = await decryptSecret(key, found.encKey, found.grantId);
    return { ok: true, apiKey };
  } catch {
    return { ok: false, status: 401 };
  }
}

export function authChallenge(origin: string, status: 401 | 403 | 503): Response {
  if (status === 503) return oauthJson(503, "server_error", "OAuth sign-in is not configured.");
  if (status === 403) return insufficientScope(origin);
  return unauthorized(
    origin,
    "Authentication required for this tool. Sign in with EmailVerifyFast, or connect with an API key using Authorization: Bearer YOUR_KEY, the X-API-Key header, or ?key=YOUR_KEY. Create a key at https://emailverifyfast.com/api-access",
  );
}

async function authenticateClient(
  request: Request,
  form: URLSearchParams,
  store: Store,
): Promise<{ ok: true; clientId: string } | { ok: false; response: Response }> {
  const basic = basicAuth(request);
  const bodyId = form.get("client_id")?.trim() || "";
  const clientId = basic?.id || bodyId;
  if (!clientId || clientId.length > 512) return { ok: false, response: oauthJson(401, "invalid_client", "client_id is required.") };
  if (basic && bodyId && basic.id !== bodyId) return { ok: false, response: oauthJson(400, "invalid_request", "client_id does not match.") };
  const secret = basic?.secret ?? (form.get("client_secret")?.trim() || "");
  if (isCimdUrl(clientId)) {
    if (secret) return { ok: false, response: oauthJson(401, "invalid_client", "This client is public.") };
    return { ok: true, clientId };
  }
  const record = await store.readClient(clientId);
  if (!record) return { ok: false, response: oauthJson(401, "invalid_client", "Unknown client.") };
  if (record.tokenEndpointAuthMethod === "none") return { ok: true, clientId };
  if (!secret) return { ok: false, response: oauthJson(401, "invalid_client", "client_secret is required.") };
  const hash = await sha256Hex(secret);
  if (!record.secretHash || !timingSafeEqual(hash, record.secretHash)) {
    return { ok: false, response: oauthJson(401, "invalid_client", "client_secret is incorrect.") };
  }
  return { ok: true, clientId };
}

async function resolveClient(clientId: string, store: Store): Promise<{ ok: true } & ResolvedClient | { ok: false; error: string }> {
  if (clientId.startsWith(CLIENT_PREFIX)) {
    const record = await store.readClient(clientId);
    if (!record) return { ok: false, error: "Unknown client. Register with the dynamic client registration endpoint." };
    return {
      ok: true,
      clientId,
      name: record.clientName,
      redirects: record.redirectUris,
      cimd: false,
      method: record.tokenEndpointAuthMethod,
      secretHash: record.secretHash,
    };
  }
  const cimd = isCimdUrl(clientId);
  if (!cimd) return { ok: false, error: "client_id is not a registered client or an HTTPS client metadata document." };
  const doc = await loadCimd(cimd, store);
  if (!doc.ok) return doc;
  return {
    ok: true,
    clientId,
    name: doc.name,
    redirects: doc.redirects,
    cimd: true,
    method: "none",
    secretHash: null,
  };
}

async function loadCimd(url: URL, store: Store): Promise<{ ok: true; name: string; redirects: string[] } | { ok: false; error: string }> {
  const hash = await sha256Hex(url.href);
  const cached = (await store.readCimd(hash)) as { client_name?: string; redirect_uris?: string[] } | null;
  if (cached?.redirect_uris && cached.client_name) {
    return { ok: true, name: cached.client_name, redirects: cached.redirect_uris };
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetch(url.href, {
      method: "GET",
      redirect: "manual",
      signal: ctrl.signal,
      headers: { accept: "application/json", "user-agent": `emailverifyfast-mcp/${VERSION}` },
    });
    if (res.status >= 300 && res.status < 400) return { ok: false, error: "Client metadata must not redirect." };
    if (!res.ok) return { ok: false, error: "Client metadata could not be fetched." };
    const textBody = await res.text();
    if (textBody.length > 65536) return { ok: false, error: "Client metadata is too large." };
    let parsed: unknown;
    try {
      parsed = JSON.parse(textBody);
    } catch {
      return { ok: false, error: "Client metadata is not JSON." };
    }
    const checked = validateCimd(url, parsed);
    if (!checked.ok) return checked;
    const exp = cacheExp(res);
    await store.saveCimd(hash, { client_name: checked.name, redirect_uris: checked.redirects }, exp);
    return { ok: true, name: checked.name, redirects: checked.redirects };
  } catch {
    return { ok: false, error: "Client metadata could not be fetched." };
  } finally {
    clearTimeout(timer);
  }
}

function validateCimd(url: URL, parsed: unknown): { ok: true; name: string; redirects: string[] } | { ok: false; error: string } {
  if (!parsed || typeof parsed !== "object") return { ok: false, error: "Client metadata is not a JSON object." };
  const doc = parsed as Record<string, unknown>;
  if (doc.client_id !== url.href) return { ok: false, error: "client_id in the metadata document must match its URL." };
  if (typeof doc.client_name !== "string" || !doc.client_name.trim()) return { ok: false, error: "client_name is required in client metadata." };
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) return { ok: false, error: "redirect_uris are required in client metadata." };
  const methods = doc.token_endpoint_auth_methods_supported;
  const single = doc.token_endpoint_auth_method;
  const allowsNone =
    single === undefined ||
    single === "none" ||
    (Array.isArray(methods) && methods.includes("none"));
  if (!allowsNone) return { ok: false, error: "This server only accepts public clients (token_endpoint_auth_method none) for published client metadata." };
  const redirects: string[] = [];
  for (const item of doc.redirect_uris) {
    if (typeof item !== "string") return { ok: false, error: "redirect_uris must be strings." };
    const problem = validateRedirectUri(item);
    if (problem) return { ok: false, error: `redirect_uri ${problem}.` };
    const host = new URL(item).hostname;
    if (!isLoopbackHost(host) && host !== url.hostname) {
      return { ok: false, error: "Non-loopback redirect URIs must be on the same host as the client metadata URL." };
    }
    redirects.push(item);
  }
  return { ok: true, name: cleanName(doc.client_name), redirects };
}

function isCimdUrl(value: string): URL | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.username || url.password || url.hash) return null;
  if (!url.pathname || url.pathname === "/") return null;
  if (isLoopbackHost(url.hostname) || isPrivateHost(url.hostname)) return null;
  return url;
}

function isPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (host === "metadata.google.internal" || host.endsWith(".internal")) return true;
  if (host.includes(":")) return true;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const n = m.slice(1).map(Number);
  if (n.some((x) => x > 255)) return true;
  const [a, b] = n;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

export function validateRedirectUri(uri: string): string | null {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return "must be an absolute URI";
  }
  if (url.hash) return "must not contain a fragment";
  if (url.username || url.password) return "must not contain credentials";
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:" && isLoopbackHost(url.hostname)) return null;
  return "must use https, or http on localhost";
}

export function redirectMatches(registered: string[], requested: string): boolean {
  let req: URL;
  try {
    req = new URL(requested);
  } catch {
    return false;
  }
  if (req.hash) return false;
  for (const item of registered) {
    if (item === requested) return true;
    let reg: URL;
    try {
      reg = new URL(item);
    } catch {
      continue;
    }
    if (!isLoopbackHost(reg.hostname) || !isLoopbackHost(req.hostname)) continue;
    if (reg.protocol !== req.protocol) continue;
    if (reg.hostname.toLowerCase() !== req.hostname.toLowerCase()) continue;
    if (reg.pathname !== req.pathname || reg.search !== req.search) continue;
    return true;
  }
  return false;
}

function selectScope(raw: string | null): string {
  const asked = new Set((raw || "").split(/\s+/).filter(Boolean));
  const granted = [SCOPE_VERIFY];
  if (!raw || asked.has(SCOPE_OFFLINE)) granted.push(SCOPE_OFFLINE);
  return granted.join(" ");
}

function boundedState(state: string | null): string | null | false {
  if (state === null) return null;
  if (state.length > 512 || /[\u0000-\u001f\u007f]/.test(state)) return false;
  return state;
}

function cleanName(name: unknown): string {
  if (typeof name !== "string") return "MCP client";
  const cleaned = name.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 120);
  return cleaned || "MCP client";
}

function redirectError(redirectUri: string, iss: string, error: string, description: string, state: string | null): Response {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  url.searchParams.set("error_description", description.slice(0, 200));
  url.searchParams.set("iss", iss);
  if (state) url.searchParams.set("state", state);
  return new Response(null, { status: 302, headers: { location: url.toString(), "cache-control": "no-store" } });
}

function redirectOk(redirectUri: string, iss: string, code: string, state: string | null): Response {
  const url = new URL(redirectUri);
  url.searchParams.set("code", code);
  url.searchParams.set("iss", iss);
  if (state) url.searchParams.set("state", state);
  return new Response(null, { status: 302, headers: { location: url.toString(), "cache-control": "no-store" } });
}

function redirectBrowser(location: string): Response {
  return new Response(null, {
    status: 302,
    headers: {
      location,
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
    },
  });
}

function basicAuth(request: Request): { id: string; secret: string } | null {
  const header = request.headers.get("authorization") || "";
  const match = header.match(/^Basic\s+([A-Za-z0-9+/=_-]+)$/i);
  if (!match) return null;
  const rawBytes = base64urlDecode(match[1]);
  if (!rawBytes) return null;
  const raw = new TextDecoder().decode(rawBytes);
  const i = raw.indexOf(":");
  if (i < 0) return null;
  return { id: safeDecode(raw.slice(0, i)), secret: safeDecode(raw.slice(i + 1)) };
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

async function readForm(request: Request): Promise<URLSearchParams | Response> {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/x-www-form-urlencoded")) {
    return oauthJson(400, "invalid_request", "Content-Type must be application/x-www-form-urlencoded.");
  }
  const textBody = await request.text();
  if (textBody.length > 32768) return oauthJson(413, "invalid_request", "Request body is too large.");
  return new URLSearchParams(textBody);
}

async function readJson(request: Request): Promise<unknown | Response> {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) return oauthJson(400, "invalid_client_metadata", "Content-Type must be application/json.");
  const textBody = await request.text();
  if (textBody.length > 32768) return oauthJson(413, "invalid_client_metadata", "Request body is too large.");
  try {
    return JSON.parse(textBody);
  } catch {
    return oauthJson(400, "invalid_client_metadata", "Body must be JSON.");
  }
}

async function allow(store: Store, request: Request, bucket: string, limit: number): Promise<boolean> {
  const ip = request.headers.get("cf-connecting-ip") || "local";
  const hash = (await sha256Hex(`${bucket}:${ip}`)).slice(0, 32);
  return store.rateLimit(hash, limit, 10 * 60 * 1000);
}

function cacheExp(res: Response): number {
  const match = (res.headers.get("cache-control") || "").match(/max-age=(\d+)/i);
  let seconds = match ? Number(match[1]) : 300;
  if (!Number.isFinite(seconds)) seconds = 300;
  seconds = Math.min(3600, Math.max(60, seconds));
  return Date.now() + seconds * 1000;
}
