import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { after, before, test } from "node:test";
import { unstable_dev } from "wrangler";
import { CONNECT_SECRET, startMock } from "./mock-evf.mjs";

const ENC = Buffer.alloc(32, 7).toString("base64");
const KEY = "evf_test_key_123";

let worker;
let mock;
let base;
let origin;
let mockBase;

before(async () => {
  mock = await startMock(0);
  const evfPort = mock.address().port;
  mockBase = `http://127.0.0.1:${evfPort}`;
  worker = await unstable_dev("src/index.ts", {
    config: "wrangler.jsonc",
    local: true,
    persist: false,
    inspect: false,
    logLevel: "error",
    ip: "127.0.0.1",
    vars: {
      EVF_API_BASE: mockBase,
      EVF_CONNECT_BASE: mockBase,
      OAUTH_ENCRYPTION_KEY: ENC,
      MCP_CONNECT_SECRET: CONNECT_SECRET,
      PUBLIC_ORIGIN: "https://mcp.emailverifyfast.com",
    },
    experimental: { disableExperimentalWarning: true, forceLocal: true },
  });
  base = `http://127.0.0.1:${worker.port}`;
  // wrangler dev rewrites the custom-domain route onto this host and the Worker
  // publishes the public https issuer.
  origin = "https://mcp.emailverifyfast.com";
}, { timeout: 120_000 });

after(async () => {
  await worker?.stop();
  await new Promise((resolve) => mock?.close(resolve));
});

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

async function s256(verifier) {
  const digest = await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(digest);
}

async function rpc(path, method, params, headers = {}) {
  const res = await fetch(base + path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...headers,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  let body;
  if (text.includes("data:")) {
    const line = text.split("\n").filter((l) => l.startsWith("data:")).pop();
    body = JSON.parse(line.slice(5).trim());
  } else if (text) {
    body = JSON.parse(text);
  }
  return { res, body, text };
}

async function registerClient(redirects, extra = {}) {
  const res = await fetch(base + "/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: extra.client_name || "Test Client",
      redirect_uris: redirects,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: extra.token_endpoint_auth_method || "none",
    }),
  });
  const body = await res.json();
  assert.equal(res.status, 201, JSON.stringify(body));
  return body;
}

async function authorizePage(clientId, redirectUri, opts = {}) {
  const verifier = opts.verifier || "a".repeat(64);
  const challenge = await s256(verifier);
  const url = new URL(base + "/authorize");
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", opts.method || "S256");
  url.searchParams.set("state", opts.state || "state-1");
  url.searchParams.set("scope", "verify offline_access");
  url.searchParams.set("resource", origin + "/mcp");
  const res = await fetch(url, { redirect: "manual" });
  return { res, html: await res.text(), verifier, challenge };
}

async function beginSignIn(clientId, redirectUri, opts = {}) {
  const started = await authorizePage(clientId, redirectUri, opts);
  assert.equal(started.res.status, 302, started.html.slice(0, 400));
  const loc = new URL(started.res.headers.get("location"));
  assert.equal(loc.origin, new URL(mockBase).origin);
  assert.equal(loc.pathname, "/connect/mcp");
  assert.equal(loc.searchParams.get("redirect_uri"), origin + "/oauth/evf-callback");
  const state = loc.searchParams.get("state");
  assert.ok(state);
  assert.match(state, /^[\x20-\x7E]{1,512}$/);
  assert.equal(loc.searchParams.get("api_key"), null);
  assert.doesNotMatch(started.html, /name="api_key"|type="password"/);
  return { ...started, state, loc };
}

async function callback(params) {
  const url = new URL(base + "/oauth/evf-callback");
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
  const res = await fetch(url, { redirect: "manual" });
  return { res, text: await res.text() };
}

async function seen(code) {
  const res = await fetch(mockBase + "/api/connect/mcp/seen?code=" + encodeURIComponent(code));
  return res.json();
}

async function exchange(clientId, redirectUri, code, verifier, secret) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: verifier,
    resource: origin + "/mcp",
  });
  if (secret) body.set("client_secret", secret);
  const res = await fetch(base + "/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  return { res, body: await res.json() };
}

test("discovery documents advertise OAuth 2.1, PKCE S256, DCR, and CIMD", async () => {
  const paths = [
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
  ];
  for (const path of paths) {
    const res = await fetch(base + path);
    const doc = await res.json();
    assert.equal(res.status, 200);
    assert.equal(doc.resource, origin + "/mcp");
    assert.deepEqual(doc.authorization_servers, [origin]);
    assert.deepEqual(doc.scopes_supported, ["verify"]);
    assert.deepEqual(doc.bearer_methods_supported, ["header"]);
    assert.equal(doc.resource_name, "EmailVerifyFast");
    assert.match(res.headers.get("access-control-allow-origin"), /\*/);
  }
  const as = await (await fetch(base + "/.well-known/oauth-authorization-server")).json();
  assert.equal(as.issuer, origin);
  assert.equal(as.authorization_endpoint, origin + "/authorize");
  assert.equal(as.token_endpoint, origin + "/token");
  assert.equal(as.registration_endpoint, origin + "/register");
  assert.deepEqual(as.code_challenge_methods_supported, ["S256"]);
  assert.ok(as.token_endpoint_auth_methods_supported.includes("none"));
  assert.equal(as.client_id_metadata_document_supported, true);
  assert.equal(as.authorization_response_iss_parameter_supported, true);
  assert.ok(as.grant_types_supported.includes("authorization_code"));
  assert.ok(as.grant_types_supported.includes("refresh_token"));
  assert.ok(as.scopes_supported.includes("offline_access"));
  const oidc = await (await fetch(base + "/.well-known/openid-configuration")).json();
  assert.equal(oidc.issuer, origin);
  assert.equal(oidc.token_endpoint, as.token_endpoint);
  const denied = await fetch(base + "/.well-known/oauth-authorization-server", { method: "POST" });
  assert.equal(denied.status, 405);
});

test("dynamic client registration rejects non-loopback http redirects", async () => {
  const res = await fetch(base + "/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: ["http://evil.example/callback"], token_endpoint_auth_method: "none" }),
  });
  const body = await res.json();
  assert.equal(res.status, 400);
  assert.equal(body.error, "invalid_client_metadata");
});

test("authorize redirects to EmailVerifyFast sign-in, and cancel returns iss", async () => {
  const redirect = "https://claude.example/callback";
  const client = await registerClient([redirect], { client_name: '"><script>alert(1)</script>' });
  const started = await beginSignIn(client.client_id, redirect);
  assert.doesNotMatch(started.loc.toString(), /[<>]|api_key|script/);
  assert.equal(started.loc.searchParams.get("redirect_uri"), "https://mcp.emailverifyfast.com/oauth/evf-callback");
  const denied = await callback({
    error: "access_denied",
    state: started.state,
    redirect_uri: "https://evil.example/steal",
    code: "evfc_should_not_exchange",
  });
  assert.equal(denied.res.status, 302);
  const loc = new URL(denied.res.headers.get("location"));
  assert.equal(loc.origin + loc.pathname, redirect);
  assert.equal(loc.searchParams.get("error"), "access_denied");
  assert.equal(loc.searchParams.get("iss"), origin);
  assert.equal(loc.searchParams.get("state"), "state-1");
  assert.equal(loc.searchParams.get("code"), null);
  assert.equal((await seen("evfc_should_not_exchange")).found, false);
  const again = await callback({ error: "access_denied", state: started.state });
  assert.equal(again.res.status, 400);
  assert.equal(again.res.headers.get("location"), null);
  assert.match(again.text, /Start the connection again/);
});

test("PKCE S256 authorization code, refresh rotation, and reuse revocation", async () => {
  const redirect = "http://127.0.0.1/callback";
  const client = await registerClient([redirect, "http://localhost/callback"]);
  const ported = "http://127.0.0.1:4545/callback";
  const expired = await beginSignIn(client.client_id, ported);
  const bad = await callback({ code: "evfc_badgrant", state: expired.state });
  assert.equal(bad.res.status, 400);
  assert.equal(bad.res.headers.get("location"), null);
  assert.match(bad.text, /expired or was already used/);
  assert.doesNotMatch(bad.text, /name="api_key"|type="password"/);

  const started = await beginSignIn(client.client_id, ported);
  const connectCode = "evfc_ok_" + started.state.slice(0, 16);
  const allowed = await callback({ code: connectCode, state: started.state });
  assert.equal(allowed.res.status, 302, allowed.text);
  const loc = new URL(allowed.res.headers.get("location"));
  assert.equal(loc.origin + loc.pathname, "http://127.0.0.1:4545/callback");
  assert.equal(loc.searchParams.get("iss"), origin);
  assert.equal(loc.searchParams.get("state"), "state-1");
  const code = loc.searchParams.get("code");
  assert.ok(code);
  const exchangeSeen = await seen(connectCode);
  assert.equal(exchangeSeen.secret_ok, true);
  assert.equal(exchangeSeen.redirect_uri, origin + "/oauth/evf-callback");
  assert.match(exchangeSeen.user_agent, /^EmailVerifyFast-MCP\/\d/);
  assert.match(exchangeSeen.content_type, /application\/json/);

  const replay = await callback({ code: connectCode, state: started.state });
  assert.equal(replay.res.status, 400);
  assert.equal(replay.res.headers.get("location"), null);
  assert.equal((await seen(connectCode)).hits, 1);

  const wrong = await exchange(client.client_id, ported, code, "b".repeat(64));
  assert.equal(wrong.res.status, 400);
  assert.equal(wrong.body.error, "invalid_grant");

  const started2 = await beginSignIn(client.client_id, ported);
  const connectCode2 = "evfc_ok2_" + started2.state.slice(0, 16);
  const ok = await callback({ code: connectCode2, state: started2.state });
  const code2 = new URL(ok.res.headers.get("location")).searchParams.get("code");
  const first = await exchange(client.client_id, ported, code2, started2.verifier);
  assert.equal(first.res.status, 200, JSON.stringify(first.body));
  assert.equal(first.body.token_type, "Bearer");
  assert.ok(first.body.access_token.startsWith("evfmcp_at_"));
  assert.ok(first.body.refresh_token.startsWith("evfmcp_rt_"));
  assert.match(first.body.scope, /verify/);
  assert.equal(first.body.expires_in, 3600);

  const credits = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, { authorization: `Bearer ${first.body.access_token}` });
  assert.equal(credits.res.status, 200, credits.text);
  assert.equal(credits.body.result.isError, undefined);
  assert.match(credits.body.result.content[0].text, /"api_key": "valid"/);

  const jsonToken = await fetch(base + "/token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(jsonToken.status, 400);

  const plain = await authorizePage(client.client_id, ported, { method: "plain" });
  assert.equal(plain.res.status, 302);
  assert.equal(new URL(plain.res.headers.get("location")).searchParams.get("error"), "invalid_request");

  const refreshed = await fetch(base + "/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: first.body.refresh_token,
      client_id: client.client_id,
      resource: origin + "/mcp",
    }),
  });
  const next = await refreshed.json();
  assert.equal(refreshed.status, 200, JSON.stringify(next));
  assert.notEqual(next.refresh_token, first.body.refresh_token);
  assert.notEqual(next.access_token, first.body.access_token);
  const refreshedCall = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, { authorization: `Bearer ${next.access_token}` });
  assert.equal(refreshedCall.res.status, 200, refreshedCall.text);
  assert.match(refreshedCall.body.result.content[0].text, /"api_key": "valid"/);

  const oldAccess = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, { authorization: `Bearer ${first.body.access_token}` });
  assert.equal(oldAccess.res.status, 401);
  assert.match(oldAccess.res.headers.get("www-authenticate"), /resource_metadata=/);

  const reused = await fetch(base + "/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: first.body.refresh_token, client_id: client.client_id }),
  });
  assert.equal((await reused.json()).error, "invalid_grant");
  const afterReuse = await fetch(base + "/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: next.refresh_token, client_id: client.client_id }),
  });
  assert.equal((await afterReuse.json()).error, "invalid_grant");

  const replayCode = await exchange(client.client_id, ported, code2, started2.verifier);
  assert.equal(replayCode.body.error, "invalid_grant");
});

test("confidential client must present its secret", async () => {
  const redirect = "https://chatgpt.example/callback";
  const client = await registerClient([redirect], { token_endpoint_auth_method: "client_secret_post" });
  assert.ok(client.client_secret);
  const started = await beginSignIn(client.client_id, redirect);
  const connectCode = "evfc_conf_" + started.state.slice(0, 16);
  const allowed = await callback({ code: connectCode, state: started.state });
  const code = new URL(allowed.res.headers.get("location")).searchParams.get("code");
  const missing = await exchange(client.client_id, redirect, code, started.verifier);
  assert.equal(missing.body.error, "invalid_client");
  const authed = await exchange(client.client_id, redirect, code, started.verifier, client.client_secret);
  assert.equal(authed.res.status, 200, JSON.stringify(authed.body));
});

test("connect exchange failures render friendly pages and a pasted API key is refused", async () => {
  const redirect = "https://reviewer.example/callback";
  const client = await registerClient([redirect]);
  const cases = [
    ["evfc_keylimit", 409, /remove an old API key in API access and try again/i],
    ["evfc_badgrant", 400, /expired or was already used/],
    ["evfc_unauthor", 503, /not configured/i],
    ["evfc_downconf", 503, /temporarily unavailable/],
    ["evfc_malformed", 400, /could not complete sign-in/],
    ["evfc_ratelimit", 429, /Too many sign-in attempts/],
  ];
  for (const [code, status, pattern] of cases) {
    const started = await beginSignIn(client.client_id, redirect, { state: "err-" + code });
    const result = await callback({ code, state: started.state });
    assert.equal(result.res.status, status, code + " " + result.text.slice(0, 200));
    assert.equal(result.res.headers.get("location"), null, code);
    assert.match(result.text, pattern, code);
    assert.doesNotMatch(result.text, /name="api_key"|type="password"/, code);
    assert.match(result.text, /Privacy notice/);
  }
  const started = await beginSignIn(client.client_id, redirect, { state: "short-code" });
  const short = await callback({ code: "evfc_x", state: started.state });
  assert.equal(short.res.status, 400);
  assert.match(short.text, /not valid/);
  assert.equal((await seen("evfc_x")).found, false);

  const unknown = await callback({ code: "evfc_ok_not_issued_state", state: "missing-state-value" });
  assert.equal(unknown.res.status, 400);
  assert.match(unknown.text, /Start the connection again/);
  assert.equal(unknown.res.headers.get("location"), null);
  assert.equal((await seen("evfc_ok_not_issued_state")).found, false);

  const pasted = await fetch(base + "/authorize", {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      response_type: "code",
      client_id: client.client_id,
      redirect_uri: redirect,
      code_challenge: started.challenge,
      code_challenge_method: "S256",
      state: "paste",
      api_key: KEY,
      action: "allow",
    }),
  });
  const pastedText = await pasted.text();
  assert.equal(pasted.status, 400);
  assert.equal(pasted.headers.get("location"), null);
  assert.match(pastedText, /sign in with EmailVerifyFast/i);
  assert.doesNotMatch(pastedText, /name="api_key"|evfmcp_ac_/);

  const posted = await fetch(base + "/authorize", {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      response_type: "code",
      client_id: client.client_id,
      redirect_uri: redirect,
      code_challenge: started.challenge,
      code_challenge_method: "S256",
      state: "post-state",
      resource: origin + "/mcp",
    }),
  });
  assert.equal(posted.status, 302, await posted.text());
  const loc = new URL(posted.headers.get("location"));
  assert.equal(loc.pathname, "/connect/mcp");
  assert.equal(loc.searchParams.get("redirect_uri"), origin + "/oauth/evf-callback");
});

test("published client ids that are not public https documents are refused before any fetch", async () => {
  const res = await fetch(base + "/authorize?response_type=code&client_id=" + encodeURIComponent("https://169.254.169.254/latest/meta-data") + "&redirect_uri=" + encodeURIComponent("https://169.254.169.254/callback") + "&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256");
  const html = await res.text();
  assert.equal(res.status, 400);
  assert.equal(res.headers.get("location"), null);
  assert.match(html, /Sign-in stopped/);
});

test("unauthenticated initialize and tools/list work, and tool annotations are present", async () => {
  const init = await rpc("/mcp", "initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "test", version: "1.0.0" },
  });
  assert.equal(init.res.status, 200, init.text);
  assert.equal(init.body.result.serverInfo.name, "emailverifyfast");
  const listed = await rpc("/mcp", "tools/list", {});
  assert.equal(listed.res.status, 200, listed.text);
  const tools = Object.fromEntries(listed.body.result.tools.map((tool) => [tool.name, tool]));
  for (const name of ["verify_email", "verify_list", "get_results", "check_credits"]) {
    assert.ok(tools[name], name);
    assert.ok(tools[name].title || tools[name].annotations?.title, name + " title");
    assert.equal(typeof tools[name].annotations.readOnlyHint, "boolean");
    assert.equal(typeof tools[name].annotations.destructiveHint, "boolean");
    assert.equal(typeof tools[name].annotations.openWorldHint, "boolean");
  }
  assert.equal(tools.verify_email.annotations.readOnlyHint, false);
  assert.equal(tools.verify_email.annotations.destructiveHint, false);
  assert.equal(tools.verify_email.annotations.openWorldHint, true);
  assert.equal(tools.verify_list.annotations.destructiveHint, false);
  assert.equal(tools.get_results.annotations.readOnlyHint, true);
  assert.equal(tools.get_results.annotations.openWorldHint, false);
  assert.equal(tools.check_credits.annotations.readOnlyHint, true);
  assert.match(tools.verify_email.description, /does not send email/i);
  assert.match(tools.verify_list.description, /does not send email/i);
});

test("a tool call with no credential is a 401 challenge, and an invalid OAuth token is too", async () => {
  const missing = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} });
  assert.equal(missing.res.status, 401);
  const www = missing.res.headers.get("www-authenticate");
  // The Worker sets the public https metadata URL. wrangler dev rewrites that host to the local listener.
  assert.match(www, /resource_metadata="https?:\/\/[^"]+\/\.well-known\/oauth-protected-resource\/mcp"/);
  assert.match(www, /scope="verify"/);
  assert.match(missing.body.error_description, /api-access/);
  const bogus = "evfmcp_at_" + "a".repeat(43);
  const invalid = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, { authorization: `Bearer ${bogus}` });
  assert.equal(invalid.res.status, 401);
  assert.match(invalid.res.headers.get("www-authenticate"), /resource_metadata=/);
});

test("legacy API key paths still call EmailVerifyFast", async () => {
  const headers = [
    { authorization: `Bearer ${KEY}` },
    { "x-api-key": KEY },
  ];
  for (const header of headers) {
    const res = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, header);
    assert.equal(res.res.status, 200, res.text);
    assert.equal(res.body.result.isError, undefined);
    assert.match(res.body.result.content[0].text, /"api_key": "valid"/);
  }
  for (const param of ["key", "api_key"]) {
    const res = await rpc(`/mcp?${param}=${KEY}`, "tools/call", { name: "check_credits", arguments: {} });
    assert.equal(res.res.status, 200, res.text);
    assert.match(res.body.result.content[0].text, /"api_key": "valid"/);
  }
  const bad = await rpc("/mcp", "tools/call", { name: "check_credits", arguments: {} }, { authorization: "Bearer not-the-key" });
  assert.equal(bad.res.status, 200, bad.text);
  assert.equal(bad.body.result.isError, true);
  assert.match(bad.body.result.content[0].text, /rejected the API key/);
  const one = await rpc("/mcp", "tools/call", { name: "verify_email", arguments: { email: "person@good.test", wait_seconds: 0 } }, { authorization: `Bearer ${KEY}` });
  assert.equal(one.res.status, 200, one.text);
  assert.equal(one.body.result.isError, undefined);
  assert.match(one.body.result.content[0].text, /person@good\.test|job_id/);
});

test("landing page, privacy notice, and health stay available", async () => {
  const home = await (await fetch(base + "/")).text();
  assert.match(home, /Sign in \(Claude, ChatGPT\)/);
  assert.match(home, /email and password, or Google/);
  assert.match(home, /No API key is pasted/);
  assert.match(home, /Authorization: Bearer YOUR_KEY/);
  const privacy = await (await fetch(base + "/privacy")).text();
  assert.match(privacy, /does not send email/i);
  assert.match(privacy, /AES-256-GCM/);
  assert.match(privacy, /email and password, or Google/);
  assert.doesNotMatch(privacy, /paste a key/i);
  const health = await (await fetch(base + "/health")).json();
  assert.equal(health.ok, true);
  assert.equal(health.version, "1.1.0");
  assert.equal((await fetch(base + "/.well-known/openai-apps-challenge")).status, 404);
});
