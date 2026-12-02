# EmailVerifyFast MCP server

Hosted remote MCP server (Streamable HTTP) that lets AI assistants verify email addresses with EmailVerifyFast.

- **Server URL:** `https://mcp.emailverifyfast.com/mcp`
  (also `https://emailverifyfast-mcp.sagebond.workers.dev/mcp`)
- **Landing page:** https://mcp.emailverifyfast.com/ · **Health:** `/health`
- **Cloudflare Worker:** `emailverifyfast-mcp` (`createMcpHandler` from `agents` + `@modelcontextprotocol/server`). API-key calls are stateless. OAuth state is one Durable Object.

It is a thin proxy in front of the existing public EVF API (`https://emailverifyfast.com/api/...`). API-key calls still store nothing. OAuth sign-in stores only an encrypted copy of an API key that EmailVerifyFast issues for the workspace, plus hashes of tokens (see Auth).

## Tools

| Tool | What it does | EVF API used |
|---|---|---|
| `verify_email` | Verify one address; waits up to 45 s, else returns a `job_id` | `POST /api/verify`, `GET /api/lists/{id}`, `GET /api/results?job_id=` |
| `verify_list` | Verify up to **500** addresses as one list (dupes removed); returns up to 500 results inline if finished, else `job_id` + progress | `POST /api/lists` (+ polling) |
| `get_results` | Progress + paged results (50/page) for a `job_id`, optional status filter | `GET /api/lists/{id}`, `GET /api/results` |
| `check_credits` | Confirms the key works and summarises recent usage. **EVF has no balance endpoint yet**, so it cannot show exact remaining credits | `GET /api/lists` |

## Auth

Two ways to call the tools. Both end up as the caller's own EmailVerifyFast API key. Create a key at https://emailverifyfast.com/api-access.

### API key (unchanged)

- Header (preferred): `Authorization: Bearer YOUR_KEY`
- Also: `X-API-Key: YOUR_KEY`
- URL, for apps that only accept a URL: `https://mcp.emailverifyfast.com/mcp?key=YOUR_KEY` (or `api_key`). Treat that URL like a password.

The Worker strips the key before the MCP transport sees it, forwards it to EVF only as a Bearer header, and never logs it. Workers Logs stay off so request headers are not retained. A bad key still comes back as a tool error (`isError`) that says EmailVerifyFast rejected it.

`initialize` and `tools/list` work with no credential, so a directory can index the tools. A `tools/call` with no API key and no OAuth access token returns **HTTP 401** and `WWW-Authenticate: Bearer ... resource_metadata="..."`. That is what Claude and ChatGPT need to start sign-in. The body still explains how to pass an API key.

### OAuth 2.1 (Claude connector directory, ChatGPT apps)

The Worker is the OAuth authorization server the MCP client talks to. It does not ask for an API key. ChatGPT app directory guideline 4.2b says an app must not collect API keys, so sign-in is a redirect to EmailVerifyFast.

1. `GET /authorize` checks the client, redirect URI, PKCE S256 challenge, and `resource`. It stores that request in `OAuthStore` under a random state (10 minutes, single use) and redirects the browser to `GET {EVF_CONNECT_BASE}/connect/mcp?redirect_uri={PUBLIC_ORIGIN}/oauth/evf-callback&state=...`.
2. The default `redirect_uri` is `https://mcp.emailverifyfast.com/oauth/evf-callback`. It must match the platform allowlist exactly. `state` is 1–512 printable ASCII characters.
3. If the user is not signed in, EmailVerifyFast shows its own login (email and password, or Google) and returns to the approval screen. Only a workspace owner can approve.
4. Allow responds `303` to `redirect_uri?code=evfc_...&state=...`. The code is single-use and expires in 120 seconds. Cancel responds `redirect_uri?error=access_denied&state=...`, and this server sends the MCP client `error=access_denied` with the client's own `state` and `iss`.
5. `GET /oauth/evf-callback` exchanges the code with `POST {EVF_CONNECT_BASE}/api/connect/mcp/exchange`, JSON `{"code","redirect_uri"}` and header `X-Connect-Secret`. The request sends `User-Agent: EmailVerifyFast-MCP/<version>` because Cloudflare rejects an empty or default user agent (error 1010). A `200` body is `{api_key, key_id, scope:"verify", workspace_name}`. The API key is encrypted with AES-256-GCM and an OAuth authorization code is issued to the MCP client. The key is not shown to the app.
6. A workspace that already has 10 active keys gets a page that says to remove an old API key in API access and try again. Other exchange failures get a short error page. Issued MCP tokens are random; only their SHA-256 hashes are stored. A token is never forwarded to EmailVerifyFast.

| | |
|---|---|
| Protected resource metadata | `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` |
| Authorization server metadata | `/.well-known/oauth-authorization-server` (same document at `/.well-known/openid-configuration`) |
| Authorize | `GET /authorize` redirects to EmailVerifyFast sign-in |
| Connect callback | `GET /oauth/evf-callback` (browser return from EmailVerifyFast, not an MCP client endpoint) |
| Token | `POST /token` (`authorization_code` and `refresh_token`, form body) |
| Dynamic client registration | `POST /register` (RFC 7591) |
| Client ID Metadata Documents | `client_id_metadata_document_supported: true` (Claude and ChatGPT published clients) |
| PKCE | S256 only |
| Scope | `verify` (plus `offline_access` for a refresh token) |
| Access token | 1 hour, prefix `evfmcp_at_` |
| Refresh token | 30 days, rotated on every use; reuse revokes that grant |

State lives in one Durable Object (`OAuthStore`), not KV. Authorization codes and refresh tokens are single-use, and KV is only eventually consistent, so two exchanges of the same code could both succeed. `@cloudflare/workers-oauth-provider` was not used: it treats `/mcp` as OAuth-only and would reject API keys and unauthenticated `tools/list`.

Exchange errors: `401` unauthorized (bad `MCP_CONNECT_SECRET`), `400` invalid_grant (unknown, expired, used, or mismatched `redirect_uri`), `409` key_limit, `503` not_configured, `422` malformed, `429` rate limited.

## Connect

**Claude.ai (Settings → Connectors → Add custom connector)**
Paste `https://mcp.emailverifyfast.com/mcp`, choose Connect, then sign in on emailverifyfast.com with your email and password or Google. A workspace owner approves the connection. Verification spends credits and does not send email. Claude lists tools before sign-in and prompts again on the first tool call.

The API-key URL still works for clients that cannot do OAuth: `https://mcp.emailverifyfast.com/mcp?key=YOUR_KEY`.

Claude Desktop via config file (`claude_desktop_config.json`), using `mcp-remote`:
```json
{
  "mcpServers": {
    "emailverifyfast": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.emailverifyfast.com/mcp", "--header", "Authorization: Bearer ${EVF_KEY}"],
      "env": { "EVF_KEY": "YOUR_KEY" }
    }
  }
}
```

**Claude Code**
```bash
claude mcp add --transport http emailverifyfast https://mcp.emailverifyfast.com/mcp --header "Authorization: Bearer YOUR_KEY"
```

**Cursor** (`~/.cursor/mcp.json` or `.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "emailverifyfast": {
      "url": "https://mcp.emailverifyfast.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_KEY" }
    }
  }
}
```

**ChatGPT** (developer mode or the app directory)
MCP server URL: `https://mcp.emailverifyfast.com/mcp`, authentication: OAuth. ChatGPT discovers the authorization server, registers with DCR or its client metadata document, and redirects to EmailVerifyFast sign-in. Directory reviewers use a normal email and password (or Google), not an API key. Directory submission steps are in `docs/directory-submission.md`.

A custom connector that cannot do OAuth can still use `https://mcp.emailverifyfast.com/mcp?key=YOUR_KEY` with authentication set to none. Prefer OAuth. The key in the URL is a password.

**MCP Inspector (testing)**
```bash
npx @modelcontextprotocol/inspector --cli https://mcp.emailverifyfast.com/mcp --transport http \
  --header "Authorization: Bearer YOUR_KEY" --method tools/call --tool-name check_credits
```

## Develop / test

```bash
npm install
npm test    # mock EVF API, wrangler dev, OAuth flow, and the API-key paths
```

Manual API-key check against the mock:

```bash
node test/mock-evf.mjs
```

Put local values in `.dev.vars` (gitignored), then `npx wrangler dev --port 8787`:

```
EVF_API_BASE=http://127.0.0.1:8788
EVF_CONNECT_BASE=http://127.0.0.1:8788
OAUTH_ENCRYPTION_KEY=<32-byte base64 from: openssl rand -base64 32>
MCP_CONNECT_SECRET=<the secret the local connect exchange expects>
```

`OAUTH_ENCRYPTION_KEY` and `MCP_CONNECT_SECRET` are only needed to exercise sign-in. API-key calls work without them. Existing OAuth tokens keep working when `MCP_CONNECT_SECRET` is absent; new sign-in does not.

## Deploy

Do this from a machine logged into the Cloudflare account that owns the `emailverifyfast-mcp` Worker. This change does not deploy itself.

There is **no KV namespace**. OAuth state is the `OAuthStore` Durable Object. The migration `v1-oauth-store` in `wrangler.jsonc` creates it on deploy.

Secrets (names only; never commit the values):

| Name | Required | What to put |
|---|---|---|
| `MCP_CONNECT_SECRET` | Yes, for new OAuth sign-in | Shared secret sent as `X-Connect-Secret` to `POST /api/connect/mcp/exchange`. Set with `npx wrangler secret put MCP_CONNECT_SECRET`. Do not commit it. Do not rotate `OAUTH_ENCRYPTION_KEY` in the same step. |
| `OAUTH_ENCRYPTION_KEY` | Yes, for OAuth | 32 random bytes, base64. `openssl rand -base64 32`. Already required. Leave the current value in place so existing grants stay readable. |
| `OPENAI_APPS_CHALLENGE` | Only for the ChatGPT domain check | The exact token the OpenAI portal shows. Served as plain text at `/.well-known/openai-apps-challenge` |

Variables:

| Name | Effect |
|---|---|
| `EVF_CONNECT_BASE` | Optional. Default `https://emailverifyfast.com` (also set in `wrangler.jsonc`). Browser sign-in and the code exchange use this origin. `https` only, except `http` on loopback for local dev. |
| `PUBLIC_ORIGIN` | Already `https://mcp.emailverifyfast.com`. The platform allowlist must include exactly `https://mcp.emailverifyfast.com/oauth/evf-callback` (`PUBLIC_ORIGIN` + `/oauth/evf-callback`). Used when a request arrives as http or loopback (`wrangler dev`). Live https keeps the request host. |
| `PRIVACY_POLICY_URL` | Sign-in error-page privacy link. Default is this Worker's `/privacy`. |
| `SUPPORT_EMAIL` | Shown on `/privacy`. |

```bash
openssl rand -base64 32
# Save that value in a password manager, then, only if OAUTH_ENCRYPTION_KEY is not already set:
npx wrangler secret put OAUTH_ENCRYPTION_KEY
npx wrangler secret put MCP_CONNECT_SECRET
# optional, after the OpenAI portal shows a challenge:
# npx wrangler secret put OPENAI_APPS_CHALLENGE
npx wrangler deploy --minify
curl -s https://mcp.emailverifyfast.com/.well-known/oauth-authorization-server
```

`wrangler secret put` deploys a new version. Set `MCP_CONNECT_SECRET` before the deploy that turns on this sign-in, or set it and deploy again. API-key traffic keeps working if either secret is missing. New OAuth sign-in returns "not configured" until both `OAUTH_ENCRYPTION_KEY` and `MCP_CONNECT_SECRET` exist. Tokens already issued keep working as long as `OAUTH_ENCRYPTION_KEY` is unchanged.

Rotating `OAUTH_ENCRYPTION_KEY` makes existing OAuth grants unreadable. Users sign in again. API keys saved in clients are unaffected. Rotating `MCP_CONNECT_SECRET` only affects new sign-in; do it together with the matching value on emailverifyfast.com.

## Phase 2 ideas (not built)

1. **OAuth sign-in** — built. The browser redirects to emailverifyfast.com. The user signs in with email and password or Google, and a workspace owner approves. The platform returns a one-time code that this server exchanges for an API key. The MCP page does not collect an API key.
2. **Balance endpoint** – add `GET /api/account` on EVF (free checks used/remaining, plan, node status) so `check_credits` can give exact numbers.
3. **Free trial allowance** – the existing 100 lifetime account checks already work through the MCP server; optionally a "first 50 via MCP" promo flag on EVF.
4. **emailverifyfast.com/mcp page** with "Add to Cursor" deeplink (`cursor://anysphere.cursor-deeplink/mcp/install?name=emailverifyfast&config=<base64 json>`) and Claude/ChatGPT instructions. This needs an edit to the site, so for now https://mcp.emailverifyfast.com/ is the landing page.
5. **Directory listings** – the official MCP Registry is already published (`server.json`). Claude and ChatGPT directory eligibility is implemented here; the owner still submits. See `docs/directory-submission.md`.

## Directory listings
- Official MCP Registry: `com.emailverifyfast/email-verification`, published with DNS authentication on emailverifyfast.com. See `server.json`.
- Listing copy for other directories is in `listing/LISTING.md`.

## License
MIT
