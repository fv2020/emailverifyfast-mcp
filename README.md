# EmailVerifyFast MCP server

Hosted remote MCP server (Streamable HTTP) that lets AI assistants verify email addresses with EmailVerifyFast.

- **Server URL:** `https://mcp.emailverifyfast.com/mcp`
  (also `https://emailverifyfast-mcp.sagebond.workers.dev/mcp`)
- **Landing page:** https://mcp.emailverifyfast.com/ · **Health:** `/health`
- **Cloudflare Worker:** `emailverifyfast-mcp` (`createMcpHandler` from `agents` + `@modelcontextprotocol/server`). API-key calls are stateless. OAuth state is one Durable Object.

It is a thin proxy in front of the existing public EVF API (`https://emailverifyfast.com/api/...`). API-key calls still store nothing. OAuth sign-in stores only an encrypted copy of the caller's API key and hashes of tokens (see Auth).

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

The Worker is its own authorization server. The main site has accounts and API keys and no OAuth provider, and this repo cannot change that app, so the consent page asks the user to paste an API key. The key is checked with `GET /api/lists` (the same call as `check_credits`), then stored with AES-256-GCM. Issued tokens are random; only their SHA-256 hashes are stored. A token is never forwarded to EmailVerifyFast.

| | |
|---|---|
| Protected resource metadata | `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` |
| Authorization server metadata | `/.well-known/oauth-authorization-server` (same document at `/.well-known/openid-configuration`) |
| Authorize | `GET /authorize` — "Sign in to EmailVerifyFast" |
| Token | `POST /token` (`authorization_code` and `refresh_token`, form body) |
| Dynamic client registration | `POST /register` (RFC 7591) |
| Client ID Metadata Documents | `client_id_metadata_document_supported: true` (Claude and ChatGPT published clients) |
| PKCE | S256 only |
| Scope | `verify` (plus `offline_access` for a refresh token) |
| Access token | 1 hour, prefix `evfmcp_at_` |
| Refresh token | 30 days, rotated on every use; reuse revokes that grant |

State lives in one Durable Object (`OAuthStore`), not KV. Authorization codes and refresh tokens are single-use, and KV is only eventually consistent, so two exchanges of the same code could both succeed. `@cloudflare/workers-oauth-provider` was not used: it treats `/mcp` as OAuth-only and would reject API keys and unauthenticated `tools/list`.

A later improvement, if the main site grows an OAuth or "create a key for this app" page, is to replace the paste-a-key form with that login. It is not required for directory sign-in.

## Connect

**Claude.ai (Settings → Connectors → Add custom connector)**
Paste `https://mcp.emailverifyfast.com/mcp`, choose Connect, then sign in. The page asks for your EmailVerifyFast API key (https://emailverifyfast.com/api-access) and explains that verification spends credits and does not send email. Claude lists tools before sign-in and prompts again on the first tool call.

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
MCP server URL: `https://mcp.emailverifyfast.com/mcp`, authentication: OAuth. ChatGPT discovers the authorization server, registers with DCR or its client metadata document, and opens the same sign-in page. Directory submission steps are in `docs/directory-submission.md`.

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
OAUTH_ENCRYPTION_KEY=<32-byte base64 from: openssl rand -base64 32>
```

`OAUTH_ENCRYPTION_KEY` is only needed to exercise sign-in. API-key calls work without it.

## Deploy

Do this from a machine logged into the Cloudflare account that owns the `emailverifyfast-mcp` Worker. This change does not deploy itself.

There is **no KV namespace**. OAuth state is the `OAuthStore` Durable Object. The migration `v1-oauth-store` in `wrangler.jsonc` creates it on deploy.

Secrets (names only; never commit the values):

| Name | Required | What to put |
|---|---|---|
| `OAUTH_ENCRYPTION_KEY` | Yes, for OAuth | 32 random bytes, base64. `openssl rand -base64 32` |
| `OPENAI_APPS_CHALLENGE` | Only for the ChatGPT domain check | The exact token the OpenAI portal shows. Served as plain text at `/.well-known/openai-apps-challenge` |

Optional variables, set in the dashboard or `wrangler.jsonc` when you have real values (do not invent them):

| Name | Effect |
|---|---|
| `PUBLIC_ORIGIN` | Already `https://mcp.emailverifyfast.com`. Used when a request arrives as http or loopback (`wrangler dev`). Live https keeps the request host. |
| `PRIVACY_POLICY_URL` | Consent-page privacy link. Default is this Worker's `/privacy`. |
| `SUPPORT_EMAIL` | Shown on `/privacy`. |

```bash
openssl rand -base64 32
# Save that value in a password manager, then:
npx wrangler secret put OAUTH_ENCRYPTION_KEY
# optional, after the OpenAI portal shows a challenge:
# npx wrangler secret put OPENAI_APPS_CHALLENGE
npx wrangler deploy --minify
curl -s https://mcp.emailverifyfast.com/.well-known/oauth-authorization-server
```

`wrangler secret put` deploys a new version. Set the secret before the first OAuth deploy, or set it and deploy again. API-key traffic keeps working if the secret is missing; OAuth sign-in returns "not configured" until the secret exists.

Rotating `OAUTH_ENCRYPTION_KEY` makes existing OAuth grants unreadable. Users sign in again. API keys saved in clients are unaffected.

## Phase 2 ideas (not built)

1. **OAuth sign-in** — built. The consent page takes an API key because emailverifyfast.com has no OAuth provider. A later site change could replace that paste box with a logged-in "allow this app" action that mints a dedicated key.
2. **Balance endpoint** – add `GET /api/account` on EVF (free checks used/remaining, plan, node status) so `check_credits` can give exact numbers.
3. **Free trial allowance** – the existing 100 lifetime account checks already work through the MCP server; optionally a "first 50 via MCP" promo flag on EVF.
4. **emailverifyfast.com/mcp page** with "Add to Cursor" deeplink (`cursor://anysphere.cursor-deeplink/mcp/install?name=emailverifyfast&config=<base64 json>`) and Claude/ChatGPT instructions. This needs an edit to the site, so for now https://mcp.emailverifyfast.com/ is the landing page.
5. **Directory listings** – the official MCP Registry is already published (`server.json`). Claude and ChatGPT directory eligibility is implemented here; the owner still submits. See `docs/directory-submission.md`.

## Directory listings
- Official MCP Registry: `com.emailverifyfast/email-verification`, published with DNS authentication on emailverifyfast.com. See `server.json`.
- Listing copy for other directories is in `listing/LISTING.md`.

## License
MIT
