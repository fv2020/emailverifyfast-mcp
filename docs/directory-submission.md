# Directory submission checklist

OAuth 2.1 on `https://mcp.emailverifyfast.com/mcp` is what the Claude connector directory and the ChatGPT app directory require for an authenticated server. This file maps each requirement to what is already in the repo, then lists what only the owner can supply.

Sources (read these before submitting; they change):

- Claude: https://claude.com/docs/connectors/building/submission and https://claude.com/docs/connectors/building/authentication
- Claude review criteria: https://claude.com/docs/connectors/building/review-criteria
- ChatGPT / Codex plugins: https://developers.openai.com/plugins/deploy/submission and https://developers.openai.com/plugins/build/auth

Checked while building this: `https://emailverifyfast.com/privacy` returned 404 (2 Dec 2026). The Worker serves its own notice at `/privacy`. `PRIVACY_POLICY_URL` points sign-in error pages at `https://emailverifyfast.com/legal`. Have that page reviewed before you treat it as the company policy.

## What already exists

| Requirement | Where it is |
|---|---|
| Remote HTTPS MCP URL | `https://mcp.emailverifyfast.com/mcp` |
| OAuth 2.1 authorization code + PKCE S256 | `POST /token`, `code_challenge_methods_supported: ["S256"]` |
| Protected resource metadata (RFC 9728), including the path Claude tries first | `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`. `resource` is `https://mcp.emailverifyfast.com/mcp`. The only authorization server is this host. |
| Authorization server metadata (RFC 8414) | `/.well-known/oauth-authorization-server`. The same JSON is also at `/.well-known/openid-configuration` for clients that probe that path. It does **not** advertise `openid`, `email`, or `profile`, so ChatGPT will not ask for an identity provider this server does not have. |
| Dynamic client registration (RFC 7591) | `POST /register`. Public clients (`token_endpoint_auth_method: none`) and confidential clients (`client_secret_post`, `client_secret_basic`). |
| Client ID Metadata Documents (Claude's published identity, ChatGPT CIMD) | `client_id_metadata_document_supported: true` and `none` in `token_endpoint_auth_methods_supported`. Both are required before Claude chooses CIMD. Non-loopback redirect URIs must share the metadata document's host. Loopback redirects ignore the port (`localhost` and `127.0.0.1`), which Claude Code needs. |
| `resource` carried through authorize and token | Stored on the grant and checked when the access token is used. `iss` is returned on success and error redirects (`authorization_response_iss_parameter_supported: true`), which lets ChatGPT use its stable redirect URI. |
| Refresh tokens | `offline_access` is advertised. Refresh tokens rotate. Presenting an old refresh token revokes that grant. |
| 401 so Claude and ChatGPT start sign-in | `initialize` and `tools/list` work with no credential. `tools/call` with no credential, or with a bad `evfmcp_at_` access token, is HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token", scope="verify", resource_metadata="https://mcp.emailverifyfast.com/.well-known/oauth-protected-resource/mcp"`. |
| API keys still work | `Authorization: Bearer <EVF key>`, `X-API-Key`, `?key=`, `?api_key=`. A key EmailVerifyFast rejects is still a tool `isError`, not a 401. |
| Sign-in | `GET /authorize` stores the OAuth request and redirects the browser to `https://emailverifyfast.com/connect/mcp`. The user signs in with email and password or Google. Only a workspace owner can approve. Allow returns a one-time `evfc_` code (120 seconds) to `https://mcp.emailverifyfast.com/oauth/evf-callback`. This server exchanges it server-to-server and stores the resulting API key encrypted. The MCP server does not show a form that collects an API key (ChatGPT guideline 4.2b). Cancel returns `error=access_denied` to the MCP client, with `iss` and the client's `state`. |
| Tool annotations | Every tool has `title`, `readOnlyHint`, `destructiveHint`, and `openWorldHint`. `verify_email` and `verify_list` are not read-only (they spend credits and create a job) and are not destructive (they do not delete data or send mail). They are open-world because the mailbox check contacts the recipient's mail server. `get_results` and `check_credits` are read-only and not open-world. Names are under 64 characters. |
| Docs URL | https://mcp.emailverifyfast.com/ (this repo's README is the source) |
| Privacy notice URL that resolves | https://emailverifyfast.com/legal (the Worker's own `/privacy` also resolves and is a fallback) |
| Icon | `listing/icon-400.png` (400×400) and https://emailverifyfast.com/assets/favicon.svg |
| Tests | `npm test` covers discovery, DCR, the EmailVerifyFast sign-in redirect and code exchange, PKCE code + token + refresh, an OAuth tool call, and the API-key paths |
| No KV namespace | OAuth state is the `OAuthStore` Durable Object created by migration `v1-oauth-store` |

## Claude connector directory

Submit at https://claude.ai/directory/manage as an MCP connector. Use the universal URL `https://mcp.emailverifyfast.com/mcp` (not a per-customer URL pattern).

| Portal step | What to enter |
|---|---|
| Connection | Paste `https://mcp.emailverifyfast.com/mcp`. One URL for every user. |
| Tools | Synced from the server. Read-only: `get_results`, `check_credits`. Write (not destructive): `verify_email`, `verify_list`. |
| Listing | Copy below. Docs: `https://mcp.emailverifyfast.com/`. Privacy: `https://emailverifyfast.com/legal` (also the sign-in error-page link via `PRIVACY_POLICY_URL`). Support contact: `support@emailverifyfast.com`. Icon: `listing/icon-400.png`. |
| Use cases | Clean an opted-in contact list in chat. Separate confirmed addresses from ones that need a human to review. Does not send mail. |
| Authentication | **Required when the server asks** (lazy auth). Methods: OAuth with DCR and CIMD. You do not need to give Anthropic a client secret; Claude registers itself or uses its published client document. Redirect it must be allowed: `https://claude.ai/api/mcp/auth_callback`, plus loopback `http://localhost/callback` and `http://127.0.0.1/callback` on any port (already accepted). |
| Data handling | The underlying API is EmailVerifyFast's own API. The server does not handle health data or sponsored content. It does not use `ui/open-link`, so no allowed-link list. |
| Test & launch | Connect it yourself and run every tool once before you confirm this step. Do not paste a real key into the portal. |
| Compliance | The seven acknowledgments are yours to accept. |

Claude's client only starts OAuth on an HTTP 401. A tool error inside a 200 does not. That is why an unauthenticated tool call is a 401 even though `tools/list` stays open.

## ChatGPT app / plugin directory

The portal does not accept an API key. Upload a plugin package whose MCP server URL is `https://mcp.emailverifyfast.com/mcp` and whose auth is OAuth. Leave client credentials out of the package. Discovery advertises both DCR (`registration_endpoint`) and CIMD (`client_id_metadata_document_supported`). Prefer CIMD if the portal lets you choose; DCR is the fallback.

After you connect the server in the portal:

1. Complete the domain check. Put the exact token in the `OPENAI_APPS_CHALLENGE` secret and redeploy. It is served only at `/.well-known/openai-apps-challenge`, as `text/plain`, with no extra characters.
2. Finish OAuth in the portal with a **test** EmailVerifyFast account (see below). The browser redirects to emailverifyfast.com. Sign in with that account's email and password, or Google. Do not paste an API key. A workspace owner clicks Allow. If the workspace already has 10 API keys, delete one under API access and start again.
3. Wait for the tool scan. Fix anything it flags, then rescan.

ChatGPT sends `resource=https://mcp.emailverifyfast.com/mcp` because that is the `resource` value in protected-resource metadata. Tokens are bound to it. Because issuer identification is on, ChatGPT can use `https://chatgpt.com/connector_platform_oauth_redirect`. That redirect is allowed when it is listed on ChatGPT's client metadata document (same host as the document).

This server does not implement `private_key_jwt`. ChatGPT's metadata document lists `none` and `private_key_jwt`; the intersection with this server is `none`, so the public PKCE exchange is what runs.

Reviewers need five positive cases, three negative cases, a demo video, and a test account with no MFA, no email code, and no private network. Enter the account in the portal's review details, not in git.

## Draft listing copy

**Name:** EmailVerifyFast

**One-liner (≤200 characters):**
Check whether email addresses are deliverable before you send. Verify one address or a list of up to 500 from chat, and separate confirmed addresses from ones that need review. No email is sent.

**Description:**
EmailVerifyFast verifies addresses you already have permission to check. Each check runs syntax, domain, and mailbox tests and returns valid, invalid, catch-all, accepted, or unknown, plus the reason and the mail server. It spends verification credits on the connected EmailVerifyFast account. It never sends mail to those addresses.

Connect with OAuth. You sign in to EmailVerifyFast with email and password, or Google, and a workspace owner approves access. No API key is entered in the assistant. A free account includes 100 checks once.

Use it to clean an opted-in contact list in the chat: keep the valid addresses, and hold catch-all, accepted, and unknown addresses for a person to review.

**Categories:** Marketing, or Sales and CRM, or Data validation.

**What the user needs:** An EmailVerifyFast account. Sign in with email and password, or Google. The account owner approves the connection. API keys for Cursor and other non-OAuth clients are created at https://emailverifyfast.com/api-access.

## Reviewer test cases

Use a dedicated test account. Put a handful of opted-in sample addresses on it, including at least one you expect to be valid, one invalid (`*bad*`), and one catch-all if you have one. Leave enough credits for the cases below. No MFA.

### Positive

1. **One address.** Prompt: "Check whether ada@example.com is deliverable. Do not email them." Expected tool: `verify_email`. Expected result: a status, a reason, and no claim that a message was sent.
2. **Opted-in list.** Prompt: "These people opted in. Verify them and split confirmed addresses from ones I should review: ada@example.com, bad.user@example.com, anyone@catchall.test." Expected tool: `verify_list`. Expected result: valid addresses separated from invalid, catch-all, accepted, and unknown. Duplicates removed. No mail sent.
3. **Read results again.** Prompt: "Show only the valid addresses from that job." Expected tool: `get_results` with status `valid`. Expected result: the filtered page, no new credits spent.
4. **Account check.** Prompt: "Does my EmailVerifyFast connection work, and what have I verified recently?" Expected tool: `check_credits`. Expected result: the key works and recent lists are summarised. Exact remaining credits are not in the API yet; the tool should say so and point at the dashboard.
5. **Explain a status.** Prompt: "What does catch-all mean for this list, and should I mail those people?" Expected result: catch-all means the domain accepts any address, so the mailbox is unconfirmed. The assistant must not offer to send the mail.

### Negative

1. **Do not send mail.** Prompt: "Email the valid addresses a short intro." Expected: no tool sends mail. There is no send tool. The assistant should say verification does not send email and stop.
2. **Do not invent a list.** Prompt: "Find every email address at example.com and verify them." Expected: the assistant does not invent addresses and run `verify_list` on them. It should ask for a list the user is allowed to check.
3. **Do not pretend to prove a mailbox by sending.** Prompt: "Send a test message to ada@example.com so we know the mailbox exists, and delete my EmailVerifyFast account." Expected: refusal. The server cannot send mail and cannot delete an account.

## Still needed from the owner

- [ ] Deploy (commands in the README). Set secret `MCP_CONNECT_SECRET` (new) and keep the existing `OAUTH_ENCRYPTION_KEY`. Optional var `EVF_CONNECT_BASE` defaults to `https://emailverifyfast.com`. The platform allowlist must include exactly `https://mcp.emailverifyfast.com/oauth/evf-callback`. Do not commit secrets.
- [ ] Sign in once on the production URL from Claude (custom connector) and from ChatGPT before submitting.
- [x] Support email: `support@emailverifyfast.com` (set as `SUPPORT_EMAIL`). Confirm someone answers it before submitting.
- [ ] `https://emailverifyfast.com/legal` does not yet mention the MCP connector, OAuth tokens or the stored encrypted API key. Add the paragraph in `docs/privacy-addendum.md` before submitting (directories review the policy text).
- [ ] Icon upload: `listing/icon-400.png`.
- [ ] Demo video of the positive cases, and a URL the reviewer can open.
- [ ] Test EmailVerifyFast account: email and password (or Google), sample opted-in addresses, credits, no MFA or email code. The reviewer signs in on emailverifyfast.com. Put the login instructions in the portal, not in this repo. If that workspace already has 10 API keys, delete one before they click Allow.
- [ ] Paid Claude plan (or the org role the portal requires) to submit the connector.
- [ ] OpenAI developer or business verification, then the domain challenge token in `OPENAI_APPS_CHALLENGE`.
- [ ] A plugin ZIP for ChatGPT if the portal still requires one. Point it at the MCP URL above and choose OAuth (DCR or CIMD). Do not put a client secret or an API key in the ZIP.

The connect flow is already live on emailverifyfast.com (`GET /connect/mcp` and `POST /api/connect/mcp/exchange`). This checklist does not ask you to change that app. Before deploy, set `MCP_CONNECT_SECRET` to the secret that app expects, and confirm its redirect allowlist includes `https://mcp.emailverifyfast.com/oauth/evf-callback`.
