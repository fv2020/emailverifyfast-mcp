export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
}

const FRAME =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

export function htmlResponse(body: string, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "content-security-policy": FRAME,
      "x-frame-options": "DENY",
      ...extra,
    },
  });
}

function shell(title: string, inner: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: light; --ink:#14221f; --muted:#4d5c58; --line:#d7e0dc; --teal:#0c6b62; --teal-d:#084e48; --bg:#f3f6f4; --card:#fff; --warn:#8a4b08; --warn-bg:#fff6e8; --err:#8f1d1d; --err-bg:#fdecec; }
  * { box-sizing: border-box; }
  body { margin:0; font:16px/1.5 "Iowan Old Style", Palatino, Georgia, serif; background:var(--bg); color:var(--ink); }
  main { max-width: 560px; margin: 40px auto; padding: 0 20px 48px; }
  .mark { display:flex; align-items:center; gap:10px; font-family: ui-sans-serif, system-ui, sans-serif; font-weight:700; letter-spacing:-0.02em; }
  .mark svg { width:28px; height:28px; }
  h1 { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 28px; line-height:1.2; margin: 18px 0 8px; }
  p, li { color: var(--ink); }
  .muted, .fine { color: var(--muted); }
  .card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:22px; margin-top:18px; }
  ul { margin: 8px 0 0; padding-left: 18px; }
  label { display:block; font-family: ui-sans-serif, system-ui, sans-serif; font-weight:650; margin-bottom:6px; }
  input[type=password] { width:100%; font:15px/1.4 ui-sans-serif, system-ui, sans-serif; padding:12px 12px; border-radius:10px; border:1px solid var(--line); background:#fff; }
  input:focus { outline: 2px solid var(--teal); border-color: transparent; }
  .row { display:flex; gap:10px; margin-top:16px; }
  button { font: 15px/1 ui-sans-serif, system-ui, sans-serif; border-radius:10px; padding:12px 16px; cursor:pointer; }
  button.primary { background:var(--teal); color:#fff; border:0; }
  button.primary:hover { background:var(--teal-d); }
  button.ghost { background:#fff; color:var(--ink); border:1px solid var(--line); }
  a { color: var(--teal-d); }
  .banner { border-radius:10px; padding:10px 12px; margin:0 0 14px; font-family: ui-sans-serif, system-ui, sans-serif; }
  .err { background:var(--err-bg); color:var(--err); }
  .warn { background:var(--warn-bg); color:var(--warn); }
  .host { font-family: ui-sans-serif, system-ui, sans-serif; }
</style></head><body><main>
<div class="mark"><svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#0c6b62"/><path d="M8 16.5 13 21.5 24 10.5" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg> EmailVerifyFast</div>
${inner}
</main></body></html>`;
}

export function consentPage(opts: {
  txn: string;
  csrf: string;
  clientName: string;
  redirectHost: string;
  loopback: boolean;
  cimd: boolean;
  privacyUrl: string;
  error?: string;
}): string {
  const err = opts.error ? `<div class="banner err" role="alert">${escapeHtml(opts.error)}</div>` : "";
  const warn = opts.loopback
    ? `<div class="banner warn">This app receives the sign-in result on your own computer (${escapeHtml(opts.redirectHost)}). Continue only if you started this connection.</div>`
    : "";
  return shell(
    "Sign in to EmailVerifyFast",
    `<h1>Sign in to EmailVerifyFast</h1>
<p><strong class="host">${escapeHtml(opts.redirectHost)}</strong> is asking to use your EmailVerifyFast account.${opts.cimd ? " Its identity is a published client document." : ""} It calls itself “${escapeHtml(opts.clientName)}”.</p>
<div class="card">
${err}${warn}
<p style="margin-top:0"><strong>What access is granted</strong></p>
<ul>
<li>Check whether email addresses are deliverable (syntax, domain, and mailbox).</li>
<li>Read verification results and recent usage for your account.</li>
<li>Spend verification credits already on your account.</li>
<li>No email is sent to the addresses you check.</li>
</ul>
<form method="post" action="/authorize" autocomplete="off">
<input type="hidden" name="txn" value="${escapeHtml(opts.txn)}">
<input type="hidden" name="csrf" value="${escapeHtml(opts.csrf)}">
<p><label for="api_key">EmailVerifyFast API key</label>
<input id="api_key" name="api_key" type="password" autocomplete="off" spellcheck="false" maxlength="500">
<span class="fine">Find or create a key under <a href="https://emailverifyfast.com/api-access">API access</a>. The key is checked against EmailVerifyFast, then stored encrypted on this server so the app can verify mail for you. It is not shown to the app.</span></p>
<div class="row">
<button class="primary" type="submit" name="action" value="allow">Connect</button>
<button class="ghost" type="submit" name="action" value="deny" formnovalidate>Cancel</button>
</div>
</form>
</div>
<p class="fine">The sign-in result is sent only to <strong class="host">${escapeHtml(opts.redirectHost)}</strong>. <a href="${escapeHtml(opts.privacyUrl)}">Privacy notice</a></p>`,
  );
}

export function infoPage(title: string, message: string, privacyUrl?: string): string {
  const privacy = privacyUrl ? `<p class="fine"><a href="${escapeHtml(privacyUrl)}">Privacy notice</a></p>` : "";
  return shell(title, `<h1>${escapeHtml(title)}</h1><div class="card"><p>${escapeHtml(message)}</p></div>${privacy}`);
}

export function landingPage(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EmailVerifyFast MCP server</title>
<style>body{font:16px/1.55 ui-sans-serif,system-ui,sans-serif;max-width:680px;margin:48px auto;padding:0 20px;color:#14221f}code,pre{background:#eef3f1;border-radius:6px}code{padding:2px 5px}pre{padding:12px;overflow:auto}h1{font-size:26px}a{color:#084e48}</style></head><body>
<h1>EmailVerifyFast MCP server</h1>
<p>Verify email addresses from Claude, ChatGPT, Cursor and other AI assistants. Checks do not send email.</p>
<p><strong>Server URL:</strong> <code>https://mcp.emailverifyfast.com/mcp</code></p>
<h2>Sign in (Claude, ChatGPT)</h2>
<p>Paste the server URL and connect. The sign-in page asks for your EmailVerifyFast API key (<a href="https://emailverifyfast.com/api-access">API access</a>). OAuth discovery is at <code>/.well-known/oauth-protected-resource</code>.</p>
<h2>API key (Cursor and other clients)</h2>
<p>Send <code>Authorization: Bearer YOUR_KEY</code>, <code>X-API-Key</code>, or, if the app only accepts a URL, <code>https://mcp.emailverifyfast.com/mcp?key=YOUR_KEY</code>. Keep that URL private.</p>
<p>Tools: <code>verify_email</code>, <code>verify_list</code> (up to 500 addresses), <code>get_results</code>, <code>check_credits</code>.</p>
<pre>{
  "mcpServers": {
    "emailverifyfast": {
      "url": "https://mcp.emailverifyfast.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_KEY" }
    }
  }
}</pre>
<p><a href="https://emailverifyfast.com">emailverifyfast.com</a> · <a href="/privacy">Privacy notice</a></p></body></html>`;
}

export function privacyPage(opts: { supportEmail: string | null }): string {
  const contact = opts.supportEmail
    ? `<a href="mailto:${escapeHtml(opts.supportEmail)}">${escapeHtml(opts.supportEmail)}</a>`
    : "the support contact published on the EmailVerifyFast directory listing";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Privacy notice · EmailVerifyFast MCP</title>
<style>body{font:16px/1.6 ui-sans-serif,system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#14221f}a{color:#084e48}h1{font-size:28px}</style></head><body>
<h1>Privacy notice</h1>
<p>This notice covers the hosted EmailVerifyFast MCP server at <code>mcp.emailverifyfast.com</code> (the “server”). It is part of EmailVerifyFast at <a href="https://emailverifyfast.com">emailverifyfast.com</a>. It is not a substitute for a company-wide policy if one is published separately.</p>
<h2>What the server does</h2>
<p>The server lets an AI assistant verify email addresses with your EmailVerifyFast account. A check looks at syntax, the domain, and the recipient mail server. <strong>It does not send email</strong> to the addresses you submit.</p>
<h2>Data the server stores</h2>
<ul>
<li><strong>API key.</strong> If you paste a key on the sign-in page, the server checks it with EmailVerifyFast and stores it encrypted (AES-256-GCM). The encryption key is a Worker secret. The API key is not written to logs. Workers Logs are off on this service so request headers are not retained by the platform logger.</li>
<li><strong>OAuth records.</strong> Dynamic client registrations (name and redirect URLs), and SHA-256 hashes of authorization codes, access tokens, and refresh tokens. Raw tokens are not stored.</li>
<li><strong>Email addresses you ask to verify are not stored here.</strong> They are forwarded to the EmailVerifyFast API, which runs the check. That API may contact the recipient’s mail server. Results are returned to the AI app you connected.</li>
</ul>
<h2>How long it is kept</h2>
<ul>
<li>Access tokens expire after 1 hour.</li>
<li>Refresh tokens expire after 30 days and rotate on each use. Reuse of an old refresh token revokes that grant.</li>
<li>Authorization codes expire after 5 minutes and work once.</li>
<li>Deleting or rotating the API key at <a href="https://emailverifyfast.com/api-access">API access</a> stops further checks immediately, even if an encrypted copy remains until the grant expires.</li>
</ul>
<h2>Who receives data</h2>
<p>EmailVerifyFast (the verification API), the AI app you connect (the results of the tools you run), and, during a mailbox check, the mail server for the address you submitted. The server does not sell this data.</p>
<h2>Contact</h2>
<p>Questions about this server: ${contact}.</p>
</body></html>`;
}
