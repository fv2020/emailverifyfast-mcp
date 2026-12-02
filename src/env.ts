import type { OAuthStore } from "./oauth-store";

/**
 * Worker bindings. OAUTH_ENCRYPTION_KEY, SUPPORT_EMAIL, PRIVACY_POLICY_URL,
 * and OPENAI_APPS_CHALLENGE are set with `wrangler secret put` or dashboard
 * variables. They are intentionally not in wrangler.jsonc.
 */
export interface Env {
  EVF_API_BASE: string;
  /** Public https origin used when the incoming host is loopback or plain http (local dev). */
  PUBLIC_ORIGIN?: string;
  OAUTH_STORE: DurableObjectNamespace<OAuthStore>;
  /** 32-byte AES-256 key, base64. Required for OAuth. API-key MCP works without it. */
  OAUTH_ENCRYPTION_KEY?: string;
  /** Overrides the consent-page privacy link. Defaults to this Worker's /privacy. */
  PRIVACY_POLICY_URL?: string;
  /** Shown on the privacy notice. Not invented when unset. */
  SUPPORT_EMAIL?: string;
  /** Plain-text token served at /.well-known/openai-apps-challenge when set. */
  OPENAI_APPS_CHALLENGE?: string;
}
