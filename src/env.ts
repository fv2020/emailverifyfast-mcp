import type { OAuthStore } from "./oauth-store";

/**
 * Worker bindings. OAUTH_ENCRYPTION_KEY, MCP_CONNECT_SECRET, and
 * OPENAI_APPS_CHALLENGE are set with `wrangler secret put`. They are
 * intentionally not in wrangler.jsonc. SUPPORT_EMAIL and PRIVACY_POLICY_URL
 * may be vars or dashboard values.
 */
export interface Env {
  EVF_API_BASE: string;
  /**
   * Origin for EmailVerifyFast sign-in and the connect code exchange.
   * Defaults to https://emailverifyfast.com. http is accepted only on loopback.
   */
  EVF_CONNECT_BASE?: string;
  /** Public https origin used when the incoming host is loopback or plain http (local dev). */
  PUBLIC_ORIGIN?: string;
  OAUTH_STORE: DurableObjectNamespace<OAuthStore>;
  /** 32-byte AES-256 key, base64. Required for OAuth. API-key MCP works without it. */
  OAUTH_ENCRYPTION_KEY?: string;
  /**
   * Shared secret sent as X-Connect-Secret when exchanging a connect code.
   * Required to start OAuth sign-in. Existing tokens keep working without it.
   */
  MCP_CONNECT_SECRET?: string;
  /** Overrides the sign-in privacy link. Defaults to this Worker's /privacy. */
  PRIVACY_POLICY_URL?: string;
  /** Shown on the privacy notice. Not invented when unset. */
  SUPPORT_EMAIL?: string;
  /** Plain-text token served at /.well-known/openai-apps-challenge when set. */
  OPENAI_APPS_CHALLENGE?: string;
}
