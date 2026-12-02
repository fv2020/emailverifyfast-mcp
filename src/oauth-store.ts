import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";

/**
 * Single Durable Object for OAuth state.
 *
 * Authorization codes and refresh tokens must be single-use. KV is eventually
 * consistent, so two exchanges of the same code can both succeed. This object
 * does those writes synchronously inside transactionSync.
 * The API key is stored only as AES-GCM ciphertext (encKey). Tokens are stored
 * only as SHA-256 hashes. A pending sign-in (the browser redirect to
 * EmailVerifyFast) is single-use and short-lived.
 */

export type GrantRecord = {
  id: string;
  clientId: string;
  resource: string;
  scope: string;
  encKey: string;
  userId: string;
  createdAt: number;
  revoked: boolean;
  accessHashes: string[];
  refreshHashes: string[];
};

/** OAuth request waiting for the EmailVerifyFast sign-in redirect to return. */
export type PendingAuth = {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  /** State the MCP client sent to /authorize. Returned to that client. */
  state: string | null;
  /** Exact redirect_uri sent to EmailVerifyFast. Sent again on code exchange. */
  connectRedirectUri: string;
};

export type ClientRecord = {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: "none" | "client_secret_basic" | "client_secret_post";
  secretHash: string | null;
  createdAt: number;
};

type CodeRecord = {
  grantId: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scope: string;
};

type TokenRecord = {
  grantId: string;
  clientId: string;
  resource: string;
  scope: string;
  exp: number;
};

type Row = { v: string; exp: number | null };

function timingSafeEqual(a: string, b: string): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

export class OAuthStore extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS records (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER)",
      );
      const alarm = await this.ctx.storage.getAlarm();
      if (alarm === null) await this.ctx.storage.setAlarm(Date.now() + 60 * 60 * 1000);
    });
  }

  async alarm(): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM records WHERE exp IS NOT NULL AND exp < ?", Date.now());
    await this.ctx.storage.setAlarm(Date.now() + 60 * 60 * 1000);
  }

  async saveClient(record: ClientRecord): Promise<void> {
    this.#write(`client:${record.clientId}`, record, null);
  }

  async readClient(clientId: string): Promise<ClientRecord | null> {
    return this.#read(`client:${clientId}`) as ClientRecord | null;
  }

  async saveCimd(urlHash: string, document: unknown, exp: number): Promise<void> {
    this.#write(`cimd:${urlHash}`, document, exp);
  }

  async readCimd(urlHash: string): Promise<unknown | null> {
    return this.#read(`cimd:${urlHash}`);
  }

  async savePending(state: string, record: PendingAuth, exp: number): Promise<void> {
    this.#write(`pend:${state}`, record, exp);
  }

  /** Read and delete the pending sign-in. A second call returns null. */
  async consumePending(state: string): Promise<PendingAuth | null> {
    return this.ctx.storage.transactionSync(() => {
      const pending = this.#read(`pend:${state}`) as PendingAuth | null;
      if (!pending) return null;
      this.#del(`pend:${state}`);
      return pending;
    });
  }

  /**
   * Allow at most `limit` hits per window. Returns true when the call is allowed.
   * Slows abusive registration, token, and connect-callback traffic.
   */
  async rateLimit(key: string, limit: number, windowMs: number): Promise<boolean> {
    return this.ctx.storage.transactionSync(() => {
      const now = Date.now();
      const slot = (this.#read(`rl:${key}`) as { count: number; reset: number } | null) ?? {
        count: 0,
        reset: now + windowMs,
      };
      if (slot.reset < now) {
        slot.count = 0;
        slot.reset = now + windowMs;
      }
      slot.count += 1;
      this.#write(`rl:${key}`, slot, slot.reset);
      return slot.count <= limit;
    });
  }

  async issueGrant(input: {
    grant: GrantRecord;
    codeHash: string;
    code: CodeRecord;
    codeExp: number;
    grantExp: number;
  }): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      this.#write(`grant:${input.grant.id}`, input.grant, input.grantExp);
      this.#write(`ac:${input.codeHash}`, input.code, input.codeExp);
    });
  }

  async exchange(input: {
    codeHash: string;
    challenge: string;
    clientId: string;
    redirectUri: string;
    resource: string | null;
    accessHash: string;
    refreshHash: string;
    accessExp: number;
    refreshExp: number;
  }): Promise<
    | { ok: true; encKey: string; grantId: string; scope: string; resource: string }
    | { ok: false; error: "invalid_grant" | "invalid_target" }
  > {
    return this.ctx.storage.transactionSync(() => {
      const replay = this.#read(`acu:${input.codeHash}`) as { grantId: string } | null;
      if (replay) {
        this.#revokeGrant(replay.grantId);
        return { ok: false as const, error: "invalid_grant" as const };
      }
      const code = this.#read(`ac:${input.codeHash}`) as CodeRecord | null;
      if (!code) return { ok: false as const, error: "invalid_grant" as const };
      if (input.resource && input.resource.replace(/\/$/, "") !== code.resource.replace(/\/$/, "")) {
        return { ok: false as const, error: "invalid_target" as const };
      }
      const mismatch =
        code.clientId !== input.clientId ||
        code.redirectUri !== input.redirectUri ||
        !timingSafeEqual(code.codeChallenge, input.challenge);
      if (mismatch) {
        this.#burnCode(input.codeHash, code.grantId);
        this.#revokeGrant(code.grantId);
        return { ok: false as const, error: "invalid_grant" as const };
      }
      const grant = this.#read(`grant:${code.grantId}`) as GrantRecord | null;
      if (!grant || grant.revoked) {
        this.#burnCode(input.codeHash, code.grantId);
        return { ok: false as const, error: "invalid_grant" as const };
      }
      this.#burnCode(input.codeHash, code.grantId);
      const access: TokenRecord = {
        grantId: grant.id,
        clientId: code.clientId,
        resource: code.resource,
        scope: code.scope,
        exp: input.accessExp,
      };
      const refresh: TokenRecord = { ...access, exp: input.refreshExp };
      this.#write(`at:${input.accessHash}`, access, input.accessExp);
      this.#write(`rt:${input.refreshHash}`, refresh, input.refreshExp);
      grant.accessHashes = [input.accessHash];
      grant.refreshHashes = [input.refreshHash];
      this.#write(`grant:${grant.id}`, grant, input.refreshExp);
      return {
        ok: true as const,
        encKey: grant.encKey,
        grantId: grant.id,
        scope: code.scope,
        resource: code.resource,
      };
    });
  }

  async rotate(input: {
    refreshHash: string;
    clientId: string;
    resource: string | null;
    accessHash: string;
    refreshHashNext: string;
    accessExp: number;
    refreshExp: number;
  }): Promise<
    | { ok: true; encKey: string; grantId: string; scope: string; resource: string }
    | { ok: false; error: "invalid_grant" }
  > {
    return this.ctx.storage.transactionSync(() => {
      const replay = this.#read(`rtu:${input.refreshHash}`) as { grantId: string } | null;
      if (replay) {
        this.#revokeGrant(replay.grantId);
        return { ok: false as const, error: "invalid_grant" as const };
      }
      const current = this.#read(`rt:${input.refreshHash}`) as TokenRecord | null;
      if (!current) return { ok: false as const, error: "invalid_grant" as const };
      if (current.clientId !== input.clientId) return { ok: false as const, error: "invalid_grant" as const };
      if (input.resource && input.resource.replace(/\/$/, "") !== current.resource.replace(/\/$/, "")) {
        return { ok: false as const, error: "invalid_grant" as const };
      }
      const grant = this.#read(`grant:${current.grantId}`) as GrantRecord | null;
      if (!grant || grant.revoked) {
        this.#del(`rt:${input.refreshHash}`);
        return { ok: false as const, error: "invalid_grant" as const };
      }
      for (const hash of grant.accessHashes) this.#del(`at:${hash}`);
      for (const hash of grant.refreshHashes) this.#del(`rt:${hash}`);
      this.#write(`rtu:${input.refreshHash}`, { grantId: grant.id }, input.refreshExp);
      const access: TokenRecord = {
        grantId: grant.id,
        clientId: current.clientId,
        resource: current.resource,
        scope: current.scope,
        exp: input.accessExp,
      };
      const refresh: TokenRecord = { ...access, exp: input.refreshExp };
      this.#write(`at:${input.accessHash}`, access, input.accessExp);
      this.#write(`rt:${input.refreshHashNext}`, refresh, input.refreshExp);
      grant.accessHashes = [input.accessHash];
      grant.refreshHashes = [input.refreshHashNext];
      this.#write(`grant:${grant.id}`, grant, input.refreshExp);
      return {
        ok: true as const,
        encKey: grant.encKey,
        grantId: grant.id,
        scope: current.scope,
        resource: current.resource,
      };
    });
  }

  async resolveAccess(hash: string): Promise<
    | { ok: true; encKey: string; grantId: string; scope: string; resource: string; exp: number }
    | { ok: false }
  > {
    const token = this.#read(`at:${hash}`) as TokenRecord | null;
    if (!token) return { ok: false };
    const grant = this.#read(`grant:${token.grantId}`) as GrantRecord | null;
    if (!grant || grant.revoked || !grant.accessHashes.includes(hash)) return { ok: false };
    return {
      ok: true,
      encKey: grant.encKey,
      grantId: grant.id,
      scope: token.scope,
      resource: token.resource,
      exp: token.exp,
    };
  }

  async revokeToken(hash: string): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      const access = this.#read(`at:${hash}`) as TokenRecord | null;
      if (access) this.#revokeGrant(access.grantId);
      const refresh = this.#read(`rt:${hash}`) as TokenRecord | null;
      if (refresh) this.#revokeGrant(refresh.grantId);
    });
  }

  #burnCode(hash: string, grantId: string) {
    this.#del(`ac:${hash}`);
    this.#write(`acu:${hash}`, { grantId }, Date.now() + 10 * 60 * 1000);
  }

  #revokeGrant(grantId: string) {
    const grant = this.#read(`grant:${grantId}`) as GrantRecord | null;
    if (!grant) return;
    for (const hash of grant.accessHashes) this.#del(`at:${hash}`);
    for (const hash of grant.refreshHashes) this.#del(`rt:${hash}`);
    grant.revoked = true;
    grant.accessHashes = [];
    grant.refreshHashes = [];
    grant.encKey = "";
    this.#write(`grant:${grantId}`, grant, Date.now() + 10 * 60 * 1000);
  }

  #row(key: string): Row | null {
    const cursor = this.ctx.storage.sql.exec<Row>("SELECT v, exp FROM records WHERE k = ?", key);
    const rows = cursor.toArray();
    return rows[0] ?? null;
  }

  #read(key: string): unknown | null {
    const row = this.#row(key);
    if (!row) return null;
    if (row.exp !== null && row.exp < Date.now()) {
      this.#del(key);
      return null;
    }
    try {
      return JSON.parse(row.v);
    } catch {
      return null;
    }
  }

  #write(key: string, value: unknown, exp: number | null) {
    this.ctx.storage.sql.exec(
      "INSERT INTO records (k, v, exp) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, exp = excluded.exp",
      key,
      JSON.stringify(value),
      exp,
    );
  }

  #del(key: string) {
    this.ctx.storage.sql.exec("DELETE FROM records WHERE k = ?", key);
  }
}
