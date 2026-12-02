const text = new TextEncoder();

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64urlDecode(value: string): Uint8Array | null {
  const cleaned = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = cleaned.length % 4 === 0 ? "" : "=".repeat(4 - (cleaned.length % 4));
  try {
    const binary = atob(cleaned + pad);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function randomToken(prefix: string, bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return prefix + base64url(buf);
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", text.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function s256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", text.encode(verifier));
  return base64url(new Uint8Array(digest));
}

/** Equal-length compare. Hashes we compare are fixed length. */
export function timingSafeEqual(a: string, b: string): boolean {
  const ab = text.encode(a);
  const bb = text.encode(b);
  const len = Math.max(ab.length, bb.length, 1);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}

async function importAes(keyB64: string): Promise<CryptoKey> {
  const raw = base64urlDecode(keyB64.trim()) ?? base64urlDecode(keyB64.trim().replace(/\+/g, "-").replace(/\//g, "_"));
  if (!raw || raw.length !== 32) {
    throw new Error("OAUTH_ENCRYPTION_KEY must be 32 bytes, base64-encoded");
  }
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function encryptSecret(keyB64: string, plaintext: string, aad: string): Promise<string> {
  const key = await importAes(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: text.encode(aad) }, key, text.encode(plaintext)),
  );
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return base64url(out);
}

export async function decryptSecret(keyB64: string, packed: string, aad: string): Promise<string> {
  const raw = base64urlDecode(packed);
  if (!raw || raw.length < 13) throw new Error("ciphertext");
  const key = await importAes(keyB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: text.encode(aad) }, key, ct);
  return new TextDecoder().decode(plain);
}
