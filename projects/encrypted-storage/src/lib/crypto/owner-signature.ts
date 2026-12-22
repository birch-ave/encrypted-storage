/**
 * The vault owner's signing key, format 4 (`docs/vault.md`).
 *
 * ECDSA P-256 with SHA-256: available in WebCrypto everywhere LOX runs,
 * including older Android WebViews, which Ed25519 is not. The owner signs every
 * key slot and the vault's descriptive fields; a device accepts nothing in
 * `vault.json` that does not carry a valid signature under the owner key.
 *
 * Signatures cover a canonical JSON encoding (object keys sorted, no
 * whitespace), so the same value always signs to the same bytes whatever order
 * its fields were written in.
 */

/** The public half, as stored in `vault.json`. */
export interface OwnerPublicKey {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

/** The private half, as wrapped into owner slots. Carries the public coordinates too. */
export interface OwnerPrivateKey extends OwnerPublicKey {
  d: string;
}

const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const encoder = new TextEncoder();

/** A fresh owner key pair. */
export async function generateOwnerKey(): Promise<OwnerPrivateKey> {
  const pair = await crypto.subtle.generateKey(ALGORITHM, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y!, d: jwk.d! };
}

/** The public half of a private key. */
export function publicOf(key: OwnerPublicKey): OwnerPublicKey {
  return { kty: 'EC', crv: 'P-256', x: key.x, y: key.y };
}

/** Whether `x` is shaped like an owner public key. */
export function isOwnerPublicKey(x: unknown): x is OwnerPublicKey {
  const k = x as Partial<OwnerPublicKey> | null;
  return !!k && k.kty === 'EC' && k.crv === 'P-256' && typeof k.x === 'string' && typeof k.y === 'string';
}

/** Whether two public keys are the same key. */
export function sameOwnerKey(a: OwnerPublicKey | null | undefined, b: OwnerPublicKey | null | undefined): boolean {
  return !!a && !!b && a.x === b.x && a.y === b.y && a.crv === b.crv;
}

/** A non-extractable signing key for `key`. */
export async function importSigner(key: OwnerPrivateKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { ...key, ext: false }, ALGORITHM, false, ['sign']);
}

/** Signs `value` (canonically encoded). Returns the raw r‖s signature, Base64. */
export async function signValue(signer: CryptoKey, value: unknown): Promise<string> {
  const sig = await crypto.subtle.sign(SIGN, signer, encoder.encode(canonicalJson(value)));
  return toB64(new Uint8Array(sig));
}

/** Whether `sig` is a valid signature of `value` under `key`. False for anything malformed. */
export async function verifyValue(key: OwnerPublicKey, value: unknown, sig: unknown): Promise<boolean> {
  if (typeof sig !== 'string' || !isOwnerPublicKey(key)) return false;
  try {
    const publicKey = await crypto.subtle.importKey('jwk', { ...publicOf(key), ext: true }, ALGORITHM, false, ['verify']);
    return await crypto.subtle.verify(SIGN, publicKey, fromB64(sig), encoder.encode(canonicalJson(value)));
  } catch {
    return false;
  }
}

/**
 * A short, comparable name for an owner key: SHA-256 of its coordinates, first
 * 16 bytes in hex. Carried in invite QR codes, so a recipient can check the key
 * it finds in `vault.json` is the inviter's.
 */
export async function ownerKeyFingerprint(key: OwnerPublicKey): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(canonicalJson(publicOf(key))));
  return Array.from(new Uint8Array(digest).subarray(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** JSON with object keys sorted at every level and `undefined` members left out. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

function toB64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromB64(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
