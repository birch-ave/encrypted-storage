import { CryptoService, type AesGcmEnvelope } from '@birch-ave/encrypted-storage/local-file-vault';
import { canonicalJson } from '../crypto/owner-signature';
import {
  deriveArgon2Kek,
  isAcceptableArgon2,
  KeyDerivationError,
  type Argon2Params,
} from '../crypto/passphrase-kdf';
import { toBytes } from '../crypto/vault-cipher';

/**
 * A recipient's key pair.
 *
 * The recipient's device makes an ECDH P-256 key pair and hands the owner only
 * the public half. The owner wraps the vault's DEK to it in a recipient slot:
 * an ephemeral ECDH key agreement, HKDF, then AES-GCM. Nothing the owner sends
 * back is secret, so an intercepted invite grants nothing; only the device that
 * holds the private key can open the slot.
 *
 * The private key never leaves that device. It is stored wrapped under a
 * passphrase the recipient chose, stretched with Argon2id like the owner's: in
 * the app's storage, and next to the vault it opens (`share-key-copy.ts`).
 */

/** The public half, as carried in a join request and stored in the slot. */
export interface RecipientPublicKey {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

/** A recipient key as this device stores it: the private half wrapped by the recipient's passphrase. */
export interface StoredRecipientKey {
  publicKey: RecipientPublicKey;
  kdf: 'ARGON2ID';
  memoryKiB: number;
  passes: number;
  parallelism: number;
  saltB64: string;
  /** The private key (JWK, JSON), wrapped by the passphrase's key-encryption key. */
  wrappedPrivateKey: AesGcmEnvelope;
  createdAt: string;
}

/** A recipient key opened with its passphrase. */
export interface OpenedRecipientKey {
  stored: StoredRecipientKey;
  privateKey: CryptoKey;
  /** What the passphrase gives; wraps the private key. */
  kek: CryptoKey;
}

/** What the owner writes into a recipient slot to wrap the DEK to a recipient key. */
export interface RecipientWrap {
  /** The owner's one-time ECDH public key; with the recipient's private key it gives the KEK. */
  ephemeralKey: RecipientPublicKey;
  saltB64: string;
  wrappedDek: AesGcmEnvelope;
}

/** HKDF `info` for the slot KEK. Domain-separates it from every other HKDF use. */
export const RECIPIENT_ECDH_INFO = 'lox/4/recipient-ecdh';

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;
const encoder = new TextEncoder();

/** Whether `x` is shaped like a P-256 public key. */
export function isRecipientPublicKey(x: unknown): x is RecipientPublicKey {
  const k = x as Partial<RecipientPublicKey> | null;
  return (
    !!k &&
    k.kty === 'EC' &&
    k.crv === 'P-256' &&
    typeof k.x === 'string' &&
    typeof k.y === 'string' &&
    /^[A-Za-z0-9_-]{43}$/.test(k.x) &&
    /^[A-Za-z0-9_-]{43}$/.test(k.y)
  );
}

/** Only the public coordinates: drops anything else a JWK carries. */
export function recipientPublicOf(key: RecipientPublicKey): RecipientPublicKey {
  return { kty: 'EC', crv: 'P-256', x: key.x, y: key.y };
}

/** Whether two public keys are the same key. */
export function sameRecipientKey(
  a: RecipientPublicKey | null | undefined,
  b: RecipientPublicKey | null | undefined,
): boolean {
  return !!a && !!b && a.x === b.x && a.y === b.y;
}

/**
 * A short code naming a recipient key, shown on both screens: the recipient's
 * after making the request, the owner's after reading it. Equal codes mean the
 * owner is about to wrap the DEK to the key the recipient made, not one swapped
 * in on the way. SHA-256 of the key, first 6 bytes, as three groups of hex.
 */
export async function recipientCheckCode(key: RecipientPublicKey): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(canonicalJson(recipientPublicOf(key))));
  const hex = Array.from(new Uint8Array(digest).subarray(0, 6), (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  return `${hex.slice(0, 4)} ${hex.slice(4, 8)} ${hex.slice(8, 12)}`;
}

/**
 * A fresh recipient key pair, the private half wrapped under `passphrase`.
 * Returns the stored form and the private key, unwrapped, for the session that
 * made it (so the recipient is not asked for the passphrase twice in a row).
 */
export async function createRecipientKey(
  cryptoService: CryptoService,
  passphrase: string,
  params: Argon2Params,
): Promise<OpenedRecipientKey> {
  const pair = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicKey: RecipientPublicKey = { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! };
  const saltB64 = cryptoService.b64enc(crypto.getRandomValues(new Uint8Array(32)));
  const kek = await deriveArgon2Kek(passphrase, cryptoService.b64dec(saltB64), params);
  const wrappedPrivateKey = await cryptoService.encryptBytes(
    encoder.encode(JSON.stringify({ ...publicKey, d: jwk.d })),
    kek,
  );
  const stored: StoredRecipientKey = {
    publicKey,
    kdf: 'ARGON2ID',
    memoryKiB: params.memoryKiB,
    passes: params.passes,
    parallelism: params.parallelism,
    saltB64,
    wrappedPrivateKey,
    createdAt: new Date().toISOString(),
  };
  return { stored, privateKey: await importPrivate({ ...publicKey, d: jwk.d! }), kek };
}

/**
 * A stored recipient key, opened, or null when the passphrase is
 * wrong (AES-GCM says so) or the stored cost is out of bounds.
 *
 * Throws `KeyDerivationError` when the key could not be derived at all, which
 * says nothing about the passphrase.
 */
export async function openRecipientKey(
  cryptoService: CryptoService,
  stored: StoredRecipientKey,
  passphrase: string,
): Promise<OpenedRecipientKey | null> {
  if (stored.kdf !== 'ARGON2ID' || !isAcceptableArgon2(stored)) return null;
  try {
    const kek = await deriveArgon2Kek(passphrase, cryptoService.b64dec(stored.saltB64), stored);
    const jwk = JSON.parse(new TextDecoder().decode(await cryptoService.decryptBytes(stored.wrappedPrivateKey, kek)));
    if (!sameRecipientKey(jwk, stored.publicKey) || typeof jwk.d !== 'string') return null;
    return { stored, privateKey: await importPrivate(jwk), kek };
  } catch (e) {
    if (e instanceof KeyDerivationError) throw e;
    return null;
  }
}

/** Whether `x` is shaped like a stored recipient key. */
export function isStoredRecipientKey(x: unknown): x is StoredRecipientKey {
  const k = x as Partial<StoredRecipientKey> | null;
  return (
    !!k &&
    isRecipientPublicKey(k.publicKey) &&
    k.kdf === 'ARGON2ID' &&
    typeof k.saltB64 === 'string' &&
    !!k.wrappedPrivateKey &&
    typeof k.createdAt === 'string'
  );
}

/** Wraps `rawDek` to `recipient`: a one-time ECDH key pair, HKDF over the shared secret, AES-GCM. */
export async function wrapDekForRecipient(
  cryptoService: CryptoService,
  rawDek: BufferSource,
  recipient: RecipientPublicKey,
): Promise<RecipientWrap> {
  const ephemeral = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
  const shared = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: await importPublic(recipient) },
    ephemeral.privateKey,
    256,
  );
  const saltB64 = cryptoService.b64enc(crypto.getRandomValues(new Uint8Array(32)));
  const kek = await cryptoService.deriveHkdfKek(shared, saltB64, RECIPIENT_ECDH_INFO);
  const jwk = await crypto.subtle.exportKey('jwk', ephemeral.publicKey);
  return {
    ephemeralKey: { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! },
    saltB64,
    wrappedDek: await cryptoService.encryptBytes(toBytes(rawDek), kek),
  };
}

/** Unwraps the DEK from a wrap with the recipient's private key, or null when it is not theirs. */
export async function unwrapDekAsRecipient(
  cryptoService: CryptoService,
  privateKey: CryptoKey,
  wrap: RecipientWrap,
): Promise<ArrayBuffer | null> {
  try {
    const shared = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: await importPublic(wrap.ephemeralKey) },
      privateKey,
      256,
    );
    const kek = await cryptoService.deriveHkdfKek(shared, wrap.saltB64, RECIPIENT_ECDH_INFO);
    return await cryptoService.decryptBytes(wrap.wrappedDek, kek);
  } catch {
    return null;
  }
}

function importPublic(key: RecipientPublicKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { ...recipientPublicOf(key), ext: true }, ECDH, false, []);
}

/** Non-extractable: once unwrapped, the private key can derive but never be read back out. */
function importPrivate(jwk: RecipientPublicKey & { d: string }): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d, ext: false },
    ECDH,
    false,
    ['deriveBits'],
  );
}
