import { Injectable } from '@angular/core';
import { AesGcmEnvelope } from './envelope';

const encoder = new TextEncoder();

/**
 * Normalizes any `BufferSource` to a typed-array view.
 *
 * `crypto.subtle.importKey` accepts a bare `ArrayBuffer` per spec, but some
 * WebCrypto implementations — notably the shim the unit tests run against —
 * only accept views and reject the buffer itself. Handing them a view is
 * equivalent everywhere and costs nothing, so key material is always passed
 * through here.
 */
function asBytes(src: BufferSource): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(src.byteLength);
  out.set(
    ArrayBuffer.isView(src)
      ? new Uint8Array(src.buffer, src.byteOffset, src.byteLength)
      : new Uint8Array(src),
  );
  return out;
}

/**
 * Low-level cryptography primitives built on the Web Crypto API.
 * Provides PBKDF2 key derivation, HKDF seed-based derivation, AES-GCM
 * encryption/decryption, and Base64 encoding utilities.
 */
@Injectable({ providedIn: 'root' })
export class CryptoService {
  private defaultIterations = 600_000;

  // ---------------------------------------------------------------------------
  // PBKDF2 path (passphrase-based vaults)
  // ---------------------------------------------------------------------------

  /**
   * Derive an AES-256-GCM key from a passphrase via PBKDF2-SHA256.
   * Used by the single-file vault as the key-encryption key (KEK) that wraps
   * its random DEK.
   */
  async derivePbkdf2Kek(
    passphrase: string,
    vaultSaltB64: string,
    iterations = this.defaultIterations
  ): Promise<CryptoKey> {
    const salt = this.b64dec(vaultSaltB64);
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      encoder.encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  // ---------------------------------------------------------------------------
  // HKDF path (key wrapping from secrets that need no stretching)
  // ---------------------------------------------------------------------------

  /**
   * Derive a key-wrapping key from a full-entropy secret via HKDF.
   *
   * Used for recipient slots (from an ECDH shared secret) and retired keys (from
   * the current DEK). Never pass a passphrase: nothing here slows down guessing.
   */
  async deriveHkdfKek(
    seed: BufferSource,
    saltB64: string,
    info: string
  ): Promise<CryptoKey> {
    const key = await crypto.subtle.importKey('raw', asBytes(seed), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: this.b64dec(saltB64), info: encoder.encode(info) },
      key,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Derive a 256-bit AES-GCM master key from a 128-bit seed via HKDF.
   * Used by the mnemonic recovery path.
   */
  async deriveMasterKeyFromSeed(seed: BufferSource, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
    const key = await crypto.subtle.importKey('raw', asBytes(seed), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('dox-vault-master-v1') },
      key,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  // ---------------------------------------------------------------------------
  // Data Encryption Key (DEK) — random AES-256 key wrapped by other keys
  // ---------------------------------------------------------------------------

  /**
   * Generate a fresh random 256-bit Data Encryption Key. Returns both the
   * raw bytes (so callers can wrap it with other keys) and the imported
   * AES-GCM CryptoKey (so they can use it directly to encrypt vault data).
   */
  async generateDek(): Promise<{ rawKey: ArrayBuffer; key: CryptoKey }> {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const rawKey = raw.buffer.slice(0) as ArrayBuffer;
    const key = await this.importDek(rawKey);
    return { rawKey, key };
  }

  /** Import 32 raw bytes as an AES-256-GCM CryptoKey. */
  async importDek(rawKey: BufferSource): Promise<CryptoKey> {
    return crypto.subtle.importKey('raw', asBytes(rawKey), { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  }

  // ---------------------------------------------------------------------------
  // AES-GCM encryption / decryption
  // ---------------------------------------------------------------------------

  /** Encrypts bytes with AES-GCM and returns a JSON-serializable envelope containing Base64-encoded IV and ciphertext. */
  async encryptBytes(plaintext: BufferSource, masterKey: CryptoKey): Promise<AesGcmEnvelope> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, masterKey, asBytes(plaintext));
    return { v: 1, algo: 'AES-GCM', iv: this.b64enc(iv), data: this.b64enc(ciphertext) };
  }

  /** Encrypt raw bytes, returning IV (12 bytes) prepended to ciphertext. */
  async encryptBinary(plaintext: BufferSource, masterKey: CryptoKey): Promise<ArrayBuffer> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, masterKey, asBytes(plaintext));
    const result = new Uint8Array(iv.byteLength + ciphertext.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(ciphertext), iv.byteLength);
    return result.buffer;
  }

  /** Decrypt raw bytes where the first 12 bytes are the IV. */
  async decryptBinary(data: BufferSource, masterKey: CryptoKey): Promise<ArrayBuffer> {
    const bytes = asBytes(data);
    const iv = bytes.subarray(0, 12);
    const ct = bytes.subarray(12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, masterKey, ct);
  }

  /** Decrypts an AES-GCM envelope (Base64-encoded IV + ciphertext) back to raw bytes. */
  async decryptBytes(
    envelope: { v: number; algo: 'AES-GCM'; iv: string; data: string },
    masterKey: CryptoKey
  ) {
    const iv = this.b64dec(envelope.iv);
    const ct = this.b64dec(envelope.data);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, masterKey, ct);
    return pt;
  }

  // ---------------------------------------------------------------------------
  // Base64 utilities
  // ---------------------------------------------------------------------------

  /**
   * Encodes an ArrayBuffer or Uint8Array to a Base64 string.
   *
   * Chunked rather than byte-by-byte, because this is not only called on IVs and
   * salts: every encrypted JSON envelope goes through here, and the biggest of
   * them is the document manifest, rewritten in full on every change. Growing
   * the intermediate string one character at a time roughly doubles what a
   * multi-megabyte manifest costs, and that cost is paid on the main thread.
   */
  b64enc(buf: ArrayBuffer | Uint8Array): string {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    // Bounded so the argument list stays well inside every engine's limit.
    const CHUNK = 0x8000;
    if (u8.length <= CHUNK) return btoa(String.fromCharCode(...u8));
    let s = '';
    for (let i = 0; i < u8.length; i += CHUNK) {
      s += String.fromCharCode(...u8.subarray(i, i + CHUNK));
    }
    return btoa(s);
  }

  /** Decodes a Base64 string back to a Uint8Array. */
  b64dec(b64: string): Uint8Array<ArrayBuffer> {
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }

  /** Encodes bytes to Base64url (no padding). */
  b64urlEnc(buf: ArrayBuffer | Uint8Array): string {
    return this.b64enc(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  /** Decodes a Base64url string back to a Uint8Array. */
  b64urlDec(b64url: string): Uint8Array {
    let s = b64url.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return this.b64dec(s);
  }
}
