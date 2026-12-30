import { InjectionToken } from '@angular/core';

/**
 * Argon2id cost for a passphrase key slot. Stored in the slot, so it can be
 * raised for new slots without a format change.
 */
export interface Argon2Params {
  /** Memory in KiB. */
  memoryKiB: number;
  /** Passes over the memory. */
  passes: number;
  parallelism: number;
}

/**
 * 64 MiB, 3 passes, one lane: about a second on a mid-range phone, and memory-
 * hard where PBKDF2 was not, so a GPU gains little over the phone itself.
 */
export const DEFAULT_ARGON2: Argon2Params = { memoryKiB: 64 * 1024, passes: 3, parallelism: 1 };

/**
 * The cost new owner slots are created with. Tests provide a tiny one; nothing
 * else should.
 */
export const VAULT_KDF_PARAMS = new InjectionToken<Argon2Params>('VAULT_KDF_PARAMS', {
  providedIn: 'root',
  factory: () => DEFAULT_ARGON2,
});

/** Lower bounds a slot's stored cost must meet, so a tampered slot cannot ask for a trivial KDF. */
const MIN_ARGON2: Argon2Params = { memoryKiB: 1024, passes: 1, parallelism: 1 };
/**
 * Four times the default: room to raise it, but not enough for a tampered slot
 * to crash the app on a phone. A new default above this needs a new bound
 * first, shipped before any device writes such a slot.
 */
const MAX_MEMORY_KIB = 256 * 1024;

/** Whether stored parameters are sane to run: neither trivially cheap nor big enough to hang the device. */
export function isAcceptableArgon2(p: Partial<Argon2Params>): p is Argon2Params {
  return (
    Number.isInteger(p.memoryKiB) &&
    Number.isInteger(p.passes) &&
    Number.isInteger(p.parallelism) &&
    p.memoryKiB! >= MIN_ARGON2.memoryKiB &&
    p.memoryKiB! <= MAX_MEMORY_KIB &&
    p.passes! >= MIN_ARGON2.passes &&
    p.passes! <= 10 &&
    p.parallelism! >= 1 &&
    p.parallelism! <= 4
  );
}

/**
 * Thrown when the key could not be derived from the passphrase at all: the
 * Argon2 code failed to load, or the device had no memory for it.
 *
 * It says nothing about the passphrase. Reported as "wrong passphrase", a
 * device short of memory would tell its owner that the right passphrase no
 * longer opens the vault. The message is a translation key.
 */
export class KeyDerivationError extends Error {
  readonly code = 'KEY_DERIVATION_FAILED';
  constructor(cause?: unknown) {
    super('dox.app.login.unlock.error-key-derivation', { cause });
    this.name = 'KeyDerivationError';
  }
}

/** How the key is derived; replaced in tests that make the derivation fail. */
export const argon2 = {
  async hash(passphrase: string, salt: Uint8Array, params: Argon2Params): Promise<Uint8Array> {
    // Loaded on first use: the WASM is only needed to unlock, not to start the app.
    const { argon2id } = await import('hash-wasm');
    return argon2id({
      password: passphrase.normalize('NFC'),
      salt,
      parallelism: params.parallelism,
      iterations: params.passes,
      memorySize: params.memoryKiB,
      hashLength: 32,
      outputType: 'binary',
    });
  },
};

/**
 * An AES-256-GCM key-encryption key from a passphrase, via Argon2id.
 *
 * Throws `KeyDerivationError` when the derivation itself fails, whatever the
 * passphrase.
 */
export async function deriveArgon2Kek(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2Params,
): Promise<CryptoKey> {
  if (!isAcceptableArgon2(params)) throw new Error('Unacceptable key-derivation parameters');
  try {
    const bytes = await argon2.hash(passphrase, salt, params);
    const raw = new Uint8Array(bytes.length);
    raw.set(bytes);
    return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  } catch (e) {
    throw new KeyDerivationError(e);
  }
}
