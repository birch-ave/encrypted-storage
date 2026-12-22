import { CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { RetiredKey, VaultInfo } from '../vault.types';

/**
 * Earlier DEKs of a vault (`VaultInfo.retiredKeys`).
 *
 * When the owner revokes a recipient, the vault moves to a new DEK so the
 * revoked person can read nothing written afterwards. Files written before
 * stay as they are, under the old DEK, which is kept here wrapped under a key
 * derived from the new one: whoever holds the current DEK reads everything,
 * and nobody else gains anything.
 */

/** HKDF `info` prefix for the key that wraps a retired DEK; the entry's key id follows. */
export const RETIRED_KEK_INFO = 'lox/4/retired-key/';

/** HKDF needs a salt; the info string already separates the entries. */
const ZERO_SALT_B64 = btoa(String.fromCharCode(...new Uint8Array(32)));

function retiredKek(crypto: CryptoService, currentDek: BufferSource, id: string): Promise<CryptoKey> {
  return crypto.deriveHkdfKek(currentDek, ZERO_SALT_B64, RETIRED_KEK_INFO + id);
}

/**
 * The retired-key list for a vault moving to `currentDek`: `previous` (the DEK
 * being replaced, with its key id) first, then every DEK retired before it,
 * all wrapped under the new DEK.
 */
export async function retireKeys(
  crypto: CryptoService,
  currentDek: BufferSource,
  previous: { id: string; rawDek: BufferSource },
  older: readonly { id: string; rawDek: BufferSource; retiredAt: string }[],
  retiredAt = new Date().toISOString(),
): Promise<RetiredKey[]> {
  const all = [{ ...previous, retiredAt }, ...older.filter((k) => k.id !== previous.id)];
  return Promise.all(
    all.map(async (k) => ({
      id: k.id,
      wrappedDek: await crypto.encryptBytes(k.rawDek, await retiredKek(crypto, currentDek, k.id)),
      retiredAt: k.retiredAt,
    })),
  );
}

/**
 * The retired DEKs of `info`, unwrapped with the current DEK, newest first. An
 * entry that does not open is skipped: the list is signed, so only a bug puts
 * one there, and the files under it simply stay unreadable.
 */
export async function openRetiredKeys(
  crypto: CryptoService,
  currentDek: BufferSource,
  info: Pick<VaultInfo, 'retiredKeys'>,
): Promise<{ id: string; rawDek: ArrayBuffer; retiredAt: string }[]> {
  const out: { id: string; rawDek: ArrayBuffer; retiredAt: string }[] = [];
  for (const k of info.retiredKeys ?? []) {
    try {
      const rawDek = await crypto.decryptBytes(k.wrappedDek, await retiredKek(crypto, currentDek, k.id));
      out.push({ id: k.id, rawDek, retiredAt: k.retiredAt });
    } catch {
      console.warn('[retired-keys] A retired key did not open with the current key:', k.id);
    }
  }
  return out;
}

/** Whether `info` retired the key `keyId`, i.e. is a later generation of the same vault. */
export function hasRetired(info: Pick<VaultInfo, 'retiredKeys'>, keyId: string): boolean {
  return (info.retiredKeys ?? []).some((k) => k.id === keyId);
}
