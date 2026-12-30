import { type AesGcmEnvelope, CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { isOwnerPublicKey, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { copiesDir, namesIn, readBytes, VAULT_COPIES_DIR, writeBytes } from '../recovery/vault-copies';
import { isStoredRecipientKey, recipientCheckCode, type StoredRecipientKey } from './recipient-key';

/**
 * A second copy of this device's recipient key, kept with the shared vault it
 * opens (`.lox-copies/share-key-<check code>.json`).
 *
 * The app's storage holds the first one, and can be cleared without the vault
 * folder going with it. Without the key, the recipient's passphrase opens
 * nothing. The private key is wrapped by that passphrase here as it is there.
 *
 * The owner key pinned for the vault is lost along with the storage, so the copy
 * holds it too, sealed under the same passphrase: someone who can write to the
 * folder must not be able to name another owner.
 */
export interface ShareKeyCopy extends StoredRecipientKey {
  /** `{ vault, ownerKey }` as JSON, under the key-encryption key that wraps the private key. */
  ownerKeyEnvelope: AesGcmEnvelope;
}

const FILE_NAME = /^share-key-[0-9a-f]{12}\.json$/;

async function fileNameFor(key: StoredRecipientKey): Promise<string> {
  return `share-key-${(await recipientCheckCode(key.publicKey)).replace(/ /g, '').toLowerCase()}.json`;
}

/** Only the fields of a stored key: what a copy holds beyond them stays in the folder. */
export function storedKeyOf(key: StoredRecipientKey): StoredRecipientKey {
  const { publicKey, kdf, memoryKiB, passes, parallelism, saltB64, wrappedPrivateKey, createdAt } = key;
  return { publicKey, kdf, memoryKiB, passes, parallelism, saltB64, wrappedPrivateKey, createdAt };
}

/** The copies in the vault folder. One that cannot be read is left out. */
export async function readShareKeyCopies(dir: FileSystemDirectoryHandle): Promise<ShareKeyCopy[]> {
  const folder = await copiesDir(dir).catch(() => null);
  if (!folder) return [];
  const copies: ShareKeyCopy[] = [];
  for (const name of await namesIn(folder).catch(() => [])) {
    if (!FILE_NAME.test(name)) continue;
    try {
      const copy: unknown = JSON.parse(new TextDecoder().decode(await readBytes(folder, name)));
      if (isStoredRecipientKey(copy) && (copy as ShareKeyCopy).ownerKeyEnvelope) {
        copies.push(copy as ShareKeyCopy);
      }
    } catch (e) {
      console.warn(`[VaultService] Could not read "${VAULT_COPIES_DIR}/${name}":`, e);
    }
  }
  return copies;
}

/** The owner key sealed in `copy`, or null when it does not open or belongs to another vault. */
export async function ownerKeyIn(
  cryptoService: CryptoService,
  copy: ShareKeyCopy,
  kek: CryptoKey,
  vaultId: string,
): Promise<OwnerPublicKey | null> {
  try {
    const plain = await cryptoService.decryptBytes(copy.ownerKeyEnvelope, kek);
    const { vault, ownerKey } = JSON.parse(new TextDecoder().decode(plain));
    return vault === vaultId && isOwnerPublicKey(ownerKey) ? publicOf(ownerKey) : null;
  } catch {
    return null;
  }
}

/** Keeps `key` in the vault folder. Writes nothing when an equal copy is there. */
export async function saveShareKeyCopy(
  cryptoService: CryptoService,
  dir: FileSystemDirectoryHandle,
  key: StoredRecipientKey,
  kek: CryptoKey,
  vaultId: string,
  ownerKey: OwnerPublicKey,
): Promise<void> {
  const current = (await readShareKeyCopies(dir)).find(
    (c) => c.wrappedPrivateKey.data === key.wrappedPrivateKey.data,
  );
  const kept = current && (await ownerKeyIn(cryptoService, current, kek, vaultId));
  if (kept && kept.x === ownerKey.x && kept.y === ownerKey.y) return;

  const sealed = new TextEncoder().encode(JSON.stringify({ vault: vaultId, ownerKey: publicOf(ownerKey) }));
  const copy: ShareKeyCopy = {
    ...storedKeyOf(key),
    ownerKeyEnvelope: await cryptoService.encryptBytes(sealed, kek),
  };
  const folder = await dir.getDirectoryHandle(VAULT_COPIES_DIR, { create: true });
  await writeBytes(folder, await fileNameFor(key), new TextEncoder().encode(JSON.stringify(copy)));
}
