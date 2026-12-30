import { VAULT_TRASH_DIR, BACKUP_EXCLUDED_FILES } from '../backup/backup.types';
import { VAULT_COPIES_DIR } from '../recovery/vault-copies';
import { originalNameForConflict, WRITE_TEMP } from '../sync/external-sync';
import { isNotFound as isNotFoundMessage } from './providers/native/native-fs';

/**
 * Deleting a vault without deleting anything else.
 *
 * A vault is an ordinary folder. The user may keep other files in it, or may
 * have opened a folder that was in use for something else, even one that holds
 * further vaults. So only what the library writes is removed, by name, and no
 * folder is removed together with its content except the two the library keeps
 * to itself.
 */

const VAULT_JSON = 'vault.json';
const DOCS = 'docs';

/** Files at the top of a vault that are the library's by name alone. */
const VAULT_FILES = new Set([VAULT_JSON, 'manifest.enc', 'assets.enc', ...BACKUP_EXCLUDED_FILES]);

/** Folders the library keeps to itself. Their names start with a dot, so users don't see them. */
const VAULT_DIRS = new Set([VAULT_TRASH_DIR, VAULT_COPIES_DIR]);

/** What file managers leave in a folder. Not worth keeping one for. */
const SYSTEM_JUNK = new Set(['desktop.ini', 'thumbs.db', '.ds_store']);

/** The first bytes of every encrypted file; see "Encrypted files" in docs/vault.md. */
const MAGIC = [0x4c, 0x4f, 0x58, 0x04];

type Entry = [name: string, handle: FileSystemHandle];

function isNotFound(e: unknown): boolean {
  return (e as { name?: unknown } | null)?.name === 'NotFoundError' || isNotFoundMessage(e);
}

/** The entries of `dir`, or none when it does not exist. */
async function entriesOf(dir: FileSystemDirectoryHandle): Promise<Entry[]> {
  const entries: Entry[] = [];
  try {
    for await (const entry of dir as unknown as AsyncIterable<Entry>) entries.push(entry);
  } catch (e) {
    if (!isNotFound(e)) throw e;
  }
  return entries;
}

/** The vault file that `name` is, or is a conflict copy or an unfinished save of. */
function vaultNameOf(name: string): string {
  const saved = name.replace(WRITE_TEMP, '');
  return originalNameForConflict(saved) ?? saved;
}

/** True for a file an app wrote through `writeEncrypted`. Other programs use `.enc` as well. */
async function isEncryptedByVault(handle: FileSystemFileHandle): Promise<boolean> {
  try {
    const bytes = new Uint8Array(await (await handle.getFile()).arrayBuffer());
    return MAGIC.every((b, i) => bytes[i] === b);
  } catch {
    return false;
  }
}

async function isVaultFile(name: string, handle: FileSystemHandle): Promise<boolean> {
  const original = vaultNameOf(name);
  if (VAULT_FILES.has(original)) return true;
  return original.endsWith('.enc') && isEncryptedByVault(handle as FileSystemFileHandle);
}

/**
 * Removes the vault in `dir` and returns the paths of what else is in there and
 * was left alone, sorted. The folder itself stays, for the provider to remove
 * when the list is empty.
 *
 * `vault.json` goes last, and only once everything else is gone: until then the
 * vault is still listed, so a deletion that was interrupted can be repeated.
 * Rejects with the first error when something of the vault could not be removed.
 */
export async function deleteVaultFiles(dir: FileSystemDirectoryHandle): Promise<string[]> {
  const kept: string[] = [];
  const errors: unknown[] = [];
  const remove = async (from: FileSystemDirectoryHandle, name: string, recursive = false) => {
    try {
      await from.removeEntry(name, { recursive });
    } catch (e) {
      if (!isNotFound(e)) errors.push(e);
    }
  };

  const junk: string[] = [];
  let hasVaultJson = false;
  for (const [name, handle] of await entriesOf(dir)) {
    if (handle.kind === 'directory') {
      if (VAULT_DIRS.has(name)) await remove(dir, name, true);
      else if (name === DOCS) {
        const others = await deleteDocuments(handle as FileSystemDirectoryHandle, remove);
        kept.push(...others.map((n) => `${DOCS}/${n}`));
        if (!others.length && !errors.length) await remove(dir, DOCS);
      } else kept.push(name);
    } else if (name === VAULT_JSON) hasVaultJson = true;
    else if (await isVaultFile(name, handle)) await remove(dir, name);
    else if (SYSTEM_JUNK.has(name.toLowerCase())) junk.push(name);
    else kept.push(name);
  }

  if (errors.length) throw errors[0];
  if (hasVaultJson) await remove(dir, VAULT_JSON);
  if (errors.length) throw errors[0];
  // Harmless if it stays: the vault is gone, and so is everything of the user's.
  if (!kept.length) for (const name of junk) await remove(dir, name);
  return kept.sort();
}

/** Removes the documents in `docs` and returns the names of everything else. */
async function deleteDocuments(
  docs: FileSystemDirectoryHandle,
  remove: (from: FileSystemDirectoryHandle, name: string) => Promise<void>,
): Promise<string[]> {
  const kept: string[] = [];
  const junk: string[] = [];
  for (const [name, handle] of await entriesOf(docs)) {
    if (handle.kind === 'file' && vaultNameOf(name).endsWith('.enc')) await remove(docs, name);
    else if (SYSTEM_JUNK.has(name.toLowerCase())) junk.push(name);
    else kept.push(name);
  }
  if (!kept.length) for (const name of junk) await remove(docs, name);
  return kept;
}
