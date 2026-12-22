import { BackupDestination, VaultFolder } from '../storage/storage-provider';
import { isSameVault, VaultInfo } from '../vault.types';

/** Characters no mainstream filesystem or cloud provider accepts in a folder name. */
const UNSAFE_FOLDER_CHARS = /[\\/:*?"<>|\u0000-\u001f]/g;

/** How many `name-2`, `name-3`, … names to try before giving up. */
const MAX_NAME_ATTEMPTS = 50;

/** The vault's name, reduced to something every backup provider can name a folder. */
export function backupFolderName(name: string): string {
  // Leading/trailing dots, dashes and spaces go too: a name made only of
  // stripped characters would otherwise become a folder called "---".
  const safe = name
    .replace(UNSAFE_FOLDER_CHARS, '-')
    .replace(/^[.\s-]+|[.\s-]+$/g, '')
    .slice(0, 64);
  return safe || 'vault';
}

/**
 * The destinations a vault may be pointed at: the provider's folders, minus
 * the ones that already hold a different vault's backup.
 *
 * Such a folder is that vault's. Offering it reads as an invitation to put two
 * vaults in one place, which is not what the user is choosing here, and the
 * connect could only answer it by burying a second subfolder inside someone
 * else's backup.
 *
 * A folder holding *this* vault stays on the list: picking it is how a second
 * device reattaches to the copy already there instead of laying down a
 * duplicate — the case {@link resolveBackupFolder} adopts. A nested vault
 * whose `vault.json` cannot be read counts as another vault's: the folder is
 * occupied either way, and the unreadable case is the one where writing into
 * it would do the most damage.
 *
 * `vaultFolders` is the provider's own vault listing. Only the nested entries
 * matter — a vault at the provider's root is a destination's sibling, not its
 * content — and the folder each one sits in is the first segment of its path,
 * which is the one handle the two listings share.
 */
export async function pickableBackupDestinations(
  destinations: BackupDestination[],
  vaultFolders: VaultFolder[],
  ownInfo: VaultInfo | null,
  readVaultInfo: (folder: VaultFolder) => Promise<VaultInfo | null>,
): Promise<BackupDestination[]> {
  const taken = new Set<string>();
  for (const folder of vaultFolders) {
    const parent = folder.path?.includes('/') ? folder.path.split('/')[0] : undefined;
    // Once a folder is out, its other vaults need no reading.
    if (!parent || taken.has(parent)) continue;
    if (!isSameVault(await readVaultInfo(folder), ownInfo)) taken.add(parent);
  }
  return destinations.filter(d => !taken.has(d.name));
}

async function isEmptyDirectory(dir: FileSystemDirectoryHandle): Promise<boolean> {
  for await (const _entry of dir as any) return false;
  return true;
}

/**
 * Finds or creates the folder inside a backup destination that holds one
 * vault's backup.
 *
 * A destination is a container the user picked, not a vault: the vault backed
 * up to it gets its own subfolder. The picker no longer offers a folder that
 * already holds someone else's vault, but folders configured before it did —
 * and folders that grew a second vault some other way — still land here, so
 * the rules below hold whatever the destination turns out to contain.
 *
 * A folder already holding *this* vault is adopted — that is what lets a second
 * device point at the same destination and keep syncing into the same copy
 * instead of laying down a duplicate. Sameness is the vault's id (see
 * `vaultIdOf`), not its name: two vaults can be called the same thing, and one
 * vault can be renamed. The subfolder keeps the name it was created under. A folder holding anything else is stepped over rather than written
 * into, since two vaults sharing a directory would have the backup engine read
 * each vault's files as the other's deletions.
 */
export async function resolveBackupFolder(
  destinationDir: FileSystemDirectoryHandle,
  vaultDir: FileSystemDirectoryHandle,
  readVaultInfo: (dir: FileSystemDirectoryHandle) => Promise<VaultInfo | null>,
): Promise<FileSystemDirectoryHandle> {
  const info = await readVaultInfo(vaultDir);
  const isThisVault = (other: VaultInfo) => isSameVault(other, info);

  // The destination itself may be a vault folder: a backup configured before
  // destinations existed, or a folder the user pointed at directly. Ours to
  // keep using; anyone else's to refuse, because it has no subfolder that
  // wouldn't sit inside another vault.
  const destinationInfo = await readVaultInfo(destinationDir);
  if (destinationInfo) {
    if (isThisVault(destinationInfo)) return destinationDir;
    throw new Error('dox.app.settings.backup.error-destination-is-vault');
  }

  const base = backupFolderName(info?.name || vaultDir.name);
  for (let attempt = 1; attempt <= MAX_NAME_ATTEMPTS; attempt++) {
    const name = attempt === 1 ? base : `${base}-${attempt}`;
    const existing = (await (destinationDir as any)
      .getDirectoryHandle(name)
      .catch(() => null)) as FileSystemDirectoryHandle | null;
    if (!existing) {
      // About to lay down a new folder. The vault may already be here under the
      // name it had when its backup was first made — a rename does not rename
      // backup folders — so look for it by id before duplicating it.
      if (info) {
        const own = await findVaultFolder(destinationDir, readVaultInfo, isThisVault);
        if (own) return own;
      }
      return (destinationDir as any).getDirectoryHandle(name, { create: true });
    }

    const existingInfo = await readVaultInfo(existing);
    if (existingInfo ? isThisVault(existingInfo) : await isEmptyDirectory(existing)) {
      return existing;
    }
  }

  throw new Error('dox.app.settings.backup.error-destination-full');
}

/** The direct subfolder of `dir` whose `vault.json` matches, if any. */
async function findVaultFolder(
  dir: FileSystemDirectoryHandle,
  readVaultInfo: (dir: FileSystemDirectoryHandle) => Promise<VaultInfo | null>,
  matches: (info: VaultInfo) => boolean,
): Promise<FileSystemDirectoryHandle | null> {
  for await (const [, entry] of dir as any) {
    if (entry.kind !== 'directory') continue;
    const info = await readVaultInfo(entry as FileSystemDirectoryHandle).catch(() => null);
    if (info && matches(info)) return entry as FileSystemDirectoryHandle;
  }
  return null;
}
