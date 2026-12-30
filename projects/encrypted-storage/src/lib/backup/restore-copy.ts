import { readFileInfo } from './backup-engine';
import { BackupFileEntry, isExcludedFromBackup } from './backup.types';
import { sha256Hex } from './hash';
import { isValidEntryName } from '../storage/entry-name';
import { isExternalSyncArtifact } from '../sync/external-sync';

/** Writes one restored file into the vault. Supplied by `VaultService`, which owns vault writes. */
export type RestoreWrite = (handle: FileSystemFileHandle, data: ArrayBuffer) => Promise<void>;

/** Where an entry at the top of a vault comes in the copy: folders, files, `vault.json`. */
function copyOrder(name: string, entry: FileSystemHandle): number {
  if (entry.kind === 'directory') return 0;
  return name === 'vault.json' ? 2 : 1;
}

/**
 * Copies a backup into a new local vault and returns the manifest entries that
 * describe the result.
 *
 * Documents go first, then the indexes, and `vault.json` last. A folder without
 * it is no vault, so one that was only half copied is never taken for one.
 *
 * A restore leaves both sides identical, and this is the one moment every
 * file's bytes are already in hand. Recording hash, size and both mtimes here
 * lets the vault open as backed up; without it the first backup run has to
 * download the whole vault again just to find out nothing differs.
 *
 * Each mtime is read the way `BackupEngine` will read it on its next walk,
 * since the engine only ever compares a side's mtime with that same side's
 * earlier reading. The backup's is taken *before* its body is fetched: if the
 * file changes in between, the recorded mtime is the stale one, so the file
 * reads as pending and gets re-hashed — never as backed up when it isn't.
 */
export async function copyBackupIntoVault(
  src: FileSystemDirectoryHandle,
  dst: FileSystemDirectoryHandle,
  write: RestoreWrite,
  prefix = '',
): Promise<Record<string, BackupFileEntry>> {
  const entries: Record<string, BackupFileEntry> = {};

  const listing: [name: string, entry: FileSystemHandle][] = [];
  for await (const listed of src as any) listing.push(listed);
  if (!prefix) listing.sort(([a, x], [b, y]) => copyOrder(a, x) - copyOrder(b, y));

  for (const [name, entry] of listing) {
    // The backup's listing is not the app's own data: whoever can write to the
    // folder chooses these names. One that is not a plain entry name
    // (`../other-vault/vault.json`) would be written wherever it points on a
    // backend that joins paths as strings. And nothing the app backs up is a
    // sync artifact — a conflict copy, a write temp, a dot-file — so one found
    // here was put there by something else and is left behind as well.
    if (!isValidEntryName(name) || isExternalSyncArtifact(name)) continue;

    const path = prefix ? `${prefix}/${name}` : name;

    if (entry.kind === 'directory') {
      const subDir = await dst.getDirectoryHandle(name, { create: true });
      Object.assign(
        entries,
        await copyBackupIntoVault(entry as FileSystemDirectoryHandle, subDir, write, path),
      );
      continue;
    }
    if (entry.kind !== 'file') continue;

    const srcHandle = entry as FileSystemFileHandle;
    const backupInfo = await readFileInfo(srcHandle);
    const data = await (await srcHandle.getFile()).arrayBuffer();
    await write(await dst.getFileHandle(name, { create: true }), data);

    // What is left here are the per-device token files. Still copied, as
    // before — but the engine never walks these paths, so an entry for one
    // would only be pruned again.
    if (isExcludedFromBackup(path)) continue;

    // Resolved afresh: a handle that was just written through may answer from
    // what it cached at write time rather than from what is now on disk.
    const primaryInfo = await readFileInfo(await dst.getFileHandle(name, { create: false }));
    if (primaryInfo.size !== data.byteLength) {
      throw new Error(`"${path}" was not written completely`);
    }

    entries[path] = {
      baseSha256: await sha256Hex(data),
      size: data.byteLength,
      primaryLastModified: primaryInfo.lastModified,
      backupLastModified: backupInfo.lastModified,
    };
  }

  return entries;
}
