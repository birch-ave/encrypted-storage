import { FileMerger } from '../backup/backup-engine';
import { isSyncConflictCopy, originalNameForConflict } from './external-sync';

/** What one healing pass did. Paths are vault-root-relative names. */
export interface SyncConflictHealResult {
  /** Originals that absorbed at least one conflict copy. */
  healed: string[];
  /**
   * Conflict copies still on disk afterwards, either because nothing knows how
   * to merge that path or because the merge failed. Left alone deliberately:
   * a copy we cannot reconcile is the only remaining record of somebody's edit.
   */
  unreconciled: string[];
}

/**
 * Folds a third-party sync client's conflict copies back into the files they
 * were copied from.
 *
 * When two devices change the same file while apart, Syncthing keeps one and
 * renames the other to `<stem>.sync-conflict-<date>-<time>-<device><ext>`.
 * Nothing in the app reads a file by that name, so for `manifest.enc` the
 * losing side's documents vanish from the index while their blobs sit in
 * `docs/` — present, unreferenced, and invisible in the UI. For `vault.json` it
 * is a key slot that disappears, which locks a recipient out or resurrects a
 * revoked one.
 *
 * The reconciliation itself is not new: {@link FileMerger} — `ManifestMerger`
 * in practice — already unions these files by id with deletions and revocations
 * winning monotonically. That algebra is what makes healing safe to run here.
 * The merge is commutative and idempotent, so every device converges on the
 * same bytes no matter which conflict copies reached it or in what order, and
 * the healed file propagates as an ordinary change.
 *
 * Conflict copies of anything else — a document blob, say — are left in place.
 * Blobs are write-once so they should never conflict, and if one somehow did,
 * an unreadable extra file is a much better outcome than a guess.
 */
export class SyncConflictHealer {
  constructor(private merger: FileMerger) {}

  /**
   * Reconciles every conflict copy in `dir`'s top level.
   *
   * Only the top level, because the three mergeable files all live at the vault
   * root; `docs/` holds nothing this can act on.
   *
   * A conflict copy is deleted only after the merged result has been written,
   * so an interrupted pass leaves the copy for the next one to find.
   */
  async heal(dir: FileSystemDirectoryHandle): Promise<SyncConflictHealResult> {
    const result: SyncConflictHealResult = { healed: [], unreconciled: [] };

    const byOriginal = await this.#groupConflicts(dir);

    for (const [original, copies] of byOriginal) {
      if (!this.merger.canMerge(original)) {
        result.unreconciled.push(...copies);
        continue;
      }
      try {
        await this.#foldInto(dir, original, copies);
        result.healed.push(original);
      } catch (e) {
        console.error(`[SyncConflictHealer] Could not reconcile "${original}":`, e);
        result.unreconciled.push(...copies);
      }
    }

    return result;
  }

  /**
   * Conflict copies in `dir`, keyed by the file each is a copy of.
   *
   * Copies are sorted by name, which for Syncthing's `<date>-<time>-<device>`
   * suffix is chronological then by peer — so the fold below runs in the same
   * order on every device.
   */
  async #groupConflicts(dir: FileSystemDirectoryHandle): Promise<Map<string, string[]>> {
    const byOriginal = new Map<string, string[]>();
    for await (const [name, entry] of dir as any) {
      if (entry.kind !== 'file' || !isSyncConflictCopy(name)) continue;
      const original = originalNameForConflict(name);
      if (!original) continue;
      const copies = byOriginal.get(original);
      if (copies) copies.push(name);
      else byOriginal.set(original, [name]);
    }
    for (const copies of byOriginal.values()) copies.sort();
    return byOriginal;
  }

  /**
   * Merges every copy into the original and removes the copies.
   *
   * When the original is missing — it should not be, since the client keeps the
   * winner under the real name — the first copy is promoted to it rather than
   * discarded, and the rest merge on top.
   */
  async #foldInto(dir: FileSystemDirectoryHandle, original: string, copies: string[]): Promise<void> {
    let merged = await this.#readIfPresent(dir, original);

    for (const copy of copies) {
      const theirs = await this.#read(dir, copy);
      merged = merged ? await this.merger.merge(original, merged, theirs) : theirs;
    }

    await this.#write(dir, original, merged!);

    // Only now that the reconciled bytes are on disk.
    for (const copy of copies) {
      await dir.removeEntry(copy).catch(() => {
        /* another pass, or the sync client, got there first */
      });
    }
  }

  async #read(dir: FileSystemDirectoryHandle, name: string): Promise<ArrayBuffer> {
    const handle = await dir.getFileHandle(name, { create: false });
    return (await handle.getFile()).arrayBuffer();
  }

  async #readIfPresent(dir: FileSystemDirectoryHandle, name: string): Promise<ArrayBuffer | null> {
    try {
      return await this.#read(dir, name);
    } catch (e) {
      // Only a file that is not there may be replaced by its conflict copy. One
      // that is busy right now is the better half of the merge.
      if ((e as { name?: unknown } | null)?.name === 'NotFoundError') return null;
      throw e;
    }
  }

  async #write(dir: FileSystemDirectoryHandle, name: string, data: ArrayBuffer): Promise<void> {
    const handle = await dir.getFileHandle(name, { create: true });
    const writable = await handle.createWritable();
    await writable.write(data);
    await writable.truncate(data.byteLength);
    await writable.close();
  }
}
