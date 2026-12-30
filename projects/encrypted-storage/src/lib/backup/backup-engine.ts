import { sha256Hex } from './hash';
import {
  BackupDrift,
  BackupDriftItem,
  BackupFileEntry,
  BackupManifest,
  BackupProgress,
  BackupResult,
  DriftReason,
  DriftSide,
  FileInfo,
  MAX_DRIFT_ITEMS,
  MassDeletionChoice,
  SyncRunOptions,
  TRASH_RETENTION_MS,
  VAULT_TRASH_DIR,
  isExcludedFromBackup,
  isMassDeletion,
} from './backup.types';
import { hasVaultFileHeader } from '../crypto/vault-cipher';
import { isExternalSyncArtifact } from '../sync/external-sync';
import { VaultKeyMismatchError } from '../vault.types';

type Side = 'primary' | 'backup';

/** The vault's descriptor. Every copy of a vault has one; see `#forgetBackupWithoutVault`. */
const VAULT_DESCRIPTOR = 'vault.json';

interface FileSnapshot {
  path: string;
  size: number;
  /** Side-local mtime (OPFS `File.lastModified` or Drive `modifiedTime` parsed to ms). */
  lastModified: number;
  getData: () => Promise<ArrayBuffer>;
}

type WriteResult = FileInfo;

/**
 * Resolves a file that changed on both sides, for the file types whose contents
 * the engine can actually read.
 *
 * Without one, divergence is decided by whichever side syncs last — which for
 * the document manifest means dropping every entry the other side added. See
 * `ManifestMerger`.
 */
export interface FileMerger {
  /** True when `merge` understands this path's format. */
  canMerge(path: string): boolean;
  /** The reconciled bytes. Both sides are then written with the result. */
  merge(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer>;
  /**
   * The ids of the documents an index (`manifest.enc`) says were deleted. With
   * it, a document that is gone from one side only counts as deleted when an
   * index says so. Without it, every missing file does.
   */
  deletedDocuments?(manifestData: ArrayBuffer): Promise<Set<string>>;
  /** Whether the backup's copy of an index lists something the vault's does not. */
  lacksEntries?(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<boolean>;
}

/** The document index, whose entries say which documents were deleted. */
const DOCUMENT_INDEX = 'manifest.enc';

const DOCUMENT = /^docs\/([^/]+)\.enc$/;

/** The vault's copy of a file must not be copied over the backup's. */
class UnfitForBackupError extends Error {
  constructor(
    path: string,
    /** `damaged`: it does not open. `incomplete`: an index that lacks entries. */
    readonly reason: 'damaged' | 'incomplete',
  ) {
    super(`The vault's "${path}" is ${reason}`);
    this.name = 'UnfitForBackupError';
  }
}

/** `vault.json` did not reach the backup, so nothing after it may. */
class DescriptorNotWrittenError extends Error {}

/**
 * The order a run handles paths in: `vault.json`, then the documents, then the
 * indexes. An upload that is interrupted then never leaves a file behind that
 * the backup's own key cannot open, or an index listing documents it lacks.
 */
function rank(path: string): number {
  if (path === VAULT_DESCRIPTOR) return 0;
  return path === DOCUMENT_INDEX || path === 'assets.enc' ? 2 : 1;
}

/**
 * Checks a file from the backup before it may enter the vault. Throws when it
 * must not: the run then reports the path in `rejected` and changes neither
 * side. See `VaultFileVerifier`.
 */
export interface FileVerifier {
  verify(path: string, data: ArrayBuffer): Promise<void>;
}

/**
 * Core backup algorithm operating on two FileSystemDirectoryHandle trees.
 * Uses a three-way merge strategy based on SHA-256 base hashes stored
 * in a BackupManifest.
 */
export class BackupEngine {
  constructor(
    private primaryDir: FileSystemDirectoryHandle,
    private backupDir: FileSystemDirectoryHandle,
    private manifest: BackupManifest,
    /**
     * When true, the primary tree is the source of truth and is never written
     * to or deleted from. Set for a local-folder backup, which must never be
     * able to destroy the vault it copies: branches that
     * would otherwise mutate the primary instead re-push to the backup or skip.
     * Cloud backups leave this false to keep their bidirectional, multi-device
     * sync behavior.
     */
    private protectPrimary = false,
    /**
     * The mirror image of `protectPrimary`: the backup tree is never written to
     * or deleted from, making sync pull-only.
     *
     * Set for a vault opened through a reader invite. The provider's own
     * permissions already reject a reader's writes, so this is not what enforces
     * the role — it stops the client from queueing work that can only fail, and
     * from reporting drift it will never be able to clear.
     */
    private protectBackup = false,
    /** Reconciles same-path divergence for the file types it recognizes. */
    private merger?: FileMerger,
    /**
     * Checks every backup copy before it is written into the vault. Without
     * one, backup copies are taken as they are: only for tests and for a
     * local-folder mirror, which never pulls.
     */
    private verifier?: FileVerifier,
  ) {}

  /** This run's listing of the backup. */
  #backupFiles = new Map<string, FileSnapshot>();
  /** Documents either index marks as deleted; null when nothing here can tell. */
  #deleted: Set<string> | null = null;

  /** This run's folder under {@link VAULT_TRASH_DIR}. */
  #trashStamp = '';
  /** What this run does with deletions found in the backup. */
  #deletionChoice: MassDeletionChoice = 'apply';
  /** True when the user themselves asked for the backup's deletions to be carried over. */
  #deletionsConfirmed = false;

  /**
   * Runs a full backup cycle and returns the result. `onProgress` is called once
   * the listing is known and again after each path is reconciled.
   */
  async sync(
    onProgress?: (progress: BackupProgress) => void,
    opts: SyncRunOptions = {},
  ): Promise<BackupResult> {
    const result: BackupResult = {
      pushed: [],
      pulled: [],
      merged: [],
      conflicts: [],
      errors: [],
      trashed: [],
      rejected: [],
      damaged: [],
      held: [],
    };

    const [primaryFiles, backupFiles] = await Promise.all([
      this.#walkDirectory(this.primaryDir, ''),
      this.#walkDirectory(this.backupDir, ''),
    ]);

    const primaryMap = new Map(primaryFiles.map(f => [f.path, f]));
    const backupMap = new Map(backupFiles.map(f => [f.path, f]));

    this.#pruneExcludedFromManifest();
    this.#forgetBackupWithoutVault(primaryMap, backupMap);

    this.#trashStamp = String(Date.now());
    if (!this.protectPrimary) await this.#purgeTrash();

    // Manifest paths join the walk. A path both sides have since lost is
    // reachable from neither map, so without this its entry survives every run
    // — and `inspect()` counts it as pending on *both* sides, which is a
    // permanent "2 not backed up" that no amount of syncing can clear.
    const allPaths = [...new Set([
      ...primaryMap.keys(),
      ...backupMap.keys(),
      ...Object.keys(this.manifest.files),
    ])].filter(path => !isExcludedFromBackup(path)).sort((a, b) => rank(a) - rank(b));

    this.#backupFiles = backupMap;
    this.#deleted = await this.#readDeletions(allPaths, primaryMap, backupMap);

    // Deletions made in the backup, counted before any is applied. Too many at
    // once is what an emptied, swapped or vandalised backup folder looks like,
    // not what a person deleting documents does, so those wait for the user.
    const remoteDeletions = this.protectPrimary
      ? 0
      : allPaths.filter(
          p => primaryMap.has(p) && !backupMap.has(p) && this.manifest.files[p] && this.#wasDeleted(p),
        ).length;
    const vaultFiles = allPaths.filter(p => primaryMap.has(p)).length;
    this.#deletionChoice = isMassDeletion(remoteDeletions, vaultFiles)
      ? (opts.massDeletion ?? 'hold')
      : 'apply';

    this.#deletionsConfirmed = opts.massDeletion === 'apply';

    const total = allPaths.length;
    let done = 0;
    onProgress?.({ done, total });

    for (const path of allPaths) {
      try {
        await this.#syncFile(path, primaryMap.get(path), backupMap.get(path), result);
      } catch (e) {
        if (e instanceof UnfitForBackupError) {
          await this.#repairFromBackup(path, primaryMap.get(path)!, backupMap.get(path), e, result);
        } else {
          console.error(`[BackupEngine] Error backing up "${path}":`, e);
          result.errors.push(path);
          // The files after it may be under a key that the backup's vault.json does not
          // hold, because the vault's did not arrive or the two cannot be merged.
          if (e instanceof DescriptorNotWrittenError || e instanceof VaultKeyMismatchError) break;
        }
      }
      onProgress?.({ done: ++done, total });
    }

    // Only a clean run counts as "synced": a run that failed on some paths
    // left them unbacked-up, and stamping it would show a fresh backup that
    // is not one. Rejected and held paths are left unreconciled the same way.
    if (!result.errors.length && !result.rejected.length && !result.damaged.length && !result.held.length) {
      this.manifest.lastSyncedAt = new Date().toISOString();
    }
    return result;
  }

  /**
   * Drops manifest entries for paths the backup no longer considers its
   * business.
   *
   * A vault that was already inside a sync client before this exclusion existed
   * has that client's files recorded as backed up. They are no longer walked,
   * so nothing would ever reconcile them — and `inspect()` counts a known path
   * missing from the walk as a pending deletion, which would leave the UI
   * reporting drift that no backup run can clear.
   */
  #pruneExcludedFromManifest(): void {
    for (const path of Object.keys(this.manifest.files)) {
      if (isExcludedFromBackup(path)) delete this.manifest.files[path];
    }
  }

  /**
   * Drops the whole manifest when the backup side no longer holds the vault.
   *
   * The manifest says which files the backup had last time; a file it lists
   * that the backup now lacks reads as a deletion made over there, which the
   * run carries into the vault. That holds for one file. It does not hold
   * when the backup has lost `vault.json`: no vault deletes its own
   * descriptor, so what changed is the folder — a re-added backup pointed at
   * a fresh one, a folder emptied by hand — and reading every missing file as
   * a deletion would wipe the vault to match it. That is exactly how a vault
   * was lost to a stale manifest outliving its backup.
   *
   * Without a base, every file the vault has is simply pushed: the same clean
   * first sync a newly connected backup gets.
   */
  #forgetBackupWithoutVault(
    primaryMap: Map<string, unknown>,
    backupMap: Map<string, unknown>,
  ): void {
    const known = VAULT_DESCRIPTOR in this.manifest.files;
    if (known && primaryMap.has(VAULT_DESCRIPTOR) && !backupMap.has(VAULT_DESCRIPTOR)) {
      console.warn('[BackupEngine] Backup no longer holds the vault — starting over with a clean push.');
      this.manifest.files = {};
    }
  }

  /**
   * The documents either side's index marks as deleted. Null when this engine
   * has no way to read an index. Read only when some document is missing from
   * one side, since the backup's index may have to be downloaded for it.
   *
   * An index that is there but cannot be read counts as marking nothing, so
   * documents are kept, not removed.
   */
  async #readDeletions(
    paths: string[],
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
  ): Promise<Set<string> | null> {
    if (!this.merger?.deletedDocuments || !this.merger.canMerge(DOCUMENT_INDEX)) return null;
    const deleted = new Set<string>();
    const oneSided = (p: string) =>
      DOCUMENT.test(p) && !!this.manifest.files[p] && primaryMap.has(p) !== backupMap.has(p);
    if (!paths.some(oneSided)) return deleted;
    for (const index of [primaryMap.get(DOCUMENT_INDEX), backupMap.get(DOCUMENT_INDEX)]) {
      if (!index) continue;
      try {
        for (const id of await this.merger.deletedDocuments(await index.getData())) deleted.add(id);
      } catch (e) {
        console.warn('[BackupEngine] An index could not be read; its deletions are not carried over:', e);
      }
    }
    return deleted;
  }

  /**
   * Whether a file one side no longer has was deleted there, not lost.
   *
   * No vault ever deletes its index or its `vault.json`. Deleting a document
   * leaves a tombstone in the index, so one without it went missing some other
   * way: a virus scanner, a disk fault, an older copy of the folder put back.
   */
  #wasDeleted(path: string): boolean {
    if (this.merger?.canMerge(path)) return false;
    const doc = DOCUMENT.exec(path);
    return !doc || !this.#deleted || this.#deleted.has(doc[1]);
  }

  /** Returns the current backup manifest (for persistence). */
  getManifest(): BackupManifest {
    return this.manifest;
  }

  /**
   * Read-only dry run: how much work would `sync()` have to do right now?
   *
   * Walks metadata only — never reads a file body, never hashes, never writes.
   * A path counts as unchanged exactly when the manifest knows it at the same
   * size and the same side-local mtime, which is the fast-path condition in
   * `#hashIfChanged` minus its SHA-256 fallback. Everything else is pending.
   *
   * `includeRemote: false` skips the backup side entirely, so the check costs
   * nothing when offline — see `BackupDrift.remotePending`.
   */
  async inspect(opts: { includeRemote: boolean }): Promise<BackupDrift> {
    const primaryFiles = await this.#walkDirectory(this.primaryDir, '');
    const backupFiles = opts.includeRemote
      ? await this.#walkDirectory(this.backupDir, '')
      : null;

    const relevant = (f: FileSnapshot) => !isExcludedFromBackup(f.path);
    const primaryMap = new Map(primaryFiles.filter(relevant).map(f => [f.path, f]));
    const backupMap = backupFiles
      ? new Map(backupFiles.filter(relevant).map(f => [f.path, f]))
      : null;

    const known = Object.keys(this.manifest.files).filter(p => !isExcludedFromBackup(p));

    const items: BackupDriftItem[] = [];
    // The cap applies to the list only — every branch below still counts.
    const record = (path: string, side: DriftSide, reason: DriftReason) => {
      if (items.length >= MAX_DRIFT_ITEMS) return;
      items.push({
        path,
        side,
        reason,
        blocked: this.#isBlocked(path, side, reason, primaryMap, backupMap),
      });
    };

    let localPending = 0;
    let oldestPendingAt: number | null = null;

    for (const [path, file] of primaryMap) {
      if (this.#matchesManifest(path, file, 'primary')) continue;
      localPending++;
      record(path, 'local', this.manifest.files[path] ? 'changed' : 'added');
      if (oldestPendingAt === null || file.lastModified < oldestPendingAt) {
        oldestPendingAt = file.lastModified;
      }
    }
    // Known to the manifest but gone from the vault — a deletion still to propagate.
    for (const path of known) {
      if (primaryMap.has(path)) continue;
      localPending++;
      record(path, 'local', 'removed');
    }

    let remotePending: number | null = null;
    if (backupMap) {
      remotePending = 0;
      for (const [path, file] of backupMap) {
        if (this.#matchesManifest(path, file, 'backup')) continue;
        remotePending++;
        record(path, 'remote', this.manifest.files[path] ? 'changed' : 'added');
      }
      // Known to the manifest but missing from the backup. This is the case the
      // whole remote probe exists for: the backup looks complete from its index
      // but can no longer restore.
      for (const path of known) {
        if (backupMap.has(path)) continue;
        remotePending++;
        record(path, 'remote', 'removed');
      }
    }

    return { localPending, remotePending, oldestPendingAt, items };
  }

  /**
   * Would a backup run leave this entry exactly where it is?
   *
   * Only the two branches of `#syncFile` that provably do nothing qualify, and
   * only when the opposite side was probed — an unproven "blocked" would send
   * the user hunting for a fault that a single sync was about to fix.
   */
  #isBlocked(
    path: string,
    side: DriftSide,
    reason: DriftReason,
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot> | null,
  ): boolean {
    if (!backupMap) return false;

    // A one-way mirror never imports from its backup folder, so a file only
    // that folder has stays there, uncounted by any run. Usually a leftover
    // from an older vault or another tool writing into the same directory.
    if (this.protectPrimary && side === 'remote' && reason === 'added') {
      return !primaryMap.has(path);
    }

    // Pull-only (a reader invite): a local change has nowhere to go. It only
    // stays put while the backup side sits still — once the owner edits the
    // same file, the pull resolves it.
    if (this.protectBackup && side === 'local') {
      const backupFile = backupMap.get(path);
      if (reason === 'added') return !backupFile;
      if (reason === 'changed') return !!backupFile && this.#matchesManifest(path, backupFile, 'backup');
    }

    return false;
  }

  /** True when the manifest already records this exact (size, side-mtime) for the path. */
  #matchesManifest(path: string, file: FileSnapshot, side: Side): boolean {
    return this.#isUnchanged(file, this.manifest.files[path], side);
  }

  /**
   * The cheap "definitely unchanged" test: same size and same side-local mtime as
   * when we last saw this file in sync. Shared by `inspect()` (which stops here)
   * and `#hashIfChanged()` (which falls back to hashing when it fails).
   */
  #isUnchanged(file: FileSnapshot, base: BackupFileEntry | undefined, side: Side): boolean {
    if (!base) return false;
    const cachedMtime = side === 'primary' ? base.primaryLastModified : base.backupLastModified;
    return file.size === base.size && cachedMtime !== undefined && file.lastModified === cachedMtime;
  }

  async #syncFile(
    path: string,
    primary: FileSnapshot | undefined,
    backup: FileSnapshot | undefined,
    result: BackupResult,
  ): Promise<void> {
    const base = this.manifest.files[path];

    // Gone from both sides. There is nothing left to copy or delete — the
    // manifest entry is simply outliving the file it described, and keeping it
    // would report drift forever. Dropping it is safe precisely because the
    // deletion has already reached everywhere the base said the file was.
    if (!primary && !backup) {
      if (base) delete this.manifest.files[path];
      return;
    }

    const primaryHash = primary ? await this.#hashIfChanged(primary, base, 'primary') : null;
    const backupHash = backup ? await this.#hashIfChanged(backup, base, 'backup') : null;
    const baseHash = base?.baseSha256 ?? null;

    // Both present and identical — record both sides' mtimes so future syncs can short-circuit.
    if (primaryHash && backupHash && primaryHash === backupHash) {
      this.manifest.files[path] = {
        baseSha256: primaryHash,
        size: primary!.size,
        primaryLastModified: primary!.lastModified,
        backupLastModified: backup!.lastModified,
      };
      return;
    }

    // One side is an empty file and the other is not. The vault writes only
    // ciphertext and JSON, never an empty file, so the empty one is almost
    // certainly a placeholder a failed write left behind — not a newer
    // version. Whatever the base says, it must never be copied over real
    // content, and a merger must never be handed it.
    if (primary && backup && (primary.size === 0) !== (backup.size === 0)) {
      await this.#takeNonEmpty(path, primary, primaryHash!, backup, backupHash!, result);
      return;
    }

    // Only primary changed (backup matches base)
    if (primaryHash && primaryHash !== baseHash && backupHash === baseHash) {
      if (this.protectBackup) {
        // Pull-only: a local edit has nowhere to go. Leaving the manifest base
        // alone keeps the file counted as pending, which is the truth — the
        // change is real and it is not in the backup.
        return;
      }
      const written = await this.#pushFile(path, primary!, !!backup);
      this.manifest.files[path] = {
        baseSha256: primaryHash,
        size: primary!.size,
        primaryLastModified: primary!.lastModified,
        backupLastModified: written.lastModified,
      };
      result.pushed.push(path);
      return;
    }

    // Only backup changed (primary matches base)
    if (backupHash && backupHash !== baseHash && primaryHash === baseHash) {
      if (this.protectPrimary) {
        // One-way copy: the vault is the source of truth. The backup drifted
        // (edited or replaced externally) — restore it from primary rather than
        // pulling foreign content into the vault.
        await this.#restoreBackupCopy(path, primary!, primaryHash, true, result);
        return;
      }
      await this.#applyRemote(path, primary, backup!, backupHash, result);
      return;
    }

    // New file on primary only (no base, no backup)
    if (primary && !backup && !baseHash) {
      if (this.protectBackup) return; // pull-only: nothing to push
      const written = await this.#pushFile(path, primary, !!backup);
      const hash = primaryHash ?? await sha256Hex(await primary.getData());
      this.manifest.files[path] = {
        baseSha256: hash,
        size: primary.size,
        primaryLastModified: primary.lastModified,
        backupLastModified: written.lastModified,
      };
      result.pushed.push(path);
      return;
    }

    // New file on backup only (no base, no primary)
    if (!primary && backup && !baseHash) {
      if (this.protectPrimary) {
        // A file present only in the backup folder is not part of the vault —
        // never import it into the source of truth.
        return;
      }
      await this.#applyRemote(path, undefined, backup, backupHash, result);
      return;
    }

    // Deleted on primary (was in base, now missing locally)
    if (!primary && backup && baseHash) {
      if (this.protectBackup) {
        // Pull-only: a local deletion is not ours to propagate, so the file
        // comes back instead. The owner's copy is the one that decides.
        await this.#applyRemote(path, undefined, backup, backupHash, result);
        return;
      }
      if (!this.#wasDeleted(path)) {
        // Lost, not deleted. The vault gets it back, except from a one-way
        // mirror, which never writes to the vault: there the copy is kept.
        if (this.protectPrimary) result.damaged.push(path);
        else await this.#applyRemote(path, undefined, backup, backupHash, result);
        return;
      }
      await this.#deleteFromBackup(path);
      delete this.manifest.files[path];
      result.pushed.push(path);
      return;
    }

    // Deleted on backup (was in base, now missing remotely)
    if (primary && !backup && baseHash) {
      if (this.protectPrimary || this.#deletionChoice === 'keep') {
        // The backup is missing a file the vault still has — e.g. the user
        // reconnected a different or empty folder, or chose to keep the
        // vault's copies of a mass deletion. Never delete from the vault;
        // re-push to restore the backup copy.
        await this.#restoreBackupCopy(path, primary, primaryHash, false, result);
        return;
      }
      if (!this.#wasDeleted(path) && !this.#deletionsConfirmed) {
        // Lost over there, not deleted: put it back. A reader, who cannot,
        // keeps theirs, and the path stays pending.
        if (!this.protectBackup) await this.#restoreBackupCopy(path, primary, primaryHash, false, result);
        return;
      }
      if (this.#deletionChoice === 'hold') {
        // Left exactly as it is: base kept, so the next run (or the user's
        // answer) finds the same deletion again.
        result.held.push(path);
        return;
      }
      await this.#trashFromPrimary(path, primary);
      delete this.manifest.files[path];
      result.pulled.push(path);
      result.trashed.push(path);
      return;
    }

    // Both changed.
    if (primary && backup && primaryHash !== backupHash) {
      if (this.protectBackup) {
        // Pull-only: there is no writing our way out of a conflict, and the
        // owner's copy is the authoritative one. Take it.
        await this.#applyRemote(path, primary, backup, backupHash, result);
        return;
      }

      // Merging writes to both sides, so it is only open to a two-way backup.
      // A local-folder mirror declares the vault the source of truth, and
      // pulling a merge into it would break that promise.
      if (!this.protectPrimary && this.merger?.canMerge(path)) {
        const remote = await backup.getData();
        if (!(await this.#verifies(path, remote))) {
          result.rejected.push(path);
          return;
        }
        await this.#mergeFile(path, primary, backup, remote, result);
        return;
      }

      // An opaque file that changed on both sides. Document blobs are
      // write-once — nothing rewrites `docs/<id>.enc` once it has been added —
      // so getting here means a structured file is missing a merger, or
      // something outside the app edited the vault. The vault's copy still
      // wins, but the path is reported instead of quietly overwritten, so a
      // real conflict is visible rather than looking like a clean backup.
      result.conflicts.push(path);
      const written = await this.#pushFile(path, primary, !!backup);
      const hash = primaryHash ?? await sha256Hex(await primary.getData());
      this.manifest.files[path] = {
        baseSha256: hash,
        size: primary.size,
        primaryLastModified: primary.lastModified,
        backupLastModified: written.lastModified,
      };
      result.pushed.push(path);
      return;
    }
  }

  /**
   * Reconciles the two copies of an index file and writes the result to each
   * side it differs from, so the next run finds them identical.
   *
   * Used both when both sides changed and when only the backup did: a two-way
   * sync never takes an index wholesale. The merge is a union in which
   * deletions win, so an old copy put back into the backup (a rollback) can
   * neither remove an entry nor undo a deletion: the vault keeps its copy and
   * the backup gets it back.
   *
   * A merger returns one of its inputs unchanged when the union equals it, so
   * a side that already holds the union is not rewritten. Without that, every
   * device would re-encrypt and re-upload the index on every run, and the
   * others would read that as a change.
   *
   * A merge that throws — corrupt ciphertext, or a shape the merger turns out
   * not to recognize — falls through to the caller's per-file catch, which
   * records the path in `errors` and moves on. Failing loudly on one file beats
   * falling back to a silent overwrite.
   */
  async #mergeFile(
    path: string,
    primary: FileSnapshot,
    backup: FileSnapshot,
    backupData: ArrayBuffer,
    result: BackupResult,
  ): Promise<void> {
    const primaryData = await primary.getData();
    const merged = await this.merger!.merge(path, primaryData, backupData);
    const [mergedHash, primaryHash, backupHash] = await Promise.all([
      sha256Hex(merged),
      sha256Hex(primaryData),
      sha256Hex(backupData),
    ]);

    const writePrimary = mergedHash !== primaryHash;
    const writeBackup = mergedHash !== backupHash;
    const primaryWrite = writePrimary
      ? await this.#writeFile(this.primaryDir, path, merged, true)
      : primary;
    const backupWrite = writeBackup
      ? await this.#writeFile(this.backupDir, path, merged, true)
      : backup;

    this.manifest.files[path] = {
      baseSha256: mergedHash,
      size: merged.byteLength,
      primaryLastModified: primaryWrite.lastModified,
      backupLastModified: backupWrite.lastModified,
    };
    if (writePrimary && writeBackup) result.merged.push(path);
    else if (writePrimary) result.pulled.push(path);
    else if (writeBackup) result.pushed.push(path);
  }

  /**
   * Brings the backup's copy of `path` into the vault, after checking it.
   *
   * A copy that fails the check is reported in `rejected`, and neither side
   * nor the manifest changes: the path stays pending, and the next run checks
   * it again. An index file the vault also has is merged, never replaced (see
   * `#mergeFile`); a reader, who cannot write the merge back, takes the
   * owner's copy as it is. Any other file the vault has is moved into the
   * trash before the backup's copy replaces it.
   */
  async #applyRemote(
    path: string,
    primary: FileSnapshot | undefined,
    backup: FileSnapshot,
    backupHash: string | null,
    result: BackupResult,
  ): Promise<void> {
    const data = await backup.getData();
    if (!(await this.#verifies(path, data))) {
      result.rejected.push(path);
      return;
    }

    const hasContent = !!primary && primary.size > 0;
    const isIndex = !!this.merger?.canMerge(path);
    if (hasContent && isIndex && !this.protectBackup) {
      await this.#mergeFile(path, primary!, backup, data, result);
      return;
    }
    if (hasContent && !isIndex) await this.#copyToTrash(path, await primary!.getData());

    const written = await this.#writeFile(this.primaryDir, path, data, !!primary);
    this.manifest.files[path] = {
      baseSha256: backupHash ?? await sha256Hex(data),
      size: backup.size,
      primaryLastModified: written.lastModified,
      backupLastModified: backup.lastModified,
    };
    result.pulled.push(path);
  }

  /** True when the backup's copy may enter the vault; logs why when not. */
  async #verifies(path: string, data: ArrayBuffer): Promise<boolean> {
    if (!this.verifier) return true;
    try {
      await this.verifier.verify(path, data);
      return true;
    } catch (e) {
      console.warn(`[BackupEngine] "${path}" in the backup failed verification and was not applied:`, e);
      return false;
    }
  }

  /** Writes the vault's copy back over (or into) the backup and records it as the base. */
  async #restoreBackupCopy(
    path: string,
    primary: FileSnapshot,
    primaryHash: string | null,
    backupExists: boolean,
    result: BackupResult,
  ): Promise<void> {
    const written = await this.#pushFile(path, primary, backupExists);
    this.manifest.files[path] = {
      baseSha256: primaryHash ?? await sha256Hex(await primary.getData()),
      size: primary.size,
      primaryLastModified: primary.lastModified,
      backupLastModified: written.lastModified,
    };
    result.pushed.push(path);
  }

  /** Removes `path` from the vault, keeping a copy in this run's trash folder. */
  async #trashFromPrimary(path: string, primary: FileSnapshot): Promise<void> {
    await this.#copyToTrash(path, await primary.getData());
    await this.#deleteFile(this.primaryDir, path);
  }

  /** Copies `data` to `<VAULT_TRASH_DIR>/<run>/<path>` in the vault. */
  async #copyToTrash(path: string, data: ArrayBuffer): Promise<void> {
    await this.#writeFile(this.primaryDir, `${VAULT_TRASH_DIR}/${this.#trashStamp}/${path}`, data, false);
  }

  /**
   * Deletes the trash folders of runs older than {@link TRASH_RETENTION_MS}.
   * Best effort: a trash that cannot be cleaned must not stop a backup.
   */
  async #purgeTrash(): Promise<void> {
    try {
      const trash = await this.primaryDir.getDirectoryHandle(VAULT_TRASH_DIR, { create: false });
      const cutoff = Date.now() - TRASH_RETENTION_MS;
      const expired: string[] = [];
      for await (const [name] of trash as unknown as AsyncIterable<[string, unknown]>) {
        const stamp = Number(name);
        if (Number.isFinite(stamp) && stamp < cutoff) expired.push(name);
      }
      for (const name of expired) {
        await trash.removeEntry(name, { recursive: true });
      }
    } catch (e) {
      if ((e as { name?: unknown } | null)?.name !== 'NotFoundError') {
        console.warn('[BackupEngine] Could not purge the vault trash:', e);
      }
    }
  }

  /**
   * Returns the cached hash without downloading when (size, side-mtime) match the manifest.
   * Falls back to a full SHA-256 — necessary when the manifest lacks an mtime (legacy)
   * or when either signal differs.
   */
  async #hashIfChanged(file: FileSnapshot, base: BackupFileEntry | undefined, side: Side): Promise<string> {
    if (base && this.#isUnchanged(file, base, side)) return base.baseSha256;
    return sha256Hex(await file.getData());
  }

  /**
   * Resolves a path where exactly one side holds an empty file: the non-empty
   * side is copied over it and becomes the new base. A protected side is
   * never written, so when the only fix would write it, the path is left as it
   * is (still counted as drift) rather than letting the empty copy spread.
   */
  async #takeNonEmpty(
    path: string,
    primary: FileSnapshot,
    primaryHash: string,
    backup: FileSnapshot,
    backupHash: string,
    result: BackupResult,
  ): Promise<void> {
    if (backup.size === 0) {
      if (this.protectBackup) return;
      console.warn(`[BackupEngine] "${path}" is empty in the backup — restoring it from the vault.`);
      const written = await this.#pushFile(path, primary, true);
      this.manifest.files[path] = {
        baseSha256: primaryHash,
        size: primary.size,
        primaryLastModified: primary.lastModified,
        backupLastModified: written.lastModified,
      };
      result.pushed.push(path);
      return;
    }

    if (this.protectPrimary) return;
    console.warn(`[BackupEngine] "${path}" is empty in the vault — restoring it from the backup.`);
    await this.#applyRemote(path, primary, backup, backupHash, result);
  }

  /**
   * Copies the vault's file into the backup, after checking that it is worth
   * it: throws {@link UnfitForBackupError} for one that would replace a good
   * copy with a damaged or an emptied one.
   */
  async #pushFile(path: string, source: FileSnapshot, targetExisted: boolean): Promise<WriteResult> {
    const data = await source.getData();
    if (!(await this.#opens(path, data))) throw new UnfitForBackupError(path, 'damaged');
    if (await this.#lacksEntries(path, data)) throw new UnfitForBackupError(path, 'incomplete');
    try {
      return await this.#writeFile(this.backupDir, path, data, targetExisted);
    } catch (e) {
      if (path !== VAULT_DESCRIPTOR) throw e;
      throw new DescriptorNotWrittenError('vault.json could not be written to the backup', { cause: e });
    }
  }

  /** Whether the vault's own copy of a file is sound. One the verifier does not know passes. */
  async #opens(path: string, data: ArrayBuffer): Promise<boolean> {
    try {
      await this.verifier?.verify(path, data);
      return true;
    } catch (e) {
      if ((e as Error)?.name === 'UnknownVaultFileError') return true;
      console.warn(`[BackupEngine] "${path}" in the vault failed verification and was not backed up:`, e);
      return false;
    }
  }

  /** Whether the backup's copy of an index lists something `data` does not. */
  async #lacksEntries(path: string, data: ArrayBuffer): Promise<boolean> {
    const backup = this.#backupFiles.get(path);
    if (!backup?.size || !this.merger?.lacksEntries || !this.merger.canMerge(path)) return false;
    const theirs = await backup.getData();
    // A backup copy that does not open has nothing to lose.
    return this.merger.lacksEntries(path, data, theirs).catch(() => false);
  }

  /**
   * What happens to a file {@link #pushFile} refused. In a two-way backup the
   * vault gets the backup's good copy: a damaged file is replaced by it and kept
   * in the trash, an incomplete index is merged with it. Everywhere else, and
   * without a good copy, both sides stay as they are and the path is reported.
   *
   * So they do when the damage is not certain. A file that starts like a vault
   * file but does not open can be under a new key from another device whose
   * `vault.json` has not arrived yet, and a `vault.json` that fails can be from a
   * newer LOX. Replacing either would undo that device's work.
   */
  async #repairFromBackup(
    path: string,
    primary: FileSnapshot,
    backup: FileSnapshot | undefined,
    { reason }: UnfitForBackupError,
    result: BackupResult,
  ): Promise<void> {
    try {
      const data = backup && !this.protectPrimary ? await backup.getData() : null;
      if (!backup || !data || !(await this.#verifies(path, data))) {
        result.damaged.push(path);
        return;
      }
      if (reason === 'incomplete') {
        await this.#mergeFile(path, primary, backup, data, result);
        return;
      }
      const mine = await primary.getData();
      if (path === VAULT_DESCRIPTOR || hasVaultFileHeader(mine)) {
        result.damaged.push(path);
        return;
      }
      await this.#copyToTrash(path, mine);
      const written = await this.#writeFile(this.primaryDir, path, data, true);
      this.manifest.files[path] = {
        baseSha256: await sha256Hex(data),
        size: data.byteLength,
        primaryLastModified: written.lastModified,
        backupLastModified: backup.lastModified,
      };
      result.pulled.push(path);
    } catch (e) {
      console.error(`[BackupEngine] Could not repair "${path}" from the backup:`, e);
      result.errors.push(path);
    }
  }

  async #deleteFromBackup(path: string): Promise<void> {
    await this.#deleteFile(this.backupDir, path);
  }

  /**
   * Writes `data` to `path` under `rootDir`.
   *
   * `getFileHandle(name, { create: true })` materialises an empty file on most
   * handles before a byte is written. If the write then fails — quota, network,
   * the app killed — that empty file would outlive the run with no manifest
   * entry, and the next run would read it as a new version. So when the file
   * did not exist before (`targetExisted`, from this run's walk), a failed
   * write removes what it created before rethrowing. An existing file is left
   * alone: the handles replace content only on a successful close.
   */
  async #writeFile(
    rootDir: FileSystemDirectoryHandle,
    path: string,
    data: ArrayBuffer,
    targetExisted: boolean,
  ): Promise<WriteResult> {
    const parts = path.split('/');
    const fileName = parts.pop()!;
    let dir = rootDir;
    for (const part of parts) {
      dir = await dir.getDirectoryHandle(part, { create: true });
    }

    let writable: FileSystemWritableFileStream | undefined;
    let closed = false;
    let fh: FileSystemFileHandle;
    try {
      fh = await dir.getFileHandle(fileName, { create: true });
      writable = await fh.createWritable();
      await writable.write(data);
      await writable.truncate(data.byteLength);
      await writable.close();
      closed = true;
    } catch (e) {
      if (writable && !closed) await writable.abort?.().catch(() => {});
      if (!targetExisted) await dir.removeEntry(fileName).catch(() => {});
      throw e;
    }

    // Remote writables stash the upload response so we can read the new mtime
    // without an extra round-trip. OPFS doesn't, so we read the freshly-written
    // file's metadata locally — that's free.
    const written = (writable as { getWriteResult?: () => FileInfo | null }).getWriteResult?.();
    if (written) return written;

    const file = await fh.getFile();
    return { size: file.size, lastModified: file.lastModified };
  }

  /**
   * Removes `path` under `rootDir`. Only "it is already gone" counts as done;
   * any other failure is rethrown, so the caller records an error and keeps
   * the manifest entry. Swallowing it would drop the entry, and the next run
   * would read the surviving file as new — resurrecting a deletion.
   */
  async #deleteFile(rootDir: FileSystemDirectoryHandle, path: string): Promise<void> {
    const parts = path.split('/');
    const fileName = parts.pop()!;
    let dir = rootDir;
    try {
      for (const part of parts) {
        dir = await dir.getDirectoryHandle(part, { create: false });
      }
      await dir.removeEntry(fileName);
    } catch (e) {
      if ((e as { name?: unknown } | null)?.name === 'NotFoundError') return;
      throw e;
    }
  }

  /** Recursively walks a directory handle and collects file snapshots. */
  async #walkDirectory(dir: FileSystemDirectoryHandle, prefix: string): Promise<FileSnapshot[]> {
    const files: FileSnapshot[] = [];
    for await (const [name, entry] of (dir as any)) {
      // Skipped here rather than filtered downstream so an excluded directory
      // is never descended into: `.stversions/` can hold a copy of every blob
      // the vault ever had, and walking it means stat-ing all of them.
      if (isExternalSyncArtifact(name)) continue;
      const path = prefix ? `${prefix}/${name}` : name;
      if (entry.kind === 'file') {
        const fileHandle = entry as FileSystemFileHandle;
        const info = await this.#readFileInfo(fileHandle);
        files.push({
          path,
          size: info.size,
          lastModified: info.lastModified,
          getData: () => fileHandle.getFile().then(f => f.arrayBuffer()),
        });
      } else if (entry.kind === 'directory') {
        const subFiles = await this.#walkDirectory(entry as FileSystemDirectoryHandle, path);
        files.push(...subFiles);
      }
    }
    return files;
  }

  #readFileInfo(fh: FileSystemFileHandle): Promise<FileInfo> {
    return readFileInfo(fh);
  }
}

/**
 * Reads size + mtime cheaply.
 * - GoogleDriveFileHandle exposes `getFileInfo()` backed by the parent listing — no body download.
 * - Native OPFS handles fall back to `getFile()`, which is local and free.
 *
 * Exported so a restore can record the same readings the engine will compare
 * against — see `copyBackupIntoVault`.
 */
export async function readFileInfo(fh: FileSystemFileHandle): Promise<FileInfo> {
  const cheap = (fh as { getFileInfo?: () => Promise<FileInfo> }).getFileInfo;
  if (cheap) return cheap.call(fh);
  const file = await fh.getFile();
  return { size: file.size, lastModified: file.lastModified };
}
