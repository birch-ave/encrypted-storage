import { sha256Hex } from './hash';
import {
  BackupDrift,
  BackupDriftItem,
  BackupFileEntry,
  BackupManifest,
  BackupProgress,
  BackupResult,
  DeletionSide,
  DriftReason,
  DriftSide,
  FileInfo,
  MASS_DELETION_MIN_FILES,
  MAX_DRIFT_ITEMS,
  MassDeletionChoice,
  RECENT_DELETIONS_MS,
  RunSize,
  SyncRunOptions,
  TRASH_RETENTION_MS,
  VAULT_TRASH_DIR,
  isExcludedFromBackup,
  isMassDeletion,
  type HeldDeletions,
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
  /**
   * `deletedAt` by document id, for the deleted entries of `manifest.enc`. Tells a
   * document that was deleted again from one the user asked to have back.
   */
  deletionTimes?(manifestData: ArrayBuffer): Promise<Map<string, string>>;
  /** Whether the backup's copy of an index lists something the vault's does not. */
  lacksEntries?(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<boolean>;
  /**
   * Like `merge` for the document index, but the documents `documentIds` names
   * come back when either copy marks them as deleted: the user chose to keep
   * them. Without it, kept documents stay marked as deleted.
   */
  mergeReviving?(
    path: string,
    primaryData: ArrayBuffer,
    backupData: ArrayBuffer,
    documentIds: ReadonlySet<string>,
  ): Promise<ArrayBuffer>;
}

/**
 * Runs a task while nothing else reads a file of the vault in order to write it
 * back; see `VaultWriteLock`. Not reentrant.
 */
export type WriteLock = <T>(task: () => Promise<T>) => Promise<T>;

/** The document index, whose entries say which documents were deleted. */
const DOCUMENT_INDEX = 'manifest.enc';

const DOCUMENT = /^docs\/([^/]+)\.enc$/;

/**
 * The backup's `vault.json` does not check out, and may not hold the key the
 * vault uses now. What came after it in the run could be under a key the backup
 * has no copy of, so the run ends.
 */
class DescriptorRejectedError extends Error {}

/**
 * Whether `mine`, a `vault.json`, holds the key that `theirs` names: as its
 * current one (`same`), or also as a retired one (`any`). Nothing in `theirs` is
 * trusted for more than this; one that cannot be read names no known key.
 */
function knowsKeyOf(mine: ArrayBuffer, theirs: ArrayBuffer): { same: boolean; any: boolean } {
  try {
    const [a, b] = [mine, theirs].map((data) => JSON.parse(new TextDecoder().decode(data)));
    const same = typeof b.keyId === 'string' && a.keyId === b.keyId;
    return { same, any: same || !!a.retiredKeys?.some((k: { id: string }) => k.id === b.keyId) };
  } catch {
    return { same: false, any: false };
  }
}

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
 * The backup's copy of an index starts like a vault file but does not open with
 * this device's keys. It may be under a key that has not arrived here yet, so it
 * is not ours to replace.
 */
class UnreadableBackupCopyError extends Error {
  constructor(path: string, options?: ErrorOptions) {
    super(`The backup's "${path}" does not open with this device's keys`, options);
    this.name = 'UnreadableBackupCopyError';
  }
}

/**
 * What a document is called in the manifest's lists of deletions: its id. Any
 * other file, which only an engine without an index ever takes for deleted,
 * goes by its path behind a slash, which no id contains.
 */
function deletionId(path: string): string {
  return DOCUMENT.exec(path)?.[1] ?? `/${path}`;
}

/** The path {@link deletionId} made `id` from. */
function pathOfDeletion(id: string): string {
  return id.startsWith('/') ? id.slice(1) : `docs/${id}.enc`;
}

/** Notes that the user confirmed deleting these documents. */
function addApproved(manifest: BackupManifest, ids: readonly string[]): void {
  if (!ids.length) return;
  manifest.approvedDeletions = [...new Set([...(manifest.approvedDeletions ?? []), ...ids])];
}

/**
 * Merging the document index would take more documents off this device's list
 * than may go without a question.
 */
class MassDeletionInIndexError extends Error {
  constructor(readonly ids: string[]) {
    super(`The backup's index marks ${ids.length} more documents as deleted`);
    this.name = 'MassDeletionInIndexError';
  }
}

/** A deletion this run found and carries out at its end. */
interface PendingDeletion {
  path: string;
  side: DeletionSide;
}

/**
 * The order a run handles paths in: `vault.json`, then the documents, then the
 * indexes. An upload that is interrupted then never leaves a file behind that
 * the backup's own key cannot open, or an index listing documents it lacks.
 * Deletions follow after all of them; see `BackupEngine.#carryOutDeletions`.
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
    /**
     * Makes reading an index of the vault, merging it and writing it back one
     * step with respect to the app's own saves. Without one the two can
     * overlap, which only tests may accept.
     */
    private lock?: WriteLock,
    /**
     * Stores the manifest while a run is still going. Used for the user's answer
     * to a mass deletion, which must hold even when the app is closed during the
     * run. The caller stores the manifest after every run anyway.
     */
    private storeManifest?: (manifest: BackupManifest) => Promise<void>,
  ) {}

  /** This run's listing of the backup. */
  #backupFiles = new Map<string, FileSnapshot>();
  /** Documents either index marks as deleted; null when nothing here can tell. */
  #deleted: Set<string> | null = null;

  /** This run's folder under {@link VAULT_TRASH_DIR}. */
  #trashStamp = '';
  /** What the backup's index marked as deleted when this run looked. */
  #deletedThere: ReadonlySet<string> = new Set();
  /** How many files the vault had when this run started. */
  #vaultFiles = 0;
  /** What the user had been asked about when they gave the answer this run carries. */
  #asked: HeldDeletions | undefined;
  /** Deletions confirmed just now, that no complete run has looked for yet. */
  readonly #justApproved = new Set<string>();
  /** Set when this run may not bring the index up to date after all. */
  #indexHeld = false;
  /** Deletions this run found, left for its end. */
  #deletions: PendingDeletion[] = [];
  /** The documents this run keeps although the backup had lost them, by the user's choice. */
  #kept = new Set<string>();
  /** The documents deleted here that this run brings back, by the user's choice. */
  #bringingBack = new Set<string>();
  /**
   * The manifest as it was before this run, until it is clear that the run may
   * go on. What a run that changes nothing leaves behind.
   */
  #before: BackupManifest | null = null;

  /**
   * Whether the last run got far enough to know which deletions wait for the
   * user. One that was stopped earlier says nothing about them.
   */
  deletionsCounted = false;

  /**
   * Runs a full backup cycle and returns the result. `onProgress` is called once
   * the listing is known and again after each path is reconciled.
   *
   * In this order: `vault.json`, the files to copy, the indexes, the deletions.
   * The index is what proves a deletion. A file that goes ahead of it is taken
   * for lost by the other devices, so deletions are last, and wait for the next
   * run when this one does not get the index done.
   *
   * `asked` names the held documents an answer in `opts` is about. Without it, the
   * answer is about all that are held.
   */
  async sync(
    onProgress?: (progress: BackupProgress) => void,
    opts: SyncRunOptions = {},
    asked?: HeldDeletions,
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
      heldOutgoing: [],
      exceeded: null,
      aborted: false,
    };
    const stopped = () => (result.aborted ||= !!opts.signal?.aborted);
    this.deletionsCounted = false;
    this.#asked = asked;
    this.#deletions = [];
    this.#indexHeld = false;
    if (stopped()) return result;

    // Before the listing, which can take long for a cloud: whatever is marked
    // later was deleted during this run.
    const deletedBefore = opts.only ? new Set<string>() : await this.#deletedHere();
    const [primaryFiles, backupFiles] = await Promise.all([
      this.#walkDirectory(this.primaryDir, ''),
      this.#walkDirectory(this.backupDir, ''),
    ]);
    if (stopped()) return result;

    const primaryMap = new Map(primaryFiles.map(f => [f.path, f]));
    const backupMap = new Map(backupFiles.map(f => [f.path, f]));
    this.#backupFiles = backupMap;
    this.#trashStamp = String(Date.now());

    this.#before = structuredClone(this.manifest);
    try {
      this.#pruneExcludedFromManifest();
      this.#forgetBackupWithoutVault(primaryMap, backupMap);

      if (opts.only === 'descriptor') {
        this.#before = null;
        onProgress?.({ done: 0, total: 1 });
        await this.#reconcile(VAULT_DESCRIPTOR, primaryMap, backupMap, result);
        onProgress?.({ done: 1, total: 1 });
        return result;
      }

      // Manifest paths join the walk. A path both sides have since lost is
      // reachable from neither map, so without this its entry survives every run
      // — and `inspect()` counts it as pending on *both* sides, which is a
      // permanent "2 not backed up" that no amount of syncing can clear.
      const allPaths = [...new Set([
        ...primaryMap.keys(),
        ...backupMap.keys(),
        ...Object.keys(this.manifest.files),
      ])].filter(path => !isExcludedFromBackup(path)).sort((a, b) => rank(a) - rank(b));

      const { answered, holding } = await this.#planDeletions(
        allPaths, primaryMap, backupMap, opts, result,
      );

      const size = this.#estimate(allPaths, primaryMap, backupMap);
      if (opts.limit && (size.files > opts.limit.files || size.bytes > opts.limit.bytes)) {
        result.held = [];
        result.heldOutgoing = [];
        result.exceeded = size;
        return result;
      }
      if (stopped()) {
        result.held = [];
        result.heldOutgoing = [];
        return result;
      }
      this.#before = null;
      this.deletionsCounted = true;
      const approvedBefore = new Set(this.manifest.approvedDeletions);
      // Before the first file is touched: once the files are back, nothing but
      // this note tells the next run that the index is wrong.
      if (answered) await this.#storeAnswer();
      if (!this.protectPrimary) await this.#purgeTrash();

      const total = allPaths.length;
      let done = 0;
      onProgress?.({ done, total });
      /** Reconciles these paths one after another; false when the run ends with them. */
      const handle = async (paths: string[]): Promise<boolean> => {
        for (const path of paths) {
          if (stopped()) return false;
          if (!(await this.#reconcile(path, primaryMap, backupMap, result))) return false;
          onProgress?.({ done: ++done, total });
        }
        return !stopped();
      };

      const indexes = allPaths.filter(path => rank(path) === 2);
      const complete =
        (await handle(allPaths.filter(path => rank(path) < 2))) &&
        // While deletions wait for the user, so do the indexes. An index is what
        // marks those documents as deleted, and carrying it over now would take
        // them off a list before the user has answered. And no deletion goes
        // ahead of the index, whichever way it goes.
        !holding &&
        !(await this.#deletedMeanwhile(deletedBefore, backupMap, result)) &&
        (await handle(indexes));
      if (complete && this.#indexIsReconciled(indexes, result)) {
        await this.#carryOutDeletions(primaryMap, backupMap, approvedBefore, result, stopped);
      }
      this.#settleBringBack(result);
      // Held indexes were passed over.
      if (!result.aborted && done < total) onProgress?.({ done: total, total });

      // Only a clean run counts as "synced": a run that failed on some paths
      // left them unbacked-up, and stamping it would show a fresh backup that
      // is not one. Rejected and held paths are left unreconciled the same way,
      // and a run that replaced a differing copy in the backup has that to report.
      const unsettled = [
        result.errors, result.rejected, result.damaged, result.held, result.heldOutgoing, result.conflicts,
      ];
      if (!result.aborted && unsettled.every(paths => !paths.length)) {
        this.manifest.lastSyncedAt = new Date().toISOString();
      }
      return result;
    } finally {
      if (this.#before) this.manifest = this.#before;
      this.#before = null;
    }
  }

  /**
   * The user confirmed deleting these documents, so their deletion is carried
   * to the backup without a question. A run that is going sees them too. Returns
   * the manifest to store now.
   */
  approveDeletions(documentIds: readonly string[]): BackupManifest {
    for (const id of documentIds) this.#justApproved.add(id);
    for (const manifest of [this.manifest, this.#before]) {
      if (manifest) addApproved(manifest, documentIds);
    }
    // Until a run is clear to go on, what it has in hand is not to be kept.
    return this.#before ?? this.manifest;
  }

  /** Goes on with `manifest`, as another run of the same destination left it. Not during a run. */
  useManifest(manifest: BackupManifest): void {
    this.manifest = manifest;
  }

  /**
   * Brings one path to the same state on both sides and records what happened.
   * Returns false when nothing may follow it: the files after it may be under a
   * key that the backup's `vault.json` does not hold, because the vault's did not
   * arrive or the two cannot be merged.
   */
  async #reconcile(
    path: string,
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
    result: BackupResult,
  ): Promise<boolean> {
    try {
      await this.#syncFile(path, primaryMap.get(path), backupMap.get(path), result);
    } catch (e) {
      if (e instanceof UnfitForBackupError) {
        await this.#repairFromBackup(path, primaryMap.get(path)!, backupMap.get(path), e, result);
        return true;
      }
      if (e instanceof MassDeletionInIndexError) {
        this.#holdIndex(e, result);
        return true;
      }
      console.error(`[BackupEngine] Error backing up "${path}":`, e);
      // Not a failure of the run: the backup's copy is one this device must not touch.
      if (e instanceof UnreadableBackupCopyError || e instanceof DescriptorRejectedError) {
        result.rejected.push(path);
      } else result.errors.push(path);
      return !(
        e instanceof DescriptorNotWrittenError ||
        e instanceof DescriptorRejectedError ||
        e instanceof VaultKeyMismatchError
      );
    }
    return true;
  }

  /**
   * How much the run is going to copy, from size and time alone: knowing it
   * exactly would take downloading the files. Deletions are not counted, nor is
   * a file that this destination's direction never copies.
   */
  #estimate(
    paths: string[],
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
  ): RunSize {
    const size: RunSize = { files: 0, bytes: 0 };
    // Brings entries back, so it is written even when neither copy has changed.
    const reviving = !!this.merger?.mergeReviving && this.#kept.size + this.#bringingBack.size > 0;
    for (const path of paths) {
      const primary = primaryMap.get(path);
      const backup = backupMap.get(path);
      const base = this.manifest.files[path];
      let bytes: number | null = null;
      if (primary && backup) {
        const mine = !this.#isUnchanged(primary, base, 'primary');
        const theirs = !this.#isUnchanged(backup, base, 'backup');
        if (this.protectPrimary) bytes = mine || theirs ? primary.size : null;
        else if (this.protectBackup) bytes = theirs ? backup.size : null;
        else if ((mine && theirs) || (path === DOCUMENT_INDEX && reviving)) bytes = Math.max(primary.size, backup.size);
        else if (mine || theirs) bytes = mine ? primary.size : backup.size;
      } else if (primary) {
        const deleted = !this.protectPrimary && !!base && this.#wasDeleted(path);
        if (!this.protectBackup && !deleted) bytes = primary.size;
      } else if (backup) {
        const deleted = !this.protectBackup && !!base && this.#wasDeleted(path);
        if (!this.protectPrimary && !deleted) bytes = backup.size;
      }
      if (bytes === null) continue;
      size.files++;
      size.bytes += bytes;
    }
    return size;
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
      // A document that is only missing here may have been deleted here, and its
      // entry is what tells. It can cost the vault nothing: there is no file to lose.
      const missingHere = ([path]: [string, unknown]) =>
        !!this.merger?.deletedDocuments && DOCUMENT.test(path) && backupMap.has(path) && !primaryMap.has(path);
      this.manifest.files = Object.fromEntries(Object.entries(this.manifest.files).filter(missingHere));
      // Questions, answers and counts stay, also when the index is gone as well:
      // whoever can delete files in the backup could otherwise take a question
      // back. Only connecting the destination anew starts without them.
    }
  }

  /**
   * Finds out which deletions this run is about to carry over, takes in the
   * user's answers, and decides whether the rest may go or wait.
   *
   * Too many at once is what an emptied, swapped or vandalised folder looks
   * like, not what a person deleting documents does. Deletions carried over in
   * the last 24 hours count as well: frequent runs would otherwise split a large
   * deletion into portions that are each small enough. And a hold stays until it
   * is answered, or the 24 hours would end it while the question is on screen.
   *
   * Changes the manifest, but nothing else.
   */
  async #planDeletions(
    paths: string[],
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
    opts: SyncRunOptions,
    result: BackupResult,
  ): Promise<{ answered: boolean; holding: boolean }> {
    const now = Date.now();
    const recent = this.manifest.recentDeletions?.filter(
      (r) => r.at <= now && r.at > now - RECENT_DELETIONS_MS,
    );
    if (recent?.length) this.manifest.recentDeletions = recent;
    else delete this.manifest.recentDeletions;

    const { deleted, mine, theirs } = await this.#readDeletions(paths, primaryMap, backupMap);
    this.#deleted = deleted;
    this.#deletedThere = new Set(theirs?.keys());
    // Without the documents that are off the list already: as recent deletions they
    // are counted on top, whether their files have gone or not.
    this.#vaultFiles = paths.filter((p) => primaryMap.has(p) && !mine?.has(deletionId(p))).length;

    const answeredOut = this.#answerOutgoing(opts.outgoingDeletion, mine);
    const answeredIn = this.#answerIncoming(opts.massDeletion);
    this.#kept = await this.#stillKept(primaryMap, backupMap);
    await this.#checkBringBack(primaryMap, backupMap, mine);

    // Marked as deleted in the backup's index while it is still listed here: once
    // the index is merged the document is off the list, whether its file has gone
    // from the backup yet or not, and whether this device ever synced it or not.
    // The same the other way round: an app marks documents first and removes their
    // files after.
    const leavesList = (path: string, side: DeletionSide) => {
      const id = deletionId(path);
      const [from, to] = side === 'incoming' ? [theirs, mine] : [mine, theirs];
      // Without an index in the backup nothing leaves its list. What the user was
      // asked about stays a question all the same.
      if (side === 'outgoing' && !to) return !!from?.has(id) && !!this.manifest.heldDeletions?.outgoing?.includes(id);
      return !!from?.has(id) && !to?.has(id) && !!this.#deleted?.has(id);
    };
    const candidates = (side: DeletionSide): string[] => {
      if (side === 'incoming' ? this.protectPrimary : this.protectPrimary || this.protectBackup) return [];
      const [here, there] = side === 'incoming' ? [primaryMap, backupMap] : [backupMap, primaryMap];
      const approved = new Set(this.manifest.approvedDeletions);
      return paths.filter(
        (p) =>
          here.has(p) &&
          !approved.has(deletionId(p)) &&
          this.#wasDeleted(p) &&
          ((!!this.manifest.files[p] && !there.has(p)) || leavesList(p, side)),
      );
    };

    // An app that answers without ever having been told of a hold, as it could
    // before holds were recorded, means whatever there is.
    let answeredAll = false;
    const unasked = opts.massDeletion && opts.massDeletion !== 'hold' && !this.manifest.heldDeletions?.incoming;
    if (unasked) {
      const ids = candidates('incoming').map(deletionId);
      if (isMassDeletion(ids.length + this.#recentCount('incoming'), this.#vaultFiles)) {
        answeredAll = this.#answerIncoming(opts.massDeletion, ids);
        if (opts.massDeletion === 'keep') for (const id of ids) this.#kept.add(id);
      }
    }
    if (this.#kept.size) this.manifest.revive = [...this.#kept];
    else delete this.manifest.revive;

    const hold = (side: DeletionSide, tooMany: (count: number, recent: number) => boolean): string[] => {
      const found = candidates(side);
      const asked = new Set(this.manifest.heldDeletions?.[side]);
      const recentCount = this.#recentCount(side);
      const held =
        found.length > 0 &&
        (found.some((p) => asked.has(deletionId(p))) || tooMany(found.length + recentCount, recentCount));
      this.#setHeld(side, held ? found.map(deletionId) : []);
      return held ? found : [];
    };
    result.held = hold('incoming', (count, recentCount) => isMassDeletion(count, this.#vaultFiles + recentCount));
    const unfetched = (this.manifest.heldDeletions?.outgoing ?? []).filter((id) => this.#bringingBack.has(id));
    result.heldOutgoing = hold('outgoing', (count) => count >= MASS_DELETION_MIN_FILES);
    const holding = result.held.length > 0 || result.heldOutgoing.length > 0;
    // Still on offer to be given up, but no reason to hold anything.
    if (unfetched.length) {
      this.#setHeld('outgoing', [...(this.manifest.heldDeletions?.outgoing ?? []), ...unfetched]);
      result.heldOutgoing.push(...unfetched.map(pathOfDeletion));
    }

    return { answered: answeredOut || answeredIn || answeredAll, holding };
  }

  /** What the vault's own index marks as deleted now, for a destination deletions are carried to. */
  async #deletedHere(): Promise<Set<string>> {
    if (this.protectPrimary || this.protectBackup || !this.merger?.canMerge(DOCUMENT_INDEX)) return new Set();
    const index = await this.#snapshot(this.primaryDir, DOCUMENT_INDEX);
    return new Set((await this.#deletionsIn(index ?? undefined))?.keys());
  }

  /**
   * Called with the two states of the vault's index right before the later one is
   * written: lets the documents go that it takes off the list, or throws
   * {@link MassDeletionInIndexError} when those are too many.
   *
   * The run asked about deletions when it started, but the backup's index is
   * downloaded again for the merge, and another device may have marked more in it
   * by then. Here is also where they are counted. Their files can stay in the
   * backup for long, or for ever, and many small portions would pass unseen.
   */
  async #admitDeletions(before: ArrayBuffer, after: ArrayBuffer): Promise<void> {
    if (!this.#deleted || this.protectPrimary) return;
    const marked = await this.#marksIn(before);
    // A list that cannot be read shows nothing that could be taken off it.
    if (!marked) return;
    const approved = new Set(this.manifest.approvedDeletions);
    const leaving: string[] = [];
    for (const id of (await this.#marksIn(after))?.keys() ?? []) {
      if (marked.has(id) || approved.has(id)) continue;
      // Off a reader's list for good, but its file was kept, and nothing is carried over.
      if (this.#kept.has(id) || this.#bringingBack.has(id)) continue;
      if ((await this.#snapshot(this.primaryDir, pathOfDeletion(id)))?.size) leaving.push(id);
    }
    if (!leaving.length) return;

    const others = this.#deletions
      .filter((d) => d.side === 'incoming')
      .map((d) => deletionId(d.path))
      .filter((id) => !approved.has(id) && !leaving.includes(id));
    const recentCount = this.#recentCount('incoming');
    if (isMassDeletion(leaving.length + others.length + recentCount, this.#vaultFiles + recentCount)) {
      throw new MassDeletionInIndexError([...leaving, ...others]);
    }
    // Counted now, so not again when their files go.
    addApproved(this.manifest, leaving);
    this.#noteRecent('incoming', leaving.length);
  }

  /** Leaves the index and every deletion to a later run, and asks about these documents. */
  #holdIndex(e: MassDeletionInIndexError, result: BackupResult): void {
    this.#indexHeld = true;
    this.#setHeld('incoming', e.ids);
    result.held.push(...e.ids.map(pathOfDeletion));
  }

  #noteRecent(side: DeletionSide, count: number): void {
    if (!count) return;
    this.manifest.recentDeletions = [...(this.manifest.recentDeletions ?? []), { at: Date.now(), count, side }];
  }

  #recentCount(side: DeletionSide): number {
    return (this.manifest.recentDeletions ?? [])
      .filter((r) => r.side === side)
      .reduce((sum, r) => sum + r.count, 0);
  }

  #forgetRecent(side: DeletionSide): void {
    const rest = (this.manifest.recentDeletions ?? []).filter((r) => r.side !== side);
    if (rest.length) this.manifest.recentDeletions = rest;
    else delete this.manifest.recentDeletions;
  }

  /** Notes what the user is asked about. A direction nobody was ever asked about stays out. */
  #setHeld(side: DeletionSide, ids: string[]): void {
    if (!ids.length && !this.manifest.heldDeletions?.[side]) return;
    this.manifest.heldDeletions = { ...this.manifest.heldDeletions, [side]: ids };
  }

  /**
   * Takes in the answer about deletions made in the backup. It applies to the
   * documents the user was asked about, `ids`, and to none that came later.
   */
  #answerIncoming(choice: MassDeletionChoice | undefined, ids = this.#askedAbout('incoming')): boolean {
    if (!choice || choice === 'hold' || !ids.length) return false;
    if (choice === 'apply') {
      addApproved(this.manifest, ids);
      this.#dropRevive(ids);
    } else {
      this.#dropApproved((id) => ids.includes(id));
      this.manifest.revive = [...new Set([...(this.manifest.revive ?? []), ...ids])];
    }
    this.#settleHeld('incoming', ids);
    return true;
  }

  /** The same for deletions made in the vault. `mine` is what its index marks as deleted. */
  #answerOutgoing(choice: MassDeletionChoice | undefined, mine: Map<string, string> | null): boolean {
    const ids = this.#askedAbout('outgoing');
    if (!choice || choice === 'hold' || !ids.length) return false;
    this.#dropBringBack((id) => ids.includes(id));
    if (choice === 'apply') {
      addApproved(this.manifest, ids);
    } else {
      this.#dropApproved((id) => ids.includes(id));
      this.manifest.bringBack = [
        ...(this.manifest.bringBack ?? []),
        ...ids.map((id) => ({ id, deletedAt: mine?.get(id) ?? '' })),
      ];
    }
    this.#settleHeld('outgoing', ids);
    return true;
  }

  /**
   * The held documents the answer is about. Another run may have added to the
   * hold between the answer and this run, and the user has not seen those.
   */
  #askedAbout(side: DeletionSide): string[] {
    const held = this.manifest.heldDeletions?.[side] ?? [];
    if (!this.#asked) return held;
    const asked = new Set(this.#asked[side]);
    return held.filter((id) => asked.has(id));
  }

  /** Ends the hold of the answered documents. The others stay held. */
  #settleHeld(side: DeletionSide, answered: string[]): void {
    const held = this.manifest.heldDeletions?.[side] ?? [];
    this.#setHeld(side, held.filter((id) => !answered.includes(id)));
    this.#forgetRecent(side);
  }

  #dropRevive(ids: string[]): void {
    const rest = (this.manifest.revive ?? []).filter((id) => !ids.includes(id));
    if (rest.length) this.manifest.revive = rest;
    else delete this.manifest.revive;
  }

  #dropApproved(drop: (id: string) => boolean): void {
    const rest = (this.manifest.approvedDeletions ?? []).filter((id) => !drop(id));
    if (rest.length) this.manifest.approvedDeletions = rest;
    else delete this.manifest.approvedDeletions;
  }

  #dropBringBack(drop: (id: string) => boolean): void {
    const rest = (this.manifest.bringBack ?? []).filter(({ id }) => !drop(id));
    if (rest.length) this.manifest.bringBack = rest;
    else delete this.manifest.bringBack;
    this.#bringingBack = new Set(rest.map(({ id }) => id));
  }

  /**
   * Which of the documents the user wanted back are still to come. Not one that
   * was deleted again since, that is listed again already, or whose file is
   * nowhere any more.
   */
  async #checkBringBack(
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
    mine: Map<string, string> | null,
  ): Promise<void> {
    if (!this.manifest.bringBack) {
      this.#bringingBack = new Set();
      return;
    }
    const times = mine ?? (await this.#deletionsIn(primaryMap.get(DOCUMENT_INDEX)));
    const seen = new Map(this.manifest.bringBack.map(({ id, deletedAt }) => [id, deletedAt]));
    this.#dropBringBack((id) => {
      const path = pathOfDeletion(id);
      if (!primaryMap.has(path) && !backupMap.has(path)) return true;
      // Only an index that could be read says anything.
      return !!times && times.get(id) !== seen.get(id);
    });
  }

  /** The documents that come back in the index now: those whose file is there. */
  async #revivable(): Promise<Set<string>> {
    const ids = new Set(this.#kept);
    for (const id of this.#bringingBack) {
      if ((await this.#snapshot(this.primaryDir, pathOfDeletion(id)))?.size) ids.add(id);
    }
    return ids;
  }

  /**
   * Offers the documents that could not be brought back for an answer again, so
   * the user can give them up. They are tried again in every run until then.
   */
  #settleBringBack(result: BackupResult): void {
    if (!this.merger?.mergeReviving) {
      // Nothing to bring back in an index: having the file again is all there is.
      if (!result.aborted) delete this.manifest.revive;
      this.#dropBringBack((id) => result.pulled.includes(pathOfDeletion(id)));
    }
    const failed = new Set([...result.rejected, ...result.errors]);
    const held = new Set(this.manifest.heldDeletions?.outgoing);
    for (const id of [...held]) {
      const path = pathOfDeletion(id);
      if (!result.pulled.includes(path)) continue;
      held.delete(id);
      result.heldOutgoing = result.heldOutgoing.filter((p) => p !== path);
    }
    for (const id of this.#bringingBack) {
      const path = pathOfDeletion(id);
      if (!failed.has(path) || held.has(id)) continue;
      held.add(id);
      result.heldOutgoing.push(path);
    }
    this.#setHeld('outgoing', [...held]);
  }

  /**
   * Looks at the vault's index once more before it is uploaded. A run can take
   * long, and documents the user deleted during it would leave the backup's list
   * with it unasked. When there are too many, they are held, and the index with
   * them. Returns whether the index has to wait.
   */
  async #deletedMeanwhile(
    deletedBefore: ReadonlySet<string>,
    backupMap: Map<string, FileSnapshot>,
    result: BackupResult,
  ): Promise<boolean> {
    if (!this.#deleted || this.protectPrimary || this.protectBackup) return false;
    let now: Set<string>;
    try {
      now = await this.#deletedHere();
    } catch (e) {
      // What was copied until here still counts, so this is no reason to fail the run.
      console.error('[BackupEngine] The index could not be read again before its upload:', e);
      result.errors.push(DOCUMENT_INDEX);
      return true;
    }
    const approved = new Set(this.manifest.approvedDeletions);
    const found = this.#deletions
      .filter((d) => d.side === 'outgoing')
      .map((d) => deletionId(d.path))
      .filter((id) => !approved.has(id));
    const since = [...now].filter((id) => {
      const path = pathOfDeletion(id);
      return (
        !deletedBefore.has(id) &&
        !approved.has(id) &&
        !found.includes(id) &&
        // The backup's index says so already.
        !this.#deletedThere.has(id) &&
        !this.#bringingBack.has(id) &&
        (backupMap.has(path) || result.pushed.includes(path))
      );
    });
    if (!since.length) return false;
    const count = found.length + since.length + this.#recentCount('outgoing');
    if (count < MASS_DELETION_MIN_FILES) return false;
    const ids = [...found, ...since];
    this.#setHeld('outgoing', [...new Set([...(this.manifest.heldDeletions?.outgoing ?? []), ...ids])]);
    result.heldOutgoing.push(...ids.map(pathOfDeletion));
    return true;
  }

  /** Whether both sides have the same document index now, as far as this run could bring it about. */
  #indexIsReconciled(indexes: string[], result: BackupResult): boolean {
    // Nothing but the missing file itself tells this engine about a deletion.
    if (!this.#deleted) return true;
    return (
      indexes.includes(DOCUMENT_INDEX) &&
      !this.#indexHeld &&
      ![result.errors, result.rejected, result.damaged].some((paths) => paths.includes(DOCUMENT_INDEX))
    );
  }

  /**
   * Carries out the deletions this run found, after everything else.
   *
   * Goes by the index as it is now: another device may have brought one of the
   * documents back since the run started.
   */
  async #carryOutDeletions(
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
    approvedBefore: ReadonlySet<string>,
    result: BackupResult,
    stopped: () => boolean,
  ): Promise<void> {
    let marked: Map<string, string> | null = null;
    let indexIsThere = true;
    if (this.#deleted) {
      try {
        const data = await (await this.#snapshot(this.primaryDir, DOCUMENT_INDEX))?.getData();
        marked = data ? await this.#marksIn(data) : null;
        // Saved again since the index step, or since the listing that step went by:
        // the backup does not know of every deletion yet, and its index goes first.
        // By content, since the time right after a write is not always the file's.
        indexIsThere = !!data && (await sha256Hex(data)) === this.manifest.files[DOCUMENT_INDEX]?.baseSha256;
      } catch (e) {
        console.error('[BackupEngine] The index could not be read before the deletions:', e);
        result.errors.push(DOCUMENT_INDEX);
      }
      // An index that cannot be read proves nothing.
      if (!marked) return;
    }

    const carried = new Set<string>();
    const counts: Record<DeletionSide, number> = { incoming: 0, outgoing: 0 };
    for (const { path, side } of this.#deletions) {
      if (stopped()) break;
      const id = deletionId(path);
      if (marked && !marked.has(id)) continue;
      try {
        if (side === 'outgoing') {
          if (!indexIsThere) continue;
          // Back in the vault by now.
          if (await this.#snapshot(this.primaryDir, path)) continue;
          await this.#deleteFile(this.backupDir, path);
          result.pushed.push(path);
        } else {
          const here = await this.#snapshot(this.primaryDir, path);
          // Otherwise the user deleted it here as well, during this run.
          if (here) {
            await this.#trashFromPrimary(path, here);
            result.pulled.push(path);
            result.trashed.push(path);
          }
        }
      } catch (e) {
        console.error(`[BackupEngine] Error deleting "${path}":`, e);
        result.errors.push(path);
        continue;
      }
      delete this.manifest.files[path];
      carried.add(id);
      if (!this.manifest.approvedDeletions?.includes(id)) counts[side]++;
    }

    this.#noteRecent('incoming', counts.incoming);
    this.#noteRecent('outgoing', counts.outgoing);

    // Done, or no longer needed. One that is not in the index yet may be about to
    // be: the app confirms first and saves after. So it is left for one more run.
    this.#dropApproved((id) => {
      if (carried.has(id)) return true;
      if (!approvedBefore.has(id)) return false;
      const path = pathOfDeletion(id);
      const gone = !primaryMap.has(path) && !backupMap.has(path) && !result.pushed.includes(path);
      if (gone) return true;
      const justApproved = this.#justApproved.delete(id);
      return !!marked && !marked.has(id) && !justApproved;
    });
  }

  /**
   * The documents that are deleted once both copies of the index are merged
   * (`deleted`), and what each copy marks on its own. `deleted` is null when this
   * engine has no way to read an index. Read only when some document is missing
   * from one side or the backup's index has changed, since it may have to be
   * downloaded for it.
   *
   * An index that is there but cannot be read counts as marking nothing, so
   * documents are kept, not removed.
   */
  async #readDeletions(
    paths: string[],
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
  ): Promise<{
    deleted: Set<string> | null;
    mine: Map<string, string> | null;
    theirs: Map<string, string> | null;
  }> {
    if (!this.merger?.deletedDocuments || !this.merger.canMerge(DOCUMENT_INDEX)) {
      return { deleted: null, mine: null, theirs: null };
    }
    const [primary, backup] = [primaryMap.get(DOCUMENT_INDEX), backupMap.get(DOCUMENT_INDEX)];
    const oneSided = (p: string) =>
      DOCUMENT.test(p) && !!this.manifest.files[p] && primaryMap.has(p) !== backupMap.has(p);
    const changed =
      !this.protectPrimary && !!backup && !this.#isUnchanged(backup, this.manifest.files[DOCUMENT_INDEX], 'backup');
    const mine = await this.#deletionsIn(primary);
    const changedHere =
      !this.protectPrimary && !this.protectBackup &&
      !!primary && !this.#isUnchanged(primary, this.manifest.files[DOCUMENT_INDEX], 'primary');
    const markedOnly = (p: string) => !!mine?.has(deletionId(p)) && primaryMap.has(p) && backupMap.has(p);
    const theirsNeeded = changed || paths.some(oneSided) || (changedHere && paths.some(markedOnly));

    // A download that fails ends the run, as a listing that fails does: a
    // deletion would read as a loss, and the file would be put back.
    const theirs = theirsNeeded && backup ? await this.#marksIn(await backup.getData()) : null;
    const deleted = theirsNeeded ? new Set([...(mine?.keys() ?? []), ...(theirs?.keys() ?? [])]) : new Set<string>();
    // A document marked by one copy only may have been brought back in the other,
    // later than it was deleted. The merge knows.
    const differ = mine && theirs && [...deleted].some((id) => mine.has(id) !== theirs.has(id));
    if (differ) {
      try {
        const merged = await this.merger.merge(DOCUMENT_INDEX, await primary!.getData(), await backup!.getData());
        const marked = await this.merger.deletedDocuments(merged);
        return { deleted: marked, mine, theirs };
      } catch (e) {
        console.warn('[BackupEngine] The indexes could not be merged to compare their deletions:', e);
      }
    }
    return { deleted, mine, theirs };
  }

  /**
   * The documents an earlier run kept (`BackupManifest.revive`) and that are
   * still to come back in the index.
   *
   * One the user has deleted since is no longer among them: its file is gone
   * from the vault, and the vault's own index marks it as deleted. Neither is
   * one that both sides have lost, since its entry would name no file. The rest
   * do not count as deleted in this run, whatever the backup's index says.
   */
  async #stillKept(
    primaryMap: Map<string, FileSnapshot>,
    backupMap: Map<string, FileSnapshot>,
  ): Promise<Set<string>> {
    const kept = new Set<string>();
    let deletedHere: Map<string, string> | null = null;
    for (const id of this.manifest.revive ?? []) {
      const path = pathOfDeletion(id);
      if (!primaryMap.has(path)) {
        if (!backupMap.has(path)) continue;
        deletedHere ??= (await this.#deletionsIn(primaryMap.get(DOCUMENT_INDEX))) ?? new Map();
        if (deletedHere.has(id)) continue;
      }
      kept.add(id);
    }
    return kept;
  }

  /**
   * The documents `index` marks as deleted, with the time. Null when it is
   * missing or cannot be read.
   */
  async #deletionsIn(index: FileSnapshot | undefined): Promise<Map<string, string> | null> {
    if (!index) return null;
    try {
      return await this.#marksIn(await index.getData());
    } catch (e) {
      console.warn('[BackupEngine] An index could not be read; its deletions are not carried over:', e);
      return null;
    }
  }

  /** The documents the index `data` marks as deleted, with the time. Null when it does not open. */
  async #marksIn(data: ArrayBuffer): Promise<Map<string, string> | null> {
    if (!this.merger?.deletedDocuments) return null;
    try {
      if (this.merger.deletionTimes) return await this.merger.deletionTimes(data);
      return new Map([...(await this.merger.deletedDocuments(data))].map((id) => [id, '']));
    } catch (e) {
      console.warn('[BackupEngine] An index could not be read; its deletions are not carried over:', e);
      return null;
    }
  }

  /** Best effort: a device that cannot store it still acts on it in this run. */
  async #storeAnswer(): Promise<void> {
    try {
      await this.storeManifest?.(this.manifest);
    } catch (e) {
      console.warn('[BackupEngine] The answer to a mass deletion could not be stored:', e);
    }
  }

  /**
   * Whether a file one side no longer has was deleted there, not lost.
   *
   * No vault ever deletes its index or its `vault.json`. Deleting a document
   * leaves a tombstone in the index, so one without it went missing some other
   * way: a virus scanner, a disk fault, an older copy of the folder put back.
   * Nothing else in a vault is deleted through an index, so any other file that
   * is missing was lost as well. And what the user decided to keep or to bring
   * back is not deleted, whatever an index still says.
   *
   * An engine that cannot read an index has nothing to go by, and takes every
   * missing file for a deleted one.
   */
  #wasDeleted(path: string): boolean {
    if (this.merger?.canMerge(path)) return false;
    const id = deletionId(path);
    if (this.#kept.has(id) || this.#bringingBack.has(id)) return false;
    return !this.#deleted || this.#deleted.has(id);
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

    // The user kept documents that an index marks as deleted. They come back in
    // both copies of the index, also when the two are identical.
    if (
      path === DOCUMENT_INDEX &&
      this.merger?.mergeReviving &&
      primary?.size &&
      backup?.size &&
      !this.protectBackup
    ) {
      const reviving = await this.#revivable();
      if (reviving.size) {
        const remote = await backup.getData();
        if (!(await this.#verifies(path, remote))) {
          result.rejected.push(path);
          return;
        }
        await this.#mergeFile(path, primary, backup, remote, result, reviving);
        // Both copies of the index have them back now.
        delete this.manifest.revive;
        this.#dropBringBack((id) => reviving.has(id));
        return;
      }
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
      if (this.#isDescriptorWithCopy(path, backup)) {
        await this.#reconcileDescriptor(path, primary!, backup!, result, 'reject');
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
        if (this.#isDescriptorWithCopy(path, backup)) {
          await this.#reconcileDescriptor(path, primary!, backup!, result, 'replace');
          return;
        }
        await this.#restoreBackupCopy(path, primary!, primaryHash, true, result);
        return;
      }
      await this.#applyRemote(path, primary, backup!, backupHash, result, true);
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
      this.#deletions.push({ path, side: 'outgoing' });
      return;
    }

    // Deleted on backup (was in base, now missing remotely)
    if (primary && !backup && baseHash) {
      if (this.protectPrimary) {
        // The backup is missing a file the vault still has — e.g. the user
        // reconnected a different or empty folder. Never delete from the vault;
        // re-push to restore the backup copy.
        await this.#restoreBackupCopy(path, primary, primaryHash, false, result);
        return;
      }
      if (!this.#wasDeleted(path)) {
        // Lost over there, not deleted, or kept by the user: put it back. A
        // reader, who cannot, keeps theirs, and the path stays pending.
        if (!this.protectBackup) await this.#restoreBackupCopy(path, primary, primaryHash, false, result);
        return;
      }
      this.#deletions.push({ path, side: 'incoming' });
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
          if (path === VAULT_DESCRIPTOR && !knowsKeyOf(await primary.getData(), remote).same) {
            throw new DescriptorRejectedError('The vault.json in the backup does not check out');
          }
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
      if (this.#isDescriptorWithCopy(path, backup)) {
        await this.#reconcileDescriptor(path, primary, backup, result, 'replace');
        return;
      }
      // A vault copy that does not open replaces nothing; see `#repairFromBackup`.
      if (!(await this.#opens(path, await primary.getData()))) {
        throw new UnfitForBackupError(path, 'damaged');
      }
      // The backup has no trash of its own, so the copy that is about to be
      // replaced is kept in the vault's. A one-way mirror never writes there.
      if (!this.protectPrimary && backup.size > 0) await this.#copyToTrash(path, await backup.getData());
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
   *
   * The vault's copy is read, merged and written in one step under the lock,
   * with the backup's copy already downloaded: an app that saves the same file
   * in between would otherwise lose what it just added. The upload follows
   * outside the lock.
   *
   * A one-way mirror never writes to the vault. When the merge holds more than
   * the vault's copy does, the mirror gets it and the path is reported in
   * `damaged`: the vault is behind its own backup.
   *
   * `revive` names documents that come back although an index marks them as
   * deleted; see `FileMerger.mergeReviving`.
   */
  async #mergeFile(
    path: string,
    primary: FileSnapshot,
    backup: FileSnapshot,
    backupData: ArrayBuffer,
    result: BackupResult,
    revive?: ReadonlySet<string>,
  ): Promise<void> {
    const backupHash = await sha256Hex(backupData);
    const local = await this.#locked(async () => {
      const primaryData = await primary.getData();
      const merged = revive?.size
        ? await this.merger!.mergeReviving!(path, primaryData, backupData, revive)
        : await this.merger!.merge(path, primaryData, backupData);
      const [mergedHash, primaryHash] = await Promise.all([sha256Hex(merged), sha256Hex(primaryData)]);
      const differs = mergedHash !== primaryHash;
      if (differs && path === DOCUMENT_INDEX) await this.#admitDeletions(primaryData, merged);
      const written =
        differs && !this.protectPrimary ? await this.#writeFile(this.primaryDir, path, merged, true) : primary;
      return { merged, mergedHash, differs, written };
    });
    const { merged, mergedHash } = local;

    const writePrimary = local.differs && !this.protectPrimary;
    const writeBackup = mergedHash !== backupHash;
    const primaryWrite = local.written;
    const backupWrite = writeBackup ? await this.#writeMerged(path, merged) : backup;

    if (local.differs && this.protectPrimary) {
      // No base: the two still differ, and the next run has to see that.
      result.damaged.push(path);
      if (writeBackup) result.pushed.push(path);
      return;
    }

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

  /** Uploads a merge. A `vault.json` that does not arrive ends the run, like one that was pushed. */
  async #writeMerged(path: string, merged: ArrayBuffer): Promise<WriteResult> {
    try {
      return await this.#writeFile(this.backupDir, path, merged, true);
    } catch (e) {
      if (path !== VAULT_DESCRIPTOR) throw e;
      throw new DescriptorNotWrittenError('vault.json could not be written to the backup', { cause: e });
    }
  }

  #locked<T>(task: () => Promise<T>): Promise<T> {
    return this.lock ? this.lock(task) : task();
  }

  /** True for `vault.json` when the backup holds a copy that the vault's can be merged with. */
  #isDescriptorWithCopy(path: string, backup: FileSnapshot | undefined): boolean {
    return path === VAULT_DESCRIPTOR && !!backup && backup.size > 0 && !!this.merger?.canMerge(path);
  }

  /**
   * Brings the vault's `vault.json` and the backup's together, where the vault's
   * would otherwise be copied over it.
   *
   * The two can be generations apart. A vault folder that was put back from an
   * older copy holds a `vault.json` from before a key change, validly signed,
   * while the backup holds the one with the current key. Copied over it, the
   * older one would take the only wrapped copy of that key with it, and every
   * document written since could never be opened again. Merged, the later
   * generation wins and the vault gets it (see `mergeVaultInfos`); two copies of
   * one generation are unioned; two that cannot be merged end the run.
   *
   * A backup copy that fails verification is replaced by the vault's in a one-way
   * mirror, which the vault alone writes (`replace`). In a two-way backup
   * (`reject`, for a copy that is the one last synced) that takes proof: the
   * vault's copy checks out, and it holds the key the backup's names, now or as a
   * retired one. The replaced copy goes to the trash. Otherwise it may be the only
   * one with a later key, so it is left alone and the run ends: what follows could
   * be under a key that the backup then has no copy of.
   */
  async #reconcileDescriptor(
    path: string,
    primary: FileSnapshot,
    backup: FileSnapshot,
    result: BackupResult,
    unverified: 'reject' | 'replace',
  ): Promise<void> {
    if (!(await this.#opens(path, await primary.getData()))) {
      throw new UnfitForBackupError(path, 'damaged');
    }
    const theirs = await backup.getData();
    if (!(await this.#verifies(path, theirs))) {
      if (unverified === 'reject') {
        const mine = await primary.getData();
        if (!knowsKeyOf(mine, theirs).any || !(await this.#verifiesForSure(path, mine))) {
          throw new DescriptorRejectedError('The vault.json in the backup does not check out');
        }
        await this.#copyToTrash(path, theirs);
      }
      await this.#restoreBackupCopy(path, primary, null, true, result);
      return;
    }
    await this.#mergeFile(path, primary, backup, theirs, result);
  }

  /** The file at `path` under `rootDir` as it is now, or null when it is not there. */
  async #snapshot(rootDir: FileSystemDirectoryHandle, path: string): Promise<FileSnapshot | null> {
    const parts = path.split('/');
    const fileName = parts.pop()!;
    try {
      let dir = rootDir;
      for (const part of parts) dir = await dir.getDirectoryHandle(part, { create: false });
      const handle = await dir.getFileHandle(fileName, { create: false });
      const info = await this.#readFileInfo(handle);
      return { path, ...info, getData: () => handle.getFile().then(f => f.arrayBuffer()) };
    } catch (e) {
      if ((e as { name?: unknown } | null)?.name === 'NotFoundError') return null;
      throw e;
    }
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
   *
   * `primaryIsBase` says the vault's copy is the one last synced. A document
   * is written once, so a backup copy that differs from it and fails the check
   * is damaged, and the vault's copy replaces it. Nothing else is healed that
   * way: an index or a `vault.json` that does not check out can be another
   * device's, under a key this one has not got yet.
   */
  async #applyRemote(
    path: string,
    primary: FileSnapshot | undefined,
    backup: FileSnapshot,
    backupHash: string | null,
    result: BackupResult,
    primaryIsBase = false,
  ): Promise<void> {
    const data = await backup.getData();
    if (!(await this.#verifies(path, data))) {
      const heal =
        primaryIsBase && !!primary?.size && !this.protectBackup && DOCUMENT.test(path) &&
        (await this.#verifiesForSure(path, await primary.getData()));
      if (!heal) {
        result.rejected.push(path);
        return;
      }
      console.warn(`[BackupEngine] "${path}" is damaged in the backup — replacing it with the vault's copy.`);
      await this.#restoreBackupCopy(path, primary!, null, true, result);
      return;
    }

    const hasContent = !!primary && primary.size > 0;
    const isIndex = !!this.merger?.canMerge(path);
    if (hasContent && isIndex && !this.protectBackup) {
      await this.#mergeFile(path, primary!, backup, data, result);
      return;
    }
    if (hasContent && !isIndex) await this.#copyToTrash(path, await primary!.getData());

    // An index the vault did not have a moment ago: an app's save may have
    // written one since. Then that is merged with, not replaced. A reader's
    // vault takes the owner's copy as it is.
    const written = !isIndex
      ? await this.#writeFile(this.primaryDir, path, data, !!primary)
      : await this.#locked(async () => {
          const here = await this.#snapshot(this.primaryDir, path);
          const current = this.protectBackup ? null : here;
          if (here?.size && !current && path === DOCUMENT_INDEX) {
            await this.#admitDeletions(await here.getData(), data);
          }
          return current?.size ? null : this.#writeFile(this.primaryDir, path, data, !!primary);
        });
    if (!written) {
      await this.#mergeFile(path, (await this.#snapshot(this.primaryDir, path))!, backup, data, result);
      return;
    }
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

  /** True only when there is a verifier and `data` passes it: proof that this copy is sound. */
  async #verifiesForSure(path: string, data: ArrayBuffer): Promise<boolean> {
    if (!this.verifier) return false;
    try {
      await this.verifier.verify(path, data);
      return true;
    } catch {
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
   *
   * The trash is the only copy of what a run removed, and a clock can be
   * wrong, so a folder's name alone does not make it old. It goes only when
   * all of these say so: the run's time in its name, the time each file in it
   * was written, and the time this engine first found it in an earlier run
   * (`BackupManifest.trashSeen`). A folder made while the clock was set back
   * therefore still gets its full time from the first run that sees it. And
   * nothing goes while the clock is behind a time already recorded.
   */
  async #purgeTrash(): Promise<void> {
    try {
      const trash = await this.primaryDir.getDirectoryHandle(VAULT_TRASH_DIR, { create: false });
      const now = Date.now();
      const cutoff = now - TRASH_RETENTION_MS;
      const runs = new Map<string, FileSystemDirectoryHandle>();
      for await (const [name, entry] of trash as unknown as AsyncIterable<[string, FileSystemHandle]>) {
        if (entry.kind === 'directory' && Number.isFinite(Number(name))) {
          runs.set(name, entry as FileSystemDirectoryHandle);
        }
      }

      const seen: Record<string, number> = {};
      for (const name of runs.keys()) seen[name] = this.manifest.trashSeen?.[name] ?? now;
      if (runs.size) this.manifest.trashSeen = seen;
      else delete this.manifest.trashSeen;

      const recorded = [...runs.keys()].map(Number).concat(Object.values(seen));
      if (recorded.some(time => time > now)) return;

      for (const [name, dir] of runs) {
        if (Number(name) >= cutoff || seen[name] > cutoff) continue;
        const files = await this.#walkAll(dir);
        if (files.some(f => f.lastModified > cutoff)) continue;
        await trash.removeEntry(name, { recursive: true });
        delete seen[name];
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
    try {
      return await this.merger.lacksEntries(path, data, theirs);
    } catch (e) {
      // A copy that is not even a vault file has nothing to lose. One that is,
      // and does not open, may be under a key another device moved the vault
      // to: replacing it would take that device's entries with it.
      if (!hasVaultFileHeader(theirs)) return false;
      throw new UnreadableBackupCopyError(path, { cause: e });
    }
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
   * newer LOX. Replacing either would undo that device's work. A document is
   * the exception when the backup still has the copy last synced, and that one
   * opens: documents are written once, so the vault's copy can only be damaged.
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
        // The exception is a document whose backup copy is the one last synced.
        // Documents are written once, so no device has a newer version of it:
        // the vault's copy is damaged, and the backup's is the document.
        const base = this.manifest.files[path]?.baseSha256;
        const isSyncedDocument =
          DOCUMENT.test(path) && !!base && (await sha256Hex(data)) === base &&
          (await this.#verifiesForSure(path, data));
        if (!isSyncedDocument) {
          result.damaged.push(path);
          return;
        }
      }
      // An index is replaced in one step with respect to the app's saves. One
      // the app saved again since then is sound, and is merged with instead.
      const replace = async (current: ArrayBuffer) => {
        await this.#copyToTrash(path, current);
        return this.#writeFile(this.primaryDir, path, data, true);
      };
      const written = !this.merger?.canMerge(path)
        ? await replace(mine)
        : await this.#locked(async () => {
            const current = await primary.getData();
            return (await this.#opens(path, current)) ? null : replace(current);
          });
      if (!written) {
        await this.#mergeFile(path, primary, backup, data, result);
        return;
      }
      this.manifest.files[path] = {
        baseSha256: await sha256Hex(data),
        size: data.byteLength,
        primaryLastModified: written.lastModified,
        backupLastModified: backup.lastModified,
      };
      result.pulled.push(path);
    } catch (e) {
      if (e instanceof MassDeletionInIndexError) {
        this.#holdIndex(e, result);
        return;
      }
      console.error(`[BackupEngine] Could not repair "${path}" from the backup:`, e);
      result.errors.push(path);
    }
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

  /** Size and time of every file below `dir`, whatever its name. */
  async #walkAll(dir: FileSystemDirectoryHandle): Promise<FileInfo[]> {
    const files: FileInfo[] = [];
    for await (const [, entry] of dir as unknown as AsyncIterable<[string, FileSystemHandle]>) {
      if (entry.kind === 'file') files.push(await this.#readFileInfo(entry as FileSystemFileHandle));
      else files.push(...(await this.#walkAll(entry as FileSystemDirectoryHandle)));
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
