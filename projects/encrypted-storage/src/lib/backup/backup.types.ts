import { isExternalSyncArtifact } from '../sync/external-sync';

/**
 * Cheap metadata read by the backup engine to decide whether a download is
 * needed. Every provider handle that can answer this without fetching the file
 * body implements `getFileInfo()`; `BackupEngine.#readFileInfo` prefers it and
 * only falls back to `getFile()` for handles that can't (OPFS, where the read
 * is local and free anyway).
 */
export interface FileInfo {
  size: number;
  /** ms since epoch — parsed from the provider's own mtime field, or `File.lastModified`. */
  lastModified: number;
}

/**
 * The named cloud services. Use this for product questions — which icon to
 * show, "only one cloud backup per vault", the `cloudBackup` feature flag.
 * For "does this destination need the network?" use `needsNetwork()` instead.
 */
export const CLOUD_PROVIDER_TYPES = new Set(['google', 'dropbox', 'onedrive']);

/**
 * True when reaching this destination requires connectivity. A local folder
 * writes to disk, so its health is independent of the network — everything
 * else has to go over the wire.
 */
export function needsNetwork(providerType: string): boolean {
  return providerType !== 'local';
}

/** Tracks the last-backed-up state of each file for three-way merge. */
export interface BackupManifest {
  version: 1;
  vaultId: string;
  backupType: string;
  files: Record<string, BackupFileEntry>;
  lastSyncedAt: string;
  /**
   * When a run of this engine first found each folder of the vault's trash, in
   * ms, by the folder's name. A folder is only purged a full retention period
   * after that, whatever its name says; see `BackupEngine.#purgeTrash`.
   */
  trashSeen?: Record<string, number>;
  /**
   * The ids of documents the user kept in a mass deletion (`massDeletion:
   * 'keep'`) whose entries have not come back in both copies of the index yet.
   * Kept across runs, so the answer holds when a run ends before the index.
   */
  revive?: string[];
  /** Deletions carried over in the last 24 hours ({@link RECENT_DELETIONS_MS}), without confirmed ones. */
  recentDeletions?: { at: number; count: number; side: DeletionSide }[];
  /**
   * Document ids whose deletion is settled and not carried out yet: the user
   * confirmed it, or it was counted when the document left this device's list.
   */
  approvedDeletions?: string[];
  /**
   * Document ids of the last hold, by direction: what an answer applies to. A
   * direction stays held while one of them is still waiting to be deleted.
   */
  heldDeletions?: HeldDeletions;
  /**
   * Documents deleted here that the user wants back (`outgoingDeletion: 'keep'`),
   * with the `deletedAt` seen at the answer. A later one means the document was
   * deleted again since.
   */
  bringBack?: { id: string; deletedAt: string }[];
}

/** Which way a deletion travels: from the backup into the vault, or from the vault to the backup. */
export type DeletionSide = 'incoming' | 'outgoing';

export interface BackupFileEntry {
  /** SHA-256 hash of the file content at last successful backup. */
  baseSha256: string;
  /** File size in bytes — used for quick change detection before hashing. */
  size: number;
  /**
   * Primary side's `File.lastModified` (ms) when last seen in-sync.
   * Compared only to the primary's own current mtime — never to backupLastModified.
   */
  primaryLastModified?: number;
  /**
   * Backup side's mtime (ms; for Drive, parsed from `modifiedTime`) when last seen in-sync.
   * Compared only to the backup's own current mtime — never to primaryLastModified.
   */
  backupLastModified?: number;
}

/**
 * `running` means a backup is currently in progress.
 * `error` is sticky until the user clicks Back up again — there is no automatic retry.
 */
export type BackupStatus = 'idle' | 'running' | 'error' | 'offline' | 'auth-required' | 'access-revoked';

/**
 * How far a running backup has got. `total` counts every path the run has to
 * look at — unchanged files included, since each still has to be compared —
 * so `done` moves even when nothing needs copying.
 */
export interface BackupProgress {
  done: number;
  total: number;
}

/** Per-provider backup state exposed to the UI. */
export interface ProviderBackupState {
  providerType: string;
  status: BackupStatus;
  lastSynced: string | null;
}

export interface BackupResult {
  pushed: string[];
  pulled: string[];
  merged: string[];
  /**
   * Files that changed on both sides and could not be reconciled, so the
   * vault's copy overwrote the backup's.
   *
   * Not an error — the run completed and nothing in the vault was lost. It is
   * recorded because the alternative is a silent overwrite that reads as a
   * clean backup, and in a shared vault that is somebody else's edit going
   * missing. The backup's copy is kept in the vault's local trash
   * ({@link VAULT_TRASH_DIR}) under the same path, except by a one-way mirror,
   * and the run does not count as a clean one.
   */
  conflicts: string[];
  errors: string[];
  /**
   * Files the backup no longer has that the run removed from the vault. Each
   * was moved into the vault's local trash ({@link VAULT_TRASH_DIR}), not
   * deleted. Also listed in `pulled`, since the vault side changed.
   */
  trashed: string[];
  /**
   * Backup copies that failed verification: not this vault's ciphertext, not
   * signed by the owner, or not a file a vault holds. Neither side was changed.
   */
  rejected: string[];
  /**
   * Files the vault lost or that are damaged in it, which the run did not carry
   * over to the backup: a document that is missing without having been deleted,
   * one that does not open, an index that no longer lists what the backup's
   * does. Only those the run could not repair from the backup are listed.
   */
  damaged: string[];
  /**
   * Deletions made in the backup that the run did not carry into the vault,
   * because there were too many at once ({@link isMassDeletion}). They wait for
   * the user: `SyncRunOptions.massDeletion`.
   */
  held: string[];
  /**
   * Deletions made in the vault that the run did not carry to the backup,
   * because there were too many that nobody confirmed. They wait for the user:
   * `SyncRunOptions.outgoingDeletion`. Also documents the user wanted back
   * whose file could not be fetched from the backup.
   */
  heldOutgoing: string[];
  /** What the run would have copied, when that was over `SyncRunOptions.limit`. Nothing was changed then. */
  exceeded: RunSize | null;
  /** True when `SyncRunOptions.signal` stopped the run before its end. */
  aborted: boolean;
}

/** How much a run copies, in both directions together. */
export interface RunSize {
  files: number;
  bytes: number;
}

/**
 * What a run does with a mass deletion found in the backup.
 *
 * - `hold` (the default): nothing; the paths are reported in `held`, and the
 *   indexes wait as well, so no document leaves the list before the user answered.
 * - `apply`: carry them into the vault (into its trash, like any deletion).
 *   Only the deletions an index marks: a file that is merely missing from the
 *   backup is put back there, as in any other run.
 * - `keep`: keep the vault's copies, put them back into the backup, and bring
 *   their entries in the index back on every device.
 */
export type MassDeletionChoice = 'hold' | 'apply' | 'keep';

/** Ids of held documents, by direction. */
export type HeldDeletions = Partial<Record<DeletionSide, string[]>>;

/** What an answer to held deletions is about, and who took it in. See `BackupService.currentQuestion`. */
export interface RunAnswer {
  /** What each destination had asked about, by provider type. */
  asked: Record<string, HeldDeletions>;
  /** The destinations that took the answer in. It counts once. */
  given: Set<string>;
}

export interface SyncRunOptions {
  /** Answers a held deletion that was made in the backup. */
  massDeletion?: MassDeletionChoice;
  /**
   * Answers a held deletion that was made in the vault: `apply` deletes the
   * documents in the backup too, `keep` brings them back from it. Default `hold`.
   */
  outgoingDeletion?: MassDeletionChoice;
  /**
   * The most a run may copy. One that would copy more changes nothing, on
   * neither side, and says how much it is in `BackupResult.exceeded`. Judged from
   * size and time alone, so the numbers can be too high, never too low.
   */
  limit?: RunSize;
  /** Stops the run after the file it is copying. The next run carries on with the rest. */
  signal?: AbortSignal;
  /**
   * `descriptor`: bring `vault.json` up to date and nothing else. For a change
   * of who has access, which must not wait behind everything else. Has no limit.
   */
  only?: 'descriptor';
}

/**
 * The vault folder where a run puts files it removes because the backup no
 * longer has them, or overwrites with the backup's copy, and backup copies it
 * replaced with the vault's (`BackupResult.conflicts`). One subfolder per run,
 * named by its start time in ms. The dot keeps it out of every walk
 * (`isExternalSyncArtifact`), so it is never backed up.
 */
export const VAULT_TRASH_DIR = '.lox-trash';

/** How long a run's trash folder is kept before a later run purges it. */
export const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/** At least this many deletions at once always counts as a mass deletion. */
export const MASS_DELETION_MIN_FILES = 10;

/**
 * Whether `count` deletions from a vault of `vaultFiles` files are too many to
 * carry over without asking: ten or more, or (from two on) half the vault.
 * One document deleted on another device goes through; an emptied or swapped
 * backup folder does not.
 */
export function isMassDeletion(count: number, vaultFiles: number): boolean {
  if (count >= MASS_DELETION_MIN_FILES) return true;
  return count >= 2 && count * 2 >= vaultFiles;
}

/** How long a deletion that was carried over counts towards the next mass deletion. */
export const RECENT_DELETIONS_MS = 24 * 60 * 60 * 1000;

/** Which copy of the vault an individual piece of drift was found on. */
export type DriftSide = 'local' | 'remote';

/**
 * Why one file counts as pending. All three are judged from metadata alone —
 * see {@link BackupDrift} on why that is deliberately pessimistic.
 */
export type DriftReason =
  /** Present on this side, unknown to the manifest — never backed up. */
  | 'added'
  /** Known to the manifest, but its size or mtime has moved since. */
  | 'changed'
  /** Known to the manifest, gone from this side — a deletion still to propagate. */
  | 'removed';

/** One pending file, with enough context for the UI to explain it. */
export interface BackupDriftItem {
  /** Vault-relative path, e.g. `docs/<id>.enc`. */
  path: string;
  side: DriftSide;
  reason: DriftReason;
  /**
   * True when this destination's direction of travel means a backup run
   * provably cannot clear the entry — a reader's local edit with nowhere to
   * push, or a stray file in a local mirror that the vault must never import.
   *
   * Only ever set when the opposite side was actually probed, so it never
   * claims more than it can prove. This is what turns "still 2 not backed up
   * after syncing twice" from a mystery into an explanation.
   */
  blocked: boolean;
}

/**
 * The cap on {@link BackupDrift.items}. The counts stay exact; only the
 * itemised list stops, because a vault that drifted by ten thousand files
 * needs a number and a reason, not ten thousand rows.
 */
export const MAX_DRIFT_ITEMS = 200;

/**
 * What a backup run would have to do right now, measured without doing it.
 *
 * Deliberately an **upper bound**: a file whose mtime was touched without its
 * content changing counts as pending. A false "pending" costs the user a no-op
 * backup run; a false "up to date" costs them their data — so the check may
 * only ever claim safety it can prove.
 */
export interface BackupDrift {
  /** Vault-side files added, changed, or removed since the last backup. */
  localPending: number;
  /** Backup-side drift. `null` when the backup side wasn't probed (e.g. offline). */
  remotePending: number | null;
  /** Oldest primary mtime among pending files (ms), or null when nothing is pending. */
  oldestPendingAt: number | null;
  /**
   * The pending files themselves, capped at {@link MAX_DRIFT_ITEMS}. Shorter
   * than `localPending + remotePending` exactly when the cap bit.
   */
  items: BackupDriftItem[];
}

/** How long unbacked-up changes may sit before the UI escalates to a warning. */
export const STALE_AFTER_MS = 24 * 60 * 60 * 1000;

export type FreshnessState =
  /** Not checked yet. */
  | 'unknown'
  /** Nothing pending anywhere. */
  | 'clean'
  /** Changes waiting, but not yet old enough to worry about. */
  | 'pending'
  /** Changes waiting past STALE_AFTER_MS. */
  | 'stale'
  /** A destination has never completed a backup. */
  | 'never';

/** Aggregate backup health across every configured destination. */
export interface BackupFreshness {
  state: FreshnessState;
  pendingCount: number;
  oldestPendingAt: string | null;
  /** Most recent successful backup across providers. */
  lastSynced: string | null;
  checkedAt: string | null;
}

/** Files that are never copied between primary and backup. */
export const BACKUP_EXCLUDED_FILES = new Set([
  'gdrive-token.enc',
  'dropbox-token.enc',
  'onedrive-token.enc',
]);

/**
 * True for a vault-relative path the backup must not touch.
 *
 * Two families. The per-device cloud tokens above, which are meaningless on
 * another device. And anything a third-party sync client left in the folder —
 * see {@link isExternalSyncArtifact}. The second is what stops a vault kept
 * inside Syncthing or a Dropbox desktop folder from pushing that client's
 * bookkeeping into the user's cloud backup; `.stversions/` in particular is a
 * full history of encrypted blobs, and copying it would multiply the vault's
 * size in Drive.
 *
 * Applied to every path segment, so an excluded directory takes its whole
 * subtree with it.
 */
export function isExcludedFromBackup(path: string): boolean {
  if (BACKUP_EXCLUDED_FILES.has(path)) return true;
  return path.split('/').some(isExternalSyncArtifact);
}
