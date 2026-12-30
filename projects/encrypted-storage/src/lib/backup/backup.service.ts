import { Injectable, Signal, signal, computed, inject } from '@angular/core';
import { PersistenceService } from '@birch-ave/encrypted-storage/local-file-vault';
import { StorageService } from '../storage/storage.service';
import { VaultBackup } from '../vault.types';
import { VaultWriteLock } from '../vault-write-lock';
import { BackupEngine, FileMerger, FileVerifier } from './backup-engine';
import {
  BackupDrift,
  BackupFileEntry,
  BackupFreshness,
  BackupManifest,
  BackupProgress,
  BackupStatus,
  FreshnessState,
  ProviderBackupState,
  needsNetwork,
  STALE_AFTER_MS,
  SyncRunOptions,
} from './backup.types';
import { DriveAccessRevokedError } from '../storage/providers/google/gdrive-api.service';

/** Debounce for the local-only rescan triggered by vault writes. */
const FRESHNESS_DEBOUNCE_MS = 2000;

/**
 * How often the clock that `freshness` reads is refreshed. Staleness is a
 * function of elapsed time, but a computed() only recomputes when a *signal*
 * changes — without a ticking one, a pending backup would never age into
 * 'stale' during a long session. A minute is far finer than the 24h threshold.
 */
const CLOCK_TICK_MS = 60_000;

/** Minimum gap between progress updates pushed to the UI during a run. */
const PROGRESS_THROTTLE_MS = 150;

/**
 * Where a vault's manifest for one provider is stored, keyed by the vault's
 * stable id (`vaultIdOf`). Never by its folder name: two vaults in folders of
 * the same name would share one manifest, and a path known only from the
 * other vault's base reads as "deleted on the backup" — and is deleted here.
 */
function manifestKey(vaultId: string, providerType: string): string {
  return `backup-manifest-${vaultId}-${providerType}`;
}

/**
 * The key manifests were stored under before they were keyed by vault id: the
 * vault's folder name. Read only to carry existing manifests over once; see
 * `BackupService.#loadManifest`.
 */
function legacyManifestKey(folderName: string, providerType: string): string {
  return `sync-manifest-${folderName}-${providerType}`;
}

interface EngineEntry {
  engine: BackupEngine;
  providerType: string;
  status: BackupStatus;
  lastSynced: string | null;
  progress?: BackupProgress | null;
}

/** How the engines for this vault should treat it. */
export interface SyncOptions {
  /**
   * True when the vault was opened in a role that may not write to the backup —
   * a reader invite. Makes every engine pull-only.
   */
  readOnly?: boolean;
  /**
   * Reconciles the vault's structured files when both sides changed one.
   * Needs the vault key, so only `VaultService` can supply it.
   */
  merger?: FileMerger;
  /**
   * Checks every backup copy before a run writes it into the vault. Needs the
   * vault key and the trusted owner key, so only `VaultService` can supply it,
   * and it always does (`REJECT_ALL` when it has neither). Left out, backup
   * copies are taken unchecked, which only tests do.
   */
  verifier?: FileVerifier;
}

/**
 * What the last run against one destination did that the user should know
 * about. Replaced by every run of that destination.
 */
export interface SyncReport {
  /** Files the backup no longer had, moved into the vault's trash. */
  trashed: number;
  /** Backup copies that failed verification and were not applied. */
  rejected: string[];
  /** Files missing or damaged in the vault that the backup could not repair; its copies were kept. */
  damaged: string[];
  /** Deletions in the backup held back for the user (`resolveHeldDeletions`). */
  held: number;
  /**
   * Files that differed on both sides and could not be merged, so the vault's
   * copy replaced the backup's. The replaced copy is in the vault's trash.
   */
  conflicts: string[];
}

@Injectable({ providedIn: 'root' })
export class BackupService {
  #kv = inject(PersistenceService);
  #storage = inject(StorageService);
  #writeLock = inject(VaultWriteLock);

  #entries = signal<EngineEntry[]>([]);
  /** Stable id of the open vault (`vaultIdOf`); what its manifests are keyed by. */
  #vaultId: string | null = null;
  /**
   * The run in progress, if any. This — not an entry's displayed status — is
   * what keeps two runs off the same engines and manifests: the online/offline
   * handlers rewrite statuses while a run is going, so a 'running' entry can
   * read 'offline' or 'idle' long before its engine is done.
   */
  #inFlight: Promise<boolean> | null = null;
  /** True while engines are syncing; a freshness check stands down meanwhile. */
  #syncing = false;
  /**
   * Bumped by `stop()`. A run that outlives the vault it started on (a logout
   * mid-run) checks it before touching state that now belongs to the next one.
   */
  #generation = 0;
  #onlineHandler: (() => void) | null = null;
  #offlineHandler: (() => void) | null = null;

  #online = signal(navigator.onLine);
  #drift = signal<Record<string, BackupDrift>>({});
  #checkedAt = signal<string | null>(null);
  /** In-flight check, so concurrent callers coalesce onto one walk. */
  #checking: Promise<void> | null = null;
  #debounceTimer: ReturnType<typeof setTimeout> | null = null;
  /** Ticking clock so `freshness` can age a pending backup into 'stale'. */
  #now = signal(Date.now());
  #clockTimer: ReturnType<typeof setInterval> | null = null;
  /** Set when the unlock probe had to skip the remote side for lack of connectivity. */
  #remoteProbePending = false;

  /** Per-provider backup states for the UI. */
  providerStates: Signal<ProviderBackupState[]> = computed(() =>
    this.#entries().map(e => ({
      providerType: e.providerType,
      status: e.status,
      lastSynced: e.lastSynced,
    })),
  );

  /**
   * Overall progress of the current run as a whole percentage, or null when
   * nothing is running. Each running destination counts equally; one that is
   * still listing its files, or waiting its turn, counts as 0% — so the number
   * only ever climbs as the destinations are worked through one after another.
   */
  backupProgress: Signal<number | null> = computed(() => {
    const running = this.#entries().filter(e => e.status === 'running');
    if (!running.length) return null;
    const fraction = running.reduce((sum, e) => {
      const p = e.progress;
      return sum + (p ? (p.total ? p.done / p.total : 1) : 0);
    }, 0) / running.length;
    return Math.floor(fraction * 100);
  });

  /** True while at least one provider is in the middle of a backup run. */
  isBackingUp: Signal<boolean> = computed(() =>
    this.#entries().some(e => e.status === 'running'),
  );

  /** Connectivity, for UI that needs to explain why a cloud backup isn't moving. */
  isOffline: Signal<boolean> = computed(() => !this.#online());

  /** Drift per provider, keyed by provider type. Empty until the first check. */
  driftByProvider: Signal<Record<string, BackupDrift>> = this.#drift.asReadonly();

  #reports = signal<Record<string, SyncReport>>({});
  /**
   * The last run's report per provider, keyed by provider type. Only
   * destinations whose last run trashed, rejected, held or replaced something,
   * or found damage, appear.
   */
  syncReports: Signal<Record<string, SyncReport>> = this.#reports.asReadonly();

  /** True when some destination's last run left a decision or a rejected file. */
  needsAttention: Signal<boolean> = computed(() =>
    Object.values(this.#reports()).some(r => r.held > 0 || r.rejected.length > 0 || r.damaged.length > 0),
  );

  /**
   * Aggregate backup health. Answers "are my backups fine or out of date?".
   *
   * Note this reports freshness only — connectivity and per-provider faults stay
   * in `isOffline` / `providerStates`, so a caller can lead with the freshness
   * answer and treat the rest as context.
   */
  freshness: Signal<BackupFreshness> = computed(() => {
    const entries = this.#entries();
    const drift = this.#drift();
    const checkedAt = this.#checkedAt();

    const lastSyncedTimes = entries
      .map(e => e.lastSynced)
      .filter((t): t is string => !!t)
      .sort();
    const lastSynced = lastSyncedTimes.at(-1) ?? null;

    if (!entries.length) {
      return { state: 'unknown', pendingCount: 0, oldestPendingAt: null, lastSynced, checkedAt };
    }

    // A destination that has never completed a backup outranks everything — it
    // holds nothing, so there is no "up to date" to report. Knowable from
    // lastSynced alone, so it answers immediately rather than waiting on a scan.
    if (entries.some(e => !e.lastSynced)) {
      return { state: 'never', pendingCount: 0, oldestPendingAt: null, lastSynced, checkedAt };
    }

    if (!checkedAt) {
      return { state: 'unknown', pendingCount: 0, oldestPendingAt: null, lastSynced, checkedAt };
    }

    let pendingCount = 0;
    let oldestPendingMs: number | null = null;
    for (const entry of entries) {
      const d = drift[entry.providerType];
      if (!d) continue;
      pendingCount += d.localPending + (d.remotePending ?? 0);
      if (d.oldestPendingAt !== null && (oldestPendingMs === null || d.oldestPendingAt < oldestPendingMs)) {
        oldestPendingMs = d.oldestPendingAt;
      }
    }

    const oldestPendingAt = oldestPendingMs === null ? null : new Date(oldestPendingMs).toISOString();

    let state: FreshnessState;
    if (!pendingCount) {
      state = 'clean';
    } else {
      const riskSince = oldestPendingMs ?? (lastSynced ? Date.parse(lastSynced) : 0);
      state = this.#now() - riskSince > STALE_AFTER_MS ? 'stale' : 'pending';
    }

    return { state, pendingCount, oldestPendingAt, lastSynced, checkedAt };
  });

  /** Set the status for a specific provider (e.g. auth-required before engine exists). */
  setProviderStatus(providerType: string, status: BackupStatus): void {
    this.#updateEntry(providerType, { status });
  }

  /**
   * How every engine this service builds treats the vault it was given.
   *
   * Set once per unlock by `VaultService`, which is the only thing that knows
   * the role the vault was opened with and holds the key a merger needs.
   */
  #sync: SyncOptions = {};

  /**
   * Initializes backup engines for all configured providers so the UI can
   * display their state. Does not run a backup — the user clicks Back up.
   *
   * `authRequired` names the providers whose sign-in could not be restored:
   * they get no engine, only an `auth-required` entry that still carries the
   * date of their last backup, so the UI asks for a sign-in without also
   * claiming the vault was never backed up.
   */
  async initialize(
    primaryDir: FileSystemDirectoryHandle,
    vaultId: string,
    backups: VaultBackup[],
    sync: SyncOptions = {},
    authRequired: string[] = [],
  ): Promise<void> {
    this.stop();

    this.#vaultId = vaultId;
    this.#sync = sync;

    const entries: EngineEntry[] = [];
    for (const backup of backups) {
      try {
        const provider = this.#storage.get(backup.providerType);
        const backupDir = await provider.restore(backup.providerConfig);
        const manifest = await this.#loadManifest(primaryDir, backup.providerType)
          ?? this.#createEmptyManifest(backup.providerType);
        entries.push({
          engine: this.#createEngine(primaryDir, backupDir, manifest, backup.providerType),
          providerType: backup.providerType,
          status: 'idle',
          lastSynced: manifest.lastSyncedAt || null,
        });
      } catch (e) {
        console.warn(`[BackupService] Failed to initialize backup "${backup.providerType}":`, e);
        // For a local-folder backup, record the failure so the UI can
        // prompt the user to reconnect it. Cloud failures here are
        // already mapped to 'auth-required' upstream by VaultService.
        if (backup.providerType === 'local') {
          entries.push(await this.#authRequiredEntry(primaryDir, backup.providerType));
        }
      }
    }
    for (const providerType of authRequired) {
      if (entries.some((e) => e.providerType === providerType)) continue;
      entries.push(await this.#authRequiredEntry(primaryDir, providerType));
    }
    this.#entries.set(entries);

    this.#listenOnlineOffline();

    // The once-per-unlock probe. Cheap now that every provider handle can answer
    // size/mtime from its directory listing — but deliberately not awaited:
    // freshness is a display concern, and unlocking the vault must never wait on
    // a network round-trip. The signal starts 'unknown' and settles a moment later.
    void this.checkFreshness({ includeRemote: true });
  }

  /**
   * Adds a single backup engine without reinitializing existing ones.
   * Used when the user connects a new provider while others are already registered.
   *
   * Returns false when the destination could not be opened — a cloud provider
   * whose token is still not good, most often. The caller needs that answer:
   * the entry it leaves behind keeps whatever status it had, so a reconnect
   * that silently failed is otherwise indistinguishable from one that worked.
   */
  async addEngine(
    primaryDir: FileSystemDirectoryHandle,
    vaultId: string,
    backup: VaultBackup,
    opts?: { resetManifest?: boolean; sync?: SyncOptions },
  ): Promise<boolean> {
    // An engine for another vault would sit among this one's entries and
    // write its manifest under this vault's id.
    if (this.#vaultId && this.#vaultId !== vaultId) {
      console.warn('[BackupService] addEngine for a vault that is not the open one; ignored');
      return false;
    }
    this.#vaultId = vaultId;
    if (opts?.sync) this.#sync = opts.sync;

    try {
      const provider = this.#storage.get(backup.providerType);
      const backupDir = await provider.restore(backup.providerConfig);
      // A fresh/empty or just-reconnected folder must start from an empty
      // manifest so the first sync is a clean push — otherwise a stale manifest
      // makes the engine treat vault files as deletions on the backup side.
      const manifest = opts?.resetManifest
        ? this.#createEmptyManifest(backup.providerType)
        : await this.#loadManifest(primaryDir, backup.providerType)
          ?? this.#createEmptyManifest(backup.providerType);
      const entry: EngineEntry = {
        engine: this.#createEngine(primaryDir, backupDir, manifest, backup.providerType),
        providerType: backup.providerType,
        status: 'idle',
        lastSynced: manifest.lastSyncedAt || null,
      };

      const current = this.#entries();
      const idx = current.findIndex(e => e.providerType === backup.providerType);
      if (idx !== -1) {
        const updated = [...current];
        updated[idx] = entry;
        this.#entries.set(updated);
      } else {
        this.#entries.set([...current, entry]);
      }

      if (!this.#onlineHandler) this.#listenOnlineOffline();

      void this.checkFreshness({ includeRemote: true });
      return true;
    } catch (e) {
      console.warn(`[BackupService] Failed to add engine for "${backup.providerType}":`, e);
      return false;
    }
  }

  /**
   * Records that a vault and one of its backups are known to be identical, as
   * they are right after a restore copied one into the other.
   *
   * Works on a vault that is not open — a restore finishes before the first
   * unlock — so it touches no engine and no state, only the stored manifest
   * the next `initialize` will pick up. `vaultId` is the restored vault's own
   * id (`vaultIdOf` its `vault.json`); a manifest already under that key
   * describes an earlier copy of the same vault and is replaced.
   */
  async seedManifest(
    vaultId: string,
    providerType: string,
    files: Record<string, BackupFileEntry>,
  ): Promise<void> {
    const manifest: BackupManifest = {
      version: 1,
      vaultId,
      backupType: providerType,
      files,
      lastSyncedAt: new Date().toISOString(),
    };
    await this.#kv.set(manifestKey(vaultId, providerType), manifest);
  }

  /**
   * Stops a provider's engine and forgets what it last synced. The manifest
   * describes *that* backup folder; left behind, the next backup added for the
   * same provider would read every file it lists as deleted on the new side.
   */
  async removeEngine(providerType: string): Promise<void> {
    // Before stop() below forgets which vault this is.
    const key = this.#vaultId ? this.#manifestKey(providerType) : null;
    this.#entries.set(this.#entries().filter(e => e.providerType !== providerType));
    const { [providerType]: _removed, ...rest } = this.#drift();
    this.#drift.set(rest);
    this.#setReport(providerType, null);
    if (!this.#entries().length) this.stop();
    if (key) await this.#kv.del(key);
  }

  /**
   * Runs a backup cycle. Without `providerType` every engine participates;
   * with one, only that provider's engine does — used for the first sync right
   * after a destination is connected.
   *
   * Resolves true when the run changed the *vault* side — a file pulled from a
   * destination, or merged into the vault's copy. Whatever holds those files
   * decrypted in memory has to re-read them, and nothing else can tell it the
   * bytes underneath moved.
   *
   * One run at a time. A call made while a run is in flight starts nothing: it
   * waits for that run and resolves with its answer. Its caller then reloads
   * the vault if that run pulled, and stays busy — auto-lock held open — until
   * the engines are actually done, instead of returning while they still write.
   */
  async runBackup(providerType?: string, opts: SyncRunOptions = {}): Promise<boolean> {
    if (this.#inFlight) return this.#inFlight;
    const run = this.#runEngines(e => !providerType || e.providerType === providerType, opts);
    this.#inFlight = run;
    try {
      return await run;
    } finally {
      // stop() may have let go of this run already, and the next vault started its own.
      if (this.#inFlight === run) this.#inFlight = null;
    }
  }

  /**
   * Answers a mass deletion a run held back for one destination: `apply`
   * carries the deletions into the vault (into its trash), `keep` keeps the
   * vault's files and puts them back into the backup. Runs that destination
   * once; resolves like `runBackup`.
   */
  resolveHeldDeletions(providerType: string, choice: 'apply' | 'keep'): Promise<boolean> {
    return this.runBackup(providerType, { massDeletion: choice });
  }

  /**
   * Shared engine loop. `filter` decides which engines participate. Returns
   * whether any engine wrote into the vault. Only ever entered through
   * `runBackup`, which keeps it to one at a time.
   */
  async #runEngines(filter: (entry: EngineEntry) => boolean, opts: SyncRunOptions): Promise<boolean> {
    const entries = this.#entries().filter(filter);
    if (!entries.length) return false;

    // Captured up front: a logout mid-run moves both on, and this run's
    // manifests still belong to the vault it started on.
    const vaultId = this.#vaultId!;
    const generation = this.#generation;
    const current = () => generation === this.#generation;

    let changedLocally = false;

    const offline = !navigator.onLine;

    // Cloud engines require the network, so park them in 'offline' when there's
    // no connectivity. A local-folder backup writes to disk — its
    // availability is independent of network state, — so it keeps syncing. Mark
    // every engine we're about to run as 'running'; the loop below processes
    // exactly those entries.
    this.#entries.set(this.#entries().map(e => {
      if (!filter(e) || e.status === 'auth-required' || e.status === 'access-revoked') return e;
      if (offline && e.providerType !== 'local') return { ...e, status: 'offline' as BackupStatus };
      return { ...e, status: 'running' as BackupStatus };
    }));

    // Snapshotted now: the online/offline handlers rewrite statuses while the
    // loop runs, and an entry they flip must neither be skipped nor added.
    const toRun = this.#entries().filter(e => filter(e) && e.status === 'running');
    this.#syncing = true;
    try {
      for (const entry of toRun) {
        if (await this.#runEngine(entry, vaultId, current, opts)) changedLocally = true;
      }
    } finally {
      if (current()) this.#syncing = false;
    }
    if (!current()) return changedLocally;

    // Re-probe both sides. A local-only pass would keep the *previous* remote
    // count (see `#runCheck`) — which is exactly the drift this run just
    // cleared, so the UI would sit on a stale "n not backed up" that syncing
    // again never moves. The extra listing is warm and worth it.
    await this.checkFreshness({ includeRemote: true });

    return changedLocally;
  }

  /**
   * Runs one engine and records the outcome. Returns whether it wrote into the
   * vault. `current` turns false once the vault this run started on is closed:
   * the manifest is still saved under that vault's id, but the entries now
   * belong to the next vault and are left alone.
   */
  async #runEngine(
    entry: EngineEntry,
    vaultId: string,
    current: () => boolean,
    opts: SyncRunOptions,
  ): Promise<boolean> {
    let changedLocally = false;
    try {
      // Every path reports in, and an unchanged file takes microseconds — so
      // publish at most a few times a second rather than once per file, but
      // always the final count.
      let lastPublished = 0;
      const result = await entry.engine.sync(progress => {
        const now = Date.now();
        if (progress.done < progress.total && now - lastPublished < PROGRESS_THROTTLE_MS) return;
        lastPublished = now;
        if (current()) this.#updateEntry(entry.providerType, { progress });
      }, opts);
      const manifest = entry.engine.getManifest();
      await this.#kv.set(manifestKey(vaultId, manifest.backupType), manifest);

      if (result.pulled.length || result.merged.length) changedLocally = true;
      if (!current()) return changedLocally;

      // A conflict is not an error: the run completed and the vault kept its
      // copy. But in a shared vault it means somebody's edit was replaced, so
      // it is reported like everything else the user should know about.
      const { trashed, rejected, held, damaged, conflicts } = result;
      const report = !!(
        trashed.length || rejected.length || held.length || damaged.length || conflicts.length
      );
      if (report) {
        console.warn(`[BackupService] "${entry.providerType}":`, {
          trashed,
          rejected,
          held,
          damaged,
          conflicts,
        });
      }
      this.#setReport(
        entry.providerType,
        report
          ? {
              trashed: trashed.length,
              rejected: [...rejected],
              damaged: [...damaged],
              held: held.length,
              conflicts: [...conflicts],
            }
          : null,
      );

      if (result.errors.length) {
        this.#updateEntry(entry.providerType, { status: 'error', progress: null });
      } else if (rejected.length || held.length || damaged.length || conflicts.length) {
        // Not a failure, but not in sync either: the report says why, and the
        // last good time stays what it was.
        this.#updateEntry(entry.providerType, { status: 'idle', progress: null });
      } else {
        this.#updateEntry(entry.providerType, {
          status: 'idle',
          progress: null,
          lastSynced: new Date().toISOString(),
        });
      }
    } catch (e) {
      if (!current()) return changedLocally;
      if (e instanceof DriveAccessRevokedError) {
        console.warn(`[BackupService] Access revoked for "${entry.providerType}":`, e.message);
        this.#updateEntry(entry.providerType, { status: 'access-revoked', progress: null });
        return changedLocally;
      }
      console.error(`[BackupService] Backup engine error for "${entry.providerType}":`, e);
      this.#updateEntry(entry.providerType, { status: 'error', progress: null });
    }
    return changedLocally;
  }

  /**
   * Measures how far each destination has drifted from the vault, without
   * changing anything. Safe to call at any time — it never mutates
   * `BackupStatus`, so a failed probe can't be mistaken for a failed backup.
   *
   * The remote side is skipped silently when there's no connectivity: being
   * offline is a normal operating state, not a fault, and the local answer is
   * always available.
   */
  async checkFreshness(opts: { includeRemote?: boolean } = {}): Promise<void> {
    if (this.#checking) return this.#checking;
    this.#checking = this.#runCheck(opts.includeRemote ?? false)
      .finally(() => { this.#checking = null; });
    return this.#checking;
  }

  /**
   * Debounced local-only recheck. Called by VaultService after every vault write
   * so the pending count stays live between backups.
   *
   * This only *schedules a scan* — the scan against the manifest remains the
   * sole source of truth, so a write path that forgets to call this self-corrects
   * on the next check rather than reporting "up to date" forever.
   */
  scheduleFreshnessCheck(): void {
    if (!this.#entries().length) return;
    if (this.#debounceTimer) clearTimeout(this.#debounceTimer);
    this.#debounceTimer = setTimeout(() => {
      this.#debounceTimer = null;
      void this.checkFreshness({ includeRemote: false });
    }, FRESHNESS_DEBOUNCE_MS);
  }

  async #runCheck(includeRemote: boolean): Promise<void> {
    // A run in flight is already rewriting both sides — any answer we computed
    // would be stale before it landed. Asked of the run itself, not only of the
    // statuses, which the online/offline handlers rewrite mid-run.
    if (this.#syncing || this.isBackingUp()) return;

    const online = this.#online();
    const drift: Record<string, BackupDrift> = { ...this.#drift() };

    for (const entry of this.#entries()) {
      if (!entry.engine) continue;

      const remote = needsNetwork(entry.providerType);
      const remoteReachable =
        includeRemote &&
        (!remote || online) &&
        entry.status !== 'offline' &&
        entry.status !== 'auth-required' &&
        entry.status !== 'access-revoked';

      // Only connectivity earns a retry. An auth fault won't fix itself when the
      // network comes back, so it must not arm the deferred probe.
      if (includeRemote && !remoteReachable && remote && !online) {
        this.#remoteProbePending = true;
      }

      try {
        const measured = await entry.engine.inspect({ includeRemote: remoteReachable });
        if (remoteReachable) {
          drift[entry.providerType] = measured;
        } else {
          // A local-only pass knows nothing new about the backup side, but it
          // must not throw away what the last remote probe found — otherwise
          // every debounced rescan would erase it. Its items come along for the
          // same reason.
          const previous = drift[entry.providerType];
          drift[entry.providerType] = {
            ...measured,
            remotePending: previous?.remotePending ?? null,
            items: [
              ...measured.items,
              ...(previous?.items ?? []).filter(i => i.side === 'remote'),
            ],
          };
        }
      } catch (e) {
        if (e instanceof DriveAccessRevokedError) {
          // Not a connectivity blip — a real, actionable fault. This is the one
          // status a freshness check is allowed to set, so revocation surfaces
          // at unlock instead of at the next backup attempt.
          console.warn(`[BackupService] Access revoked for "${entry.providerType}":`, e.message);
          this.#updateEntry(entry.providerType, { status: 'access-revoked' });
          continue;
        }
        // Anything else — a dropped connection, a timeout — is not worth
        // reporting. Leave the previous drift in place and move on.
        this.#remoteProbePending = true;
      }
    }

    this.#drift.set(drift);
    this.#checkedAt.set(new Date().toISOString());
  }

  /** Stops backup state tracking. Called on logout. */
  stop(): void {
    this.#removeOnlineOfflineListeners();
    if (this.#debounceTimer) {
      clearTimeout(this.#debounceTimer);
      this.#debounceTimer = null;
    }
    this.#entries.set([]);
    this.#drift.set({});
    this.#reports.set({});
    this.#checkedAt.set(null);
    this.#remoteProbePending = false;
    this.#vaultId = null;
    // A run still going belongs to the vault being closed. It finishes on its
    // own, but no longer guards — or reports into — whatever opens next.
    this.#generation++;
    this.#inFlight = null;
    this.#syncing = false;
    // The merger holds the vault key, and the role was this session's. Neither
    // may leak into the next vault the user opens.
    this.#sync = {};
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  /**
   * Builds an engine for one destination.
   *
   * A local-folder backup is a one-way mirror (the vault is the source of
   * truth); a reader's cloud backup is one-way the other way. The two are never
   * both set — a reader has no local mirror to protect.
   */
  #createEngine(
    primaryDir: FileSystemDirectoryHandle,
    backupDir: FileSystemDirectoryHandle,
    manifest: BackupManifest,
    providerType: string,
  ): BackupEngine {
    // Taken now: a run may still be going when the next vault is open.
    const key = this.#manifestKey(providerType);
    return new BackupEngine(
      primaryDir,
      backupDir,
      manifest,
      providerType === 'local',
      !!this.#sync.readOnly,
      this.#sync.merger,
      this.#sync.verifier,
      (task) => this.#writeLock.run(task),
      (current) => this.#kv.set(key, current),
    );
  }

  #setReport(providerType: string, report: SyncReport | null): void {
    const { [providerType]: _old, ...rest } = this.#reports();
    this.#reports.set(report ? { ...rest, [providerType]: report } : rest);
  }

  #updateEntry(providerType: string, patch: Partial<EngineEntry>): void {
    const current = this.#entries();
    const idx = current.findIndex(e => e.providerType === providerType);
    if (idx === -1) {
      // Provider not yet initialized as an engine — create a placeholder entry
      if (patch.status) {
        this.#entries.set([...current, {
          engine: null!,
          providerType,
          status: patch.status,
          lastSynced: patch.lastSynced ?? null,
        }]);
      }
      return;
    }
    const updated = [...current];
    updated[idx] = { ...updated[idx], ...patch };
    this.#entries.set(updated);
  }

  #manifestKey(providerType: string): string {
    return manifestKey(this.#vaultId!, providerType);
  }

  /** An engine-less entry for a destination that needs a new sign-in. */
  async #authRequiredEntry(
    primaryDir: FileSystemDirectoryHandle,
    providerType: string,
  ): Promise<EngineEntry> {
    const manifest = await this.#loadManifest(primaryDir, providerType).catch(() => undefined);
    return {
      engine: null!,
      providerType,
      status: 'auth-required',
      lastSynced: manifest?.lastSyncedAt || null,
    };
  }

  /**
   * The stored manifest for the open vault and one provider, if any.
   *
   * Carries a manifest over from the folder-name key it was stored under
   * before, once: only when nothing is stored under the vault's id yet, and
   * only when the old entry says it was written for that folder name (every
   * manifest of that era did). Two vaults in folders of the same name both
   * point at the same old entry; the first to open takes it, the other starts
   * empty. Empty is safe: the engine only deletes a path its manifest knows,
   * so with no base it deletes nothing on either side.
   */
  async #loadManifest(
    primaryDir: FileSystemDirectoryHandle,
    providerType: string,
  ): Promise<BackupManifest | undefined> {
    const key = this.#manifestKey(providerType);
    const stored = await this.#kv.get<BackupManifest>(key);
    if (stored) return stored;

    const legacyKey = legacyManifestKey(primaryDir.name, providerType);
    const legacy = await this.#kv.get<BackupManifest>(legacyKey);
    if (!legacy || legacy.vaultId !== primaryDir.name) return undefined;

    const moved: BackupManifest = { ...legacy, vaultId: this.#vaultId! };
    await this.#kv.set(key, moved);
    await this.#kv.del(legacyKey);
    return moved;
  }

  #listenOnlineOffline(): void {
    this.#removeOnlineOfflineListeners();

    // Snapshot connectivity as we start listening. The service is constructed at
    // app start but only initialized after unlock, and any online/offline
    // transition in between happened with no listener attached — so the
    // constructor's reading of navigator.onLine can be stale by now.
    this.#online.set(navigator.onLine);

    this.#now.set(Date.now());
    this.#clockTimer ??= setInterval(() => this.#now.set(Date.now()), CLOCK_TICK_MS);

    // Network events only affect cloud engines. A local-folder backup is a
    // folder whose health is unrelated to connectivity — and, crucially, an
    // 'online' event must never launder a genuine local 'error' back to 'idle',
    // which would hide the reconnect prompt while the folder is still detached.
    this.#offlineHandler = () => {
      this.#online.set(false);
      this.#entries.set(this.#entries().map(e =>
        e.providerType !== 'local' && e.status !== 'auth-required' && e.status !== 'access-revoked'
          ? { ...e, status: 'offline' as BackupStatus }
          : e,
      ));
    };

    this.#onlineHandler = () => {
      this.#online.set(true);
      this.#entries.set(this.#entries().map(e =>
        e.providerType !== 'local' && e.status === 'offline' ? { ...e, status: 'idle' as BackupStatus } : e,
      ));

      // If the unlock probe couldn't reach the remote side, this is the first
      // moment it can. Same probe, finally able to run — not a new trigger, so
      // it fires once and then stays quiet.
      if (this.#remoteProbePending) {
        this.#remoteProbePending = false;
        void this.checkFreshness({ includeRemote: true });
      }
    };

    window.addEventListener('offline', this.#offlineHandler);
    window.addEventListener('online', this.#onlineHandler);
  }

  #removeOnlineOfflineListeners(): void {
    if (this.#clockTimer) {
      clearInterval(this.#clockTimer);
      this.#clockTimer = null;
    }
    if (this.#offlineHandler) {
      window.removeEventListener('offline', this.#offlineHandler);
      this.#offlineHandler = null;
    }
    if (this.#onlineHandler) {
      window.removeEventListener('online', this.#onlineHandler);
      this.#onlineHandler = null;
    }
  }

  #createEmptyManifest(backupType: string): BackupManifest {
    return {
      version: 1,
      vaultId: this.#vaultId!,
      backupType,
      files: {},
      lastSyncedAt: '',
    };
  }
}
