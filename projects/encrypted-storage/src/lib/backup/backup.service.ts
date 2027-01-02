import { Injectable, Signal, signal, computed, inject } from '@angular/core';
import { PersistenceService } from '@birch-ave/encrypted-storage/local-file-vault';
import { StorageService } from '../storage/storage.service';
import { VaultBackup } from '../vault.types';
import { RunQueue, runKey } from '../run-queue';
import { VaultWriteLock } from '../vault-write-lock';
import { BackupEngine, FileMerger, FileVerifier } from './backup-engine';
import {
  BackupDrift,
  BackupFileEntry,
  BackupFreshness,
  BackupManifest,
  BackupProgress,
  BackupResult,
  BackupStatus,
  DeletionSide,
  FreshnessState,
  ProviderBackupState,
  RunSize,
  needsNetwork,
  STALE_AFTER_MS,
  SyncRunOptions,
  type HeldDeletions,
  type RunAnswer,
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
 * How long the first run after an unlock waits for one of the same vault that
 * was still going when it was locked. Every request to a cloud has a time limit,
 * so this is only for one that hangs all the same.
 */
const LEFTOVER_RUN_TIMEOUT_MS = 2 * 60_000;

/** The files several devices write, each replacing what the other uploaded. */
const SHARED_FILES = ['manifest.enc', 'assets.enc', 'vault.json'];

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

/** What ties an engine to this service, and lets the service let go of it. */
interface EngineLink {
  /** Stops the run the engine is in. */
  abort: AbortController;
  /** True once what the engine knows no longer counts: its manifest is not stored any more. */
  retired: boolean;
  /** Where its manifest is stored, and the vault it is for. */
  key: string;
  vaultId: string;
}

/** A run that was still going when its vault was closed or its engines were replaced. */
interface LeftoverRun {
  done: Promise<unknown>;
  links: EngineLink[];
}

interface EngineEntry {
  engine: BackupEngine;
  /** Missing, like the engine, for a destination that has none. */
  link?: EngineLink;
  /** Started with an empty manifest on purpose: no stored one may take its place. */
  fresh?: boolean;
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
   * Deletions made in the vault held back for the user, and documents that could
   * not be brought back yet (`resolveHeldDeletions` with `'outgoing'`).
   */
  heldOutgoing: number;
  /**
   * What the last run would have copied, when that was over its limit
   * (`SyncRunOptions.limit`) and it changed nothing. The rest of the report is then
   * still the one of the run before.
   */
  exceeded: RunSize | null;
  /**
   * Files that differed on both sides and could not be merged, so the vault's
   * copy replaced the backup's. The replaced copy is in the vault's trash.
   */
  conflicts: string[];
}

/** `manifest` with these documents among those whose deletion the user confirmed. */
function withApproved(manifest: BackupManifest, documentIds: readonly string[]): BackupManifest {
  if (!documentIds.length) return manifest;
  return {
    ...manifest,
    approvedDeletions: [...new Set([...(manifest.approvedDeletions ?? []), ...documentIds])],
  };
}

/** The report of a run that had nothing to say. */
const EMPTY_REPORT: SyncReport = {
  trashed: 0,
  rejected: [],
  damaged: [],
  held: 0,
  heldOutgoing: 0,
  exceeded: null,
  conflicts: [],
};

@Injectable({ providedIn: 'root' })
export class BackupService {
  #kv = inject(PersistenceService);
  #storage = inject(StorageService);
  #writeLock = inject(VaultWriteLock);

  #entries = signal<EngineEntry[]>([]);
  /** Stable id of the open vault (`vaultIdOf`); what its manifests are keyed by. */
  #vaultId: string | null = null;
  /**
   * Keeps two runs off the same engines and manifests. An entry's displayed
   * status could not: the online/offline handlers rewrite it while a run is
   * going, so a 'running' entry can read 'offline' or 'idle' long before its
   * engine is done. One queue per unlocked vault.
   */
  #runs = new RunQueue<boolean>(false);
  /** The run in progress for the open vault, if any. */
  #inFlight: Promise<boolean> | null = null;
  /** By vault id. The next run of that vault waits for it; see `#awaitLeftover`. */
  #leftovers = new Map<string, LeftoverRun>();
  /** Aborted when the open vault is closed or opened again; ends a wait for a leftover run. */
  #closing = new AbortController();
  /** One at a time: whoever reads a stored manifest in order to write it back. */
  #manifestWrites = new VaultWriteLock();
  /** The held deletions each destination last reported, by provider type. */
  readonly #reportedHolds = new Map<string, HeldDeletions>();
  /** Deletions confirmed while there were no engines to tell yet. */
  #approvedEarly: string[] = [];
  /** While the engines of the open vault are built again. A run that starts then waits. */
  #settingUp: Promise<void> | null = null;
  /** Every destination of the open vault, also one without an engine. */
  #destinations = new Set<string>();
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
    Object.values(this.#reports()).some(
      r => r.held > 0 || r.heldOutgoing > 0 || r.rejected.length > 0 || r.damaged.length > 0,
    ),
  );

  #localChanges = signal(0);
  /**
   * Goes up by one with every change the app makes to the vault
   * (`VaultService.notifyVaultMutated`), also without a destination. Not with what
   * a run writes into it. Never reset: compare with an earlier value.
   */
  readonly localChanges: Signal<number> = this.#localChanges.asReadonly();

  #indexUploads = signal(0);
  /**
   * Goes up by one when a run wrote `manifest.enc`, `assets.enc` or `vault.json` to
   * a backup. An upload replaces what is there without a check, so a device that
   * uploads at the same moment can undo it. Only this device can put its entries
   * back then, with one more run soon after. Never reset.
   */
  readonly indexUploads: Signal<number> = this.#indexUploads.asReadonly();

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
    const settingUp = this.#initialize(primaryDir, vaultId, backups, sync, authRequired);
    const settled = settingUp.catch(() => {});
    this.#settingUp = settled;
    try {
      await settingUp;
    } finally {
      if (this.#settingUp === settled) this.#settingUp = null;
    }
  }

  async #initialize(
    primaryDir: FileSystemDirectoryHandle,
    vaultId: string,
    backups: VaultBackup[],
    sync: SyncOptions,
    authRequired: string[],
  ): Promise<void> {
    // Confirmed after the unlock, before this call. stop() forgets them.
    const approvedEarly = this.#approvedEarly;
    // The same vault again, as after a key change: calls that wait for a run stay.
    if (this.#vaultId === vaultId) this.#reset();
    else this.stop();

    this.#approvedEarly = approvedEarly;
    this.#vaultId = vaultId;
    this.#sync = sync;
    this.#destinations = new Set([...backups.map(b => b.providerType), ...authRequired]);

    const entries: EngineEntry[] = [];
    for (const backup of backups) {
      try {
        const provider = this.#storage.get(backup.providerType);
        const backupDir = await provider.restore(backup.providerConfig);
        const manifest = await this.#loadManifest(primaryDir, backup.providerType)
          ?? this.#createEmptyManifest(backup.providerType);
        entries.push({
          ...this.#createEngine(primaryDir, backupDir, manifest, backup.providerType),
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
    if (this.#vaultId === vaultId) {
      const early = this.#approvedEarly;
      this.#approvedEarly = [];
      await this.#approve(early);
    }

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
    this.#destinations.add(backup.providerType);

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
      const key = manifestKey(vaultId, backup.providerType);
      this.#retire(key);
      // What is stored describes the folder before this one.
      if (opts?.resetManifest) this.#reportedHolds.delete(backup.providerType);
      if (opts?.resetManifest) await this.#manifestWrites.run(() => this.#kv.del(key));
      // Locked meanwhile.
      if (this.#vaultId !== vaultId) return false;

      const entry: EngineEntry = {
        ...this.#createEngine(primaryDir, backupDir, manifest, backup.providerType),
        fresh: !!opts?.resetManifest,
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
    if (key) this.#retire(key);
    this.#destinations.delete(providerType);
    this.#reportedHolds.delete(providerType);
    this.#entries.set(this.#entries().filter(e => e.providerType !== providerType));
    const { [providerType]: _removed, ...rest } = this.#drift();
    this.#drift.set(rest);
    this.#setReport(providerType, null);
    if (!this.#entries().length) this.stop();
    if (key) await this.#manifestWrites.run(() => this.#kv.del(key));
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
   * One run at a time. A call made while another is going waits for it and then
   * does its own; calls that wait and ask for the same share one run. One that
   * still waits when the vault is locked resolves without running.
   *
   * `answer` is for a caller that waits before this call or repeats it, see
   * {@link currentQuestion}.
   */
  async runBackup(
    providerType?: string,
    opts: SyncRunOptions = {},
    answer: RunAnswer = this.currentQuestion(),
  ): Promise<boolean> {
    const runs = this.#runs;
    return runs.run(runKey(providerType, opts, answer), async () => {
      let changedLocally = false;
      for (;;) {
        await this.#settingUp;
        if (runs !== this.#runs) return changedLocally;
        const generation = this.#generation;
        const run = this.#runEngines(e => !providerType || e.providerType === providerType, opts, answer);
        this.#inFlight = run;
        try {
          if (await run) changedLocally = true;
        } finally {
          // stop() may have let go of this run already, and the next vault started its own.
          if (this.#inFlight === run) this.#inFlight = null;
        }
        // Cut short because the same vault was set up again, as after a key change.
        // Its caller, and the answer it may carry, get a whole run on the new engines.
        const cutShort = generation !== this.#generation && runs === this.#runs;
        if (!cutShort || opts.signal?.aborted) return changedLocally;
      }
    });
  }

  /**
   * What an answer given now is about: the deletions each destination last
   * reported as held. A run that is going may add to them, and a run can be
   * repeated. Take this when the user answers, and pass it to every run the
   * answer leads to, so it covers what they were asked about, once.
   */
  currentQuestion(): RunAnswer {
    return { asked: Object.fromEntries(this.#reportedHolds), given: new Set() };
  }

  /**
   * Answers a mass deletion a run held back for one destination. Runs that
   * destination once; resolves like `runBackup`.
   *
   * For `incoming`, deletions made in the backup: `apply` carries them into the
   * vault (into its trash), `keep` keeps the vault's files and puts them back into
   * the backup. For `outgoing`, deletions made in the vault: `apply` deletes the
   * documents in the backup as well, `keep` brings them back from it.
   *
   * Answers only for the documents the user was asked about.
   */
  resolveHeldDeletions(
    providerType: string,
    choice: 'apply' | 'keep',
    side: DeletionSide = 'incoming',
  ): Promise<boolean> {
    return this.runBackup(
      providerType,
      side === 'outgoing' ? { outgoingDeletion: choice } : { massDeletion: choice },
    );
  }

  /**
   * The user confirmed deleting these documents. Call it before they are deleted:
   * however many they are, no run will ask about them. Stored for every
   * destination before it resolves, so it holds when the vault is locked next.
   *
   * Does nothing for a reader, whose deletions go nowhere, and for a local
   * mirror, which never asks.
   */
  async approveDeletions(documentIds: readonly string[]): Promise<void> {
    // The engines get them once they are there. What is stored has them at once.
    if (!this.#vaultId || this.#settingUp) this.#approvedEarly.push(...documentIds);
    await this.#approve(documentIds);
  }

  async #approve(documentIds: readonly string[]): Promise<void> {
    if (!this.#vaultId || this.#sync.readOnly || !documentIds.length) return;
    const entries = this.#entries();
    const vaultId = this.#vaultId;
    const key = (type: string) => manifestKey(vaultId, type);
    await Promise.all(
      [...this.#destinations].filter(type => type !== 'local').map(async type => {
        try {
          const { engine, link } = entries.find(e => e.providerType === type) ?? {};
          const manifest = engine?.approveDeletions(documentIds);
          // Without an engine, as while a new sign-in is needed, and while a run from
          // before a lock may still store what it did, only the list is changed.
          if (manifest && link && !this.#leftovers.has(link.vaultId)) {
            await this.#storeManifest(link, manifest);
          } else {
            await this.#approveStored(key(type), documentIds);
          }
        } catch (e) {
          // At worst the user is asked once more.
          console.warn(`[BackupService] Could not store confirmed deletions for "${type}":`, e);
        }
      }),
    );
  }

  #approveStored(key: string, documentIds: readonly string[]): Promise<void> {
    return this.#manifestWrites.run(async () => {
      const stored = await this.#kv.get<BackupManifest>(key);
      // Never synced, so there is nothing a deletion could be carried over to.
      if (stored) await this.#kv.set(key, withApproved(stored, documentIds));
    });
  }

  /**
   * Shared engine loop. `filter` decides which engines participate. Returns
   * whether any engine wrote into the vault. Only ever entered through
   * `runBackup`, which keeps it to one at a time.
   */
  async #runEngines(
    filter: (entry: EngineEntry) => boolean,
    opts: SyncRunOptions,
    answer: RunAnswer,
  ): Promise<boolean> {
    if (opts.signal?.aborted || !this.#entries().some(filter)) return false;

    // Captured up front: a logout mid-run moves both on, and this run's
    // manifests still belong to the vault it started on.
    const vaultId = this.#vaultId!;
    const generation = this.#generation;
    const current = () => generation === this.#generation;

    let changedLocally = false;
    let uploadedIndex = false;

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
      await this.#awaitLeftover(vaultId, current, opts.signal);
      for (const entry of toRun) {
        if (!current()) break;
        // Removed or replaced while it waited its turn.
        if (!entry.engine || entry.link?.retired) continue;
        const outcome = await this.#runEngine(entry, current, opts, answer);
        if (outcome.changedLocally) changedLocally = true;
        if (outcome.uploadedIndex) uploadedIndex = true;
      }
    } catch (e) {
      console.error('[BackupService] The state a run before the lock left could not be read:', e);
      if (!current()) return changedLocally;
      for (const { providerType } of toRun) {
        this.#updateEntry(providerType, { status: 'error', progress: null });
      }
    } finally {
      if (current()) this.#syncing = false;
    }
    // Also when the engines were built again meanwhile: the run that follows finds
    // the file uploaded and would not report it.
    if (uploadedIndex && this.#vaultId === vaultId) this.#indexUploads.update(n => n + 1);
    if (!current()) return changedLocally;

    // Re-probe both sides. A local-only pass would keep the *previous* remote
    // count (see `#runCheck`) — which is exactly the drift this run just
    // cleared, so the UI would sit on a stale "n not backed up" that syncing
    // again never moves. The extra listing is warm and worth it.
    await this.checkFreshness({ includeRemote: true });

    return changedLocally;
  }

  /**
   * Runs one engine and records the outcome. `current` turns false once the
   * vault this run started on is closed: the manifest is still saved under that
   * vault's id, but the entries now belong to the next vault and are left alone.
   * They are as well when the destination was removed or replaced meanwhile.
   */
  async #runEngine(
    entry: EngineEntry,
    current: () => boolean,
    opts: SyncRunOptions,
    answer: RunAnswer,
  ): Promise<{ changedLocally: boolean; uploadedIndex: boolean }> {
    const outcome = { changedLocally: false, uploadedIndex: false };
    const { providerType, engine } = entry;
    const link = entry.link!;
    const mine = () => current() && !link.retired;
    // Stopped by the caller, or by this service when it lets go of the engine.
    const abort = new AbortController();
    const given = answer.given.has(providerType) ? { massDeletion: undefined, outgoingDeletion: undefined } : {};
    const signals = [opts.signal, link.abort.signal].filter(s => !!s);
    const onAbort = () => abort.abort();
    for (const signal of signals) {
      if (signal.aborted) onAbort();
      signal.addEventListener('abort', onAbort);
    }
    try {
      // Every path reports in, and an unchanged file takes microseconds — so
      // publish at most a few times a second rather than once per file, but
      // always the final count.
      let lastPublished = 0;
      const result = await engine.sync(progress => {
        const now = Date.now();
        if (progress.done < progress.total && now - lastPublished < PROGRESS_THROTTLE_MS) return;
        lastPublished = now;
        if (mine()) this.#updateEntry(providerType, { progress });
      }, { ...opts, ...given, signal: abort.signal }, answer.asked[providerType] ?? {});

      outcome.changedLocally = result.pulled.length > 0 || result.merged.length > 0;
      outcome.uploadedIndex = [...result.pushed, ...result.merged].some(p => SHARED_FILES.includes(p));
      // Left as it was by a run that changed nothing. What is stored may be newer
      // then: a run from before a lock can still be writing it.
      const untouched = result.exceeded || (result.aborted && !engine.deletionsCounted);
      if (!untouched) await this.#storeManifest(link, engine.getManifest());
      if (mine()) {
        this.#record(providerType, engine, result, opts);
        this.#reportedHolds.set(providerType, engine.getManifest().heldDeletions ?? {});
      }
    } catch (e) {
      if (!mine()) return outcome;
      if (e instanceof DriveAccessRevokedError) {
        console.warn(`[BackupService] Access revoked for "${providerType}":`, e.message);
        this.#updateEntry(providerType, { status: 'access-revoked', progress: null });
        return outcome;
      }
      console.error(`[BackupService] Backup engine error for "${providerType}":`, e);
      this.#updateEntry(providerType, { status: this.#failed(providerType), progress: null });
    } finally {
      if (engine.deletionsCounted) answer.given.add(providerType);
      for (const signal of signals) signal.removeEventListener('abort', onAbort);
    }
    return outcome;
  }

  /**
   * The status after a run that did not get through. Without a connection that
   * is no fault of the backup: 'offline' ends by itself when the network is back,
   * 'error' would stay.
   */
  #failed(providerType: string): BackupStatus {
    return needsNetwork(providerType) && !navigator.onLine ? 'offline' : 'error';
  }

  /** Publishes what a run that came to its end, or was stopped, has to say. */
  #record(providerType: string, engine: BackupEngine, result: BackupResult, opts: SyncRunOptions): void {
    const settle = (status: BackupStatus) => this.#updateEntry(providerType, { status, progress: null });
    const stopped = () => settle(needsNetwork(providerType) && !navigator.onLine ? 'offline' : 'idle');

    if (result.exceeded) {
      const previous = this.#reports()[providerType] ?? EMPTY_REPORT;
      this.#setReport(providerType, { ...previous, exceeded: result.exceeded });
      settle('idle');
      return;
    }
    const { trashed, rejected, held, heldOutgoing, damaged, conflicts, errors, aborted } = result;

    if (opts.only === 'descriptor') {
      const arrived = !errors.length && !rejected.length && (!damaged.length || result.pushed.length > 0);
      if (aborted) stopped();
      else settle(arrived ? 'idle' : this.#failed(providerType));
      return;
    }
    // Stopped before it knew anything.
    if (aborted && !engine.deletionsCounted) {
      stopped();
      return;
    }

    // A conflict is not an error: the run completed and the vault kept its
    // copy. But in a shared vault it means somebody's edit was replaced, so
    // it is reported like everything else the user should know about.
    const unsettled = [rejected, held, heldOutgoing, damaged, conflicts].some(paths => paths.length > 0);
    const report = unsettled || trashed.length > 0;
    if (report) {
      console.warn(`[BackupService] "${providerType}":`, {
        trashed,
        rejected,
        held,
        heldOutgoing,
        damaged,
        conflicts,
      });
    }
    this.#setReport(
      providerType,
      report
        ? {
            trashed: trashed.length,
            rejected: [...rejected],
            damaged: [...damaged],
            held: held.length,
            heldOutgoing: heldOutgoing.length,
            exceeded: null,
            conflicts: [...conflicts],
          }
        : null,
    );

    if (aborted) {
      stopped();
    } else if (errors.length) {
      settle(this.#failed(providerType));
    } else if (unsettled) {
      // Not a failure, but not in sync either: the report says why, and the
      // last good time stays what it was.
      settle('idle');
    } else {
      this.#updateEntry(providerType, {
        status: 'idle',
        progress: null,
        lastSynced: new Date().toISOString(),
      });
    }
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
   *
   * Also counts the change in `localChanges`.
   */
  scheduleFreshnessCheck(): void {
    this.#localChanges.update(n => n + 1);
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

  /**
   * Stops backup state tracking, and the run that is going after the file it is
   * copying. Calls that wait for a run resolve without one. Called on logout.
   */
  stop(): void {
    this.#reset();
    // Nothing asked or confirmed in this vault reaches the next one.
    this.#reportedHolds.clear();
    this.#approvedEarly = [];
    this.#runs.drop();
    // The run that is going keeps the old one busy; another vault does not wait for it.
    this.#runs = new RunQueue(false);
  }

  /** Lets go of the engines and everything known about them. */
  #reset(): void {
    const links = this.#entries().flatMap(e => e.link ?? []);
    for (const link of links) link.abort.abort();
    this.#closing.abort();
    this.#closing = new AbortController();
    if (this.#inFlight && this.#vaultId) {
      const earlier = this.#leftovers.get(this.#vaultId);
      this.#leftovers.set(this.#vaultId, {
        done: Promise.allSettled([earlier?.done, this.#inFlight]),
        links: [...(earlier?.links ?? []), ...links],
      });
    }
    this.#destinations.clear();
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
    // A run still going belongs to the vault being closed. It ends after its
    // current file, and no longer guards — or reports into — whatever opens next.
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
  ): { engine: BackupEngine; link: EngineLink } {
    // Taken now: a run may still be going when the next vault is open.
    const link: EngineLink = {
      abort: new AbortController(),
      retired: false,
      key: this.#manifestKey(providerType),
      vaultId: this.#vaultId!,
    };
    const engine = new BackupEngine(
      primaryDir,
      backupDir,
      manifest,
      providerType === 'local',
      !!this.#sync.readOnly,
      this.#sync.merger,
      this.#sync.verifier,
      (task) => this.#writeLock.run(task),
      (current) => this.#storeManifest(link, current),
    );
    // After an unlock the question is the stored one. Engines built again during a
    // session keep to what was last reported.
    if (!this.#reportedHolds.has(providerType)) this.#reportedHolds.set(providerType, manifest.heldDeletions ?? {});
    return { engine, link };
  }

  /**
   * Stores what an engine knows, unless it was let go of. One whose vault was
   * closed and opened again meanwhile no longer hears of deletions the user
   * confirmed since; those are in the stored manifest and stay.
   */
  #storeManifest(link: EngineLink, manifest: BackupManifest): Promise<void> {
    return this.#manifestWrites.run(async () => {
      if (link.retired) return;
      if (link.abort.signal.aborted && this.#leftovers.has(link.vaultId)) {
        const stored = await this.#kv.get<BackupManifest>(link.key);
        if (stored?.approvedDeletions) manifest = withApproved(manifest, stored.approvedDeletions);
      }
      await this.#kv.set(link.key, manifest);
    });
  }

  /**
   * Lets go of every engine whose manifest is stored under `key`, also one from
   * before a lock: its run stops, and its manifest is not stored any more.
   */
  #retire(key: string): void {
    const leftovers = [...this.#leftovers.values()].flatMap(l => l.links);
    for (const link of [...this.#entries().flatMap(e => e.link ?? []), ...leftovers]) {
      if (link.key !== key) continue;
      link.retired = true;
      link.abort.abort();
    }
  }

  /**
   * Waits for a run of this vault that was going when it was locked or its key
   * changed, then goes on with the manifests that run left. Two runs at once would
   * overwrite each other's, and a base that is missing uploads reads as changes of
   * another device.
   */
  async #awaitLeftover(vaultId: string, current: () => boolean, signal?: AbortSignal): Promise<void> {
    const leftover = this.#leftovers.get(vaultId);
    if (!leftover) return;
    const closing = this.#closing.signal;
    let ended = false;
    let timedOut = false;
    await new Promise<void>(resolve => {
      const timer = setTimeout(() => ((timedOut = true), resolve()), LEFTOVER_RUN_TIMEOUT_MS);
      void leftover.done.then(() => {
        ended = true;
        clearTimeout(timer);
        resolve();
      });
      for (const s of [closing, signal]) {
        s?.addEventListener('abort', () => (clearTimeout(timer), resolve()), { once: true });
      }
    });
    // Closed, or stopped by the caller: whoever runs next waits again.
    if (!current() || (!ended && !timedOut)) return;
    if (!ended) for (const link of leftover.links) link.retired = true;

    const found = new Map<BackupEngine, BackupManifest | undefined>();
    for (const { engine, providerType, fresh } of this.#entries()) {
      if (!engine || fresh) continue;
      found.set(engine, await this.#kv.get<BackupManifest>(manifestKey(vaultId, providerType)));
      if (!current()) return;
    }
    // Only now: a manifest that could not be read is tried again by the next run.
    this.#leftovers.delete(vaultId);
    for (const { engine, providerType } of this.#entries()) {
      const stored = found.get(engine);
      if (!stored) continue;
      engine.useManifest(withApproved(stored, engine.getManifest().approvedDeletions ?? []));
      this.#updateEntry(providerType, { lastSynced: stored.lastSyncedAt || null });
    }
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
