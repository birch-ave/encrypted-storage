import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { BackupService, type SyncOptions } from './backup.service';
import { BackupEngine } from './backup-engine';
import { copyBackupIntoVault } from './restore-copy';
import { STALE_AFTER_MS, type BackupManifest, type BackupResult, type SyncRunOptions } from './backup.types';

/** Mirrors CLOCK_TICK_MS in backup.service.ts. */
const CLOCK_TICK_MS = 60_000;

/** The stable id of the vault under test (`vaultIdOf`), which manifests are keyed by. */
const VAULT_ID = 'vault-id-primary';
import { PersistenceService } from '@birch-ave/encrypted-storage/local-file-vault';
import { StorageService } from '../storage/storage.service';
import { StorageProvider, ProviderConfig } from '../storage/storage-provider';
import { DriveAccessRevokedError } from '../storage/providers/google/gdrive-api.service';
import { VaultBackup } from '../vault.types';
import { VaultWriteLock } from '../vault-write-lock';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';

/**
 * Fakes used across these tests. `BackupService` interacts with:
 *   - `PersistenceService` for manifest get/set
 *   - `StorageService.get(type)` to resolve a provider
 *   - `provider.restore(config)` to get a `FileSystemDirectoryHandle`
 *   - `navigator.onLine` plus 'online'/'offline' window events
 */

class FakePersistence {
  store = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.store.get(key) as T | undefined;
  }
  async set<T>(key: string, value: T): Promise<void> {
    this.store.set(key, value);
  }
  async del(key: string): Promise<void> {
    this.store.delete(key);
  }
}

class FakeStorageProvider implements StorageProvider {
  readonly type: string;
  readonly displayName = 'Fake';
  readonly crossDevice = true;

  #dir: InMemoryDirectoryHandle;
  /** When non-null, `restore()` rejects with this — simulates auth or network error. */
  restoreError: Error | null = null;

  constructor(type: string, dir: InMemoryDirectoryHandle) {
    this.type = type;
    this.#dir = dir;
  }

  async connect(): Promise<FileSystemDirectoryHandle> {
    return this.#dir as unknown as FileSystemDirectoryHandle;
  }

  async restore(_config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    if (this.restoreError) throw this.restoreError;
    return this.#dir as unknown as FileSystemDirectoryHandle;
  }

  serialize(_handle: FileSystemDirectoryHandle): ProviderConfig {
    return { name: this.#dir.name };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    return a['name'] === b['name'];
  }

  async deleteVaultData(): Promise<void> {
    /* no-op */
  }
}

class FakeStorageService {
  #providers = new Map<string, StorageProvider>();
  register(p: StorageProvider): void {
    this.#providers.set(p.type, p);
  }
  get(type: string): StorageProvider {
    const p = this.#providers.get(type);
    if (!p) throw new Error(`Unknown storage provider: ${type}`);
    return p;
  }
}

function setOnline(online: boolean) {
  Object.defineProperty(window.navigator, 'onLine', {
    configurable: true,
    get: () => online,
  });
}

describe('BackupService', () => {
  let service: BackupService;
  let persistence: FakePersistence;
  let storage: FakeStorageService;
  let primary: InMemoryDirectoryHandle;
  let backupDir: InMemoryDirectoryHandle;
  let provider: FakeStorageProvider;

  beforeEach(() => {
    persistence = new FakePersistence();
    storage = new FakeStorageService();
    primary = new InMemoryDirectoryHandle('vault-primary');
    backupDir = new InMemoryDirectoryHandle('backup-1');
    provider = new FakeStorageProvider('fake', backupDir);
    storage.register(provider);
    setOnline(true);

    TestBed.configureTestingModule({
      providers: [
        BackupService,
        { provide: PersistenceService, useValue: persistence },
        { provide: StorageService, useValue: storage },
      ],
    });
    service = TestBed.inject(BackupService);
  });

  afterEach(() => {
    service.stop();
    vi.useRealTimers();
  });

  function backup(type = 'fake'): VaultBackup {
    return { providerType: type, providerConfig: { name: 'backup-1' } };
  }

  it('initialize with no backups leaves providerStates empty', async () => {
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    expect(service.providerStates()).toEqual([]);
    expect(service.isBackingUp()).toBe(false);
  });

  it('addEngine registers a provider entry in idle state', async () => {
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, backup());

    const states = service.providerStates();
    expect(states).toHaveLength(1);
    expect(states[0]).toMatchObject({ providerType: 'fake', status: 'idle' });
  });

  it('runBackup pushes new primary files to the backup and persists the manifest', async () => {
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    await service.runBackup();

    expect(await backupDir.readFile('doc.enc')).toBe('hello');
    const states = service.providerStates();
    expect(states[0].status).toBe('idle');
    expect(states[0].lastSynced).toBeTruthy();

    const manifestKey = `backup-manifest-${VAULT_ID}-fake`;
    const persisted = persistence.store.get(manifestKey) as { files: Record<string, unknown> } | undefined;
    expect(persisted).toBeDefined();
    expect(persisted!.files['doc.enc']).toBeDefined();
  });

  it('runBackup reports no local change when the run only pushed', async () => {
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    expect(await service.runBackup()).toBe(false);
  });

  it('runBackup reports a local change when it pulled a file into the vault', async () => {
    // What the caller does with this: a pulled file means the vault's own
    // manifest may now list documents the open session has never read, so it
    // has to reload rather than keep showing the list it unlocked with.
    backupDir.addFile('from-peer.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    expect(await service.runBackup()).toBe(true);
    expect(await primary.readFile('from-peer.enc')).toBe('hello');
  });

  it('runBackup with a provider type runs only that provider', async () => {
    // The first sync right after connecting a destination targets one provider,
    // so the others must stay untouched.
    const otherDir = new InMemoryDirectoryHandle('backup-2');
    storage.register(new FakeStorageProvider('other', otherDir));
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [
      backup(),
      { providerType: 'other', providerConfig: { name: 'backup-2' } },
    ]);

    await service.runBackup('other');

    expect(await otherDir.readFile('doc.enc')).toBe('hello');
    expect(backupDir.hasFile('doc.enc')).toBe(false);
    expect(service.providerStates().find(s => s.providerType === 'other')?.lastSynced).toBeTruthy();
    expect(service.providerStates().find(s => s.providerType === 'fake')?.lastSynced).toBeNull();
  });

  it('runBackup marks all providers offline when navigator is offline', async () => {
    setOnline(false);
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    await service.runBackup();

    expect(service.providerStates()[0].status).toBe('offline');
    expect(backupDir.hasFile('doc.enc')).toBe(false);
  });

  it('runBackup is a no-op while another run is in progress', async () => {
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    const first = service.runBackup();
    // Immediately fire a second call while the first is still pending —
    // the guard should make it return without scheduling another sync.
    const second = service.runBackup();
    await Promise.all([first, second]);

    expect(await backupDir.readFile('doc.enc')).toBe('hello');
    expect(service.providerStates()[0].status).toBe('idle');
  });

  it('runBackup sets access-revoked status when the directory walk throws DriveAccessRevokedError', async () => {
    // BackupEngine.sync() catches per-file errors but lets directory-listing
    // errors propagate, so we make the backup dir's async iterator throw.
    const exploding = new InMemoryDirectoryHandle('explode');
    (exploding as any)[Symbol.asyncIterator] = async function* () {
      throw new DriveAccessRevokedError(401, 'revoked');
      // eslint-disable-next-line @typescript-eslint/no-unreachable
      yield;
    };
    storage.register(new FakeStorageProvider('exploding', exploding));

    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, {
      providerType: 'exploding',
      providerConfig: { name: 'explode' },
    });

    primary.addFile('doc.enc', 'hello');
    await service.runBackup();

    const state = service.providerStates().find(s => s.providerType === 'exploding');
    expect(state?.status).toBe('access-revoked');
  });

  it('runBackup sets error status when the engine reports per-file failures', async () => {
    // Provider returns a backup dir whose getFileHandle throws — engine catches
    // per-file errors and pushes them into result.errors, which makes the
    // service flip the entry to 'error'.
    const flakey = new InMemoryDirectoryHandle('flakey');
    flakey.getFileHandle = (async () => {
      throw new Error('write failed');
    }) as unknown as InMemoryDirectoryHandle['getFileHandle'];
    storage.register(new FakeStorageProvider('flakey', flakey));

    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, {
      providerType: 'flakey',
      providerConfig: { name: 'flakey' },
    });

    primary.addFile('doc.enc', 'hello');
    await service.runBackup();

    const state = service.providerStates().find(s => s.providerType === 'flakey');
    expect(state?.status).toBe('error');
  });

  it('keeps a local-folder error across an offline/online cycle (no laundering to idle)', async () => {
    // A local-folder backup's health is independent of the network. A genuine
    // error must survive a connectivity blip so the reconnect prompt keeps
    // showing — previously an 'online' event reset it to 'idle' ("Backed up")
    // with no way to reconnect.
    const lostFolder = new InMemoryDirectoryHandle('folder');
    lostFolder.getFileHandle = (async () => {
      throw new Error('backup folder no longer reachable');
    }) as unknown as InMemoryDirectoryHandle['getFileHandle'];
    storage.register(new FakeStorageProvider('local', lostFolder));

    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, {
      providerType: 'local',
      providerConfig: { name: 'folder' },
    });

    primary.addFile('doc.enc', 'hello');
    await service.runBackup();
    expect(service.providerStates().find(s => s.providerType === 'local')?.status).toBe('error');

    // A network drop and recovery must not touch a local-folder backup.
    setOnline(false);
    window.dispatchEvent(new Event('offline'));
    setOnline(true);
    window.dispatchEvent(new Event('online'));

    expect(service.providerStates().find(s => s.providerType === 'local')?.status).toBe('error');
  });

  it('a local-folder backup still runs while offline (connectivity is irrelevant to it)', async () => {
    storage.register(new FakeStorageProvider('local', backupDir));
    setOnline(false);
    primary.addFile('doc.enc', 'hello');
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, backup('local'));

    await service.runBackup();

    expect(await backupDir.readFile('doc.enc')).toBe('hello');
    expect(service.providerStates().find(s => s.providerType === 'local')?.status).toBe('idle');
  });

  it('addEngine clears an auth-required placeholder once the destination opens', async () => {
    // What a cloud provider whose token could not be activated at unlock leaves
    // behind: a status, no engine. Re-authenticating has to replace it, or the
    // Re-authenticate button stays on screen however often the user presses it.
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    service.setProviderStatus('fake', 'auth-required');
    expect(service.providerStates()[0].status).toBe('auth-required');

    const added = await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, backup());

    expect(added).toBe(true);
    expect(service.providerStates()).toHaveLength(1);
    expect(service.providerStates()[0]).toMatchObject({ providerType: 'fake', status: 'idle' });
  });

  it('initialize gives an auth-required provider the date of its last backup', async () => {
    // A restored vault is in step with its backup the moment it lands. A
    // sign-in that has to be redone must not also claim it was never backed up.
    await service.seedManifest(VAULT_ID, 'google', {});
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [], {}, [
      'google',
    ]);

    const [state] = service.providerStates();
    expect(state).toMatchObject({ providerType: 'google', status: 'auth-required' });
    expect(state.lastSynced).toBeTruthy();
    expect(service.freshness().state).not.toBe('never');
    expect(service.freshness().lastSynced).toBe(state.lastSynced);
  });

  it('initialize leaves lastSynced empty for an auth-required provider never backed up', async () => {
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [], {}, [
      'google',
    ]);

    expect(service.providerStates()[0]).toMatchObject({ status: 'auth-required', lastSynced: null });
    expect(service.freshness().state).toBe('never');
  });

  it('initialize keeps the last backup date of a local folder it cannot open', async () => {
    const lost = new FakeStorageProvider('local', backupDir);
    lost.restoreError = new Error('folder gone');
    storage.register(lost);
    await service.seedManifest(VAULT_ID, 'local', {});

    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup('local')]);

    const [state] = service.providerStates();
    expect(state).toMatchObject({ providerType: 'local', status: 'auth-required' });
    expect(state.lastSynced).toBeTruthy();
  });

  it('addEngine reports failure and leaves auth-required in place', async () => {
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    service.setProviderStatus('fake', 'auth-required');
    provider.restoreError = new Error('auth required');

    const added = await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, backup());

    expect(added).toBe(false);
    expect(service.providerStates()[0].status).toBe('auth-required');
  });

  it('addEngine then removeEngine removes the provider state', async () => {
    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, []);
    await service.addEngine(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, backup());
    expect(service.providerStates()).toHaveLength(1);

    await service.removeEngine('fake');
    expect(service.providerStates()).toHaveLength(0);
  });

  it('initialize swallows provider.restore() errors and skips that engine', async () => {
    provider.restoreError = new Error('auth required');

    await service.initialize(primary as unknown as FileSystemDirectoryHandle, VAULT_ID, [backup()]);

    // Failed restore => no entry registered, runBackup is a no-op.
    expect(service.providerStates()).toEqual([]);
    await service.runBackup();
    expect(backupDir.hasFile('doc.enc')).toBe(false);
  });

  // -------------------------------------------------------------------------
  // Freshness
  // -------------------------------------------------------------------------

  describe('freshness', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;

    it('is unknown before anything is configured', () => {
      expect(service.freshness().state).toBe('unknown');
    });

    it('is never while a destination has not completed a backup', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);

      expect(service.freshness().state).toBe('never');
    });

    it('is clean right after a successful run', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);

      await service.runBackup();

      const fresh = service.freshness();
      expect(fresh.state).toBe('clean');
      expect(fresh.pendingCount).toBe(0);
      expect(fresh.lastSynced).toBeTruthy();
      expect(fresh.checkedAt).toBeTruthy();
    });

    describe('after a restore', () => {
      const write = async (handle: FileSystemFileHandle, data: ArrayBuffer) => {
        const writable = await handle.createWritable();
        await writable.write(data);
        await writable.close();
      };

      async function restore() {
        backupDir.addFile('vault.json', '{"version":1}');
        backupDir.addFile('gdrive-token.enc', 'device-only');
        (await backupDir.getDirectoryHandle('docs', { create: true })).addFile('a.enc', 'hello');

        const copied = await copyBackupIntoVault(asHandle(backupDir), asHandle(primary), write);
        await service.seedManifest(VAULT_ID, 'fake', copied);
        return copied;
      }

      it('copies every file but records only the ones a backup tracks', async () => {
        const copied = await restore();

        expect(await primary.readFile('vault.json')).toBe('{"version":1}');
        expect(await primary.readFile('gdrive-token.enc')).toBe('device-only');
        expect(await (await primary.getDirectoryHandle('docs')).readFile('a.enc')).toBe('hello');
        expect(Object.keys(copied).sort()).toEqual(['docs/a.enc', 'vault.json']);
      });

      it('opens as clean, with nothing pending on either side', async () => {
        await restore();

        await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
        await service.checkFreshness({ includeRemote: true });

        const fresh = service.freshness();
        expect(fresh.state).toBe('clean');
        expect(fresh.pendingCount).toBe(0);
        expect(fresh.lastSynced).toBeTruthy();
        expect(service.driftByProvider()['fake']).toMatchObject({ localPending: 0, remotePending: 0 });
      });

      it('still notices a change made after the restore', async () => {
        await restore();
        primary.addFile('new.enc', 'fresh');

        await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
        await service.checkFreshness({ includeRemote: true });

        expect(service.freshness()).toMatchObject({ state: 'pending', pendingCount: 1 });
      });
    });

    it('is pending once the vault changes after a backup', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
      await service.runBackup();

      primary.addFile('another.enc', 'fresh');
      await service.checkFreshness({ includeRemote: true });

      const fresh = service.freshness();
      expect(fresh.state).toBe('pending');
      expect(fresh.pendingCount).toBe(1);
      expect(fresh.oldestPendingAt).toBeTruthy();
    });

    it('escalates to stale once the pending change ages past the threshold', async () => {
      // Fake timers must be installed before initialize(), so the service's
      // internal clock tick is a fake interval we can drive.
      vi.useFakeTimers({ shouldAdvanceTime: true });

      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
      await service.runBackup();
      primary.addFile('another.enc', 'fresh');
      await service.checkFreshness({ includeRemote: true });
      expect(service.freshness().state).toBe('pending');

      // Advancing moves the clock *and* fires the tick, which is what lets the
      // computed re-read it — without the tick a pending backup would never age.
      vi.advanceTimersByTime(STALE_AFTER_MS + CLOCK_TICK_MS);

      expect(service.freshness().state).toBe('stale');
    });

    it('counts a backup-side deletion as pending', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
      await service.runBackup();

      await backupDir.removeEntry('doc.enc');
      await service.checkFreshness({ includeRemote: true });

      expect(service.freshness().pendingCount).toBe(1);
    });

    it('resets to unknown on stop', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()]);
      await service.runBackup();
      expect(service.freshness().state).toBe('clean');

      service.stop();

      expect(service.freshness().state).toBe('unknown');
      expect(service.freshness().checkedAt).toBeNull();
    });
  });

  describe('freshness while offline', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;

    /** A cloud-ish provider: anything that isn't 'local' needs the network. */
    function cloudBackup(): VaultBackup {
      return { providerType: 'google', providerConfig: { name: 'backup-1' } };
    }

    beforeEach(() => {
      storage.register(new FakeStorageProvider('google', backupDir));
    });

    it('never touches the backup side and reports the local truth', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();

      setOnline(false);
      window.dispatchEvent(new Event('offline'));

      // A backup-side deletion is invisible offline, but a local addition is not.
      await backupDir.removeEntry('doc.enc');
      primary.addFile('another.enc', 'fresh');
      await service.checkFreshness({ includeRemote: true });

      expect(service.isOffline()).toBe(true);
      expect(service.driftByProvider()['google'].localPending).toBe(1);
      // The deletion went unseen — the last known remote answer is carried
      // forward rather than re-measured or discarded.
      expect(service.driftByProvider()['google'].remotePending).toBe(0);
    });

    it('does not turn being offline into a fault', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();

      setOnline(false);
      window.dispatchEvent(new Event('offline'));
      await service.checkFreshness({ includeRemote: true });

      // 'offline' is a provider status, never a freshness state, and never an error.
      expect(service.freshness().state).toBe('clean');
      expect(service.providerStates()[0].status).toBe('offline');
    });

    it('runs the deferred unlock probe once when connectivity returns', async () => {
      primary.addFile('doc.enc', 'hello');
      setOnline(false);

      // Unlock offline: the probe is skipped, so backup-side drift is unknown.
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.checkFreshness({ includeRemote: true });
      expect(service.driftByProvider()['google'].remotePending).toBeNull();

      setOnline(true);
      window.dispatchEvent(new Event('online'));
      // The handler fires the probe without awaiting it; checkFreshness()
      // coalesces onto the in-flight one, so this waits for exactly that probe.
      await service.checkFreshness({ includeRemote: true });

      expect(service.driftByProvider()['google'].remotePending).not.toBeNull();
    });

    it('does not walk the remote for a provider with an auth fault', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();
      service.setProviderStatus('google', 'auth-required');

      await backupDir.removeEntry('doc.enc');
      await service.checkFreshness({ includeRemote: true });

      // A probe must never launder an auth fault into something else, and must
      // not have reached the backup side to notice the deletion.
      expect(service.providerStates()[0].status).toBe('auth-required');
      expect(service.driftByProvider()['google'].remotePending).toBe(0);
    });

    it('re-measures the backup side after a run, so a cleared count actually clears', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();

      // Drift the backup side behind the app's back, then let the probe see it.
      await backupDir.removeEntry('doc.enc');
      await service.checkFreshness({ includeRemote: true });
      expect(service.driftByProvider()['google'].remotePending).toBe(1);

      // The run restores it. A local-only recheck would carry the stale 1
      // forward for ever — the "2 not backed up that never goes away".
      await service.runBackup();

      expect(service.driftByProvider()['google'].remotePending).toBe(0);
      expect(service.freshness().pendingCount).toBe(0);
      expect(service.freshness().state).toBe('clean');
    });

    it('names the files behind the count', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();

      primary.addFile('fresh.enc', 'new');
      await service.checkFreshness({ includeRemote: true });

      expect(service.driftByProvider()['google'].items).toEqual([
        { path: 'fresh.enc', side: 'local', reason: 'added', blocked: false },
      ]);
    });

    it('keeps the last known remote reasons through a local-only recheck', async () => {
      primary.addFile('doc.enc', 'hello');
      await service.initialize(asHandle(primary), VAULT_ID, [cloudBackup()]);
      await service.runBackup();

      await backupDir.removeEntry('doc.enc');
      await service.checkFreshness({ includeRemote: true });

      setOnline(false);
      window.dispatchEvent(new Event('offline'));
      primary.addFile('fresh.enc', 'new');
      await service.checkFreshness({ includeRemote: true });

      const items = service.driftByProvider()['google'].items;
      expect(items).toContainEqual(
        expect.objectContaining({ path: 'doc.enc', side: 'remote', reason: 'removed' }),
      );
      expect(items).toContainEqual(
        expect.objectContaining({ path: 'fresh.enc', side: 'local', reason: 'added' }),
      );
    });

    it('a local-folder destination is probed in full even with no connectivity', async () => {
      storage.register(new FakeStorageProvider('local', backupDir));
      primary.addFile('doc.enc', 'hello');
      setOnline(false);

      await service.initialize(asHandle(primary), VAULT_ID, [backup('local')]);
      await service.checkFreshness({ includeRemote: true });

      // A folder on disk doesn't care about the network.
      expect(service.driftByProvider()['local'].remotePending).not.toBeNull();
    });
  });

  // -------------------------------------------------------------------------
  // Manifests are the vault's, by id — not its folder's, by name
  // -------------------------------------------------------------------------

  describe('manifest keys', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
    const VAULT_JSON = '{"version":3}';

    /** A vault folder called "Papers" — the name both vaults below share. */
    function papers(): InMemoryDirectoryHandle {
      const dir = new InMemoryDirectoryHandle('Papers');
      dir.addFile('vault.json', VAULT_JSON);
      return dir;
    }

    it("keeps two same-named vaults apart; a run on B never deletes on A's base", async () => {
      const vaultA = papers();
      const docsA = await vaultA.getDirectoryHandle('docs', { create: true });
      docsA.addFile('x.enc', 'from A');
      const backupA = new InMemoryDirectoryHandle('backup-a');
      storage.register(new FakeStorageProvider('fake', backupA));

      await service.initialize(asHandle(vaultA), 'id-a', [backup()]);
      await service.runBackup();
      service.stop();

      // Vault B: same folder name, same provider, its own backup folder, which
      // so far holds only the descriptor. Its docs/x.enc is in A's base but not
      // on B's backup — read against A's manifest that is "deleted on the
      // backup", and the run would delete it from B.
      const vaultB = papers();
      const docsB = await vaultB.getDirectoryHandle('docs', { create: true });
      docsB.addFile('x.enc', 'from B');
      const backupB = new InMemoryDirectoryHandle('backup-b');
      backupB.addFile('vault.json', VAULT_JSON);
      storage.register(new FakeStorageProvider('fake', backupB));

      await service.initialize(asHandle(vaultB), 'id-b', [backup()]);
      expect(service.providerStates()[0].lastSynced).toBeNull();
      await service.runBackup();

      expect(await docsB.readFile('x.enc')).toBe('from B');
      expect(await (await backupB.getDirectoryHandle('docs')).readFile('x.enc')).toBe('from B');
      expect(await docsA.readFile('x.enc')).toBe('from A');
      expect(await (await backupA.getDirectoryHandle('docs')).readFile('x.enc')).toBe('from A');

      expect(persistence.store.get('backup-manifest-id-a-fake')).toMatchObject({ vaultId: 'id-a' });
      expect(persistence.store.get('backup-manifest-id-b-fake')).toMatchObject({ vaultId: 'id-b' });
    });

    describe('carrying over a manifest stored under the folder name', () => {
      const LEGACY_KEY = 'sync-manifest-Papers-fake';

      function storeLegacy(vaultId = 'Papers') {
        persistence.store.set(LEGACY_KEY, {
          version: 1,
          vaultId,
          backupType: 'fake',
          files: {},
          lastSyncedAt: '2026-01-01T00:00:00.000Z',
        });
      }

      it('moves it to the vault id once', async () => {
        storeLegacy();

        await service.initialize(asHandle(papers()), 'id-a', [backup()]);

        expect(persistence.store.has(LEGACY_KEY)).toBe(false);
        expect(persistence.store.get('backup-manifest-id-a-fake')).toMatchObject({
          vaultId: 'id-a',
          lastSyncedAt: '2026-01-01T00:00:00.000Z',
        });
        expect(service.providerStates()[0].lastSynced).toBe('2026-01-01T00:00:00.000Z');
      });

      it('gives it to the first vault of that name; the second starts empty', async () => {
        storeLegacy();

        await service.initialize(asHandle(papers()), 'id-a', [backup()]);
        service.stop();
        await service.initialize(asHandle(papers()), 'id-b', [backup()]);

        expect(service.providerStates()[0].lastSynced).toBeNull();
        expect(persistence.store.has('backup-manifest-id-b-fake')).toBe(false);
        expect(persistence.store.get('backup-manifest-id-a-fake')).toMatchObject({ vaultId: 'id-a' });
      });

      it('prefers a manifest already stored under the vault id', async () => {
        storeLegacy();
        persistence.store.set('backup-manifest-id-a-fake', {
          version: 1,
          vaultId: 'id-a',
          backupType: 'fake',
          files: {},
          lastSyncedAt: '2026-02-02T00:00:00.000Z',
        });

        await service.initialize(asHandle(papers()), 'id-a', [backup()]);

        expect(service.providerStates()[0].lastSynced).toBe('2026-02-02T00:00:00.000Z');
        expect(persistence.store.has(LEGACY_KEY)).toBe(true);
      });

      it('leaves one alone that was not written for that folder name', async () => {
        storeLegacy('someone-else');

        await service.initialize(asHandle(papers()), 'id-a', [backup()]);

        expect(service.providerStates()[0].lastSynced).toBeNull();
        expect(persistence.store.has(LEGACY_KEY)).toBe(true);
      });
    });
  });

  // -------------------------------------------------------------------------
  // One run at a time
  // -------------------------------------------------------------------------

  describe('concurrent runs', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
    const flush = () => new Promise(resolve => setTimeout(resolve, 0));
    const cloud = (): VaultBackup => ({ providerType: 'google', providerConfig: { name: 'backup-1' } });

    /** Holds every engine run until `release()`, counting them. */
    function gateEngine() {
      let release!: () => void;
      const gate = new Promise<void>(resolve => (release = resolve));
      const sync = vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async () => {
        await gate;
        return {
          pushed: [],
          pulled: ['from-peer.enc'],
          merged: [],
          conflicts: [],
          errors: [],
          trashed: [],
          rejected: [], damaged: [],
          held: [],
          heldOutgoing: [],
          exceeded: null,
          aborted: false,
        };
      });
      return { sync, release };
    }

    beforeEach(() => {
      storage.register(new FakeStorageProvider('google', backupDir));
    });

    afterEach(() => vi.restoreAllMocks());

    it('a call during a run waits and then does its own, shared by those that ask for the same', async () => {
      await service.initialize(asHandle(primary), VAULT_ID, [cloud()]);
      const { sync, release } = gateEngine();

      const first = service.runBackup();
      await flush();
      const second = service.runBackup();
      const third = service.runBackup();
      const answer = service.resolveHeldDeletions('google', 'keep');
      await flush();
      expect(sync).toHaveBeenCalledTimes(1);
      release();

      expect(await Promise.all([first, second, third, answer])).toEqual([true, true, true, true]);
      expect(sync).toHaveBeenCalledTimes(3);
      expect(sync.mock.calls[2][1]).toMatchObject({ massDeletion: 'keep' });
    });

    it('offline then online during a run does not let a second run start', async () => {
      await service.initialize(asHandle(primary), VAULT_ID, [cloud()]);
      const { sync, release } = gateEngine();

      const first = service.runBackup();
      await flush();
      expect(service.providerStates()[0].status).toBe('running');

      // The handlers rewrite the displayed status mid-run: running → offline → idle.
      setOnline(false);
      window.dispatchEvent(new Event('offline'));
      setOnline(true);
      window.dispatchEvent(new Event('online'));
      expect(service.providerStates()[0].status).toBe('idle');

      const second = service.runBackup();
      await flush();
      expect(sync).toHaveBeenCalledTimes(1);

      release();
      await Promise.all([first, second]);
      expect(sync).toHaveBeenCalledTimes(2);
    });

    it('a run after logout is not held up by one still finishing for the closed vault', async () => {
      await service.initialize(asHandle(primary), VAULT_ID, [cloud()]);
      const { sync, release } = gateEngine();
      const stale = service.runBackup();
      await flush();

      service.stop();
      await service.initialize(asHandle(primary), 'another-vault', [cloud()]);
      const fresh = service.runBackup();
      await flush();
      expect(sync).toHaveBeenCalledTimes(2);

      release();
      await Promise.all([stale, fresh]);
      // The closed vault's run saved under its own id, not the new vault's.
      expect(persistence.store.get(`backup-manifest-${VAULT_ID}-google`)).toMatchObject({
        vaultId: VAULT_ID,
      });
      expect(persistence.store.get('backup-manifest-another-vault-google')).toMatchObject({
        vaultId: 'another-vault',
      });
    });
  });

  describe('sync reports', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
    const allow = { verify: async () => {} };

    /** A vault of 12 documents, backed up once, then emptied in the backup. */
    async function massDeletion(): Promise<void> {
      primary.addFile('vault.json', '{}');
      const docs = await primary.getDirectoryHandle('docs', { create: true });
      for (let i = 0; i < 12; i++) docs.addFile(`d${i}.enc`, `doc ${i}`);
      await service.initialize(asHandle(primary), VAULT_ID, [backup()], { verifier: allow });
      await service.runBackup();
      await backupDir.removeEntry('docs');
    }

    it('holds a mass deletion and says so, without marking the backup fresh', async () => {
      await massDeletion();
      const lastSynced = service.providerStates()[0].lastSynced;

      await service.runBackup();

      expect(service.syncReports()['fake']).toEqual({
        trashed: 0,
        rejected: [],
        damaged: [],
        held: 12,
        heldOutgoing: 0,
        exceeded: null,
        conflicts: [],
      });
      expect(service.needsAttention()).toBe(true);
      expect(service.providerStates()[0]).toMatchObject({ status: 'idle', lastSynced });
      expect((await primary.getDirectoryHandle('docs')).hasFile('d0.enc')).toBe(true);
    });

    it('"keep" restores the backup and clears the report', async () => {
      await massDeletion();
      await service.runBackup();

      await service.resolveHeldDeletions('fake', 'keep');

      expect(service.syncReports()['fake']).toBeUndefined();
      expect(service.needsAttention()).toBe(false);
      expect((await backupDir.getDirectoryHandle('docs')).hasFile('d11.enc')).toBe(true);
    });

    it('"apply" moves the files into the trash and reports how many', async () => {
      await massDeletion();
      await service.runBackup();

      const changed = await service.resolveHeldDeletions('fake', 'apply');

      expect(changed).toBe(true);
      expect(service.syncReports()['fake']).toEqual({
        trashed: 12,
        rejected: [],
        damaged: [],
        held: 0,
        heldOutgoing: 0,
        exceeded: null,
        conflicts: [],
      });
      expect(service.needsAttention()).toBe(false);
      expect((await primary.getDirectoryHandle('docs')).hasFile('d0.enc')).toBe(false);
    });

    it('reports backup copies that fail verification', async () => {
      primary.addFile('vault.json', '{}');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()], {
        verifier: { verify: async () => Promise.reject(new Error('tampered')) },
      });
      backupDir.addFile('planted.enc', 'x');

      await service.runBackup();

      expect(service.syncReports()['fake']?.rejected).toEqual(['planted.enc']);
      expect(service.needsAttention()).toBe(true);
      expect(primary.hasFile('planted.enc')).toBe(false);
    });

    it('reports a file that differed on both sides, without marking the backup fresh', async () => {
      primary.addFile('vault.json', '{}');
      primary.addFile('notes.enc', 'first');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()], { verifier: allow });
      await service.runBackup();
      const lastSynced = service.providerStates()[0].lastSynced;
      primary.addFile('notes.enc', 'mine');
      backupDir.addFile('notes.enc', 'theirs');

      await service.runBackup();

      expect(service.syncReports()['fake']?.conflicts).toEqual(['notes.enc']);
      expect(service.providerStates()[0]).toMatchObject({ status: 'idle', lastSynced });
      // The next run has nothing left to report.
      await service.runBackup();
      expect(service.syncReports()['fake']).toBeUndefined();
    });

    it('merges an index under the lock that the saves of the app take', async () => {
      const run = vi.spyOn(TestBed.inject(VaultWriteLock), 'run');
      const merger = {
        canMerge: (path: string) => path === 'manifest.enc',
        merge: async (_path: string, mine: ArrayBuffer) => mine,
      };
      primary.addFile('vault.json', '{}');
      primary.addFile('manifest.enc', 'first');
      await service.initialize(asHandle(primary), VAULT_ID, [backup()], { verifier: allow, merger });
      await service.runBackup();
      expect(run).not.toHaveBeenCalled();
      primary.addFile('manifest.enc', 'mine');
      backupDir.addFile('manifest.enc', 'theirs');

      await service.runBackup();

      expect(run).toHaveBeenCalledTimes(1);
    });
  });

  describe('runs nobody started', () => {
    const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
    const flush = () => new Promise(resolve => setTimeout(resolve, 0));
    const KEY = `backup-manifest-${VAULT_ID}-fake`;
    const empty = (): BackupResult => ({
      pushed: [], pulled: [], merged: [], conflicts: [], errors: [], trashed: [], rejected: [], damaged: [],
      held: [], heldOutgoing: [], exceeded: null, aborted: false,
    });
    const start = (types: string[] = ['fake'], opts: SyncOptions = {}) =>
      service.initialize(asHandle(primary), VAULT_ID, types.map(t => backup(t)), opts);
    const stored = (key = KEY) => persistence.store.get(key) as BackupManifest;

    beforeEach(() => {
      vi.spyOn(console, 'warn').mockImplementation(() => {});
      vi.spyOn(console, 'error').mockImplementation(() => {});
      // Like IndexedDB: what is stored does not change with the object it came from.
      persistence.set = async (key, value) => void persistence.store.set(key, structuredClone(value));
      persistence.get = async <T>(key: string) => structuredClone(persistence.store.get(key)) as T | undefined;
      primary.addFile('vault.json', '{}');
      primary.addFile('a.enc', 'a');
    });
    afterEach(() => vi.restoreAllMocks());

    /** Answers every engine run with `next()`, or fails it. */
    const answer = (next: () => Partial<BackupResult> | Error) =>
      vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async function (this: BackupEngine) {
        const result = next();
        if (result instanceof Error) throw result;
        this.deletionsCounted = !result.exceeded;
        return { ...empty(), ...result };
      });

    /** The next engine run does not end before `release()`. */
    function slowRun() {
      let release!: () => void;
      const gate = new Promise<void>(resolve => (release = resolve));
      const sync = BackupEngine.prototype.sync;
      let first = true;
      const spy = vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async function (this: BackupEngine, p, o, asked) {
        const held = first;
        first = false;
        const result = await sync.call(this, p, held ? { ...o, signal: undefined } : o, asked);
        if (held) await gate;
        return result;
      });
      return { release, spy };
    }

    describe('over the limit', () => {
      it('says how much waits, next to what the run before reported', async () => {
        await start();
        answer(() => ({ rejected: ['x.enc'] }));
        await service.runBackup();
        vi.restoreAllMocks();
        vi.spyOn(console, 'warn').mockImplementation(() => {});

        await service.runBackup('fake', { limit: { files: 0, bytes: 0 } });

        expect(service.syncReports()['fake']).toMatchObject({
          rejected: ['x.enc'],
          exceeded: { files: 2, bytes: 3 },
        });
        expect(backupDir.hasFile('a.enc')).toBe(false);
      });

      it('is no fault, and the last backup stays as old as it is', async () => {
        await start();
        await service.runBackup();
        const { lastSynced } = service.providerStates()[0];
        const manifest = structuredClone(stored());
        primary.addFile('b.enc', 'b');
        await service.runBackup('fake', { limit: { files: 0, bytes: 0 } });
        expect(service.providerStates()[0]).toMatchObject({ status: 'idle', lastSynced });
        expect(service.needsAttention()).toBe(false);
        expect(stored()).toEqual(manifest);

        await service.runBackup();
        expect(service.syncReports()['fake']).toBeUndefined();
      });
    });

    it('deletions made here that wait need attention, and are answered by direction', async () => {
      await start();
      const sync = answer(() => ({ heldOutgoing: ['docs/a.enc', 'docs/b.enc'] }));
      await service.runBackup();
      expect(service.syncReports()['fake']).toMatchObject({ held: 0, heldOutgoing: 2, exceeded: null });
      expect(service.needsAttention()).toBe(true);
      expect(service.providerStates()[0].lastSynced).toBeNull();

      await service.resolveHeldDeletions('fake', 'apply', 'outgoing');
      expect(sync.mock.calls.at(-1)![1]).toMatchObject({ outgoingDeletion: 'apply' });
      expect(sync.mock.calls.at(-1)![1]!.massDeletion).toBeUndefined();
      await service.resolveHeldDeletions('fake', 'keep');
      expect(sync.mock.calls.at(-1)![1]).toMatchObject({ massDeletion: 'keep' });
    });

    describe('stopping', () => {
      it('leaves every destination idle, without an error and without a new date', async () => {
        storage.register(new FakeStorageProvider('fake-2', new InMemoryDirectoryHandle('backup-2')));
        await start(['fake', 'fake-2']);
        const stop = new AbortController();
        const { release } = slowRun();
        const run = service.runBackup(undefined, { signal: stop.signal });
        await flush();
        expect(service.providerStates().map(s => s.status)).toEqual(['running', 'running']);
        stop.abort();
        release();
        await run;
        expect(service.providerStates().map(s => s.status)).toEqual(['idle', 'idle']);
        expect(service.providerStates()[1].lastSynced).toBeNull();
      });

      it('before the start changes nothing at all', async () => {
        await start();
        service.setProviderStatus('fake', 'error');
        const sync = answer(() => ({}));
        const stop = new AbortController();
        stop.abort();
        expect(await service.runBackup('fake', { signal: stop.signal })).toBe(false);
        expect(sync).not.toHaveBeenCalled();
        expect(service.providerStates()[0].status).toBe('error');
      });

      it('keeps the report until the deletions are counted again', async () => {
        await start();
        answer(() => ({ held: ['docs/a.enc'] }));
        await service.runBackup();
        vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async function (this: BackupEngine) {
          this.deletionsCounted = false;
          return { ...empty(), aborted: true };
        });
        await service.runBackup();
        expect(service.syncReports()['fake'].held).toBe(1);

        answer(() => ({ aborted: true, held: ['docs/a.enc', 'docs/b.enc'] }));
        await service.runBackup();
        expect(service.syncReports()['fake'].held).toBe(2);
        expect(service.providerStates()[0].status).toBe('idle');
      });
    });

    describe('only vault.json', () => {
      it('leaves the report and the date alone', async () => {
        await start();
        await service.runBackup();
        const { lastSynced } = service.providerStates()[0];
        answer(() => ({ rejected: ['x.enc'] }));
        await service.runBackup();
        const report = service.syncReports()['fake'];
        vi.restoreAllMocks();
        primary.addFile('vault.json', '{"name":"new"}');
        primary.addFile('b.enc', 'b');

        await service.runBackup('fake', { only: 'descriptor' });

        expect(await backupDir.readFile('vault.json')).toBe('{"name":"new"}');
        expect(backupDir.hasFile('b.enc')).toBe(false);
        expect(service.syncReports()['fake']).toBe(report);
        expect(service.providerStates()[0]).toMatchObject({ status: 'idle', lastSynced });
      });

      it('ends in an error when it did not arrive', async () => {
        await start();
        backupDir.failWrites(new Error('full'));
        await service.runBackup('fake', { only: 'descriptor' });
        expect(service.providerStates()[0].status).toBe('error');
      });
    });

    describe('indexUploads', () => {
      it('goes up when an index or vault.json was uploaded, and not otherwise', async () => {
        await start();
        await service.runBackup(); // vault.json
        expect(service.indexUploads()).toBe(1);
        await service.runBackup(); // nothing
        primary.addFile('b.enc', 'b');
        await service.runBackup(); // a document
        backupDir.addFile('c.enc', 'c');
        await service.runBackup(); // a pull
        expect(service.indexUploads()).toBe(1);
        answer(() => ({ merged: ['manifest.enc'] }));
        await service.runBackup();
        answer(() => ({ pushed: ['assets.enc'] }));
        await service.runBackup();
        expect(service.indexUploads()).toBe(3);
        answer(() => ({ pulled: ['manifest.enc'] }));
        await service.runBackup();
        expect(service.indexUploads()).toBe(3);
      });
    });

    it('localChanges counts without a destination, and outlives a lock', async () => {
      const before = service.localChanges();
      service.scheduleFreshnessCheck();
      service.stop();
      expect(service.localChanges()).toBe(before + 1);
    });

    describe('without a connection', () => {
      it.each<[string, () => Partial<BackupResult> | Error]>([
        ['a file that failed', () => ({ errors: ['a.enc'] })],
        ['a listing that failed', () => new Error('Failed to fetch')],
      ])('%s is no error, and ends with the connection', async (_, outcome) => {
        await start();
        answer(() => {
          setOnline(false);
          window.dispatchEvent(new Event('offline'));
          return outcome();
        });
        await service.runBackup();
        expect(service.providerStates()[0].status).toBe('offline');
        setOnline(true);
        window.dispatchEvent(new Event('online'));
        expect(service.providerStates()[0].status).toBe('idle');
      });

      it('a local folder that failed still is one', async () => {
        storage.register(new FakeStorageProvider('local', backupDir));
        await start(['local']);
        setOnline(false);
        answer(() => ({ errors: ['a.enc'] }));
        await service.runBackup();
        expect(service.providerStates()[0].status).toBe('error');
      });
    });

    describe('confirmed deletions', () => {
      it('are stored for every two-way destination, also one that waits for a sign-in', async () => {
        storage.register(new FakeStorageProvider('local', new InMemoryDirectoryHandle('mirror')));
        await start(['fake', 'local']);
        await service.runBackup();
        await service.seedManifest(VAULT_ID, 'google', {});
        await service.initialize(asHandle(primary), VAULT_ID, [backup(), backup('local')], {}, ['google']);

        await service.approveDeletions(['d1', 'd2']);

        expect(stored().approvedDeletions).toEqual(['d1', 'd2']);
        expect(stored(`backup-manifest-${VAULT_ID}-google`).approvedDeletions).toEqual(['d1', 'd2']);
        expect(stored(`backup-manifest-${VAULT_ID}-local`).approvedDeletions).toBeUndefined();
      });

      it("do nothing in a reader's vault", async () => {
        await start(['fake'], { readOnly: true });
        await service.approveDeletions(['d1']);
        expect(stored()).toBeUndefined();
      });

      it('do not fail the deletion when they cannot be stored', async () => {
        await start();
        persistence.set = async () => {
          throw new Error('quota');
        };
        await expect(service.approveDeletions(['d1'])).resolves.toBeUndefined();
      });
    });

    describe('a run that is still going', () => {
      it('when its vault is locked and opened again: the next run waits and goes on from it', async () => {
        await start();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        const next = service.runBackup();
        await flush();
        await service.approveDeletions(['d1']);
        expect(spy).toHaveBeenCalledTimes(1);
        release();
        await Promise.all([old, next]);

        expect(spy).toHaveBeenCalledTimes(2);
        const result = (await spy.mock.results[1].value) as BackupResult;
        expect(result).toMatchObject({ pushed: [], conflicts: [] });
        expect(Object.keys(stored().files).sort()).toEqual(['a.enc', 'vault.json']);
      });

      it('does not store over deletions the next session confirmed', async () => {
        await start();
        await service.runBackup();
        const { release } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        await service.approveDeletions(['d1']);
        release();
        await old;
        expect(stored().approvedDeletions).toEqual(['d1']);
      });

      it('is given up after two minutes, and what it stores then is ignored', async () => {
        await start();
        await service.runBackup();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
        const next = service.runBackup();
        await vi.advanceTimersByTimeAsync(119_000);
        expect(spy).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(2_000);
        vi.useRealTimers();
        await next;
        expect(spy).toHaveBeenCalledTimes(2);
        primary.addFile('b.enc', 'b');
        await service.runBackup();
        release();
        await old;
        expect(Object.keys(stored().files)).toContain('b.enc');
      });

      it('a lock ends the wait for it at once', async () => {
        await start();
        const { release } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        const next = service.runBackup();
        await flush();
        service.stop();
        expect(await next).toBe(false);
        release();
        await old;
      });

      it('calls that wait resolve at once when the vault is locked', async () => {
        await start();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        const waiting = service.runBackup('fake', { massDeletion: 'keep' });
        service.stop();
        expect(await waiting).toBe(false);
        release();
        await old;
        expect(spy).toHaveBeenCalledTimes(1);
      });

      it('calls that wait stay when the same vault is set up again, as after a key change', async () => {
        await start();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        const waiting = service.runBackup('fake', { massDeletion: 'keep' });
        await start();
        release();
        await Promise.all([old, waiting]);
        // The one that was cut short, again on the new engines, and the one that waited.
        expect(spy.mock.calls.map(([, o]) => o?.massDeletion)).toEqual([undefined, undefined, 'keep']);
      });

      it.each([
        ['is given again on the new engines when it was cut short before it counted', false, 'keep'],
        ['is not given twice once it counted', true, undefined],
      ])('an answer %s', async (_, counted, second) => {
        await start();
        let release!: () => void;
        const gate = new Promise<void>(resolve => (release = resolve));
        const spy = answer(() => ({}));
        spy.mockImplementationOnce(async function (this: BackupEngine) {
          await gate;
          this.deletionsCounted = counted;
          return { ...empty(), aborted: true };
        });
        const answered = service.resolveHeldDeletions('fake', 'keep');
        await flush();
        const again = start();
        release();
        await Promise.all([again, answered]);
        expect(spy.mock.calls.map(([, o]) => o?.massDeletion)).toEqual(['keep', second]);
        expect(spy.mock.calls[1][1]!.signal!.aborted).toBe(false);
        expect(service.providerStates()[0].status).toBe('idle');
      });

      it.each(['incoming', 'outgoing'] as const)('an answer that waits behind a run covers only what was asked (%s)', async side => {
        await start();
        let held = ['d1'];
        let gate = Promise.resolve();
        const spy = vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async function (this: BackupEngine) {
          await gate;
          this.deletionsCounted = true;
          this.getManifest().heldDeletions = { [side]: held };
          return empty();
        });
        await service.runBackup();
        // A run nobody started finds more while the user answers.
        held = ['d1', 'd2'];
        let release!: () => void;
        gate = new Promise<void>(resolve => (release = resolve));
        const running = service.runBackup();
        await flush();
        const answered = service.resolveHeldDeletions('fake', 'apply', side);
        release();
        await Promise.all([running, answered]);
        expect(spy.mock.calls[2][2]).toEqual({ [side]: ['d1'] });
        await service.resolveHeldDeletions('fake', 'apply', side);
        expect(spy.mock.calls[3][2]).toEqual({ [side]: ['d1', 'd2'] });
      });

      it('the question of the session before can be answered after an unlock', async () => {
        persistence.store.set(KEY, { version: 1, vaultId: VAULT_ID, backupType: 'fake', files: {}, lastSyncedAt: '', heldDeletions: { outgoing: ['d1'] } });
        await start();
        const spy = answer(() => ({}));
        await service.resolveHeldDeletions('fake', 'apply', 'outgoing');
        expect(spy.mock.calls[0][2]).toEqual({ outgoing: ['d1'] });
      });

      it('deletions confirmed in a vault without a destination do not reach the next vault', async () => {
        await service.approveDeletions(['d1']);
        service.stop();
        await start();
        // Before a run, which would drop them.
        expect(stored()?.approvedDeletions).toBeUndefined();
        const spy = answer(() => ({}));
        await service.runBackup();
        expect((spy.mock.contexts[0] as BackupEngine).getManifest().approvedDeletions).toBeUndefined();
      });

      it.each([
        [{ rejected: ['vault.json'] }, 'error'],
        [{ damaged: ['vault.json'] }, 'error'],
        [{ damaged: ['vault.json'], pushed: ['vault.json'] }, 'idle'],
      ])('a run for vault.json alone that reports %j ends as %s', async (result, status) => {
        await start();
        answer(() => result);
        await service.runBackup('fake', { only: 'descriptor' });
        expect(service.providerStates()[0].status).toBe(status);
      });

      it('an index uploaded before the engines were built again is still reported', async () => {
        await start();
        let release!: () => void;
        const gate = new Promise<void>(resolve => (release = resolve));
        const spy = answer(() => ({}));
        spy.mockImplementationOnce(async () => (await gate, { ...empty(), pushed: ['vault.json'], aborted: true }));
        const before = service.indexUploads();
        const run = service.runBackup();
        await flush();
        const again = start();
        release();
        await Promise.all([again, run]);
        expect(service.indexUploads()).toBe(before + 1);
      });

      it.each(['before the engines are set up', 'while they are'])('deletions confirmed %s reach them', async when => {
        await start();
        await service.runBackup();
        service.stop();
        const provider = storage.get('fake');
        const restore = provider.restore.bind(provider);
        let release!: () => void;
        const gate = new Promise<void>(resolve => (release = resolve));
        storage.register(new FakeStorageProvider('fake-2', new InMemoryDirectoryHandle('backup-2')));
        vi.spyOn(storage.get('fake-2'), 'restore').mockImplementation(async config => (await gate, restore(config)));
        if (when.startsWith('before')) await service.approveDeletions(['d1']);
        const ready = start(['fake', 'fake-2']);
        await flush();
        if (when.startsWith('while')) await service.approveDeletions(['d1']);
        release();
        await ready;
        expect(stored().approvedDeletions).toEqual(['d1']);
        const spy = answer(() => ({}));
        await service.runBackup('fake');
        expect((spy.mock.contexts[0] as BackupEngine).getManifest().approvedDeletions).toEqual(['d1']);
      });

      it('a run stopped while it waits ends at once, and the next one still waits', async () => {
        await start();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        const stop = new AbortController();
        const waiting = service.runBackup(undefined, { signal: stop.signal });
        await flush();
        stop.abort();
        await waiting;
        expect(service.providerStates()[0].status).toBe('idle');
        const use = vi.spyOn(BackupEngine.prototype, 'useManifest');
        const next = service.runBackup();
        await flush();
        expect(use).not.toHaveBeenCalled();
        release();
        await Promise.all([old, next]);
        expect(use).toHaveBeenCalledTimes(1);
        expect(spy.mock.calls.length).toBeGreaterThanOrEqual(2);
      });

      it('a call made while the engines are built again waits for them', async () => {
        await start();
        const sync = answer(() => ({}));
        const again = start();
        const run = service.runBackup();
        await Promise.all([again, run]);
        expect(sync).toHaveBeenCalledTimes(1);
      });

      it.each(['removed', 'replaced'])('from before a lock stores nothing once its destination was %s', async how => {
        await start();
        await service.runBackup();
        const { release } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        if (how === 'removed') await service.removeEngine('fake');
        else await service.addEngine(asHandle(primary), VAULT_ID, backup(), { resetManifest: true });
        release();
        await old;
        expect(stored()).toBeUndefined();
      });

      it('a destination connected anew starts from nothing, whatever is stored by then', async () => {
        await start();
        await service.runBackup();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        await service.addEngine(asHandle(primary), VAULT_ID, backup(), { resetManifest: true });
        persistence.store.set(KEY, { version: 1, vaultId: VAULT_ID, backupType: 'fake', files: {}, lastSyncedAt: 'old' });
        const use = vi.spyOn(BackupEngine.prototype, 'useManifest');
        const next = service.runBackup();
        release();
        await Promise.all([old, next]);
        expect(spy).toHaveBeenCalledTimes(2);
        expect(use).not.toHaveBeenCalled();
      });

      it('another destination connected at its end does not put it back to running', async () => {
        storage.register(new FakeStorageProvider('fake-2', new InMemoryDirectoryHandle('backup-2')));
        await start();
        let store!: () => void;
        const gate = new Promise<void>(resolve => (store = resolve));
        const set = persistence.set;
        persistence.set = async (key, value) => (await gate, set(key, value));
        const run = service.runBackup();
        await vi.waitFor(() => expect(backupDir.hasFile('a.enc')).toBe(true));
        await flush();
        const added = service.addEngine(asHandle(primary), VAULT_ID, backup('fake-2'), { resetManifest: true });
        await flush();
        store();
        await Promise.all([run, added]);
        expect(service.providerStates().map(s => s.status)).toEqual(['idle', 'idle']);
      });

      it('a state that cannot be read ends the next run with an error, and is tried again', async () => {
        await start();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        service.stop();
        await start();
        release();
        await old;
        const get = persistence.get;
        persistence.get = async () => Promise.reject(new Error('connection lost'));
        await service.runBackup();
        expect(service.providerStates()[0].status).toBe('error');
        expect(service.isBackingUp()).toBe(false);
        persistence.get = get;
        const use = vi.spyOn(BackupEngine.prototype, 'useManifest');
        await service.runBackup();
        expect(use).toHaveBeenCalledTimes(1);
        expect(spy).toHaveBeenCalledTimes(2);
        expect(service.providerStates()[0].status).toBe('idle');
      });

      it('when its destination is removed: nothing of it comes back', async () => {
        await start();
        const { release } = slowRun();
        const old = service.runBackup();
        await flush();
        await service.removeEngine('fake');
        release();
        await old;
        expect(stored()).toBeUndefined();
        expect(service.providerStates()).toEqual([]);
      });

      it('when its destination is replaced: the new one starts from nothing', async () => {
        await start();
        await service.runBackup();
        const { release, spy } = slowRun();
        const old = service.runBackup();
        await flush();
        const signal = (spy.mock.calls[0][1] as SyncRunOptions).signal!;
        await service.addEngine(asHandle(primary), VAULT_ID, backup(), { resetManifest: true });
        expect(signal.aborted).toBe(true);
        expect(stored()).toBeUndefined();
        release();
        await old;
        expect(stored()).toBeUndefined();
        expect(service.providerStates()[0]).toMatchObject({ status: 'idle', lastSynced: null });
      });
    });
  });
});
