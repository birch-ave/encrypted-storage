import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { PersistenceService, QuickUnlockService } from '@birch-ave/encrypted-storage/local-file-vault';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { BackupEngine } from './backup/backup-engine';
import { BackupService } from './backup/backup.service';
import type { SyncRunOptions } from './backup/backup.types';
import { VAULT_KDF_PARAMS } from './crypto/passphrase-kdf';
import { newTestRecipient } from './sharing/recipient-key.testing';
import { StorageService } from './storage/storage.service';
import { VaultService } from './vault.service';

/**
 * Backup runs next to everything else a session does: other runs, saves, a key
 * change, a lock. With the real `BackupService` on folders in memory.
 */

const PASSPHRASE = 'correct horse battery staple';
const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
const range = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => `d${from + i}`);

interface Item {
  id: string;
  updatedAt: string;
  deletedAt?: string;
}

describe('VaultService backup runs', () => {
  let service: VaultService;
  let backups: BackupService;
  let dir: InMemoryDirectoryHandle;
  /** The cloud folder of the vault in each local folder, by that folder's name. */
  let clouds: Map<string, InMemoryDirectoryHandle>;
  const cloud = () => clouds.get(dir.name)!;

  beforeEach(() => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const store = new Map<string, unknown>();
    clouds = new Map();
    dir = new InMemoryDirectoryHandle('none yet');
    const local = {
      type: 'opfs',
      serialize: (h: { name: string }) => ({ name: h.name }),
      isSameVault: (a: Record<string, unknown>, b: Record<string, unknown>) => a['name'] === b['name'],
    };
    const remote = { type: 'fake', restore: async (config: { name: string }) => asHandle(clouds.get(config.name)!) };
    TestBed.configureTestingModule({
      providers: [
        {
          provide: PersistenceService,
          useValue: {
            get: async (key: string) => structuredClone(store.get(key)),
            set: async (key: string, value: unknown) => {
              // Handles cannot be cloned; only the manifests have to be copies.
              store.set(key, key.startsWith('backup-manifest') ? structuredClone(value) : value);
            },
            del: async (key: string) => void store.delete(key),
          },
        },
        {
          provide: StorageService,
          useValue: {
            getPrimaryProvider: () => local,
            get: (type?: string) => (type === 'fake' ? remote : local),
            list: () => [local, remote],
          },
        },
        {
          provide: QuickUnlockService,
          useValue: { disablePin: async () => {}, hasPin: async () => false, isAvailable: () => true },
        },
        { provide: VAULT_KDF_PARAMS, useValue: { memoryKiB: 1024, passes: 1, parallelism: 1 } },
      ],
    });
    service = TestBed.inject(VaultService);
    backups = TestBed.inject(BackupService);
    vi.spyOn(service, 'getBackups').mockImplementation(async () => [
      { providerType: 'fake', providerConfig: { name: dir.name } },
    ]);
  });

  afterEach(() => {
    service.logout();
    vi.restoreAllMocks();
  });

  async function open(name: string): Promise<void> {
    if (dir.name !== name) dir = new InMemoryDirectoryHandle(name);
    if (!clouds.has(name)) clouds.set(name, new InMemoryDirectoryHandle(`cloud of ${name}`));
    await service.openVault(asHandle(dir));
    await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
  }

  async function add(...ids: string[]): Promise<void> {
    const docs = asHandle(await dir.getDirectoryHandle('docs', { create: true }));
    for (const id of ids) {
      const sealed = await service.encryptBinary(new TextEncoder().encode(id).buffer as ArrayBuffer, 'doc', id);
      await service.writeBinary(await docs.getFileHandle(`${id}.enc`, { create: true }), [sealed as BlobPart]);
    }
    await service.writeEncrypted('manifest.enc', {
      version: 2,
      items: [...(await items()), ...ids.map((id) => ({ id, updatedAt: '2026-01-01T00:00:00.000Z' }))],
    });
  }

  async function remove(...ids: string[]): Promise<void> {
    const at = new Date().toISOString();
    const list = (await items()).map((i) => (ids.includes(i.id) ? { ...i, updatedAt: at, deletedAt: at } : i));
    await service.writeEncrypted('manifest.enc', { version: 2, items: list });
    const docs = await dir.getDirectoryHandle('docs');
    for (const id of ids) await docs.removeEntry(`${id}.enc`);
    service.notifyVaultMutated();
  }

  const items = async (): Promise<Item[]> =>
    dir.hasFile('manifest.enc') ? (await service.readEncrypted<{ items: Item[] }>('manifest.enc'))!.items : [];
  const docsIn = async (d: InMemoryDirectoryHandle) => {
    const names: string[] = [];
    for await (const [name] of await d.getDirectoryHandle('docs', { create: true })) names.push(name);
    return names.length;
  };

  /** Holds the next engine run once it has finished its work, until `release()`. */
  function holdNextRun() {
    let release!: () => void;
    let reached!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const working = new Promise<void>((resolve) => (reached = resolve));
    const sync = BackupEngine.prototype.sync;
    const options: (SyncRunOptions | undefined)[] = [];
    let first = true;
    vi.spyOn(BackupEngine.prototype, 'sync').mockImplementation(async function (this: BackupEngine, progress, opts, asked) {
      options.push(opts);
      const held = first;
      first = false;
      const result = await sync.call(this, progress, opts, asked);
      if (held) {
        reached();
        await gate;
      }
      return result;
    });
    return { release, working, options };
  }

  it('what changed before the call is in the backup when it resolves, also with a run going', async () => {
    await open('v');
    await add('d0');
    const { release, working } = holdNextRun();
    const first = service.runBackup();
    await working;
    await service.renameVault('Renamed');
    const second = service.runBackup();
    release();
    await second;
    expect(JSON.parse(await cloud().readFile('vault.json')).name).toBe('Renamed');
    await first;
  });

  it('an answer given while a run brings in a new key is carried out after it', async () => {
    await open('v');
    await add('d0');
    const { slotId } = await service.createInvite({ key: (await newTestRecipient()).publicKey }, { role: 'reader' });
    await service.runBackup();
    const before = await dir.readFile('vault.json');
    const keyId = service.vaultInfo!.keyId;
    await service.revokeInvite(slotId);
    await service.runBackup();
    // As if the access had been withdrawn on another device.
    service.logout();
    dir.addFile('vault.json', before);
    await dir.removeEntry('.lox-copies');
    await open('v');
    expect(service.vaultInfo!.keyId).toBe(keyId);

    const { release, working, options } = holdNextRun();
    const first = service.runBackup();
    await working;
    const answer = service.runBackup('fake', { massDeletion: 'keep' });
    release();
    await Promise.all([first, answer]);

    expect(service.vaultInfo!.keyId).not.toBe(keyId);
    // The run, the one after the key change, and the answer.
    expect(options.map((o) => o?.massDeletion)).toEqual([undefined, undefined, 'keep']);
  });

  it('an answer is not given twice when its own run brings in a new key', async () => {
    await open('v');
    await add('d0');
    const { slotId } = await service.createInvite({ key: (await newTestRecipient()).publicKey }, { role: 'reader' });
    await service.runBackup();
    const before = await dir.readFile('vault.json');
    const keyId = service.vaultInfo!.keyId;
    await service.revokeInvite(slotId);
    await service.runBackup();
    // As if the access had been withdrawn on another device.
    service.logout();
    dir.addFile('vault.json', before);
    await dir.removeEntry('.lox-copies');
    await open('v');
    expect(service.vaultInfo!.keyId).toBe(keyId);

    const { release, working, options } = holdNextRun();
    const first = service.runBackup('fake', { massDeletion: 'keep' });
    await working;
    release();
    await first;

    expect(service.vaultInfo!.keyId).not.toBe(keyId);
    expect(options.map((o) => o?.massDeletion)).toEqual(['keep', undefined]);
  });

  it('an answer covers what was asked when it was given, not what a run before it finds', async () => {
    await open('v');
    await add(...range(0, 40));
    await service.runBackup();
    await remove(...range(0, 12));
    await service.runBackup();
    expect(backups.syncReports()['fake'].heldOutgoing).toBe(12);
    await remove(...range(12, 15));
    const { release, working } = holdNextRun();
    const running = service.runBackup();
    await working;
    const answer = service.runBackup('fake', { outgoingDeletion: 'apply' });
    release();
    await Promise.all([running, answer]);
    expect(backups.syncReports()['fake'].heldOutgoing).toBe(3);
    expect(await docsIn(clouds.get('v')!)).toBe(40);
    await service.runBackup('fake', { outgoingDeletion: 'apply' });
    expect(await docsIn(clouds.get('v')!)).toBe(25);
  });

  it('nothing asked for in one vault reaches the next one', async () => {
    await open('b');
    await add(...range(0, 30));
    await service.runBackup();
    await remove(...range(0, 12));
    await service.runBackup();
    expect(backups.syncReports()['fake'].heldOutgoing).toBe(12);
    const b = dir;
    service.logout();

    await open('a');
    await add('x');
    const { release, working, options } = holdNextRun();
    const running = service.runBackup('fake', { outgoingDeletion: 'apply' });
    await working;
    const waiting = service.runBackup('fake', { outgoingDeletion: 'apply', massDeletion: 'apply' });
    service.logout();
    await waiting;
    dir = b;
    await open('b');
    release();
    await running;

    expect(options).toHaveLength(1);
    expect(await docsIn(clouds.get('b')!)).toBe(30);
    await service.runBackup();
    expect(backups.syncReports()['fake'].heldOutgoing).toBe(12);
  });

  it('confirmed deletions hold through a lock', async () => {
    await open('v');
    await add(...range(0, 30));
    await service.runBackup();
    await backups.approveDeletions(range(0, 12));
    await remove(...range(0, 12));
    service.logout();
    await open('v');
    await service.runBackup();
    expect(await docsIn(cloud())).toBe(18);
    expect(backups.needsAttention()).toBe(false);
  });

  describe('a pull', () => {
    /** Another device adds a document: to the cloud, without this one. */
    async function addedElsewhere(id: string): Promise<void> {
      const sealed = new Uint8Array(
        (await service.encryptBinary(new TextEncoder().encode(id).buffer as ArrayBuffer, 'doc', id)) as ArrayBuffer,
      );
      (await cloud().getDirectoryHandle('docs', { create: true })).addFile(`${id}.enc`, sealed);
    }

    /** A save that does not get to its end before `finish()`. */
    async function slowSave() {
      const blocked = new InMemoryDirectoryHandle('blocked');
      const handle = await blocked.getFileHandle('x.enc', { create: true });
      let finish!: () => void;
      const gate = new Promise<void>((resolve) => (finish = resolve));
      const writable = await handle.createWritable();
      vi.spyOn(handle, 'createWritable').mockImplementation(async () => {
        await gate;
        return writable;
      });
      const saved = service.writeBinary(handle as unknown as FileSystemFileHandle, [new Uint8Array(1)]);
      return { finish, saved };
    }

    let reloads: number;
    let onReload: () => Promise<unknown>;
    beforeEach(async () => {
      await open('v');
      await add('d0');
      await service.runBackup();
      reloads = 0;
      onReload = async () => {};
      service.registerInit(async () => {
        reloads++;
        await onReload();
      });
    });

    it('reloads the vault once a save that was going has ended', async () => {
      await addedElsewhere('d1');
      const { finish, saved } = await slowSave();
      await service.runBackup();
      expect(reloads).toBe(0);
      finish();
      await saved;
      await vi.waitFor(() => expect(reloads).toBe(1));
      expect(await docsIn(dir)).toBe(2);
    });

    it('a save never waits for that reload, which may itself wait for saves', async () => {
      await addedElsewhere('d1');
      const { finish, saved } = await slowSave();
      await service.runBackup();
      let release!: () => void;
      onReload = () => new Promise<void>((resolve) => (release = resolve));
      finish();
      await saved;
      await vi.waitFor(() => expect(reloads).toBe(1));
      await service.writeEncrypted('notes.enc', { a: 1 });
      release();
    });

    it('another save that starts right after holds the reload up again', async () => {
      await addedElsewhere('d1');
      const first = await slowSave();
      await service.runBackup();
      const second = await slowSave();
      first.finish();
      await first.saved;
      const third = await slowSave();
      second.finish();
      await second.saved;
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(reloads).toBe(0);
      third.finish();
      // And one that only starts once the reload is on its way.
      const last = third.saved.then(() => slowSave());
      const { finish, saved } = await last;
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(reloads).toBe(0);
      finish();
      await saved;
      await vi.waitFor(() => expect(reloads).toBe(1));
    });

    it('a lock forgets the reload', async () => {
      await addedElsewhere('d1');
      const { finish, saved } = await slowSave();
      await service.runBackup();
      service.logout();
      finish();
      await saved;
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(reloads).toBe(0);
    });

    it('a change of vault.json counts as such a save', async () => {
      await addedElsewhere('d1');
      let finish!: () => void;
      const gate = new Promise<void>((resolve) => (finish = resolve));
      const file = await dir.getFileHandle('vault.json');
      const create = file.createWritable.bind(file);
      vi.spyOn(file, 'createWritable').mockImplementation(async () => (await gate, create()));
      const renamed = service.renameVault('Renamed');
      await service.runBackup();
      expect(reloads).toBe(0);
      finish();
      await renamed;
      await vi.waitFor(() => expect(reloads).toBe(1));
    });

    it('is no local change, and neither is the reload; a save and a deletion are', async () => {
      await addedElsewhere('d1');
      let count = backups.localChanges();
      await service.runBackup();
      expect(reloads).toBe(1);
      expect(backups.localChanges()).toBe(count);
      await service.writeEncrypted('notes.enc', { a: 1 });
      expect(backups.localChanges()).toBe(++count);
      service.notifyVaultMutated();
      expect(backups.localChanges()).toBe(++count);
    });
  });
});
