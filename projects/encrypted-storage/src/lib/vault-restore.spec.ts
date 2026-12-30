import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  PersistenceService,
  QuickUnlockService,
} from '@birch-ave/encrypted-storage/local-file-vault';
import { BackupService } from './backup/backup.service';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { StorageService } from './storage/storage.service';
import { VaultService } from './vault.service';

/**
 * A restore can take minutes, and anything can end it: a dropped connection, a
 * full disk, the system closing the app. Whatever is on the device then must not
 * pass for the vault, or trying again would open it instead of restoring.
 */

const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
const INFO = JSON.stringify({ version: 4, id: 'v1', name: 'Papers', type: 'dox', keys: [] });

async function filesIn(dir: InMemoryDirectoryHandle, prefix = ''): Promise<string[]> {
  const out: string[] = [];
  for await (const [name, entry] of dir) {
    if (entry.kind === 'file') out.push(prefix + name);
    else out.push(...(await filesIn(entry, `${prefix}${name}/`)));
  }
  return out.sort();
}

class FakePersistence {
  store = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return structuredClone(this.store.get(key)) as T | undefined;
  }
  async set<T>(key: string, value: T): Promise<void> {
    this.store.set(key, structuredClone(value));
  }
  async del(key: string): Promise<void> {
    this.store.delete(key);
  }
}

describe('a restore that is interrupted', () => {
  let service: VaultService;
  let kv: FakePersistence;
  let backup: InMemoryDirectoryHandle;
  /** The vault store: folder name to folder. */
  let disk: Map<string, InMemoryDirectoryHandle>;

  const store = {
    type: 'native',
    serialize: (h: { name: string }) => ({ path: h.name }),
    isSameVault: (a: Record<string, unknown>, b: Record<string, unknown>) =>
      a['path'] === b['path'],
    connect: async ({ name }: { name: string }) => {
      let free = name;
      for (let i = 2; disk.has(free); i++) free = `${name}-${i}`;
      const dir = new InMemoryDirectoryHandle(free);
      disk.set(free, dir);
      return dir;
    },
    lookup: async (c: Record<string, unknown>) => {
      const dir = disk.get(c['path'] as string);
      return dir ? { status: 'found', handle: dir } : { status: 'gone' };
    },
    deleteVaultData: async (c: Record<string, unknown>) => {
      const dir = disk.get(c['path'] as string);
      if (dir && !(await filesIn(dir)).length) disk.delete(c['path'] as string);
    },
    listVaults: async () => {
      const found = [];
      for (const [name, dir] of disk) {
        const text = await dir.readFile('vault.json').catch(() => '');
        if (text) found.push({ id: name, name, type: 'dox', handle: dir });
      }
      return found;
    },
  };
  const cloud = { type: 'google', serialize: () => ({ folderId: 'f' }), isSameVault: () => false };

  /** A new app session with the same disk and the same stored data. */
  function startApp(): void {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [
        VaultService,
        { provide: PersistenceService, useValue: kv },
        {
          provide: StorageService,
          useValue: {
            getPrimaryProvider: () => store,
            get: (t: string) => (t === 'google' ? cloud : store),
            list: () => [store, cloud],
          },
        },
        { provide: BackupService, useValue: { stop: vi.fn(), scheduleFreshnessCheck: vi.fn(), seedManifest: vi.fn(async () => {}) } },
        { provide: QuickUnlockService, useValue: { disablePin: vi.fn(async () => {}) } },
      ],
    });
    service = TestBed.inject(VaultService);
  }

  beforeEach(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    kv = new FakePersistence();
    disk = new Map();
    backup = new InMemoryDirectoryHandle('Papers');
    // The order a cloud may well list them in.
    backup.addFile('vault.json', INFO);
    backup.addFile('manifest.enc', 'index');
    const docs = await backup.getDirectoryHandle('docs', { create: true });
    for (const id of ['a', 'b', 'c']) docs.addFile(`${id}.enc`, id);
    startApp();
  });

  afterEach(() => vi.restoreAllMocks());

  const ALL = ['docs/a.enc', 'docs/b.enc', 'docs/c.enc', 'manifest.enc', 'vault.json'];
  const restore = () => service.restoreFromHandle('google', asHandle(backup));

  /** From now on, reading `docs/b.enc` from the backup does `what`. */
  async function onSecondDocument(what: () => Promise<never>) {
    const file = await (await backup.getDirectoryHandle('docs')).getFileHandle('b.enc');
    return vi.spyOn(file, 'getFile').mockImplementation(what);
  }

  /** The app is killed while the second document is on its way. */
  async function killedMidway(): Promise<void> {
    const reached = new Promise<void>((resolve) => {
      void onSecondDocument(() => {
        resolve();
        return new Promise<never>(() => {});
      });
    });
    void restore();
    await reached;
    vi.restoreAllMocks();
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    startApp();
  }

  it('leaves nothing behind when it fails, and says why', async () => {
    await onSecondDocument(() => Promise.reject(new Error('connection lost')));
    await expect(restore()).rejects.toThrow('connection lost');
    expect([...disk.keys()]).toEqual([]);
    expect(await service.listVaults()).toEqual([]);
  });

  describe('into a folder that is there already', () => {
    /** The store hands out the folder of that name as it is, as a native one did. */
    const reuseFolders = () =>
      vi.spyOn(store, 'connect').mockImplementation(async ({ name }: { name: string }) => {
        if (!disk.has(name)) disk.set(name, new InMemoryDirectoryHandle(name));
        return disk.get(name)!;
      });

    it('refuses one that holds a vault, and leaves it as it is', async () => {
      const other = new InMemoryDirectoryHandle('Papers');
      other.addFile('vault.json', JSON.stringify({ version: 4, id: 'other', name: 'Papers', keys: [] }));
      other.addFile('manifest.enc', 'their index');
      (await other.getDirectoryHandle('docs', { create: true })).addFile('x.enc', 'theirs');
      disk.set('Papers', other);
      // Not listed, so the restore does not find it as a vault of its own.
      vi.spyOn(store, 'listVaults').mockResolvedValue([]);
      reuseFolders();
      const before = await filesIn(other);

      await expect(restore()).rejects.toThrow(/already holds/);
      expect(await filesIn(other)).toEqual(before);
      expect(await other.readFile('vault.json')).toContain('"other"');
      expect(await other.readFile('manifest.enc')).toBe('their index');
      expect(kv.store.get('restores-in-progress') ?? []).toEqual([]);
    });

    it('refuses one that holds documents without a vault.json, which may be all that is left of a vault', async () => {
      const other = new InMemoryDirectoryHandle('Papers');
      (await other.getDirectoryHandle('docs', { create: true })).addFile('x.enc', 'theirs');
      disk.set('Papers', other);
      reuseFolders();

      await expect(restore()).rejects.toThrow(/already holds/);
      expect(await filesIn(other)).toEqual(['docs/x.enc']);
    });

    it('removes only what it added when it fails in a folder with other files', async () => {
      const mine = new InMemoryDirectoryHandle('Papers');
      mine.addFile('Tax 2025.pdf', '%PDF');
      mine.addFile('old-backup.enc', 'made by another program');
      disk.set('Papers', mine);
      reuseFolders();
      await onSecondDocument(() => Promise.reject(new Error('connection lost')));

      await expect(restore()).rejects.toThrow('connection lost');
      expect(await filesIn(mine)).toEqual(['Tax 2025.pdf', 'old-backup.enc']);
    });

    it('never clears such a folder after the app was killed midway', async () => {
      const mine = new InMemoryDirectoryHandle('Papers');
      mine.addFile('old-backup.enc', 'made by another program');
      disk.set('Papers', mine);
      reuseFolders();
      await killedMidway();
      reuseFolders();
      await service.listVaults();
      await restore().catch(() => {});
      expect(await filesIn(mine)).toContain('old-backup.enc');
    });
  });

  it('lists a vault that came with an invite as shared from the start', async () => {
    await service.restoreFromHandle('google', asHandle(backup), { shared: true });
    expect(kv.store.get('vault')).toMatchObject([{ shared: true }]);
  });

  it('can be repeated after it failed', async () => {
    const spy = await onSecondDocument(() => Promise.reject(new Error('connection lost')));
    await restore().catch(() => {});
    spy.mockRestore();

    expect((await restore()).kind).toBe('restored');
    expect([...disk.keys()]).toEqual(['Papers']);
    expect(await filesIn(disk.get('Papers')!)).toEqual(ALL);
  });

  it('shows no vault after the app was killed midway', async () => {
    await killedMidway();
    expect(disk.size).toBe(1);
    expect(await service.listVaults()).toEqual([]);
  });

  it('starts over after the app was killed, in the same folder, linked to the backup', async () => {
    await killedMidway();
    expect((await restore()).kind).toBe('restored');
    expect([...disk.keys()]).toEqual(['Papers']);
    expect(await filesIn(disk.get('Papers')!)).toEqual(ALL);
    expect(kv.store.get('vault')).toMatchObject([{ backups: [{ providerType: 'google' }] }]);
  });

  it('keeps what the user put into the unfinished folder', async () => {
    await killedMidway();
    disk.get('Papers')!.addFile('mine.pdf', 'mine');
    await restore();
    expect(await filesIn(disk.get('Papers')!)).toEqual(['mine.pdf']);
    expect(await filesIn(disk.get('Papers-2')!)).toEqual(ALL);
  });

  it('never takes a finished vault for an unfinished one, even when its vault.json is lost', async () => {
    // Killed after the last file, before the restore was noted as finished.
    const set = kv.set.bind(kv);
    let notes: [string, unknown][] = [];
    vi.spyOn(kv, 'set').mockImplementation(async (key, value) => {
      notes.push([key, structuredClone(value)]);
      return set(key, value);
    });
    await restore();
    const started = notes.find(([key]) => key !== 'vault');
    if (started) kv.store.set(...started);
    startApp();
    const vault = disk.get('Papers')!;
    // Opened since then, which makes the copies, and damaged later.
    (await vault.getDirectoryHandle('.lox-copies', { create: true })).addFile('vault.json', INFO);
    await vault.removeEntry('vault.json');
    backup.addFile('vault.json', INFO.replace('v1', 'v2'));

    await restore();
    expect(await filesIn(vault)).toEqual(['.lox-copies/vault.json', ...ALL.slice(0, 4)]);
  });

  it('leaves a noted folder alone while its vault.json cannot be read', async () => {
    await restore();
    kv.store.set('restores-in-progress', [{ path: 'Papers' }]);
    startApp();
    const vault = disk.get('Papers')!;
    const file = await vault.getFileHandle('vault.json');
    const busy = vi.spyOn(file, 'getFile').mockRejectedValue(new Error('EBUSY: locked'));
    await restore();
    busy.mockRestore();
    expect(await filesIn(vault)).toEqual(ALL);
  });

  it('forgets an unfinished folder the user has deleted, with or without a lookup', async () => {
    kv.store.set('restores-in-progress', [{ path: 'Gone' }]);
    await restore();
    expect(kv.store.get('restores-in-progress')).toEqual([]);

    kv.store.set('restores-in-progress', [{ path: 'Gone' }]);
    const { lookup } = store;
    Object.assign(store, {
      lookup: undefined,
      restore: async () => Promise.reject(new DOMException('gone', 'NotFoundError')),
    });
    await restore().finally(() => Object.assign(store, { lookup, restore: undefined }));
    expect(kv.store.get('restores-in-progress')).toEqual([]);
  });

  it('does not accept a file that did not arrive whole', async () => {
    const connect = store.connect;
    vi.spyOn(store, 'connect').mockImplementation(async (o) => {
      const dir = await connect(o);
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      const real = docs.getFileHandle.bind(docs);
      vi.spyOn(docs, 'getFileHandle').mockImplementation(async (name, options) => {
        const fh = await real(name, options);
        if (name === 'b.enc' && !options?.create) fh._setData(new ArrayBuffer(0));
        return fh;
      });
      return dir;
    });
    await expect(restore()).rejects.toThrow(/b\.enc/);
    expect(await service.listVaults()).toEqual([]);
  });
});
