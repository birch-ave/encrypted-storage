import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  PersistenceService,
  QuickUnlockService,
} from '@birch-ave/encrypted-storage/local-file-vault';
import { BackupService } from './backup/backup.service';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { LocalStorageProvider } from './storage/providers/local/local-storage.provider';
import { StorageService } from './storage/storage.service';
import { VaultService } from './vault.service';

/**
 * A vault is an ordinary folder that the user can put other files in, or that
 * was one of theirs before. Deleting the vault deletes the vault, not the folder.
 */

const text = (s: string) => new TextEncoder().encode(s);
/** The start of every file the library encrypts. */
const encrypted = () => new Uint8Array([0x4c, 0x4f, 0x58, 0x04, 9, 1, 2, 3]);

const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;

/** Every file and folder below `dir`, folders with a trailing slash. */
async function tree(dir: InMemoryDirectoryHandle, prefix = ''): Promise<string[]> {
  const out: string[] = [];
  for await (const [name, entry] of dir) {
    if (entry.kind === 'file') out.push(prefix + name);
    else out.push(`${prefix}${name}/`, ...(await tree(entry, `${prefix}${name}/`)));
  }
  return out.sort();
}

/** A vault folder with one of everything LOX writes. */
async function vaultFolder(): Promise<InMemoryDirectoryHandle> {
  const dir = new InMemoryDirectoryHandle('Papers');
  dir.addFile('vault.json', '{"id":"v1"}');
  dir.addFile('manifest.enc', encrypted());
  dir.addFile('assets.enc', encrypted());
  dir.addFile('gdrive-token.enc', '{"data":"token"}');
  dir.addFile('contracts.enc', encrypted());
  dir.addFile('manifest.sync-conflict-20261230-101500-LOX.enc', encrypted());
  dir.addFile('vault.sync-conflict-20261230-101500-ABCDEFG.json', '{}');
  dir.addFile('manifest.enc.tmp-4711-3', encrypted());
  const docs = await dir.getDirectoryHandle('docs', { create: true });
  docs.addFile('d1.enc', encrypted());
  docs.addFile('d2.enc.tmp-4711-4', encrypted());
  docs.addFile('d1.sync-conflict-20261230-101500-ABCDEFG.enc', encrypted());
  const trash = await dir.getDirectoryHandle('.lox-trash', { create: true });
  const run = await trash.getDirectoryHandle('1767000000000', { create: true });
  run.addFile('manifest.enc', encrypted());
  const copies = await dir.getDirectoryHandle('.lox-copies', { create: true });
  copies.addFile('vault.json', '{"id":"v1"}');
  copies.addFile('manifest.enc.2026-12-30', encrypted());
  return dir;
}

/** What a user might keep next to it, including names that look like the vault's. */
async function addUserFiles(dir: InMemoryDirectoryHandle): Promise<string[]> {
  const before = new Set(await tree(dir));
  dir.addFile('Tax 2025.pdf', '%PDF-1.7');
  dir.addFile('LOX export.zip', 'PK');
  dir.addFile('server-backup.enc', text('Salted__ made by another program'));
  dir.addFile('notes.json', '{}');
  dir.addFile('Tax.sync-conflict-20261230-101500-ABCDEFG.pdf', '%PDF-1.7');
  const photos = await dir.getDirectoryHandle('Photos', { create: true });
  photos.addFile('wedding.jpg', 'jpg');
  photos.addFile('manifest.enc', encrypted());
  const other = await dir.getDirectoryHandle('Other vault', { create: true });
  other.addFile('vault.json', '{"id":"v2"}');
  (await other.getDirectoryHandle('docs', { create: true })).addFile('x.enc', encrypted());
  (await dir.getDirectoryHandle('docs')).addFile('letter.docx', 'PK');
  return [...(await tree(dir)).filter((n) => !before.has(n)), 'docs/'].sort();
}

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

describe('deleting a vault', () => {
  let service: VaultService;
  let registry: FakePersistence;
  let dir: InMemoryDirectoryHandle;
  const provider = {
    type: 'native',
    serialize: (h: { name: string }) => ({ name: h.name }),
    isSameVault: (a: Record<string, unknown>, b: Record<string, unknown>) =>
      a['name'] === b['name'],
    deleteVaultData: vi.fn(async () => {}),
  };

  beforeEach(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    provider.deleteVaultData.mockClear();
    registry = new FakePersistence();
    TestBed.configureTestingModule({
      providers: [
        VaultService,
        { provide: PersistenceService, useValue: registry },
        {
          provide: StorageService,
          useValue: {
            getPrimaryProvider: () => provider,
            get: () => provider,
            list: () => [provider],
          },
        },
        { provide: BackupService, useValue: { stop: vi.fn() } },
        { provide: QuickUnlockService, useValue: { disablePin: vi.fn(async () => {}) } },
      ],
    });
    service = TestBed.inject(VaultService);
    dir = await vaultFolder();
    registry.store.set('vault', [
      { providerType: 'native', providerConfig: { name: 'Papers' }, backups: [] },
    ]);
  });

  afterEach(() => vi.restoreAllMocks());

  const openVault = () =>
    service.vault.set({ dir: { handle: asHandle(dir) }, providerType: 'native' } as never);

  it('removes everything LOX wrote', async () => {
    await service.deleteVaultByHandle(asHandle(dir));
    expect(await tree(dir)).toEqual([]);
  });

  it('keeps every file that is not part of the vault', async () => {
    const mine = await addUserFiles(dir);
    await service.deleteVaultByHandle(asHandle(dir));
    expect(await tree(dir)).toEqual(mine);
  });

  it('keeps them when the open vault is deleted, too', async () => {
    const mine = await addUserFiles(dir);
    openVault();
    await service.deleteVault();
    expect(await tree(dir)).toEqual(mine);
  });

  it('names what it kept', async () => {
    await addUserFiles(dir);
    const result = await service.deleteVaultByHandle(asHandle(dir));
    expect(result).toMatchObject({
      keptFiles: [
        'LOX export.zip',
        'Other vault',
        'Photos',
        'Tax 2025.pdf',
        'Tax.sync-conflict-20261230-101500-ABCDEFG.pdf',
        'docs/letter.docx',
        'notes.json',
        'server-backup.enc',
      ],
    });
  });

  describe('with its backups', () => {
    const backups = [{ providerType: 'google', providerConfig: { folderId: 'f' } }];
    const register = (shared?: boolean) =>
      registry.store.set('vault', [
        { providerType: 'native', providerConfig: { name: 'Papers' }, backups, shared },
      ]);
    const deletedBackup = () =>
      (provider.deleteVaultData.mock.calls as unknown[][]).some(
        ([config]) => (config as { folderId?: string }).folderId === 'f',
      );

    it('deletes the backup of the own vault', async () => {
      register();
      const { backupFailures } = await service.deleteVaultByHandle(asHandle(dir), { deleteBackups: true });
      expect(deletedBackup()).toBe(true);
      expect(backupFailures).toEqual([]);
    });

    it('never deletes the backup of a vault a join request of this device has a slot in, opened or not', async () => {
      register();
      const key = { kty: 'EC', crv: 'P-256', x: 'x'.repeat(43), y: 'y'.repeat(43) };
      registry.store.set('recipient-keys', [
        { publicKey: key, kdf: 'ARGON2ID', saltB64: 's', wrappedPrivateKey: { data: 'd' }, createdAt: '2026-01-01' },
      ]);
      dir.addFile(
        'vault.json',
        JSON.stringify({
          version: 4,
          id: 'v1',
          name: 'Papers',
          keys: [{ id: 's1', kind: 'recipient', recipientKey: key, createdAt: '2026-01-01' }],
        }),
      );
      const { backupFailures } = await service.deleteVaultByHandle(asHandle(dir), { deleteBackups: true });
      expect(deletedBackup()).toBe(false);
      expect(backupFailures.map((f) => f.providerType)).toEqual(['google']);
    });

    it('never deletes the backup of a vault someone else shared: it is their folder', async () => {
      register(true);
      const { backupFailures } = await service.deleteVaultByHandle(asHandle(dir), { deleteBackups: true });
      expect(deletedBackup()).toBe(false);
      expect(backupFailures.map((f) => f.providerType)).toEqual(['google']);
      expect(await tree(dir)).toEqual([]);
    });
  });

  it('says so when a file could not be deleted, and keeps the vault openable to try again', async () => {
    const docs = await dir.getDirectoryHandle('docs');
    docs.failRemoves(new Error('EBUSY: the file is in use'));

    await expect(service.deleteVaultByHandle(asHandle(dir))).rejects.toThrow(/EBUSY/);
    expect(dir.hasFile('vault.json')).toBe(true);
    expect(registry.store.get('vault')).toHaveLength(1);

    docs.failRemoves(null);
    await service.deleteVaultByHandle(asHandle(dir));
    expect(await tree(dir)).toEqual([]);
    expect(registry.store.get('vault')).toEqual([]);
  });

  it('forgets a vault whose folder is already gone', async () => {
    const gone = {
      name: 'Papers',
      getFileHandle: async () => Promise.reject(new DOMException('gone', 'NotFoundError')),
      getDirectoryHandle: async () => Promise.reject(new DOMException('gone', 'NotFoundError')),
      // eslint-disable-next-line require-yield
      async *[Symbol.asyncIterator]() {
        throw new Error('Directory does not exist');
      },
    };
    await service.deleteVaultByHandle(gone as unknown as FileSystemDirectoryHandle);
    expect(registry.store.get('vault')).toEqual([]);
  });

  it('a folder picked in the browser keeps the other files as well', async () => {
    const mine = await addUserFiles(dir);
    Object.assign(dir, { queryPermission: async () => 'granted' });
    await new LocalStorageProvider().deleteVaultData({ vaultHandle: dir });
    expect(await tree(dir)).toEqual(mine);
  });
});
