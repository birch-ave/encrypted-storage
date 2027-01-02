import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  CryptoService,
  PersistenceService,
  QuickUnlockService,
  VaultCorruptError,
  VaultVersionError,
} from '@birch-ave/encrypted-storage/local-file-vault';
import { BackupEngine } from './backup/backup-engine';
import { BackupService, type SyncOptions } from './backup/backup.service';
import type { BackupManifest } from './backup/backup.types';
import { GoogleStorageProvider } from './storage/providers/google/google-storage.provider';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { StorageService } from './storage/storage.service';
import { StoredTokenUnusableError } from './storage/storage-provider';
import { NoRecipientSlotError, VaultService } from './vault.service';
import { VaultWriteLock } from './vault-write-lock';
import { generateOwnerKey, importSigner, publicOf } from './crypto/owner-signature';
import { argon2, deriveArgon2Kek, KeyDerivationError, VAULT_KDF_PARAMS } from './crypto/passphrase-kdf';
import { VaultCipherError } from './crypto/vault-cipher';
import { allRecipientSlots, signSlot } from './sharing/key-slots';
import { sameRecipientKey, type RecipientPublicKey } from './sharing/recipient-key';
import { signMeta } from './sharing/vault-trust';
import { newTestRecipient } from './sharing/recipient-key.testing';
import {
  LivePassphraseKeySlot,
  LiveRecipientKeySlot,
  VaultAccessEndedError,
  VaultFormatUnsupportedError,
  VaultInfo,
  VaultKeySlot,
  VaultTamperedError,
  VAULT_FORMAT_VERSION,
} from './vault.types';

/**
 * Focused tests for the vault lifecycle: create, unlock, and the key-slot
 * operations whose result lands in `vault.json`. Everything around the vault
 * folder — registry, backups, quick unlock — is a minimal fake; the folder
 * itself is the in-memory handle the backup specs use.
 */

class FakePersistence {
  #store = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.#store.get(key) as T | undefined;
  }
  async set<T>(key: string, value: T): Promise<void> {
    this.#store.set(key, value);
  }
  clear(): void {
    this.#store.clear();
  }
  async delete(key: string): Promise<void> {
    this.#store.delete(key);
  }
  /** The real PersistenceService's name for it. */
  async del(key: string): Promise<void> {
    this.#store.delete(key);
  }
}

const provider = {
  type: 'local',
  serialize: (h: { name: string }) => ({ name: h.name }),
  isSameVault: (a: Record<string, unknown>, b: Record<string, unknown>) => a['name'] === b['name'],
  deleteVaultData: async () => {},
};

/** A provider that signs in — the only thing about it these tests look at. */
const cloud = {
  type: 'google',
  serialize: () => ({}),
  isSameVault: () => false,
  signOut: vi.fn(),
  deleteStoredToken: vi.fn(async (_tokenKey: string) => {}),
};

const storage = {
  getPrimaryProvider: () => provider,
  get: (type?: string) => (type === 'google' ? cloud : provider),
  list: () => [provider, cloud],
};

const backup = {
  stop: vi.fn(),
  initialize: vi.fn(async () => {}),
  removeEngine: vi.fn(async () => {}),
  seedManifest: vi.fn(async () => {}),
  setProviderStatus: vi.fn(),
  scheduleFreshnessCheck: vi.fn(),
};

const quickUnlock = {
  disablePin: vi.fn(async () => {}),
  hasPin: vi.fn(async () => false),
  isAvailable: vi.fn(() => true),
};

const PASSPHRASE = 'correct horse battery staple';
/** The passphrase a recipient picked for the key of their join request. */
const RECIPIENT_PASSPHRASE = 'recipient passphrase';

async function vaultJson(dir: InMemoryDirectoryHandle): Promise<VaultInfo> {
  const fh = await dir.getFileHandle('vault.json');
  return JSON.parse(await (await fh.getFile()).text()) as VaultInfo;
}

async function fileText(dir: InMemoryDirectoryHandle, name: string): Promise<string> {
  return (await (await dir.getFileHandle(name)).getFile()).text();
}

async function names(dir: InMemoryDirectoryHandle): Promise<string[]> {
  const out: string[] = [];
  for await (const [name] of dir) out.push(name);
  return out.sort();
}

function slot(info: VaultInfo, id: string): VaultKeySlot {
  const found = info.keys.find((s) => s.id === id);
  if (!found) throw new Error(`no slot ${id}`);
  return found;
}

describe('VaultService', () => {
  let service: VaultService;
  let dir: InMemoryDirectoryHandle;

  beforeEach(() => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    TestBed.configureTestingModule({
      providers: [
        VaultService,
        { provide: PersistenceService, useValue: new FakePersistence() },
        { provide: StorageService, useValue: storage },
        { provide: BackupService, useValue: backup },
        { provide: QuickUnlockService, useValue: quickUnlock },
        // Argon2id at its production cost would make every unlock here take a second.
        { provide: VAULT_KDF_PARAMS, useValue: { memoryKiB: 1024, passes: 1, parallelism: 1 } },
      ],
    });
    service = TestBed.inject(VaultService);
    dir = new InMemoryDirectoryHandle('vault');
  });

  afterEach(() => vi.restoreAllMocks());

  const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;

  async function select(d = dir): Promise<void> {
    await service.openVault(asHandle(d));
  }

  /** A fresh vault, created and then locked again. */
  async function createLockedVault(): Promise<void> {
    await select();
    await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
    service.logout();
    await select();
  }

  // ---------------------------------------------------------------------------
  // Unlock
  // ---------------------------------------------------------------------------

  describe('unlock', () => {
    it('round-trips: a created vault opens again with its passphrase', async () => {
      await createLockedVault();
      expect(service.isReady()).toBe(false);

      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      expect(service.isReady()).toBe(true);
      expect(service.masterKey()).not.toBeNull();
    });

    it('a wrong passphrase leaves the vault locked with no key in memory', async () => {
      await createLockedVault();

      // The exact message the app keys its "wrong passphrase" handling on.
      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: 'wrong' }),
      ).rejects.toThrow('Wrong passphrase or vault metadata has been tampered with');

      expect(service.isReady()).toBe(false);
      expect(service.masterKey()).toBeNull();
      expect(service.vaultInfo).toBeNull();
      expect(service.canEnableQuickUnlock()).toBe(false);
      expect(service.activeSlotId()).toBeNull();
      expect(service.role()).toBe('owner');
      // The folder stays selected, so the user can simply try again.
      expect(service.vault()?.dir.handle).toBe(asHandle(dir));
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      expect(service.isReady()).toBe(true);
    });

    it('rolls back and runs the cleanup hooks when an init hook fails', async () => {
      await createLockedVault();
      const cleanup = vi.fn(async () => {});
      service.registerInit(async () => {
        throw new Error('init failed');
      });
      service.registerCleanup(cleanup);

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow('init failed');

      expect(service.isReady()).toBe(false);
      expect(service.masterKey()).toBeNull();
      expect(cleanup).toHaveBeenCalled();
    });
  });

  // ---------------------------------------------------------------------------
  // vault.json integrity: never create over an existing vault
  // ---------------------------------------------------------------------------

  // ---------------------------------------------------------------------------
  // Cloud logins end with the vault
  // ---------------------------------------------------------------------------

  describe('cloud sessions', () => {
    beforeEach(() => {
      cloud.signOut.mockClear();
      cloud.deleteStoredToken.mockClear();
    });

    it('locking the vault signs every cloud provider out', async () => {
      await createLockedVault();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      cloud.signOut.mockClear();

      service.logout();

      expect(cloud.signOut).toHaveBeenCalledTimes(1);
    });

    it('a failed unlock signs them out too', async () => {
      await createLockedVault();
      cloud.signOut.mockClear();

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: 'wrong' }),
      ).rejects.toThrow();

      expect(cloud.signOut).toHaveBeenCalled();
    });

    it("removing a backup forgets that destination's stored token and the session", async () => {
      await createLockedVault();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      const kv = TestBed.inject(PersistenceService);
      const vaults = (await kv.get<{ backups?: unknown[] }[]>('vault'))!;
      vaults[0].backups = [
        { providerType: 'google', providerConfig: { folderId: 'drive-folder' } },
        { providerType: 'local', providerConfig: { name: 'mirror' } },
      ];
      await kv.set('vault', vaults);

      await service.removeBackup('google');

      expect(cloud.deleteStoredToken).toHaveBeenCalledExactlyOnceWith('drive-folder');
      expect(cloud.signOut).toHaveBeenCalled();
      expect(backup.removeEngine).toHaveBeenCalledWith('google');
      expect(await service.getBackups()).toEqual([
        { providerType: 'local', providerConfig: { name: 'mirror' } },
      ]);
    });

    describe('a vault restored from a cloud backup', () => {
      /**
       * A Google provider as far as `instanceof` goes, with the token store
       * reduced to a map of token key to refresh token. Like the real one, it
       * holds one session token, which `signOut` ends and `storeRefreshToken`
       * stores unless given another.
       */
      function drive() {
        const stored = new Map<string, string>();
        let session = '';
        const fake = Object.assign(Object.create(GoogleStorageProvider.prototype), {
          type: 'google',
          stored,
          /** What `activateStoredToken` throws for a token it found, when set. */
          activationError: null as Error | null,
          serialize: () => ({ folderId: 'drive-folder' }),
          isSameVault: () => false,
          signIn: (token: string) => (session = token),
          signOut: vi.fn(() => (session = '')),
          storeRefreshToken: vi.fn(
            async (_key: CryptoKey, tokenKey: string, refreshToken: string = session) => {
              stored.set(tokenKey, refreshToken);
            },
          ),
          activateStoredToken: vi.fn(async (_key: CryptoKey, tokenKey: string) => {
            if (!stored.get(tokenKey)) throw new StoredTokenUnusableError('No stored refresh token');
            if (fake.activationError) throw fake.activationError;
          }),
        });
        Object.defineProperty(fake, 'sessionRefreshToken', { get: () => session });
        return fake as GoogleStorageProvider & {
          stored: Map<string, string>;
          activationError: Error | null;
          signIn: (token: string) => void;
          storeRefreshToken: ReturnType<typeof vi.fn>;
          activateStoredToken: ReturnType<typeof vi.fn>;
        };
      }

      /** Restores `dir` from Drive into `local`, signed in as a restore would be. */
      async function restore(): Promise<void> {
        google.signIn('restore-token');
        await service.restoreFromHandle('google', asHandle(dir));
        await select(local);
      }

      const unlock = () => service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

      let google: ReturnType<typeof drive>;
      let local: InMemoryDirectoryHandle;

      beforeEach(async () => {
        backup.initialize.mockClear();
        google = drive();
        local = new InMemoryDirectoryHandle('vault-local');
        vi.spyOn(storage, 'get').mockImplementation(
          ((type?: string) => (type === 'google' ? google : provider)) as never,
        );
        vi.spyOn(storage, 'list').mockReturnValue([provider, google] as never);
        vi.spyOn(storage, 'getPrimaryProvider').mockReturnValue({
          ...provider,
          connect: async () => local,
        } as never);
        // The cloud copy: a vault made in `dir`, standing in for the Drive folder.
        await createLockedVault();
        service.logout();
      });

      it('the first unlock stores the sign-in the restore used, and backs up with it', async () => {
        await restore();
        await unlock();

        expect(google.storeRefreshToken).toHaveBeenCalledExactlyOnceWith(
          expect.anything(),
          'drive-folder',
          'restore-token',
        );
        expect(google.stored.get('drive-folder')).toBe('restore-token');
        expect(backup.initialize).toHaveBeenLastCalledWith(
          asHandle(local),
          expect.any(String),
          [{ providerType: 'google', providerConfig: { folderId: 'drive-folder' } }],
          expect.anything(),
          [],
        );
      });

      it('a wrong passphrase first does not lose the sign-in the restore used', async () => {
        // The failed unlock ends the provider's session; the restore's token must outlive it.
        await restore();
        await expect(
          service.initializeVault({ type: 'passphrase', passphrase: 'wrong' }),
        ).rejects.toThrow();
        expect(google.sessionRefreshToken).toBe('');

        await unlock();

        expect(google.stored.get('drive-folder')).toBe('restore-token');
        expect(backup.initialize).toHaveBeenLastCalledWith(
          asHandle(local),
          expect.any(String),
          [{ providerType: 'google', providerConfig: { folderId: 'drive-folder' } }],
          expect.anything(),
          [],
        );
      });

      it('a stored token that fails to activate is kept, not replaced by the restore\'s', async () => {
        google.stored.set('drive-folder', 'earlier-token');
        google.activationError = new Error('offline');
        await restore();

        await unlock();

        expect(google.storeRefreshToken).not.toHaveBeenCalled();
        expect(google.stored.get('drive-folder')).toBe('earlier-token');
        expect(backup.initialize).toHaveBeenLastCalledWith(
          asHandle(local),
          expect.any(String),
          [],
          expect.anything(),
          ['google'],
        );
      });

      it('a logout between restore and unlock drops the restore\'s token', async () => {
        await restore();
        service.logout();

        await select(local);
        await unlock();

        expect(google.storeRefreshToken).not.toHaveBeenCalled();
        expect(google.stored.has('drive-folder')).toBe(false);
      });

      it('a destination no restore signed in to still asks for a sign-in', async () => {
        await select();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        const kv = TestBed.inject(PersistenceService);
        const vaults = (await kv.get<{ backups?: unknown[] }[]>('vault'))!;
        vaults[0].backups = [{ providerType: 'google', providerConfig: { folderId: 'drive-folder' } }];
        await kv.set('vault', vaults);
        service.logout();
        backup.initialize.mockClear();

        await select();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

        expect(google.storeRefreshToken).not.toHaveBeenCalled();
        expect(backup.initialize).toHaveBeenLastCalledWith(
          asHandle(dir),
          expect.any(String),
          [],
          expect.anything(),
          ['google'],
        );
      });
    });
  });

  describe('previous copies of the key files', () => {
    const COPIES = '.lox-copies';
    const open = () => service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
    const ids = (m: { items: { id: string }[] }) => m.items.map((i) => i.id).sort();
    const read = () => service.readEncrypted<{ items: any[]; collections: any[] }>('manifest.enc');
    const write = (...list: object[]) =>
      service.writeEncrypted('manifest.enc', { version: 2, items: list, collections: [] });
    const item = (id: string, updatedAt = '2026-01-01T00:00:00.000Z') => ({ id, fileName: `${id}.pdf`, updatedAt });
    const bytesOf = async (from: InMemoryDirectoryHandle, name: string) =>
      new Uint8Array((await (await (await from.getFileHandle(name)).getFile()).arrayBuffer()) as ArrayBuffer);
    const todaysCopy = async () =>
      bytesOf(await dir.getDirectoryHandle(COPIES), `manifest.enc.${new Date().toISOString().slice(0, 10)}`);
    const conflictCopies = async () => (await names(dir)).filter((n) => n.includes('.sync-conflict-'));

    async function addDoc(id: string, text: string): Promise<void> {
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      docs.addFile(`${id}.enc`, new Uint8Array(await service.encryptBinary(new TextEncoder().encode(text), 'doc', id)));
    }

    /** A vault closed after two saves, so a copy of the first one exists. */
    async function closedVault(): Promise<void> {
      await select();
      await open();
      await addDoc('a', '%PDF-1.7 a');
      await write(item('a'));
      await write(item('a'), item('gone', '2026-01-02T00:00:00.000Z'));
      service.logout();
      await select();
    }

    describe('vault.json', () => {
      for (const [label, damaged] of [
        ['cut short', (s: string) => s.slice(0, 40)],
        ['empty', () => ''],
        ['zeroed', (s: string) => '\0'.repeat(s.length)],
      ] as const) {
        it(`opens from the copy when it is ${label}`, async () => {
          await createLockedVault();
          const original = await fileText(dir, 'vault.json');
          dir.addFile('vault.json', damaged(original));

          expect((await service.readVaultInfo(asHandle(dir)))?.id).toBe(JSON.parse(original).id);
          await open();

          expect(service.isReady()).toBe(true);
          expect(JSON.parse(await fileText(dir, 'vault.json'))).toEqual(JSON.parse(original));
        });
      }

      it('opens from the copy when it is missing next to documents', async () => {
        await closedVault();
        await dir.removeEntry('vault.json');
        await open();
        expect(ids(await read())).toEqual(['a', 'gone']);
      });

      it('opens from the copy when a damaged slot no longer opens', async () => {
        await createLockedVault();
        const info = JSON.parse(await fileText(dir, 'vault.json'));
        const good = info.keys[0].wrappedDek.data;
        info.keys[0].wrappedDek.data = (good[0] === 'A' ? 'B' : 'A') + good.slice(1);
        dir.addFile('vault.json', JSON.stringify(info));

        await open();
        expect(service.isReady()).toBe(true);
        expect(JSON.parse(await fileText(dir, 'vault.json')).keys[0].wrappedDek.data).toBe(good);
      });

      it('is not left without an owner slot when its conflict copy is damaged too', async () => {
        await createLockedVault();
        const info = JSON.parse(await fileText(dir, 'vault.json'));
        info.keys[0].createdAt = '2020-01-01T00:00:00.000Z'; // no longer what was signed
        dir.addFile('vault.json', JSON.stringify(info));
        dir.addFile('vault.sync-conflict-20260902-101500-ABCDEFG.json', JSON.stringify(info));
        await dir.removeEntry(COPIES);

        await open();
        expect(service.isReady()).toBe(true);
        expect(JSON.parse(await fileText(dir, 'vault.json')).keys).toHaveLength(1);
      });

      it('never lets a replaced passphrase back in', async () => {
        await select();
        await open();
        await service.changePassphrase(PASSPHRASE, 'a new passphrase');
        service.logout();
        await select();
        await expect(open()).rejects.toThrow();
        dir.addFile('vault.json', 'damaged');
        await expect(open()).rejects.toThrow();
        await service.initializeVault({ type: 'passphrase', passphrase: 'a new passphrase' });
        expect(service.isReady()).toBe(true);
      });

      it('does not turn a new vault in an emptied folder into the old one', async () => {
        await createLockedVault();
        const old = JSON.parse(await fileText(dir, 'vault.json')).id;
        for (const name of await names(dir)) if (name !== COPIES) await dir.removeEntry(name);
        await service.initializeVault({ type: 'passphrase', passphrase: 'another' });
        expect(JSON.parse(await fileText(dir, 'vault.json')).id).not.toBe(old);
      });
    });

    describe('manifest.enc', () => {
      it('is restored from the copy when damaged, and lists documents the copy lacks', async () => {
        await closedVault();
        await open();
        await addDoc('later', '%PDF-1.7 later');
        service.logout();
        await select();
        dir.addFile('manifest.enc', new Uint8Array(300));

        await open();
        const m = await read();

        expect(ids(m)).toContain('a');
        const later = m.items.find((i) => i.id === 'later');
        expect(later).toMatchObject({ mime: 'application/pdf', size: 14 });
        expect(later.fileName).toMatch(/\.pdf$/);
        // The real entry, should it turn up, wins every merge.
        expect(later.updatedAt).toBe('1970-01-01T00:00:00.000Z');
        // The damaged bytes are kept where a later heal finds them.
        expect(await conflictCopies()).toHaveLength(1);
        expect(service.recoveredIndex()).toEqual({ fromCopy: true, addedDocuments: 1 });
      });

      it('is rebuilt from the documents when there is no copy either', async () => {
        await closedVault();
        await dir.removeEntry('manifest.enc');
        await dir.removeEntry(COPIES);
        await open();
        expect(ids(await read())).toEqual(['a']);
        expect(await service.fileExists('manifest.enc')).toBe(true);
      });

      it('stays missing in a vault without documents or copies', async () => {
        await createLockedVault();
        await open();
        await expect(read()).rejects.toMatchObject({ name: 'NotFoundError' });
      });

      it('is not replaced when none of the documents open', async () => {
        await createLockedVault();
        (await dir.getDirectoryHandle('docs')).addFile('x.enc', new Uint8Array(100));
        dir.addFile('manifest.enc', new Uint8Array(300));
        await open();
        await expect(read()).rejects.toThrow();
        expect(await conflictCopies()).toEqual([]);
      });

      it('is left alone once the session has read it: the app holds the newer one', async () => {
        await closedVault();
        await open();
        await read();
        dir.addFile('manifest.enc', new Uint8Array(300));
        await expect(read()).rejects.toThrow();
        await write(item('a'), item('b'));
        expect(ids(await read())).toEqual(['a', 'b']);
        expect(await conflictCopies()).toHaveLength(1);
      });

      it('clears out what sync clients and cut-off writes left with the copies, after a week', async () => {
        await closedVault();
        const copies = await dir.getDirectoryHandle(COPIES);
        await copies.removeEntry(`manifest.enc.${new Date().toISOString().slice(0, 10)}`);
        const left = [
          'manifest.enc.sync-conflict-20260101-101500-ABCDEFG.2026-01-01',
          "manifest.enc (Ann's conflicted copy).2026-01-01",
          'manifest.enc.2026-01-01.tmp-4711-3',
          'vault.sync-conflict-20260101-101500-ABCDEFG.json',
          'share-key-1a2b3c4d5e6f.sync-conflict-20260101-101500-ABCDEFG.json',
          'share-key-1a2b3c4d5e6f.json.tmp-4711-5',
        ];
        const old = Date.now() - 8 * 24 * 60 * 60 * 1000;
        for (const name of [...left, 'manifest.enc.2026-01-02', 'later-version.enc.2026-01-01', 'share-key-1a2b3c4d5e6f.json']) {
          copies.addFile(name, 'x');
          const fh = await copies.getFileHandle(name);
          const file = await fh.getFile();
          vi.spyOn(fh, 'getFile').mockResolvedValue({ ...file, lastModified: old });
        }
        copies.addFile('manifest.enc.2026-12-01.tmp-4711-4', 'x');

        await open();
        await read();
        await write(item('a'), item('b'));

        expect(await names(copies)).toEqual(
          [
            // An older copy stays while there are fewer than seven, whatever its age.
            'manifest.enc.2026-01-02',
            `manifest.enc.${new Date().toISOString().slice(0, 10)}`,
            // Recent: may be a write in progress.
            'manifest.enc.2026-12-01.tmp-4711-4',
            // Not from this version: left alone.
            'later-version.enc.2026-01-01',
            // The only copy of a recipient's key.
            'share-key-1a2b3c4d5e6f.json',
            'vault.json',
          ].sort(),
        );
      });

      it('loses no name when damaged right after a save, however quickly saves follow', async () => {
        await select();
        await open();
        for (const id of ['a', 'b', 'c']) {
          await addDoc(id, `%PDF-1.7 ${id}`);
          await write(...['a', 'b', 'c'].slice(0, ['a', 'b', 'c'].indexOf(id) + 1).map((i) => item(i)));
        }
        service.logout();
        await select();
        dir.addFile('manifest.enc', new Uint8Array(300));

        await open();
        expect((await read()).items.map((i) => i.fileName)).toEqual(['a.pdf', 'b.pdf', 'c.pdf']);
        expect(service.recoveredIndex()).toEqual({ fromCopy: true, addedDocuments: 0 });
      });

      it('copies the merged index when another device added something', async () => {
        await closedVault();
        await open();
        await read();
        await write(item('a'), item('theirs'));
        const theirs = await bytesOf(dir, 'manifest.enc');
        await write(item('a'));
        dir.addFile('manifest.enc', theirs);
        await write(item('a'), item('mine'));

        expect(await todaysCopy()).toEqual(await bytesOf(dir, 'manifest.enc'));
      });

      it('ends up with the newest index when saves overlap', async () => {
        await select();
        await open();
        const copies = await dir.getDirectoryHandle(COPIES, { create: true });
        const real = copies.getFileHandle.bind(copies);
        let first = true;
        vi.spyOn(copies, 'getFileHandle').mockImplementation(async (name, options) => {
          // The first copy is slow: the next save is done before it.
          if (first && name.startsWith('manifest.enc.')) {
            first = false;
            await new Promise((r) => setTimeout(r, 100));
          }
          return real(name, options);
        });
        const slow = write(item('a'));
        await new Promise((r) => setTimeout(r, 30));
        await Promise.all([slow, write(item('a'), item('b'))]);

        expect(await todaysCopy()).toEqual(await bytesOf(dir, 'manifest.enc'));
      });

      it('leaves the copy alone when the save fails', async () => {
        await closedVault();
        await open();
        await read();
        const before = await todaysCopy();
        const file = await dir.getFileHandle('manifest.enc');
        const real = dir.getFileHandle.bind(dir);
        vi.spyOn(dir, 'getFileHandle').mockImplementation(async (name, options) => {
          const fh = await real(name, options);
          if (fh === file) fh._closeError = new Error('disk full');
          return fh;
        });
        await expect(write(item('a'), item('b'))).rejects.toThrow('disk full');
        expect(await todaysCopy()).toEqual(before);
      });

      it('a copy that cannot be written does not fail the save, and the next save makes up for it', async () => {
        await select();
        await open();
        const copies = await dir.getDirectoryHandle(COPIES, { create: true });
        copies.failWrites(new Error('disk full'));
        await write(item('a'));
        copies.failWrites(null);
        await write(item('a'), item('b'));
        expect(await todaysCopy()).toEqual(await bytesOf(dir, 'manifest.enc'));
      });

      it('keeps one copy per day, seven at most', async () => {
        await closedVault();
        const copies = await dir.getDirectoryHandle(COPIES);
        for (let d = 10; d < 20; d++) copies.addFile(`manifest.enc.2026-01-${d}`, 'x');
        await open();
        await read();
        await write(item('a'), item('b'));
        const kept = (await names(copies)).filter((n) => n.startsWith('manifest.enc.'));
        expect(kept).toHaveLength(7);
        expect(kept).not.toContain('manifest.enc.2026-01-10');
      });
    });

    describe('saving over a change from another device', () => {
      it('keeps what the other device added', async () => {
        await closedVault();
        await open();
        const mine = await read();
        // Another device's save arrives through the sync folder.
        const mineBytes = new Uint8Array(
          (await (await (await dir.getFileHandle('manifest.enc')).getFile()).arrayBuffer()) as ArrayBuffer,
        );
        await write(item('a'), item('theirs'));
        const theirs = new Uint8Array(
          (await (await (await dir.getFileHandle('manifest.enc')).getFile()).arrayBuffer()) as ArrayBuffer,
        );
        dir.addFile('manifest.enc', mineBytes);
        await write(...mine.items);
        dir.addFile('manifest.enc', theirs);

        await write(...mine.items, item('mine'));
        expect(ids(await read())).toEqual(['a', 'gone', 'mine', 'theirs']);
        // Still from the memory that never saw "theirs".
        await write(...mine.items, item('mine'), item('mine2'));
        expect(ids(await read())).toEqual(['a', 'gone', 'mine', 'mine2', 'theirs']);
      });

      it('refuses to save when the file cannot be looked at', async () => {
        await closedVault();
        await open();
        await read();
        const real = dir.getFileHandle.bind(dir);
        const busy = new Error('EBUSY: resource busy or locked');
        vi.spyOn(dir, 'getFileHandle').mockImplementation(async (name, options) => {
          if (name === 'manifest.enc') throw busy;
          return real(name, options);
        });
        await expect(write(item('b'))).rejects.toBe(busy);
      });
    });
  });

  describe('vault.json integrity', () => {
    it('refuses a truncated vault.json instead of creating a new vault over it', async () => {
      await createLockedVault();
      await dir.removeEntry('.lox-copies');
      const original = await fileText(dir, 'vault.json');
      const truncated = original.slice(0, 40);
      dir.addFile('vault.json', truncated);
      (await dir.getDirectoryHandle('docs')).addFile('doc-1.enc', 'ciphertext');

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultCorruptError);

      // Nothing was rewritten, nothing was rolled back.
      expect(await fileText(dir, 'vault.json')).toBe(truncated);
      expect(await names(await dir.getDirectoryHandle('docs'))).toEqual(['doc-1.enc']);
      expect(service.isReady()).toBe(false);
    });

    it('recovers vault.json from a complete temp file left by an interrupted rename', async () => {
      await createLockedVault();
      const original = await fileText(dir, 'vault.json');
      await dir.removeEntry('vault.json');
      dir.addFile('vault.json.tmp-1700000000000-0', original.slice(0, 30)); // cut short: ignored
      dir.addFile('vault.json.tmp-1700000000001-1', original);

      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

      expect(service.isReady()).toBe(true);
      expect(JSON.parse(await fileText(dir, 'vault.json'))).toEqual(JSON.parse(original));
      expect(JSON.parse(original).version).toBe(4);
    });

    describe('an index file cut short by an interrupted rename', () => {
      const bytesOf = async (name: string) =>
        new Uint8Array(await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer());

      /** An open vault whose `manifest.enc` is gone, with these versions of it left as temporaries. */
      async function interrupted(...versions: string[]): Promise<void> {
        await createLockedVault();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        await service.writeEncrypted('manifest.enc', { v: 'initial' });
        const bodies: Uint8Array[] = [];
        for (const v of versions) {
          await service.writeEncrypted('manifest.enc', { v });
          bodies.push(await bytesOf('manifest.enc'));
        }
        await dir.removeEntry('manifest.enc');
        bodies.forEach((body, i) => dir.addFile(`manifest.enc.tmp-1700000000000-${i}`, body));
      }

      it('is there again, from the newest temporary that opens', async () => {
        await interrupted('old', 'new');
        dir.addFile('manifest.enc.tmp-1700000000001-0', 'cut short');
        dir.addFile('assets.enc.tmp-1700000000001-1', await bytesOf('manifest.enc.tmp-1700000000000-0'));

        expect(await service.fileExists('manifest.enc')).toBe(true);
        expect(dir.hasFile('manifest.enc')).toBe(true);
        expect(await service.readEncrypted('manifest.enc')).toEqual({ v: 'new' });
      });

      it('is recovered by reading it alone', async () => {
        await interrupted('only');
        expect(await service.readEncrypted('manifest.enc')).toEqual({ v: 'only' });
        expect(dir.hasFile('manifest.enc')).toBe(true);
      });

      it('never comes back from a temporary that a later write made outdated', async () => {
        await interrupted('old');
        const temp = 'manifest.enc.tmp-1700000000000-0';
        await new Promise(resolve => setTimeout(resolve, 20));
        await service.writeEncrypted('manifest.enc', { v: 'new' });
        expect(dir.hasFile(temp)).toBe(false);
        expect(await service.readEncrypted('manifest.enc')).toEqual({ v: 'new' });
      });

      it('stays missing when no temporary opens', async () => {
        await interrupted();
        dir.addFile('manifest.enc.tmp-1700000000001-0', 'cut short');
        expect(await service.fileExists('manifest.enc')).toBe(false);
        await expect(service.readEncrypted('manifest.enc')).rejects.toMatchObject({
          name: 'NotFoundError',
        });
        expect(dir.hasFile('manifest.enc')).toBe(false);
      });

      it('is not reported missing when looking for it fails', async () => {
        await interrupted('x');
        const busy = new Error('EBUSY: resource busy or locked');
        vi.spyOn(dir, 'getFileHandle').mockRejectedValue(busy);
        await expect(service.fileExists('manifest.enc')).rejects.toBe(busy);
      });
    });

    it('refuses a vault.json without the fields every vault has', async () => {
      await select();
      dir.addFile('vault.json', '{}');

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultCorruptError);
      expect(await fileText(dir, 'vault.json')).toBe('{}');
    });

    it('reports a damaged vault.json as "no valid vault" to the UI', async () => {
      dir.addFile('vault.json', '{"version":4,"kd');
      expect(await service.hasVaultJson(asHandle(dir))).toBe(false);
      expect(await service.readVaultInfo(asHandle(dir))).toBeNull();
    });

    it('refuses to create where a manifest.enc already exists', async () => {
      await select();
      dir.addFile('manifest.enc', 'ciphertext');

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow(/manifest\.enc/);
      expect(await names(dir)).toEqual(['manifest.enc']);
    });

    it('refuses to create where docs/ already holds documents', async () => {
      await select();
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      docs.addFile('doc-1.enc', 'ciphertext');

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow(/documents/);
      expect(await names(dir)).toEqual(['docs']);
      expect(await names(docs)).toEqual(['doc-1.enc']);
    });

    it('creates in a folder whose docs/ is empty', async () => {
      await select();
      await dir.getDirectoryHandle('docs', { create: true });

      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      expect(service.isReady()).toBe(true);
    });

    it('a failed creation removes only what it added', async () => {
      await select();
      await dir.getDirectoryHandle('docs', { create: true });
      dir.addFile('readme.txt', 'mine');
      service.registerSetup(async () => {
        dir.addFile('manifest.enc', 'written by a setup hook');
        throw new Error('setup failed');
      });

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow('setup failed');

      // vault.json and the hook's manifest are gone; the user's docs/ and file stay.
      expect(await names(dir)).toEqual(['docs', 'readme.txt']);
      expect(service.isReady()).toBe(false);
      expect(service.masterKey()).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------
  // vault.json format
  // ---------------------------------------------------------------------------

  describe('vault.json format', () => {
    it('creates format 4: an id, a key id, a signed owner key, and only signed slots', async () => {
      await select();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

      const stored = (await vaultJson(dir)) as unknown as Record<string, unknown>;
      expect(stored['version']).toBe(4);
      expect(stored['id']).toEqual(expect.any(String));
      expect(stored['keyId']).toMatch(/^k-[0-9a-f]{32}$/);
      expect(stored['ownerKey']).toMatchObject({ kty: 'EC', crv: 'P-256' });
      expect(stored['ownerKey']).not.toHaveProperty('d');
      expect(stored['metaSig']).toEqual(expect.any(String));
      const keys = stored['keys'] as LivePassphraseKeySlot[];
      expect(keys.map((s) => s.kind)).toEqual(['passphrase']);
      expect(keys[0]).toMatchObject({ kdf: 'ARGON2ID', sig: expect.any(String) });
      // The signing key is in the slot only wrapped, never in the clear.
      expect(JSON.stringify(stored)).not.toMatch(/"d":/);
    });

    for (const [label, legacy] of [
      ['format 1', { version: 1, name: 'old', kdf: 'PBKDF2-SHA256', iterations: 1000, saltB64: 'c2FsdA==', verifyB64: 'x' }],
      ['format 2', { version: 2, name: 'old', keys: [], kdf: 'PBKDF2-SHA256', iterations: 1000, saltB64: 'c2FsdA==' }],
      ['format 3', { version: 3, id: 'v', keyId: 'k-1', name: 'old', keys: [] }],
    ] as const) {
      it(`refuses ${label} as unsupported and writes nothing`, async () => {
        await select();
        const text = JSON.stringify(legacy);
        dir.addFile('vault.json', text);
        (await dir.getDirectoryHandle('docs', { create: true })).addFile('doc-1.enc', 'ciphertext');

        await expect(
          service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
        ).rejects.toBeInstanceOf(VaultFormatUnsupportedError);

        expect(await fileText(dir, 'vault.json')).toBe(text);
        expect(await names(dir)).toEqual(['docs', 'vault.json']);
        expect(service.isReady()).toBe(false);
        expect(service.masterKey()).toBeNull();
        expect(await service.hasVaultJson(asHandle(dir))).toBe(false);
      });
    }

    it('refuses to unlock a vault made by a newer LOX, but still lists it', async () => {
      await createLockedVault();
      const current = await vaultJson(dir);
      const text = JSON.stringify({ ...current, version: 5 });
      dir.addFile('vault.json', text);

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultVersionError);

      expect(await fileText(dir, 'vault.json')).toBe(text);
      expect(service.isReady()).toBe(false);
      // Listing still recognises it, so the UI can ask for an update.
      expect(await service.hasVaultJson(asHandle(dir))).toBe(true);
      expect((await service.readVaultInfo(asHandle(dir)))?.version).toBe(5);
    });

    it('refuses a format-4 file without its owner key as corrupt', async () => {
      await createLockedVault();
      const { ownerKey, ...rest } = await vaultJson(dir);
      dir.addFile('vault.json', JSON.stringify(rest));

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultCorruptError);
    });
  });

  // ---------------------------------------------------------------------------
  // The owner key decides what counts
  // ---------------------------------------------------------------------------

  describe('owner key', () => {
    /**
     * A recipient key made on this device, an invite for it issued by the
     * owner, then the vault locked again — and the owner-key pin forgotten, so
     * the next unlock is a first join.
     */
    async function inviteThenLock(role: 'reader' | 'writer' = 'writer') {
      await createLockedVault();
      const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      const { slotId } = await service.createInvite({ key: join.publicKey }, { role });
      const fingerprint = (await service.ownerKeyFingerprint())!;
      const id = (await vaultJson(dir)).id;
      service.logout();
      await (TestBed.inject(PersistenceService) as unknown as FakePersistence).delete(`owner-key:${id}`);
      await select();
      return { slotId, fingerprint };
    }

    /** What a cloud-side writer with a key of their own can do to vault.json. */
    async function replaceOwnerKey(info: VaultInfo): Promise<VaultInfo> {
      const evil = await generateOwnerKey();
      const signer = await importSigner(evil);
      const ownerKey = publicOf(evil);
      const keys = await Promise.all(info.keys.map(({ sig: _sig, ...s }) => signSlot(signer, info, s)));
      const base = { ...info, ownerKey, keys };
      return { ...base, metaSig: await signMeta(signer, base) };
    }

    it("the owner's device repairs a vault.json whose owner key was replaced", async () => {
      await createLockedVault();
      const genuine = await vaultJson(dir);
      dir.addFile('vault.json', JSON.stringify(await replaceOwnerKey(genuine)));

      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

      expect(service.isReady()).toBe(true);
      expect((await vaultJson(dir)).ownerKey).toEqual(genuine.ownerKey);
    });

    /** Unlocks, locks and unlocks again: what the first unlock wrote back must still open. */
    async function unlockTwice(): Promise<void> {
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      service.logout();
      await select();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      expect(service.isReady()).toBe(true);
    }

    it('an owner slot with a broken signature is signed again, not dropped', async () => {
      await createLockedVault();
      const info = await vaultJson(dir);
      const other = await signMeta(await importSigner(await generateOwnerKey()), info);
      dir.addFile('vault.json', JSON.stringify({ ...info, keys: info.keys.map((s) => ({ ...s, sig: other })) }));

      await unlockTwice();

      expect((await vaultJson(dir)).keys.map((s) => s.id)).toEqual(info.keys.map((s) => s.id));
    });

    it('the vault still opens after a repair of vault.json signed by someone else', async () => {
      await createLockedVault();
      dir.addFile('vault.json', JSON.stringify(await replaceOwnerKey(await vaultJson(dir))));

      await unlockTwice();
    });

    it('never writes back a vault id that nothing proves', async () => {
      await createLockedVault();
      const genuine = await vaultJson(dir);
      const forged = JSON.stringify({ ...genuine, id: 'another-id' });
      await dir.removeEntry('.lox-copies');
      dir.addFile('vault.json', forged);

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultTamperedError);

      expect(await fileText(dir, 'vault.json')).toBe(forged);
    });

    it('a forged vault id gives way to the genuine one in the copy', async () => {
      await createLockedVault();
      const genuine = await vaultJson(dir);
      dir.addFile('vault.json', JSON.stringify({ ...genuine, id: 'another-id' }));

      await unlockTwice();

      expect(await vaultJson(dir)).toEqual(genuine);
    });

    it('repairs on a device without a pin when a file of the vault proves the id', async () => {
      await createLockedVault();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      await service.writeEncrypted('manifest.enc', { items: [] });
      service.logout();
      await select();
      const genuine = await vaultJson(dir);
      await TestBed.inject(PersistenceService).del(`owner-key:${genuine.id}`);
      dir.addFile('vault.json', JSON.stringify(await replaceOwnerKey(genuine)));

      await unlockTwice();

      expect((await vaultJson(dir)).ownerKey).toEqual(genuine.ownerKey);
    });

    it('a replaced passphrase does not come back through an unsigned copy of its slot', async () => {
      await createLockedVault();
      const [old] = (await vaultJson(dir)).keys;
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      await service.changePassphrase(PASSPHRASE, 'a new passphrase');
      service.logout();
      await select();
      const info = await vaultJson(dir);
      // The old live slot under its own id, next to its tombstone.
      dir.addFile('vault.json', JSON.stringify({ ...info, keys: [...info.keys, { ...old, sig: 'x' }] }));

      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow('Wrong passphrase');
    });

    it('a copy of the owner slot under another id is dropped, not signed', async () => {
      await createLockedVault();
      const info = await vaultJson(dir);
      const copy = { ...info.keys[0], id: 'copy', createdAt: '2999-01-01T00:00:00.000Z' };
      dir.addFile('vault.json', JSON.stringify({ ...info, keys: [...info.keys, copy] }));

      await unlockTwice();

      expect((await vaultJson(dir)).keys.map((s) => s.id)).toEqual([info.keys[0].id]);
      expect(service.activeSlotId()).toBe(info.keys[0].id);
    });

    describe('restoring a backup of a vault already on the device', () => {
      /** Offers `backupInfo` as the backup, with the local vault listed as `dir`. */
      async function restoreOver(backupInfo: VaultInfo): Promise<void> {
        vi.spyOn(service, 'listVaults').mockResolvedValue([
          { id: 'vault', name: 'vault', type: 'dox', handle: asHandle(dir) },
        ] as never);
        const cloudDir = new InMemoryDirectoryHandle('cloud');
        cloudDir.addFile('vault.json', JSON.stringify(backupInfo));
        const result = await service.restoreFromHandle('google', asHandle(cloudDir));
        expect(result.kind).toBe('duplicate');
      }

      it('a forged tombstone in the backup does not lock the owner out', async () => {
        await createLockedVault();
        const info = await vaultJson(dir);
        const { id, createdAt } = info.keys[0];
        const forged = { id, kind: 'passphrase', role: 'owner', createdAt, revokedAt: createdAt, sig: 'x' };

        await restoreOver({ ...info, keys: [forged as VaultKeySlot] });

        await unlockTwice();
      });

      it('an unsigned "later generation" does not replace the local copy', async () => {
        await createLockedVault();
        const info = await vaultJson(dir);
        const retired = { id: info.keyId, wrappedDek: {} as never, retiredAt: '2026-01-01' };

        await restoreOver({ ...info, keyId: 'k-forged', retiredKeys: [retired], keys: [] });

        expect(await vaultJson(dir)).toEqual(info);
        await unlockTwice();
      });

      it('still takes a slot the owner signed', async () => {
        await createLockedVault();
        const before = await vaultJson(dir);
        const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        const { slotId } = await service.createInvite({ key: join.publicKey }, { role: 'reader' });
        const after = await vaultJson(dir);
        service.logout();
        dir.addFile('vault.json', JSON.stringify(before));

        await restoreOver(after);

        expect((await vaultJson(dir)).keys.map((s) => s.id)).toContain(slotId);
      });
    });

    it('a recipient refuses a vault.json whose owner key differs from the invite', async () => {
      const { slotId, fingerprint } = await inviteThenLock();
      dir.addFile('vault.json', JSON.stringify(await replaceOwnerKey(await vaultJson(dir))));

      await expect(
        service.initializeVault({
          type: 'recipient',
          passphrase: RECIPIENT_PASSPHRASE,
          slotId,
          ownerKeyFingerprint: fingerprint,
        }),
      ).rejects.toBeInstanceOf(VaultTamperedError);
      expect(service.isReady()).toBe(false);
    });

    it('a first join needs the fingerprint from the invite', async () => {
      const { slotId } = await inviteThenLock();
      await expect(
        service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE, slotId }),
      ).rejects.toBeInstanceOf(VaultTamperedError);
    });

    it('a recipient pins the owner key and refuses a replaced one later', async () => {
      const { slotId, fingerprint } = await inviteThenLock();
      await service.initializeVault({
        type: 'recipient',
        passphrase: RECIPIENT_PASSPHRASE,
        slotId,
        ownerKeyFingerprint: fingerprint,
      });
      service.logout();
      await select();
      dir.addFile('vault.json', JSON.stringify(await replaceOwnerKey(await vaultJson(dir))));

      await expect(
        service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE }),
      ).rejects.toBeInstanceOf(VaultTamperedError);
    });

    it('ignores a slot a recipient changed for itself', async () => {
      const { slotId, fingerprint } = await inviteThenLock('reader');
      const info = await vaultJson(dir);
      // A reader cannot re-sign: promoting itself leaves the old signature.
      const promoted = JSON.stringify({
        ...info,
        keys: info.keys.map((s) => (s.id === slotId ? { ...s, role: 'writer' } : s)),
      });
      const unlock = () =>
        service.initializeVault({
          type: 'recipient',
          passphrase: RECIPIENT_PASSPHRASE,
          slotId,
          ownerKeyFingerprint: fingerprint,
        });

      // With the copy at hand the reader gets in, as the reader it was signed as.
      dir.addFile('vault.json', promoted);
      await unlock();
      expect(service.isReadOnly()).toBe(true);
      service.logout();
      await select();

      await dir.removeEntry('.lox-copies');
      dir.addFile('vault.json', promoted);
      await expect(unlock()).rejects.toBeInstanceOf(NoRecipientSlotError);
    });
  });

  // ---------------------------------------------------------------------------
  // Sharing with key pairs, and the re-key on revoke
  // ---------------------------------------------------------------------------

  describe('sharing', () => {
    const text = (s: string) => new TextEncoder().encode(s);
    const read = async (sealed: ArrayBuffer, id: string) =>
      new TextDecoder().decode(await service.decryptBinary(sealed, 'doc', id));

    /** The owner unlocked, with an invite issued to a join key made on this device. */
    async function ownerWithRecipient(role: 'reader' | 'writer' = 'writer') {
      await createLockedVault();
      const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      const { slotId } = await service.createInvite({ key: join.publicKey, label: 'Ann' }, { role });
      return { join, slotId };
    }

    async function relock(): Promise<void> {
      service.logout();
      await select();
    }

    it('the recipient opens the vault with the passphrase of their join key', async () => {
      const { slotId } = await ownerWithRecipient('reader');
      const sealed = await service.encryptBinary(text('hello'), 'doc', 'd1');
      await relock();

      await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE, slotId });

      expect(service.role()).toBe('reader');
      expect(service.activeSlotId()).toBe(slotId);
      expect(await read(sealed, 'd1')).toBe('hello');
    });

    it('locking forgets the join key made in this session', async () => {
      await createLockedVault();
      await service.createJoinKey(RECIPIENT_PASSPHRASE);
      expect(service.hasFreshJoinKey()).toBe(true);
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

      service.logout();

      expect(service.hasFreshJoinKey()).toBe(false);
    });

    it('the invite slot carries the public key and label, and no secret', async () => {
      const { join, slotId } = await ownerWithRecipient();
      const stored = slot(await vaultJson(dir), slotId) as LiveRecipientKeySlot;
      expect(stored.recipientKey).toEqual(join.publicKey);
      expect(stored.label).toBe('Ann');
      expect(JSON.stringify(stored)).not.toContain(RECIPIENT_PASSPHRASE);
    });

    it('issuing twice for the same request gives the same slot', async () => {
      const { join, slotId } = await ownerWithRecipient();
      const again = await service.createInvite({ key: join.publicKey }, { role: 'writer' });
      expect(again.slotId).toBe(slotId);
      expect(service.invites().length).toBe(1);
    });

    it('a wrong passphrase is told apart from a missing slot', async () => {
      await ownerWithRecipient();
      await relock();
      await expect(service.initializeVault({ type: 'recipient', passphrase: 'not it' })).rejects.toThrow(
        /wrong passphrase/i,
      );
    });

    it('a join key without a slot gets NoRecipientSlotError', async () => {
      await createLockedVault();
      await service.createJoinKey(RECIPIENT_PASSPHRASE);
      await expect(
        service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE }),
      ).rejects.toBeInstanceOf(NoRecipientSlotError);
    });

    it('a quick-unlock secret on a recipient device takes the recipient path', async () => {
      const { slotId } = await ownerWithRecipient();
      await relock();
      await service.initializeVault({ type: 'secret', secret: RECIPIENT_PASSPHRASE });
      expect(service.activeSlotId()).toBe(slotId);
    });

    describe("when the app's storage was cleared", () => {
      const store = () => TestBed.inject(PersistenceService) as unknown as FakePersistence;
      const unlock = (secret = RECIPIENT_PASSPHRASE) => service.initializeVault({ type: 'secret', secret });
      const copies = async (d = dir) => {
        const folder = await d.getDirectoryHandle('.lox-copies');
        return { folder, keys: (await names(folder)).filter((n) => n.startsWith('share-key')) };
      };

      /** A vault the recipient has opened once, then everything the app stored lost. */
      async function joinedThenCleared(role: 'reader' | 'writer' = 'writer') {
        const { slotId } = await ownerWithRecipient(role);
        const sealed = await service.encryptBinary(text('hello'), 'doc', 'd1');
        await relock();
        await unlock();
        service.logout();
        store().clear();
        await select();
        return { slotId, sealed };
      }

      it.each(['reader', 'writer'] as const)('a %s still opens the vault with their passphrase', async (role) => {
        const { sealed } = await joinedThenCleared(role);
        await unlock();
        expect(service.role()).toBe(role);
        expect(await read(sealed, 'd1')).toBe('hello');
      });

      it('opening it puts the key and the owner key back into the storage', async () => {
        await joinedThenCleared();
        await unlock();
        expect(await service.joinKeys()).toHaveLength(1);

        await dir.removeEntry('.lox-copies');
        await relock();
        await unlock();
        expect((await copies()).keys).toHaveLength(1);
      });

      it('the first join keeps the key too', async () => {
        const { slotId } = await ownerWithRecipient('reader');
        const info = await vaultJson(dir);
        const ownerKeyFingerprint = (await service.ownerKeyFingerprint())!;
        // The recipient's own copy of the vault, never opened before.
        const mine = new InMemoryDirectoryHandle('mine');
        mine.addFile('vault.json', JSON.stringify(info));
        await store().del(`owner-key:${info.id}`);
        await select(mine);
        expect(service.hasFreshJoinKey()).toBe(true);
        await service.initializeVault({
          type: 'recipient',
          passphrase: RECIPIENT_PASSPHRASE,
          slotId,
          ownerKeyFingerprint,
        });

        service.logout();
        store().clear();
        await select(mine);
        await unlock();
        expect(service.isReadOnly()).toBe(true);
      });

      it('a wrong passphrase is still a wrong passphrase', async () => {
        await joinedThenCleared();
        await expect(unlock('not it')).rejects.toThrow(/wrong passphrase/i);
        expect(service.isReady()).toBe(false);
      });

      it('the copy holds the private key only wrapped, and survives a re-key by the owner', async () => {
        const { slotId } = await joinedThenCleared();
        const { folder, keys } = await copies();
        const kept = await fileText(folder, keys[0]);
        expect(kept).not.toContain(RECIPIENT_PASSPHRASE);
        expect(kept).not.toContain('"d"');

        // The owner revokes someone else.
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        const other = await service.createJoinKey('another recipient passphrase');
        const invite = await service.createInvite({ key: other.publicKey }, { role: 'reader' });
        await service.revokeInvite(invite.slotId);
        service.logout();
        store().clear();
        await select();
        await unlock();
        expect(service.activeSlotId()).toBe(slotId);
      });

      it('a vault.json re-signed with a foreign owner key is still refused', async () => {
        await joinedThenCleared();
        const evil = await generateOwnerKey();
        const signer = await importSigner(evil);
        const info = await vaultJson(dir);
        const signed = await Promise.all(info.keys.map(({ sig: _sig, ...s }) => signSlot(signer, info, s)));
        const base = { ...info, ownerKey: publicOf(evil), keys: signed };
        const { folder } = await copies();
        const forged = JSON.stringify({ ...base, metaSig: await signMeta(signer, base) });
        dir.addFile('vault.json', forged);
        folder.addFile('vault.json', forged);
        await expect(unlock()).rejects.toBeInstanceOf(VaultTamperedError);
      });

      it('a copy from another vault says nothing about the owner of this one', async () => {
        await joinedThenCleared();
        const { folder, keys } = await copies();
        const copy = JSON.parse(await fileText(folder, keys[0]));
        const info = await vaultJson(dir);
        // Same key and passphrase, sealed for another vault id.
        const crypto = TestBed.inject(CryptoService);
        const params = { memoryKiB: copy.memoryKiB, passes: copy.passes, parallelism: copy.parallelism };
        const kek = await deriveArgon2Kek(RECIPIENT_PASSPHRASE, crypto.b64dec(copy.saltB64), params);
        copy.ownerKeyEnvelope = await crypto.encryptBytes(
          text(JSON.stringify({ vault: 'another vault', ownerKey: info.ownerKey })),
          kek,
        );
        folder.addFile(keys[0], JSON.stringify(copy));
        await expect(unlock()).rejects.toBeInstanceOf(VaultTamperedError);
      });

      it('the recipient is still told that the share ended', async () => {
        const { slotId } = await joinedThenCleared();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        await service.revokeInvite(slotId);
        service.logout();
        store().clear();
        await select();
        await expect(unlock()).rejects.toBeInstanceOf(VaultAccessEndedError);
      });

      it('a copy that cannot be written does not keep the vault closed', async () => {
        await ownerWithRecipient();
        await relock();
        const original = dir.getDirectoryHandle.bind(dir);
        vi.spyOn(dir, 'getDirectoryHandle').mockImplementation(async (name, options) => {
          if (name === '.lox-copies' && options?.create) throw new Error('disk full');
          return original(name, options);
        });
        await unlock();
        expect(service.isReady()).toBe(true);
      });
    });

    describe('revoking re-keys the vault', () => {
      it('moves to a new key id and retires the old key', async () => {
        const { slotId } = await ownerWithRecipient();
        const before = await vaultJson(dir);

        await service.revokeInvite(slotId);

        const after = await vaultJson(dir);
        expect(after.keyId).not.toBe(before.keyId);
        expect(after.retiredKeys?.map((k) => k.id)).toEqual([before.keyId]);
        expect(slot(after, slotId).revokedAt).toEqual(expect.any(String));
        expect('wrappedDek' in slot(after, slotId)).toBe(false);
      });

      it('the owner reads files from before and after, and so after the next unlock', async () => {
        const { slotId } = await ownerWithRecipient();
        const old = await service.encryptBinary(text('old'), 'doc', 'd-old');
        await service.revokeInvite(slotId);
        const fresh = await service.encryptBinary(text('new'), 'doc', 'd-new');
        expect(await read(old, 'd-old')).toBe('old');
        expect(await read(fresh, 'd-new')).toBe('new');

        await relock();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        expect(await read(old, 'd-old')).toBe('old');
        expect(await read(fresh, 'd-new')).toBe('new');
      });

      it('the revoked recipient can remove the vault from the device, and only from the device', async () => {
        const { slotId } = await ownerWithRecipient();
        await service.revokeInvite(slotId);
        await relock();
        const deleteByHandle = vi.spyOn(service, 'deleteVaultByHandle');

        await service.removeSharedVault(asHandle(dir));

        expect(deleteByHandle).toHaveBeenCalledWith(asHandle(dir), { deleteBackups: false });
        expect(await names(dir)).toEqual([]);
        expect(await service.joinKeys()).toEqual([]);
      });

      it('a shared vault that could not be removed keeps its join key', async () => {
        const { slotId } = await ownerWithRecipient();
        await service.revokeInvite(slotId);
        await relock();
        dir.failRemoves(new Error('EBUSY'));

        await expect(service.removeSharedVault(asHandle(dir))).rejects.toThrow('EBUSY');

        expect(dir.hasFile('vault.json')).toBe(true);
        expect(await service.joinKeys()).toHaveLength(1);
      });

      it('the revoked recipient is told the share ended', async () => {
        const { slotId } = await ownerWithRecipient();
        await service.revokeInvite(slotId);
        await relock();
        await expect(
          service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE }),
        ).rejects.toBeInstanceOf(VaultAccessEndedError);
      });

      it('a remaining recipient keeps access without a new invite, to old and new files', async () => {
        await createLockedVault();
        const kept = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        const gone = await service.createJoinKey('another recipient passphrase');
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        const { slotId: keptId } = await service.createInvite({ key: kept.publicKey }, { role: 'writer' });
        const { slotId: goneId } = await service.createInvite({ key: gone.publicKey }, { role: 'writer' });
        const old = await service.encryptBinary(text('old'), 'doc', 'd-old');
        await service.revokeInvite(goneId);
        const fresh = await service.encryptBinary(text('new'), 'doc', 'd-new');
        await relock();

        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });

        expect(service.activeSlotId()).toBe(keptId);
        expect(await read(old, 'd-old')).toBe('old');
        expect(await read(fresh, 'd-new')).toBe('new');
      });

      it('the old key cannot read what is written after the switch', async () => {
        const { slotId } = await ownerWithRecipient();
        const before = await vaultJson(dir);
        await service.revokeInvite(slotId);
        const fresh = await service.encryptBinary(text('new'), 'doc', 'd-new');
        // What the revoked recipient's device still holds: the old vault.json.
        dir.addFile('vault.json', JSON.stringify(before));
        await relock();

        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });

        await expect(read(fresh, 'd-new')).rejects.toBeInstanceOf(VaultCipherError);
      });

      it("the owner's slot of an earlier generation does not bring its key back", async () => {
        const { slotId } = await ownerWithRecipient();
        const [old] = (await vaultJson(dir)).keys.filter((s) => s.kind === 'passphrase');
        await service.revokeInvite(slotId);
        const fresh = await service.encryptBinary(text('new'), 'doc', 'd-new');
        const info = await vaultJson(dir);
        const spliced = { ...old, createdAt: '2999-01-01T00:00:00.000Z' };
        const unlock = () => service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });

        // Next to the current one: the current one is used.
        await relock();
        dir.addFile('vault.json', JSON.stringify({ ...info, keys: [...info.keys, spliced] }));
        await unlock();
        expect(await read(fresh, 'd-new')).toBe('new');

        // In its place, with an intact copy at hand: the copy's current key is used.
        await relock();
        dir.addFile(
          'vault.json',
          JSON.stringify({ ...info, keys: info.keys.map((s) => (s.kind === 'passphrase' ? spliced : s)) }),
        );
        await unlock();
        expect(await read(fresh, 'd-new')).toBe('new');

        // In its place, and no copy: refused, and nothing is written.
        await relock();
        await dir.removeEntry('.lox-copies');
        const replaced = JSON.stringify({
          ...info,
          keys: info.keys.map((s) => (s.kind === 'passphrase' ? spliced : s)),
        });
        dir.addFile('vault.json', replaced);
        await expect(unlock()).rejects.toBeInstanceOf(VaultTamperedError);
        expect(await fileText(dir, 'vault.json')).toBe(replaced);
      });

      it('an open session follows a re-key synced in from another device', async () => {
        const { slotId } = await ownerWithRecipient();
        const before = await vaultJson(dir);
        await service.revokeInvite(slotId);
        const rekeyed = await vaultJson(dir);
        const fresh = await service.encryptBinary(text('new'), 'doc', 'd-new');

        // This device unlocks the old generation, then a sync brings the new.
        // It never had the new one, so its copy of vault.json is the old one too.
        dir.addFile('vault.json', JSON.stringify(before));
        await dir.removeEntry('.lox-copies');
        await relock();
        await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
        await expect(read(fresh, 'd-new')).rejects.toBeInstanceOf(VaultCipherError);
        dir.addFile('vault.json', JSON.stringify(rekeyed));
        await service.refreshFromStorage();

        expect(service.isReady()).toBe(true);
        expect(await read(fresh, 'd-new')).toBe('new');
      });

      it('a revoked recipient with the vault open is locked out when the re-key syncs in', async () => {
        const { slotId } = await ownerWithRecipient();
        const before = await vaultJson(dir);
        await service.revokeInvite(slotId);
        const rekeyed = await vaultJson(dir);

        dir.addFile('vault.json', JSON.stringify(before));
        await relock();
        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });
        dir.addFile('vault.json', JSON.stringify(rekeyed));
        await service.refreshFromStorage();

        expect(service.isReady()).toBe(false);
        expect(service.lockReason()).toBe('access-ended');
      });
    });
  });

  describe('a key changed on two devices at once', () => {
    const text = (s: string) => new TextEncoder().encode(s);
    const read = async (sealed: ArrayBuffer, id: string) =>
      new TextDecoder().decode(await service.decryptBinary(sealed, 'doc', id));
    const unlock = (passphrase = PASSPHRASE) => service.initializeVault({ type: 'passphrase', passphrase });
    const relock = async () => {
      service.logout();
      await select();
    };
    const sealManifest = async (id: string) => {
      await service.writeEncrypted('manifest.enc', { version: 2, items: [{ id }], collections: [] });
      return new Uint8Array(await (await (await dir.getFileHandle('manifest.enc')).getFile()).arrayBuffer());
    };

    interface Side {
      info: VaultInfo;
      doc: ArrayBuffer;
      manifest: Uint8Array;
    }

    /**
     * One vault with three recipients. Device "a" revokes Ann, device "b" revokes Bob, neither
     * knowing of the other. Cleo keeps her access. The session is the one of device "b".
     */
    async function fork(onB: () => Promise<void> = async () => {}): Promise<{ a: Side; b: Side; keys: RecipientPublicKey[] }> {
      await createLockedVault();
      const requests = [];
      for (const who of ['ann', 'bob', 'cleo']) requests.push(await service.createJoinKey(`${who} passphrase`));
      await unlock();
      const slots = [];
      for (const r of requests) slots.push(await service.createInvite({ key: r.publicKey }, { role: 'writer' }));
      const before = JSON.stringify(await vaultJson(dir));

      const revokeOn = async (name: 'a' | 'b', slotId: string): Promise<Side> => {
        dir.addFile('vault.json', before);
        // Each device has its own copy of vault.json, which knows nothing of the other's change.
        await dir.removeEntry('.lox-copies');
        await dir.removeEntry('manifest.enc').catch(() => undefined);
        await relock();
        await unlock();
        if (name === 'b') await onB();
        await service.revokeInvite(slotId);
        const doc = await service.encryptBinary(text(name), 'doc', name);
        const manifest = await sealManifest(name);
        return { info: await vaultJson(dir), doc, manifest };
      };
      const a = await revokeOn('a', slots[0].slotId);
      const b = await revokeOn('b', slots[1].slotId);
      expect(a.info.keyId).not.toBe(b.info.keyId);
      return { a, b, keys: requests.map((r) => r.publicKey) };
    }

    /** A folder holding what device "a" uploaded. */
    function backupOf(side: Side): InMemoryDirectoryHandle {
      const folder = new InMemoryDirectoryHandle('backup');
      folder.addFile('vault.json', JSON.stringify(side.info));
      folder.addFile('manifest.enc', side.manifest);
      return folder;
    }

    /** One real sync with the options the service hands to the backup service. */
    async function syncWith(folder: InMemoryDirectoryHandle) {
      backup.initialize.mockClear();
      await relock();
      await unlock();
      return syncOpenVaultWith(folder);
    }

    async function syncOpenVaultWith(folder: InMemoryDirectoryHandle) {
      const engine = new BackupEngine(
        asHandle(dir),
        asHandle(folder),
        { version: 1, backupType: 'google', lastSyncedAt: null, files: {} } as unknown as BackupManifest,
        false,
        false,
        options?.merger,
        options?.verifier,
      );
      return engine.sync();
    }

    let options: SyncOptions | undefined;
    beforeEach(async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {});
      // The options reach the backup service only for a vault that has a backup.
      backup.initialize.mockImplementation((async (...args: unknown[]) => {
        options = args[3] as SyncOptions;
      }) as never);
      vi.spyOn(service, 'getBackups').mockResolvedValue([{ providerType: 'local', providerConfig: {} }] as never);
    });
    afterEach(() => backup.initialize.mockImplementation(async () => {}));

    async function expectWhole({ a, b }: { a: Side; b: Side }) {
      expect(await read(a.doc, 'a')).toBe('a');
      expect(await read(b.doc, 'b')).toBe('b');
    }

    it('a sync gives both sides one key that opens the files of both', async () => {
      const sides = await fork();
      const folder = backupOf(sides.a);
      await syncWith(folder);

      const merged = await vaultJson(dir);
      expect(await vaultJson(folder)).toEqual(merged);
      expect([sides.a.info.keyId, sides.b.info.keyId]).not.toContain(merged.keyId);
      expect(merged.retiredKeys!.map((k) => k.id)).toEqual(
        expect.arrayContaining([sides.a.info.keyId, sides.b.info.keyId]),
      );

      await service.refreshFromStorage();
      await expectWhole(sides);
      // The next run finds the index of the other side readable, and merges it.
      await syncOpenVaultWith(folder);
      const { items } = (await service.readEncrypted('manifest.enc')) as { items: { id: string }[] };
      expect(items.map((i) => i.id).sort()).toEqual(['a', 'b']);

      await relock();
      await unlock();
      await expectWhole(sides);
    });

    it('both revocations hold, and who was not revoked keeps access', async () => {
      const sides = await fork();
      await syncWith(backupOf(sides.a));
      const merged = await vaultJson(dir);
      const [ann, bob, cleo] = sides.keys.map((k) => allRecipientSlots(merged).find((s) => sameRecipientKey(s.recipientKey, k))!);
      for (const revoked of [ann, bob]) {
        expect(revoked.revokedAt).toEqual(expect.any(String));
        expect('wrappedDek' in revoked).toBe(false);
      }
      expect(cleo.revokedAt).toBeUndefined();
      for (const who of ['ann', 'bob']) {
        await relock();
        await expect(service.initializeVault({ type: 'recipient', passphrase: `${who} passphrase` })).rejects.toThrow();
      }
      await relock();
      await service.initializeVault({ type: 'recipient', passphrase: 'cleo passphrase' });
      await expectWhole(sides);
    });

    it('the other device follows, with its session open', async () => {
      const sides = await fork();
      await syncWith(backupOf(sides.a));
      const merged = JSON.stringify(await vaultJson(dir));

      dir.addFile('vault.json', JSON.stringify(sides.a.info));
      await relock();
      await unlock();
      dir.addFile('vault.json', merged);
      await service.refreshFromStorage();
      await expectWhole(sides);
      expect(JSON.stringify(await vaultJson(dir))).toBe(merged);
    });

    it('conflict copies of a sync client are folded in by one unlock', async () => {
      const sides = await fork();
      const suffix = 'sync-conflict-20260902-101500-ABCDEFG';
      dir.addFile(`vault.${suffix}.json`, JSON.stringify(sides.a.info));
      dir.addFile(`manifest.${suffix}.enc`, sides.a.manifest);
      await relock();
      await unlock();

      expect((await names(dir)).filter((n) => n.includes('sync-conflict'))).toEqual([]);
      await expectWhole(sides);
      const { items } = (await service.readEncrypted('manifest.enc')) as { items: { id: string }[] };
      expect(items.map((i) => i.id).sort()).toEqual(['a', 'b']);
    });

    it('a vault.json replaced under an open session is merged with it, on disk too', async () => {
      const sides = await fork();
      dir.addFile('vault.json', JSON.stringify(sides.a.info));
      await service.refreshFromStorage();
      await expectWhole(sides);
      await relock();
      await unlock();
      await expectWhole(sides);
    });

    it('an invite made on one side after the change is kept', async () => {
      const { a } = await fork();
      const dora = await service.createJoinKey('dora passphrase');
      await service.createInvite({ key: dora.publicKey }, { role: 'reader' });
      await syncWith(backupOf(a));
      await relock();
      await service.initializeVault({ type: 'recipient', passphrase: 'dora passphrase' });
      expect(await read(a.doc, 'a')).toBe('a');
    });

    it('a recipient cannot merge them: both copies stay, and nothing else is uploaded', async () => {
      const { a, b } = await fork();
      const folder = backupOf(a);
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      docs.addFile('b.enc', new Uint8Array(b.doc));
      service.logout();
      await select();
      await service.initializeVault({ type: 'recipient', passphrase: 'cleo passphrase' });
      const result = await syncOpenVaultWith(folder);
      expect(result.errors).toEqual(['vault.json']);
      expect(await vaultJson(dir)).toEqual(b.info);
      expect(await vaultJson(folder)).toEqual(a.info);
      expect(result.pushed).toEqual([]);
    });

    it('with another passphrase on one side both copies stay, until it is the same again', async () => {
      const other = 'a passphrase set on device b';
      const sides = await fork(() => service.changePassphrase(PASSPHRASE, other));
      const folder = backupOf(sides.a);
      await relock();
      await unlock(other);
      expect((await syncOpenVaultWith(folder)).errors).toEqual(['vault.json']);
      expect(await vaultJson(dir)).toEqual(sides.b.info);
      expect(await vaultJson(folder)).toEqual(sides.a.info);

      await service.changePassphrase(other, PASSPHRASE);
      expect((await syncOpenVaultWith(folder)).errors).toEqual([]);
      await service.refreshFromStorage();
      await expectWhole(sides);
    });

    it('a copy with another key that the owner did not sign changes nothing', async () => {
      const { a, b } = await fork();
      const folder = backupOf({ ...a, info: { ...a.info, name: 'Phishing' } });
      await syncWith(folder);
      expect(await vaultJson(dir)).toEqual(b.info);
    });

    it('a sync that changed the key runs once more, for the files under the other one', async () => {
      const sides = await fork();
      const folder = backupOf(sides.a);
      await relock();
      await unlock();
      const runBackup = vi.fn(async () => {
        const r = await syncOpenVaultWith(folder);
        return !!(r.pulled.length || r.merged.length);
      });
      Object.assign(backup, { runBackup, currentQuestion: () => ({ asked: {}, given: new Set() }) });
      await service.runBackup();
      expect(runBackup).toHaveBeenCalledTimes(2);
      const { items } = (await service.readEncrypted('manifest.enc')) as { items: { id: string }[] };
      expect(items.map((i) => i.id).sort()).toEqual(['a', 'b']);
      await service.runBackup();
      expect(runBackup).toHaveBeenCalledTimes(3);
    });

    describe('while this session still has the old key', () => {
      /** The vault open with its first key, and vault.json on disk already moved on. */
      async function stale() {
        await createLockedVault();
        const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        await unlock();
        const { slotId } = await service.createInvite({ key: join.publicKey }, { role: 'writer' });
        const before = JSON.stringify(await vaultJson(dir));
        await service.revokeInvite(slotId);
        const after = JSON.stringify(await vaultJson(dir));
        dir.addFile('vault.json', before);
        // The change was made on another device: this one's copy has not seen it.
        await dir.removeEntry('.lox-copies');
        await relock();
        await unlock();
        dir.addFile('vault.json', after);
        return after;
      }

      it.each<[string, () => Promise<unknown>]>([
        ['changing the passphrase', () => service.changePassphrase(PASSPHRASE, 'a new passphrase')],
        [
          'an invite',
          async () => service.createInvite({ key: (await newTestRecipient()).publicKey }, { role: 'reader' }),
        ],
        ['a new name', () => service.renameVault('Other')],
      ])('%s is refused, and vault.json left alone', async (_, change) => {
        const after = await stale();
        await expect(change()).rejects.toThrow('dox.app.sharing.error-key-changed');
        expect(await fileText(dir, 'vault.json')).toBe(after);
        await relock();
        await unlock();
        expect(service.isReady()).toBe(true);
      });
    });
  });

  // ---------------------------------------------------------------------------
  // Whoever knows the passphrase gets to the data
  // ---------------------------------------------------------------------------

  describe('data that stays reachable', () => {
    const COPIES = '.lox-copies';
    const text = (s: string) => new TextEncoder().encode(s);
    const open = (passphrase = PASSPHRASE) => service.initializeVault({ type: 'passphrase', passphrase });
    const relock = async () => {
      service.logout();
      await select();
    };
    type Index = { items: any[]; collections: any[] };
    const ids = (m: { items: { id: string }[] }) => m.items.map((i) => i.id).sort();
    const read = () => service.readEncrypted<Index>('manifest.enc');
    const write = (...list: object[]) =>
      service.writeEncrypted('manifest.enc', { version: 2, items: list, collections: [] });
    const item = (id: string, more: object = {}) => ({
      id,
      fileName: `${id}.pdf`,
      updatedAt: '2026-01-01T00:00:00.000Z',
      ...more,
    });
    const bytesOf = async (from: InMemoryDirectoryHandle, name: string) =>
      new Uint8Array((await (await (await from.getFileHandle(name)).getFile()).arrayBuffer()) as ArrayBuffer);
    const copyOfVaultJson = async () =>
      JSON.parse(await fileText(await dir.getDirectoryHandle(COPIES), 'vault.json')) as VaultInfo;
    const today = () => `manifest.enc.${new Date().toISOString().slice(0, 10)}`;

    async function addDoc(id: string, content: string): Promise<void> {
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      docs.addFile(`${id}.enc`, new Uint8Array(await service.encryptBinary(text(content), 'doc', id)));
    }

    /** An open vault with the document `a`, listed. */
    async function vaultWithDocument(): Promise<void> {
      await select();
      await open();
      await addDoc('a', '%PDF-1.7 a');
      await write(item('a'));
    }

    describe('documents the index does not list', () => {
      it('get an entry at the first read of a session, and the index is saved with it', async () => {
        await vaultWithDocument();
        // The file is complete; the save of the index that names it never happened.
        await addDoc('lost', '%PDF-1.7 lost');
        await relock();
        await open();

        const index = await read();
        expect(ids(index)).toEqual(['a', 'lost']);
        expect(index.items.find((i) => i.id === 'lost')).toMatchObject({
          fileName: expect.stringMatching(/^recovered-\d{4}-\d\d-\d\d-lost\.pdf$/),
          mime: 'application/pdf',
          updatedAt: new Date(0).toISOString(),
        });
        expect(service.recoveredIndex()).toEqual({ fromCopy: true, addedDocuments: 1, indexIntact: true });

        await relock();
        await open();
        expect(ids(await read())).toEqual(['a', 'lost']);
        expect(service.recoveredIndex()).toBeNull();
      });

      it('leave a document alone that the index lists as deleted', async () => {
        await vaultWithDocument();
        await addDoc('gone', '%PDF-1.7 gone');
        await write(item('a'), item('gone', { deletedAt: '2026-02-01T00:00:00.000Z' }));
        await relock();
        await open();

        const index = await read();
        expect(index.items.find((i) => i.id === 'gone')?.fileName).toBe('gone.pdf');
        expect(service.recoveredIndex()).toBeNull();
      });

      it('skip a file that does not open, keep it, and list it once it does', async () => {
        await vaultWithDocument();
        const whole = new Uint8Array(await service.encryptBinary(text('%PDF-1.7 late'), 'doc', 'late'));
        const docs = await dir.getDirectoryHandle('docs');
        // A sync client is still writing it.
        docs.addFile('late.enc', whole.slice(0, 20));
        await relock();
        await open();
        expect(ids(await read())).toEqual(['a']);
        expect(await names(docs)).toContain('late.enc');

        docs.addFile('late.enc', whole);
        await relock();
        await open();
        expect(ids(await read())).toEqual(['a', 'late']);
      });

      it('are only looked for once: later in the session a new file is one being added', async () => {
        await vaultWithDocument();
        await relock();
        await open();
        await read();
        await addDoc('adding', '%PDF-1.7 adding');
        expect(ids(await read())).toEqual(['a']);
      });

      it('are shown to a reader, whose device saves nothing', async () => {
        await select();
        await open();
        service.logout();
        await select();
        const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        await open();
        await service.createInvite({ key: join.publicKey }, { role: 'reader' });
        await addDoc('a', '%PDF-1.7 a');
        await write(item('a'));
        await addDoc('lost', '%PDF-1.7 lost');
        const saved = await bytesOf(dir, 'manifest.enc');
        await relock();
        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });

        expect(ids(await read())).toEqual(['a', 'lost']);
        expect(await bytesOf(dir, 'manifest.enc')).toEqual(saved);
      });
    });

    describe('one writer at a time', () => {
      /** Takes the lock, as a sync does while it merges. `release` lets go of it. */
      async function holdWriteLock(): Promise<{ release: () => void; held: Promise<void> }> {
        let release!: () => void;
        let taken!: () => void;
        const started = new Promise<void>((r) => (taken = r));
        const held = TestBed.inject(VaultWriteLock).run(() => {
          taken();
          return new Promise<void>((r) => (release = r));
        });
        await started;
        return { release, held };
      }
      const soon = () => new Promise((r) => setTimeout(r, 20));

      it('a save of the index waits, and then merges what was written meanwhile', async () => {
        await select();
        await open();
        await write(item('c'));
        const fromSync = await bytesOf(dir, 'manifest.enc');
        await write(item('a'));

        const { release, held } = await holdWriteLock();
        let saved = false;
        const save = write(item('a'), item('b')).then(() => (saved = true));
        await soon();
        expect(saved).toBe(false);
        // What the sync merged while it had the lock.
        dir.addFile('manifest.enc', fromSync);
        release();
        await held;
        await save;

        expect(ids(await read())).toEqual(['a', 'b', 'c']);
      });

      it('a change of vault.json waits as well', async () => {
        await select();
        await open();
        const { release, held } = await holdWriteLock();
        const renamed = service.renameVault('Other');
        await soon();
        expect((await vaultJson(dir)).name).not.toBe('Other');
        release();
        await held;
        await renamed;
        expect((await vaultJson(dir)).name).toBe('Other');
      });
    });

    describe('vault.json and what is left of earlier writes', () => {
      it('a write removes the temporaries of earlier ones', async () => {
        await select();
        await open();
        dir.addFile('vault.json.tmp-1-1', await fileText(dir, 'vault.json'));
        await service.renameVault('Renamed');
        expect(await names(dir)).not.toContain('vault.json.tmp-1-1');
      });

      it('unlocking removes them too', async () => {
        await createLockedVault();
        dir.addFile('vault.json.tmp-1-1', await fileText(dir, 'vault.json'));
        await dir.touchFile('vault.json');
        await open();
        expect(await names(dir)).not.toContain('vault.json.tmp-1-1');
      });

      it('a temporary from before a passphrase change does not bring the old passphrase back', async () => {
        await vaultWithDocument();
        const old = await fileText(dir, 'vault.json');
        await service.changePassphrase(PASSPHRASE, 'a new passphrase');
        await relock();
        // Left by a write that was cut short before the change, and never removed.
        dir.addFile('vault.json.tmp-1-1', old);
        await dir.removeEntry('vault.json');

        await expect(open()).rejects.toThrow(/wrong passphrase/i);
        await open('a new passphrase');
        expect(service.isReady()).toBe(true);
        expect(ids(await read())).toEqual(['a']);
      });

      it('a missing vault.json gets an invite back that only a temporary still has', async () => {
        await vaultWithDocument();
        const before = await fileText(dir, 'vault.json');
        const recipient = await newTestRecipient();
        const { slotId } = await service.createInvite({ key: recipient.publicKey }, { role: 'reader' });
        const invited = await fileText(dir, 'vault.json');
        await relock();
        dir.addFile('vault.json.tmp-1-1', invited);
        (await dir.getDirectoryHandle(COPIES)).addFile('vault.json', before);
        await dir.removeEntry('vault.json');

        await open();
        expect((await vaultJson(dir)).keys.map((s) => s.id)).toContain(slotId);
      });
    });

    describe('a vault.json that was put back to an earlier state', () => {
      /** The owner's vault with one recipient; the owner has it open. */
      async function shared(): Promise<string> {
        await createLockedVault();
        const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        await open();
        return (await service.createInvite({ key: join.publicKey }, { role: 'writer' })).slotId;
      }

      it('takes the later key from the copy, so what was written since still opens', async () => {
        const slotId = await shared();
        const before = await fileText(dir, 'vault.json');
        await service.revokeInvite(slotId);
        const rekeyed = await vaultJson(dir);
        const since = await service.encryptBinary(text('written since'), 'doc', 'd1');

        // A sync client, or a restored backup of the folder.
        dir.addFile('vault.json', before);
        await relock();
        await open();

        expect(new TextDecoder().decode(await service.decryptBinary(since, 'doc', 'd1'))).toBe('written since');
        expect((await vaultJson(dir)).keyId).toBe(rekeyed.keyId);
        expect((await copyOfVaultJson()).keyId).toBe(rekeyed.keyId);
      });

      it('keeps the copy with the later key when the credentials do not open it', async () => {
        const slotId = await shared();
        const before = await fileText(dir, 'vault.json');
        await service.revokeInvite(slotId);
        const rekeyed = await vaultJson(dir);

        dir.addFile('vault.json', before);
        await relock();
        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });

        expect(service.isReady()).toBe(true);
        expect((await copyOfVaultJson()).keyId).toBe(rekeyed.keyId);
        expect(await fileText(dir, 'vault.json')).toBe(before);
      });

      it('takes an invite from the copy that the file no longer has', async () => {
        const slotId = await shared();
        const before = JSON.parse(await fileText(dir, 'vault.json')) as VaultInfo;
        dir.addFile(
          'vault.json',
          JSON.stringify({ ...before, keys: before.keys.filter((s) => s.id !== slotId) }),
        );
        await relock();
        await open();

        expect((await vaultJson(dir)).keys.map((s) => s.id)).toContain(slotId);
        expect(service.invites().map((s) => s.id)).toContain(slotId);
      });

      it('opens with either passphrase after a change was undone on disk, and loses neither', async () => {
        await select();
        await open();
        const old = await fileText(dir, 'vault.json');
        await service.changePassphrase(PASSPHRASE, 'a new passphrase');
        dir.addFile('vault.json', old);
        await relock();

        // The file is right about the old passphrase: it opens what is there.
        await open();
        expect(service.isReady()).toBe(true);
        await service.renameVault('Renamed with the old passphrase');
        await relock();

        // The new one is only in the copy, which that session must not have replaced.
        await open('a new passphrase');
        expect(service.isReady()).toBe(true);
        expect((await vaultJson(dir)).name).toBe('Renamed with the old passphrase');
      });

      it('takes nothing from a copy the owner did not sign', async () => {
        await createLockedVault();
        const info = await vaultJson(dir);
        const forged = { ...info, keys: [...info.keys, { ...info.keys[0], id: 'forged' }] };
        (await dir.getDirectoryHandle(COPIES)).addFile('vault.json', JSON.stringify(forged));
        await open();
        expect((await vaultJson(dir)).keys.map((s) => s.id)).toEqual(info.keys.map((s) => s.id));
        expect((await copyOfVaultJson()).keys.map((s) => s.id)).toEqual(info.keys.map((s) => s.id));
      });
    });

    describe('when the app’s own storage fails', () => {
      const failing = () => {
        const kv = TestBed.inject(PersistenceService);
        vi.spyOn(kv, 'get').mockRejectedValue(new Error('InvalidStateError'));
        vi.spyOn(kv, 'set').mockRejectedValue(new Error('QuotaExceededError'));
      };

      it('the vault still opens with its passphrase', async () => {
        await vaultWithDocument();
        await relock();
        failing();
        await open();
        expect(service.isReady()).toBe(true);
        expect(ids(await read())).toEqual(['a']);
      });

      it('a recipient still opens the vault, with the owner key from the folder', async () => {
        await createLockedVault();
        const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
        await open();
        await service.createInvite({ key: join.publicKey }, { role: 'reader' });
        await relock();
        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });
        await relock();
        failing();

        await service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE });
        expect(service.role()).toBe('reader');
      });

      it('a join request is not made over a list of keys that could not be read', async () => {
        const first = await service.createJoinKey('one');
        const kv = TestBed.inject(PersistenceService);
        const get = vi.spyOn(kv, 'get').mockRejectedValueOnce(new Error('unreadable'));
        await expect(service.createJoinKey('two')).rejects.toThrow('unreadable');
        get.mockRestore();
        expect((await service.joinKeys()).map((k) => k.checkCode)).toEqual([first.checkCode]);
      });

      it('changing the passphrase succeeds when the PIN cannot be removed', async () => {
        await select();
        await open();
        quickUnlock.disablePin.mockRejectedValue(new Error('keystore unavailable'));
        try {
          await service.changePassphrase(PASSPHRASE, 'a new passphrase');
        } finally {
          quickUnlock.disablePin.mockImplementation(async () => {});
        }
        await relock();
        await open('a new passphrase');
        expect(service.isReady()).toBe(true);
      });
    });

    describe('a key that could not be derived', () => {
      const noMemory = () => vi.spyOn(argon2, 'hash').mockRejectedValue(new RangeError('WebAssembly: out of memory'));

      it('is not reported as a wrong passphrase', async () => {
        await createLockedVault();
        const failed = noMemory();
        const attempt = await open().catch((e) => e);
        expect(attempt).toBeInstanceOf(KeyDerivationError);
        expect(String(attempt.message)).not.toMatch(/wrong passphrase/i);
        expect(service.isReady()).toBe(false);

        failed.mockRestore();
        await open();
        expect(service.isReady()).toBe(true);
      });

      it('is not reported as an invite for another device either', async () => {
        await createLockedVault();
        await service.createJoinKey(RECIPIENT_PASSPHRASE);
        TestBed.inject(PersistenceService).del(`owner-key:${(await vaultJson(dir)).id}`);
        noMemory();
        await expect(service.initializeVault({ type: 'secret', secret: PASSPHRASE })).rejects.toBeInstanceOf(
          KeyDerivationError,
        );
      });
    });

    describe('a file that could not be decrypted for another reason than the file', () => {
      it('stays where it is, and is read the next time', async () => {
        await vaultWithDocument();
        await relock();
        await open();
        // Once: were the index taken for damaged, putting it together again would work.
        const decrypt = vi
          .spyOn(crypto.subtle, 'decrypt')
          .mockRejectedValueOnce(new RangeError('Array buffer allocation failed'));
        await expect(read()).rejects.toBeInstanceOf(RangeError);
        decrypt.mockRestore();

        expect((await names(dir)).filter((n) => n.includes('sync-conflict'))).toEqual([]);
        expect(service.recoveredIndex()).toBeNull();
        expect(ids(await read())).toEqual(['a']);
      });
    });

    describe('a damaged vault.json', () => {
      it('opens from the copy when the wrapped signing key no longer opens', async () => {
        await createLockedVault();
        const info = JSON.parse(await fileText(dir, 'vault.json'));
        const good = info.keys[0].wrappedSigningKey.data;
        info.keys[0].wrappedSigningKey.data = (good[0] === 'A' ? 'B' : 'A') + good.slice(1);
        dir.addFile('vault.json', JSON.stringify(info));

        await open();
        expect(service.isReady()).toBe(true);
        expect(JSON.parse(await fileText(dir, 'vault.json')).keys[0].wrappedSigningKey.data).toBe(good);
      });
    });

    describe('copies of the index', () => {
      it('one dated ahead by a wrong clock does not hide what later ones have', async () => {
        await select();
        await open();
        await addDoc('a', '%PDF-1.7 a');
        await write(item('a'));
        const copies = await dir.getDirectoryHandle(COPIES);
        copies.addFile('manifest.enc.2099-01-01', await bytesOf(copies, today()));
        await write(item('a'), item('b'));
        await relock();
        dir.addFile('manifest.enc', new Uint8Array(300));

        await open();
        expect(ids(await read())).toEqual(['a', 'b']);
      });

      it('the one just written stays, however many are dated after it', async () => {
        await select();
        await open();
        const copies = await dir.getDirectoryHandle(COPIES, { create: true });
        for (let day = 1; day <= 7; day++) copies.addFile(`manifest.enc.2099-01-0${day}`, 'x');
        await write(item('a'));

        const kept = (await names(copies)).filter((n) => n.startsWith('manifest.enc.'));
        expect(kept).toContain(today());
        expect(kept).toHaveLength(7);
      });
    });
  });

  // ---------------------------------------------------------------------------
  // Every ciphertext is bound to its place
  // ---------------------------------------------------------------------------

  describe('file encryption', () => {
    beforeEach(async () => {
      await createLockedVault();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
    });

    it('a document only decrypts under its own id', async () => {
      const sealed = await service.encryptBinary(new TextEncoder().encode('doc'), 'doc', 'doc-a');
      expect(new TextDecoder().decode(await service.decryptBinary(sealed, 'doc', 'doc-a'))).toBe('doc');
      await expect(service.decryptBinary(sealed, 'doc', 'doc-b')).rejects.toBeInstanceOf(VaultCipherError);
      await expect(service.decryptBinary(sealed, 'thumb', 'doc-a')).rejects.toBeInstanceOf(VaultCipherError);
    });

    it('an index file refuses a document ciphertext put in its place', async () => {
      await service.writeEncrypted('manifest.enc', { items: [] });
      expect(await service.readEncrypted('manifest.enc')).toEqual({ items: [] });

      const doc = await service.encryptBinary(new TextEncoder().encode('{"items":[]}'), 'doc', 'manifest.enc');
      dir.addFile('manifest.enc', new Uint8Array(doc));
      await expect(service.readEncrypted('manifest.enc')).rejects.toBeInstanceOf(VaultCipherError);
    });
  });

  // ---------------------------------------------------------------------------
  // Revoked slots keep no secret
  // ---------------------------------------------------------------------------

  describe('revoked key slots', () => {
    beforeEach(async () => {
      await createLockedVault();
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
    });

    it('changing the passphrase strips the old slot in the stored vault.json', async () => {
      const oldSlotId = service.activeSlotId()!;

      await service.changePassphrase(PASSPHRASE, 'a new passphrase');

      const stored = slot(await vaultJson(dir), oldSlotId) as unknown as Record<string, unknown>;
      expect(stored['revokedAt']).toBeTruthy();
      expect(stored['sig']).toEqual(expect.any(String));
      for (const field of ['wrappedDek', 'wrappedSigningKey', 'saltB64', 'memoryKiB']) {
        expect(field in stored).toBe(false);
      }

      // And the old passphrase no longer opens it; the new one does.
      service.logout();
      await select();
      await expect(
        service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE }),
      ).rejects.toThrow();
      await service.initializeVault({ type: 'passphrase', passphrase: 'a new passphrase' });
      expect(service.isReady()).toBe(true);
    });

    it('revoking an invite strips its slot in the stored vault.json', async () => {
      service.logout();
      await select();
      const join = await service.createJoinKey(RECIPIENT_PASSPHRASE);
      await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
      const { slotId } = await service.createInvite({ key: join.publicKey }, { role: 'reader', label: 'Ann' });
      expect('wrappedDek' in slot(await vaultJson(dir), slotId)).toBe(true);

      await service.revokeInvite(slotId);

      const stored = slot(await vaultJson(dir), slotId);
      expect(stored).toEqual({
        id: slotId,
        kind: 'recipient',
        role: 'reader',
        label: 'Ann',
        recipientKey: join.publicKey,
        createdAt: expect.any(String),
        revokedAt: expect.any(String),
        sig: expect.any(String),
      });
      // Still listed for the owner's record.
      expect(service.invites().map((s) => s.id)).toContain(slotId);

      service.logout();
      await select();
      await expect(
        service.initializeVault({ type: 'recipient', passphrase: RECIPIENT_PASSPHRASE, slotId }),
      ).rejects.toBeInstanceOf(VaultAccessEndedError);
      expect(service.isReady()).toBe(false);
    });
  });
});

/**
 * The vault list merges the provider's folder scan with the registry. Building
 * it must not touch the disk: a registry entry whose folder the user deleted
 * used to be `restore`d, which recreated the folder empty on every start.
 */
describe('VaultService.listVaults', () => {
  type Config = Record<string, unknown>;

  let service: VaultService;
  let kv: FakePersistence;
  /** Folders the fake provider can find, by path. */
  let folders: Map<string, InMemoryDirectoryHandle>;
  let unreachable: Set<string>;
  let native: {
    type: string;
    listVaults: ReturnType<typeof vi.fn>;
    lookup?: ReturnType<typeof vi.fn>;
    restore: ReturnType<typeof vi.fn>;
    serialize: (h: { name: string }) => Config;
    isSameVault: (a: Config, b: Config) => boolean;
  };

  const entry = (path: string) => ({ providerType: 'native', providerConfig: { path }, backups: [] });

  function vaultFolder(path: string, name: string): void {
    const dir = new InMemoryDirectoryHandle(path);
    dir.addFile(
      'vault.json',
      JSON.stringify({ version: VAULT_FORMAT_VERSION, keys: [], id: `id-${name}`, name }),
    );
    folders.set(path, dir);
  }

  async function registry(): Promise<string[]> {
    const list = (await kv.get<{ providerConfig: Config }[]>('vault')) ?? [];
    return list.map((e) => e.providerConfig['path'] as string);
  }

  beforeEach(() => {
    folders = new Map();
    unreachable = new Set();
    native = {
      type: 'native',
      listVaults: vi.fn(async () => []),
      lookup: vi.fn(async (config: Config) => {
        const path = config['path'] as string;
        const handle = folders.get(path);
        if (handle) return { status: 'found', handle };
        return { status: unreachable.has(path) ? 'unreachable' : 'gone' };
      }),
      restore: vi.fn(async () => {
        throw new Error('restore must not be called while listing');
      }),
      serialize: (h) => ({ path: h.name }),
      isSameVault: (a, b) => a['path'] === b['path'],
    };
    kv = new FakePersistence();
    TestBed.configureTestingModule({
      providers: [
        VaultService,
        { provide: PersistenceService, useValue: kv },
        {
          provide: StorageService,
          useValue: { getPrimaryProvider: () => native, get: () => native, list: () => [native] },
        },
        { provide: BackupService, useValue: backup },
        { provide: QuickUnlockService, useValue: quickUnlock },
      ],
    });
    service = TestBed.inject(VaultService);
  });

  it('lists a registered vault outside the scanned root by looking it up, not restoring it', async () => {
    vaultFolder('/mnt/vaults/Papers', 'Papers');
    await kv.set('vault', [entry('/mnt/vaults/Papers')]);

    const vaults = await service.listVaults();

    expect(vaults.map((v) => v.name)).toEqual(['Papers']);
    expect(native.restore).not.toHaveBeenCalled();
  });

  it('forgets a registered vault whose folder is gone, and keeps one that is only unreachable', async () => {
    vaultFolder('LOX/Kept', 'Kept');
    unreachable.add('/mnt/usb/Travel');
    const other = { providerType: 'google', providerConfig: { path: 'LOX/Deleted' }, backups: [] };
    await kv.set('vault', [entry('LOX/Kept'), entry('LOX/Deleted'), entry('/mnt/usb/Travel'), other]);

    const vaults = await service.listVaults();

    expect(vaults.map((v) => v.name)).toEqual(['Kept']);
    // Another provider's entry with the same path is not this provider's to drop.
    expect(await registry()).toEqual(['LOX/Kept', '/mnt/usb/Travel', 'LOX/Deleted']);
    expect(native.restore).not.toHaveBeenCalled();
  });

  it('leaves the registry untouched when nothing is gone', async () => {
    unreachable.add('/mnt/usb/Travel');
    await kv.set('vault', [entry('/mnt/usb/Travel')]);
    const set = vi.spyOn(kv, 'set');

    await service.listVaults();

    expect(set).not.toHaveBeenCalled();
  });

  it('falls back to restore for a provider that cannot look up without creating', async () => {
    vaultFolder('vault-a', 'Alpha');
    native.lookup = undefined;
    native.restore.mockImplementation(async (config: Config) => folders.get(config['path'] as string));
    await kv.set('vault', [entry('vault-a')]);

    const vaults = await service.listVaults();

    expect(vaults.map((v) => v.name)).toEqual(['Alpha']);
    expect(await registry()).toEqual(['vault-a']);
  });
});
