/// <reference types="node" />
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { TestBed } from '@angular/core/testing';
import { PersistenceService, QuickUnlockService } from '@birch-ave/encrypted-storage/local-file-vault';
import { BackupService } from './backup/backup.service';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { generateOwnerKey, importSigner, publicOf } from './crypto/owner-signature';
import { VAULT_KDF_PARAMS } from './crypto/passphrase-kdf';
import { signSlot } from './sharing/key-slots';
import { signMeta } from './sharing/vault-trust';
import { StorageService } from './storage/storage.service';
import { VaultService } from './vault.service';
import type { VaultInfo } from './vault.types';

/**
 * Runs the public recovery script, `tools/lox-decrypt.mjs`, on vaults
 * that the real `VaultService` wrote: the folder is copied to disk and the script
 * is started with `node`, as a user would. It shares no code with the library, so
 * when this fails the script and the format have drifted apart.
 */

// ng test runs from the workspace root.
const SCRIPT = resolve('tools/lox-decrypt.mjs');
// "é" typed as e + combining accent: the script has to normalise it as LOX does.
const PASSPHRASE = 'cafe\u0301 au lait';
const NEW_PASSPHRASE = 'a different passphrase';

class FakePersistence {
  #store = new Map<string, unknown>();
  async get(key: string) {
    return this.#store.get(key);
  }
  async set(key: string, value: unknown) {
    this.#store.set(key, value);
  }
  async del(key: string) {
    this.#store.delete(key);
  }
}

const provider = {
  type: 'local',
  serialize: (h: { name: string }) => ({ name: h.name }),
  isSameVault: (a: { name: string }, b: { name: string }) => a.name === b.name,
};

interface Item {
  id: string;
  fileName: string;
  sha256?: string;
  collectionId?: string;
  deletedAt?: string;
}

describe('lox-decrypt.mjs on vaults written by VaultService', () => {
  let service: VaultService;
  let dir: InMemoryDirectoryHandle;
  let tmp: string;
  let items: Item[];
  let collections: { id: string; name: string; parentId?: string }[];

  beforeEach(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    TestBed.configureTestingModule({
      providers: [
        VaultService,
        { provide: PersistenceService, useValue: new FakePersistence() },
        { provide: StorageService, useValue: { getPrimaryProvider: () => provider, get: () => provider, list: () => [provider] } },
        { provide: BackupService, useValue: { stop: () => {}, initialize: async () => {}, scheduleFreshnessCheck: () => {} } },
        { provide: QuickUnlockService, useValue: { disablePin: async () => {}, hasPin: async () => false, isAvailable: () => false } },
        { provide: VAULT_KDF_PARAMS, useValue: { memoryKiB: 1024, passes: 1, parallelism: 1 } },
      ],
    });
    service = TestBed.inject(VaultService);
    dir = new InMemoryDirectoryHandle('vault');
    items = [];
    collections = [];
    tmp = await mkdtemp(join(tmpdir(), 'lox-decrypt-'));
    await service.openVault(dir as unknown as FileSystemDirectoryHandle);
    await service.initializeVault({ type: 'passphrase', passphrase: PASSPHRASE });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await rm(tmp, { recursive: true, force: true });
  });

  // --- writing the vault, with the calls DocumentsService makes ---

  async function addDocument(fileName: string, content: string, collectionId?: string): Promise<Item> {
    const id = crypto.randomUUID();
    const bytes = new TextEncoder().encode(content);
    const docs = await dir.getDirectoryHandle('docs', { create: true });
    const file = await docs.getFileHandle(`${id}.enc`, { create: true });
    await service.writeBinary(file as unknown as FileSystemFileHandle, [await service.encryptBinary(bytes, 'doc', id)]);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    const sha256 = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    const item: Item = { id, fileName, sha256, ...(collectionId ? { collectionId } : {}) };
    items.push(item);
    await writeManifest();
    return item;
  }

  const writeManifest = (manifest: unknown = { version: 2, items, collections }) =>
    service.writeEncrypted('manifest.enc', manifest);

  /** Shares the vault and revokes the share, which moves it to a new data key. */
  async function rotateKey(): Promise<void> {
    const join = await service.createJoinKey('recipient passphrase');
    const { slotId } = await service.createInvite({ key: join.publicKey, label: 'Ann' }, { role: 'reader' });
    await service.revokeInvite(slotId);
  }

  // --- running the script ---

  async function copyToDisk(from: InMemoryDirectoryHandle, to: string): Promise<void> {
    await mkdir(to, { recursive: true });
    for await (const [name, entry] of from) {
      if (entry.kind === 'directory') await copyToDisk(entry, join(to, name));
      else await writeFile(join(to, name), new Uint8Array(await (await entry.getFile()).arrayBuffer()));
    }
  }

  const vaultDir = () => join(tmp, 'vault');
  const outDir = () => join(tmp, 'out');

  function run(
    passphrase = PASSPHRASE,
    ...flags: string[]
  ): Promise<{ code: number | null; output: string }> {
    return new Promise((done, fail) => {
      const child = spawn('node', [SCRIPT, ...flags, vaultDir(), outDir()], {
        env: { ...process.env, LOX_PASSPHRASE: passphrase },
      });
      let output = '';
      child.stdout.on('data', (d) => (output += d));
      child.stderr.on('data', (d) => (output += d));
      child.on('error', fail);
      child.on('close', (code) => done({ code, output }));
    });
  }

  /** Every file the script wrote: relative path to text. */
  async function recovered(): Promise<Record<string, string>> {
    const entries = await readdir(outDir(), { recursive: true, withFileTypes: true }).catch(() => []);
    const files = entries.filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
    return Object.fromEntries(
      await Promise.all(
        files.map(async (f) => [relative(outDir(), f).split(sep).join('/'), await readFile(f, 'utf8')] as const),
      ),
    );
  }

  /** Changes `vault.json` in the copy on disk. */
  async function editVaultJson(edit: (info: any) => unknown): Promise<void> {
    const file = join(vaultDir(), 'vault.json');
    const info = JSON.parse(await readFile(file, 'utf8'));
    await edit(info);
    await writeFile(file, JSON.stringify(info));
  }

  async function expectRefused(message: RegExp): Promise<string> {
    const { code, output } = await run();
    expect(output).toMatch(message);
    expect(code).toBe(1);
    expect(await recovered()).toEqual({});
    return output;
  }

  describe('recovery', () => {
    it('recovers every document, in its folders', async () => {
      collections = [
        { id: crypto.randomUUID(), name: 'Taxes' },
        { id: crypto.randomUUID(), name: '2025' },
      ];
      collections[1].parentId = collections[0].id;
      await addDocument('Notice.pdf', 'notice', collections[1].id);
      await addDocument('Ünï.txt', 'root document');
      const deleted = await addDocument('gone.txt', 'gone');
      deleted.deletedAt = new Date().toISOString();
      await writeManifest();
      await copyToDisk(dir, vaultDir());

      const { code, output } = await run();

      expect(output).toContain('Every document decrypted and checked.');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'Taxes/2025/Notice.pdf': 'notice', 'Ünï.txt': 'root document' });
    });

    it('recovers documents written before, between and after two key rotations', async () => {
      await addDocument('first.txt', 'under the first key');
      await rotateKey();
      await addDocument('second.txt', 'under the second key');
      await rotateKey();
      await addDocument('third.txt', 'under the third key');
      await copyToDisk(dir, vaultDir());

      const { code, output } = await run();

      expect(output).toContain('2 retired key(s)');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({
        'first.txt': 'under the first key',
        'second.txt': 'under the second key',
        'third.txt': 'under the third key',
      });
    });

    it('reads an index last written before the rotation', async () => {
      await addDocument('old.txt', 'old');
      await rotateKey();
      await copyToDisk(dir, vaultDir());
      expect((await run()).code).toBe(0);
      expect(await recovered()).toEqual({ 'old.txt': 'old' });
    });

    it('after a passphrase change and a rotation, only the new passphrase opens it', async () => {
      await addDocument('a.txt', 'a');
      await service.changePassphrase(PASSPHRASE, NEW_PASSPHRASE);
      await rotateKey();
      await copyToDisk(dir, vaultDir());

      const old = await run(PASSPHRASE);
      expect(old.output).toContain('No slot opens');
      expect(old.code).toBe(1);
      expect(await recovered()).toEqual({});

      expect((await run(NEW_PASSPHRASE)).code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a' });
    });
  });

  describe('a vault someone else shared', () => {
    const RECIPIENT = 'recipient passphrase';

    beforeEach(async () => {
      await addDocument('a.txt', 'a');
      const join = await service.createJoinKey(RECIPIENT);
      await service.createInvite({ key: join.publicKey, label: 'Ann' }, { role: 'reader' });
      service.logout();
      await service.openVault(dir as unknown as FileSystemDirectoryHandle);
      await service.initializeVault({ type: 'secret', secret: RECIPIENT });
      await copyToDisk(dir, vaultDir());
    });

    it("opens with the recipient's passphrase", async () => {
      const { code, output } = await run(RECIPIENT);
      expect(output).toMatch(/Opened recipient slot/);
      expect(output).toMatch(/matches the one kept with your share key/);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a' });
    });

    it('refuses a wrong passphrase', async () => {
      const { code, output } = await run('not it');
      expect(output).toMatch(/No slot opens with this passphrase/);
      expect(code).toBe(1);
      expect(await recovered()).toEqual({});
    });
  });

  describe('a damaged or incomplete vault', () => {
    const dropCopies = () => rm(join(vaultDir(), '.lox-copies'), { recursive: true });

    beforeEach(async () => {
      await addDocument('a.txt', 'a');
      await addDocument('b.txt', 'b');
      await copyToDisk(dir, vaultDir());
    });

    it.each<[string, () => Promise<unknown>]>([
      ['missing', () => rm(join(vaultDir(), 'vault.json'))],
      ['cut short', () => writeFile(join(vaultDir(), 'vault.json'), '{"version":4,')],
      ['altered', () => editVaultJson((v) => (v.name = 'Other'))],
    ])('uses the copy when vault.json is %s', async (_, damage) => {
      await damage();
      const { code, output } = await run();
      expect(output).toContain('Using the copy in .lox-copies');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a', 'b.txt': 'b' });
    });

    it('goes on with an altered vault.json only when told to', async () => {
      await dropCopies();
      await editVaultJson((v) => (v.name = 'Other'));
      const { output } = await run();
      expect(output).toContain('Nothing was decrypted');
      expect(output).toContain('--damaged');
      expect(await recovered()).toEqual({});

      expect((await run(PASSPHRASE, '--damaged')).code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a', 'b.txt': 'b' });
    });

    it('loses no name when the index is damaged: the copy is as new', async () => {
      await writeFile(join(vaultDir(), 'manifest.enc'), new Uint8Array(200));
      const { code, output } = await run();
      expect(output).toMatch(/Using the copy manifest\.enc\.\d{4}-\d\d-\d\d/);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a', 'b.txt': 'b' });
    });

    it('uses the newest copy of a damaged index, and recovers what that does not list', async () => {
      await writeManifest({ version: 2, items: [items[0]], collections });
      await rm(vaultDir(), { recursive: true });
      await copyToDisk(dir, vaultDir());
      await writeFile(join(vaultDir(), 'manifest.enc'), new Uint8Array(200));
      const { code, output } = await run();
      expect(output).toMatch(/Using the copy manifest\.enc\.\d{4}-\d\d-\d\d/);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a', [`Not in the index/${items[1].id}.bin`]: 'b' });
    });

    it('recovers every document without any index', async () => {
      await dropCopies();
      await rm(join(vaultDir(), 'manifest.enc'));
      const { code, output } = await run();
      expect(output).toContain('Every document that is there will be written without its name');
      expect(code).toBe(0);
      expect(Object.values(await recovered()).sort()).toEqual(['a', 'b']);
    });

    it('does not bring back a deleted document whose file is still there', async () => {
      items[0].deletedAt = new Date().toISOString();
      await writeManifest();
      await rm(vaultDir(), { recursive: true });
      await copyToDisk(dir, vaultDir());
      expect((await run()).code).toBe(0);
      expect(await recovered()).toEqual({ 'b.txt': 'b' });
    });
  });

  describe('signatures', () => {
    beforeEach(async () => {
      await addDocument('a.txt', 'a');
      await rotateKey();
      await dir.removeEntry('.lox-copies');
      await copyToDisk(dir, vaultDir());
    });

    it.each<[string, (info: any) => void]>([
      ['a changed name', (v) => (v.name = 'Other')],
      ['a missing metaSig', (v) => delete v.metaSig],
      ['a removed retired key', (v) => (v.retiredKeys = [])],
      ['a changed revoked slot', (v) => (v.keys.find((s: any) => s.revokedAt).label = 'Bob')],
      ['a slot added without a signature', (v) => v.keys.push({ ...v.keys[0], id: crypto.randomUUID(), sig: undefined })],
      ['an owner key that is not a key', (v) => (v.ownerKey.x = 'AAAA')],
    ])('refuses %s, before running any Argon2', async (_, edit) => {
      await editVaultJson(edit);
      const output = await expectRefused(/invalid signature\(s\).*Nothing was decrypted/);
      expect(output).not.toContain('Opened owner slot');
    });

    it('refuses a vault.json re-signed throughout with a foreign key', async () => {
      const foreign = await generateOwnerKey();
      const signer = await importSigner(foreign);
      await editVaultJson(async (v: VaultInfo) => {
        v.ownerKey = publicOf(foreign);
        v.metaSig = await signMeta(signer, v);
        v.keys = await Promise.all(v.keys.map(({ sig: _sig, ...s }) => signSlot(signer, v, s as never)));
      });
      const output = await expectRefused(/owner key that is not the one inside your slot/);
      expect(output).not.toContain('INVALID');
    });

    it('never runs a validly signed slot that asks for more than 256 MiB', async () => {
      const foreign = await generateOwnerKey();
      const signer = await importSigner(foreign);
      await editVaultJson(async (v: any) => {
        v.ownerKey = publicOf(foreign);
        v.metaSig = await signMeta(signer, v);
        v.keys = await Promise.all(
          v.keys.map(({ sig: _sig, ...s }: any) =>
            signSlot(signer, v, (s.memoryKiB ? { ...s, memoryKiB: 256 * 1024 + 1 } : s) as never),
          ),
        );
      });
      const output = await expectRefused(/Argon2 cost out of bounds/);
      expect(output).toContain('No slot opens');
    });
  });

  describe('index entries', () => {
    it('fails a malformed entry without reading its file, and recovers the rest', async () => {
      const good = await addDocument('good.txt', 'good');
      // A real, correctly encrypted file outside docs/, which a path id would reach.
      const outside = await dir.getFileHandle('outside.enc', { create: true });
      const sealed = await service.encryptBinary(new TextEncoder().encode('outside'), 'doc', '../outside');
      await service.writeBinary(outside as unknown as FileSystemFileHandle, [sealed]);
      await writeManifest({
        version: 2,
        collections: [null, { id: 5, name: 7 }],
        items: [
          { id: '../outside', fileName: 'path.txt' },
          { id: good.id.toUpperCase(), fileName: 'case.txt' },
          { fileName: 'no-id.txt' },
          null,
          { id: crypto.randomUUID(), fileName: 42 },
          { id: crypto.randomUUID(), fileName: 'sha.txt', sha256: 'abc' },
          { id: crypto.randomUUID(), fileName: 'esc\u001b[2J.txt' },
          good,
          { ...good, fileName: 'twice.txt' },
        ],
      });
      await copyToDisk(dir, vaultDir());

      const { code, output } = await run();

      expect(code).toBe(1);
      expect(output).toContain('8 document(s) could not be read');
      expect(output.match(/the id is not a UUID/g)).toHaveLength(3);
      expect(output).toContain('the index entry is not an object');
      expect(output).toContain('the file name is not text');
      expect(output).toContain('the SHA-256 is malformed');
      expect(output).toContain('the id is listed twice');
      expect(output).not.toContain('\u001b');
      expect(await recovered()).toEqual({ 'good.txt': 'good' });
    });

    it('refuses an index that is not one', async () => {
      await writeManifest({ items: 'none' });
      await copyToDisk(dir, vaultDir());
      await expectRefused(/does not hold a document index/);
    });

    it('fails two documents swapped on disk', async () => {
      const a = await addDocument('a.txt', 'a');
      const b = await addDocument('b.txt', 'b');
      await copyToDisk(dir, vaultDir());
      const path = (i: Item) => join(vaultDir(), 'docs', `${i.id}.enc`);
      const [bytesA, bytesB] = await Promise.all([readFile(path(a)), readFile(path(b))]);
      await Promise.all([writeFile(path(a), bytesB), writeFile(path(b), bytesA)]);

      const output = await expectRefused(/2 document\(s\) could not be read/);
      expect(output.match(/failed authentication/g)).toHaveLength(2);
    });
  });
});
