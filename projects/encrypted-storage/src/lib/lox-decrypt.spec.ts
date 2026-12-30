/// <reference types="node" />
import { spawn } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { TestBed } from '@angular/core/testing';
import { CryptoService, PersistenceService, QuickUnlockService } from '@birch-ave/encrypted-storage/local-file-vault';
import { BackupService } from './backup/backup.service';
import { InMemoryDirectoryHandle } from './backup/__test__/in-memory-fs';
import { generateOwnerKey, importSigner, publicOf } from './crypto/owner-signature';
import { VAULT_KDF_PARAMS } from './crypto/passphrase-kdf';
import { signSlot, unwrapWithPassphrase } from './sharing/key-slots';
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
// Node has Argon2id of its own from 24.7 on.
const [NODE_MAJOR, NODE_MINOR] = process.versions.node.split('.').map(Number);
const NODE_HAS_ARGON2 = NODE_MAJOR > 24 || (NODE_MAJOR === 24 && NODE_MINOR >= 7);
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
  tags?: string[];
  notes?: string;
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

  interface Start {
    passphrase?: string;
    flags?: string[];
    env?: Record<string, string>;
    script?: string;
    out?: string;
  }

  const run = (passphrase = PASSPHRASE, ...flags: string[]) => start({ passphrase, flags });

  function start(opts: Start = {}): Promise<{ code: number | null; output: string }> {
    const { passphrase = PASSPHRASE, flags = [], env = {}, script = SCRIPT, out = outDir() } = opts;
    return new Promise((done, fail) => {
      const child = spawn('node', [script, ...flags, vaultDir(), out], {
        env: { ...process.env, LOX_ARGON2: '', ...env, LOX_PASSPHRASE: passphrase },
      });
      let output = '';
      child.stdout.on('data', (d) => (output += d));
      child.stderr.on('data', (d) => (output += d));
      child.on('error', fail);
      child.on('close', (code) => done({ code, output }));
    });
  }

  /** Every file the script wrote: relative path to text. */
  async function written(): Promise<Record<string, string>> {
    const entries = await readdir(outDir(), { recursive: true, withFileTypes: true }).catch(() => []);
    const files = entries.filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
    return Object.fromEntries(
      await Promise.all(
        files.map(async (f) => [relative(outDir(), f).split(sep).join('/'), await readFile(f, 'utf8')] as const),
      ),
    );
  }

  /** The documents the script wrote. The index it writes next to them is left out; see {@link written}. */
  async function recovered(): Promise<Record<string, string>> {
    const { 'index.json': _index, ...documents } = await written();
    return documents;
  }

  /** The `vault.json` of the vault as the service last wrote it. */
  async function storedVaultJson(): Promise<VaultInfo> {
    return JSON.parse(await (await (await dir.getFileHandle('vault.json')).getFile()).text());
  }

  /**
   * Signs `v` again with the owner's own key, as the app does when it repairs a
   * `vault.json`: every signature is valid then, whatever `v` holds.
   */
  async function signAgain(v: VaultInfo): Promise<void> {
    const slots = (await storedVaultJson()).keys.filter((s: any) => s.kind === 'passphrase' && !s.revokedAt);
    const slot = slots.sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
    const opened = await unwrapWithPassphrase(TestBed.inject(CryptoService), slot as never, PASSPHRASE);
    const signer = await importSigner(opened!.signingKey);
    v.metaSig = await signMeta(signer, v);
    v.keys = await Promise.all(v.keys.map(({ sig: _sig, ...s }) => signSlot(signer, v, s as never)));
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
      expect(await recovered()).toEqual({
        'Taxes/2025/Notice.pdf': 'notice',
        'Ünï.txt': 'root document',
        'Deleted/gone.txt': 'gone',
      });
    });

    it('writes the index too: it alone holds the tags and the notes', async () => {
      const item = await addDocument('a.txt', 'a');
      Object.assign(item, { tags: ['tax'], notes: 'ask Ann about this one' });
      collections = [{ id: crypto.randomUUID(), name: 'Taxes' }];
      await writeManifest();
      await copyToDisk(dir, vaultDir());

      expect((await run()).code).toBe(0);

      const index = JSON.parse((await written())['index.json']);
      expect(index.items).toEqual([expect.objectContaining({ id: item.id, tags: ['tax'], notes: 'ask Ann about this one' })]);
      expect(index.collections).toEqual(collections);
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

    it('keeps a deleted document whose file is still there apart from the others', async () => {
      items[0].deletedAt = new Date().toISOString();
      await writeManifest();
      await rm(vaultDir(), { recursive: true });
      await copyToDisk(dir, vaultDir());
      const { code, output } = await run();
      expect(output).toMatch(/Deleted.a\.txt {2}1 bytes, deleted in LOX, but its file is still there/);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'b.txt': 'b', 'Deleted/a.txt': 'a' });
    });

    it.each(['vault.json', 'manifest.enc'])('uses the file an interrupted save of %s left', async (name) => {
      await dropCopies();
      await copyFile(join(vaultDir(), name), join(vaultDir(), `${name}.tmp-1767000000000-3`));
      await writeFile(join(vaultDir(), `${name}.tmp-1767000000000-4`), 'cut short');
      await rm(join(vaultDir(), name));
      const { code, output } = await run();
      expect(output).toContain(`${name}.tmp-1767000000000-3`);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a', 'b.txt': 'b' });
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

  describe('keys that do not open', () => {
    const damage = (envelope: { data: string }) =>
      (envelope.data = (envelope.data[0] === 'A' ? 'B' : 'A') + envelope.data.slice(1));

    async function writeVault(): Promise<void> {
      await addDocument('old.txt', 'under the first key');
      await rotateKey();
      await addDocument('new.txt', 'under the second key');
      await dir.removeEntry('.lox-copies');
      await copyToDisk(dir, vaultDir());
    }

    it('leaves out a retired key that does not open, and reads everything under the other keys', async () => {
      await writeVault();
      // Validly signed: the app signs the retired keys as it finds them when it repairs a vault.json.
      await editVaultJson(async (v: VaultInfo) => {
        damage(v.retiredKeys![0].wrappedDek);
        await signAgain(v);
      });

      const { code, output } = await run();

      expect(output).not.toContain('INVALID');
      expect(output).toMatch(/Retired key k-[0-9a-f]+ does not open/);
      expect(output).toContain('0 retired key(s), 1 more that did not open');
      expect(output).toMatch(/FAIL {2}old\.txt/);
      expect(output).toContain('1 document(s) could not be read');
      expect(code).toBe(1);
      expect(await recovered()).toEqual({ 'new.txt': 'under the second key' });
    });

    it('is complete without a retired key that no file needs', async () => {
      await rotateKey();
      await addDocument('new.txt', 'under the second key');
      await dir.removeEntry('.lox-copies');
      await copyToDisk(dir, vaultDir());
      await editVaultJson(async (v: VaultInfo) => {
        damage(v.retiredKeys![0].wrappedDek);
        await signAgain(v);
      });

      const { code, output } = await run();

      expect(output).toContain('1 more that did not open');
      expect(output).toContain('Every document decrypted and checked.');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'new.txt': 'under the second key' });
    });

    it('opens a slot whose signing key is damaged only with --damaged, and says the passphrase is right', async () => {
      await writeVault();
      await editVaultJson(async (v: any) => {
        damage(v.keys.find((s: any) => s.wrappedSigningKey && !s.revokedAt).wrappedSigningKey);
        await signAgain(v);
      });

      const refused = await run();
      expect(refused.output).not.toContain('INVALID');
      expect(refused.output).toContain('The passphrase is right, but the signing key in your slot is damaged');
      expect(refused.output).toContain('Nothing was decrypted');
      expect(refused.output).not.toContain('No slot opens');
      expect(refused.code).toBe(1);
      expect(await written()).toEqual({});

      const { code, output } = await run(PASSPHRASE, '--damaged');
      expect(output).toContain('the owner key in vault.json could NOT be checked');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'old.txt': 'under the first key', 'new.txt': 'under the second key' });
    });

    it('opens it with --damaged when the signature is gone with the signing key', async () => {
      await writeVault();
      await editVaultJson((v: any) =>
        damage(v.keys.find((s: any) => s.wrappedSigningKey && !s.revokedAt).wrappedSigningKey),
      );
      await expectRefused(/invalid signature\(s\).*Nothing was decrypted/);

      expect((await run(PASSPHRASE, '--damaged')).code).toBe(0);
      expect(Object.keys(await recovered()).sort()).toEqual(['new.txt', 'old.txt']);
    });

    it('takes no wrong passphrase with --damaged either', async () => {
      await writeVault();
      const { code, output } = await run('not it', '--damaged');
      expect(output).toContain('No slot opens with this passphrase');
      expect(code).toBe(1);
      expect(await written()).toEqual({});
    });
  });

  describe('what else is in the folder', () => {
    const bytes = (s: string) => new TextEncoder().encode(s);

    it('writes deleted, trashed and other versions apart, and lists what it did not read', async () => {
      const kept = await addDocument('kept.txt', 'kept');
      const gone = await addDocument('gone.txt', 'gone');
      const trashed = await addDocument('trashed.txt', 'trashed');
      gone.deletedAt = trashed.deletedAt = new Date().toISOString();
      await writeManifest();
      await copyToDisk(dir, vaultDir());
      const docs = join(vaultDir(), 'docs');
      const seal = async (content: string, id: string) =>
        new Uint8Array(await service.encryptBinary(bytes(content), 'doc', id));

      // What a sync run removed from the vault.
      const trash = join(vaultDir(), '.lox-trash', '1767000000000');
      await mkdir(join(trash, 'docs'), { recursive: true });
      await copyFile(join(docs, trashed.id + '.enc'), join(trash, 'docs', trashed.id + '.enc'));
      await rm(join(docs, trashed.id + '.enc'));
      await copyFile(join(vaultDir(), 'manifest.enc'), join(trash, 'manifest.enc'));
      // A sync client's conflict copies: one with other content, one with the same.
      await writeFile(
        join(docs, kept.id + '.sync-conflict-20261230-101010-ABCDEFG.enc'),
        await seal('kept, edited elsewhere', kept.id),
      );
      await copyFile(join(docs, kept.id + '.enc'), join(docs, kept.id + '.sync-conflict-20261230-111111-ABCDEFG.enc'));
      await copyFile(
        join(vaultDir(), 'manifest.enc'),
        join(vaultDir(), 'manifest.sync-conflict-20261230-101010-ABCDEFG.enc'),
      );
      await writeFile(join(vaultDir(), 'manifest.sync-conflict-20261230-121212-LOX.enc'), new Uint8Array(200));
      // A save that was cut short after the file was complete.
      const unsaved = crypto.randomUUID();
      await writeFile(join(docs, unsaved + '.enc.tmp-1767000000000-0'), await seal('%PDF-unsaved', unsaved));
      // Not the vault's.
      await writeFile(join(docs, 'garbage.enc'), 'not a vault file');
      await writeFile(join(vaultDir(), 'notes.txt'), 'mine');
      await mkdir(join(vaultDir(), 'Holiday photos'));
      await writeFile(join(vaultDir(), 'Holiday photos', 'beach.jpg'), 'mine');

      const { code, output } = await run();

      expect(output).toContain('Every document decrypted and checked.');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({
        'kept.txt': 'kept',
        'Deleted/gone.txt': 'gone',
        'Trash/1767000000000/trashed.txt': 'trashed',
        'Trash/1767000000000/index.json': expect.stringContaining('trashed.txt'),
        'Conflict copies/kept.txt': 'kept, edited elsewhere',
        'Conflict copies/manifest.sync-conflict-20261230-101010-ABCDEFG.json': expect.stringContaining('kept.txt'),
        ['Unfinished saves/' + unsaved + '.pdf']: '%PDF-unsaved',
      });
      expect(output).toContain('the same as the document; not written again');
      expect(output).toMatch(/skip {2}manifest\.sync-conflict-20261230-121212-LOX\.enc: /);
      expect(output).toMatch(/skip {2}docs\/garbage\.enc: not a document/);
      expect(output).toMatch(/skip {2}notes\.txt: not a file of the vault/);
      expect(output).toMatch(/skip {2}Holiday photos\/: a folder that is no part of a vault; not looked into/);
      expect(output).toMatch(/skip {2}\.lox-copies\/vault\.json: a second copy; not needed/);
      expect(output).toMatch(/\d+ file\(s\) in the vault folder were not needed or not read/);
    });

    it("reads the conflict copies of the cloud drives' own programs", async () => {
      const doc = await addDocument('a.txt', 'a');
      await service.writeEncrypted('manifest-ARCHIVE.enc', { mine: true });
      await copyToDisk(dir, vaultDir());
      const other = await service.encryptBinary(new TextEncoder().encode('a, edited elsewhere'), 'doc', doc.id);
      await writeFile(join(vaultDir(), 'docs', `${doc.id} (1).enc`), new Uint8Array(other));
      const index = join(vaultDir(), 'manifest.enc');
      await copyFile(index, join(vaultDir(), "manifest (Ann's conflicted copy 2026-09-02).enc"));
      await copyFile(index, join(vaultDir(), 'manifest-DESKTOP-4KJ2L1M.enc'));

      const { code } = await run();

      expect(code).toBe(0);
      expect(await recovered()).toEqual({
        'a.txt': 'a',
        'Conflict copies/a.txt': 'a, edited elsewhere',
        "Conflict copies/manifest (Ann's conflicted copy 2026-09-02).json": expect.stringContaining('a.txt'),
        'Conflict copies/manifest-DESKTOP-4KJ2L1M.json': expect.stringContaining('a.txt'),
        // Named like OneDrive's, but the app's own.
        'Other vault files/manifest-ARCHIVE.json': expect.stringContaining('mine'),
      });
    });

    it('does not count what is in the trash against the result', async () => {
      await addDocument('a.txt', 'a');
      await copyToDisk(dir, vaultDir());
      const trash = join(vaultDir(), '.lox-trash', '1767000000000', 'docs');
      await mkdir(trash, { recursive: true });
      const name = crypto.randomUUID() + '.enc';
      await writeFile(join(trash, name), new Uint8Array(200));

      const { code, output } = await run();

      expect(output).toContain('skip  .lox-trash/1767000000000/docs/' + name);
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a' });
    });

    it('tells an Office file that names its parts only at its end', async () => {
      const zip = new Uint8Array(3 * 1024 * 1024);
      zip.set(bytes('PK\u0003\u0004'));
      zip.set(bytes('word/document.xml'), zip.length - 100);
      const id = crypto.randomUUID();
      const docs = await dir.getDirectoryHandle('docs', { create: true });
      const file = await docs.getFileHandle(id + '.enc', { create: true });
      await service.writeBinary(file as unknown as FileSystemFileHandle, [await service.encryptBinary(zip, 'doc', id)]);
      await writeManifest();
      await copyToDisk(dir, vaultDir());

      expect((await run()).code).toBe(0);
      expect(Object.keys(await recovered())).toEqual(['Not in the index/' + id + '.docx']);
    });
  });

  describe('names', () => {
    it('writes a document and a folder of the same name both', async () => {
      collections = [{ id: crypto.randomUUID(), name: 'Taxes' }];
      await addDocument('Taxes', 'the document');
      await addDocument('in.txt', 'in the folder', collections[0].id);
      await copyToDisk(dir, vaultDir());

      expect((await run()).code).toBe(0);
      expect(await recovered()).toEqual({ 'Taxes/in.txt': 'in the folder', 'Taxes (2)': 'the document' });
    });

    it('keeps names apart that differ only in case or in their Unicode form', async () => {
      await addDocument('Caf\u00e9.txt', 'composed');
      await addDocument('Cafe\u0301.txt', 'decomposed');
      await addDocument('CAF\u00c9.TXT', 'upper case');
      await copyToDisk(dir, vaultDir());

      expect((await run()).code).toBe(0);
      const files = await recovered();
      expect(Object.values(files).sort()).toEqual(['composed', 'decomposed', 'upper case']);
      // No two of them are the same file on a filesystem that ignores case or the Unicode form.
      expect(new Set(Object.keys(files).map((n) => n.normalize('NFC').toLowerCase())).size).toBe(3);
    });

    it('never gives a document or a folder a name of its own', async () => {
      collections = [{ id: crypto.randomUUID(), name: 'Deleted' }];
      await addDocument('index.json', 'a document');
      await addDocument('in.txt', 'in a folder called Deleted', collections[0].id);
      await copyToDisk(dir, vaultDir());

      expect((await run()).code).toBe(0);
      expect(await recovered()).toEqual({
        'index (2).json': 'a document',
        'Deleted (2)/in.txt': 'in a folder called Deleted',
      });
      expect(JSON.parse((await written())['index.json']).items).toHaveLength(2);
    });

    it('shortens a name the filesystem refuses, and keeps the file', async () => {
      const long = await addDocument('L'.repeat(300) + '.txt', 'long');
      await addDocument('ok.txt', 'ok');
      await copyToDisk(dir, vaultDir());

      const { code, output } = await run();

      expect(output).toContain('Every document decrypted and checked.');
      expect(code).toBe(0);
      const files = await recovered();
      expect(Object.values(files).sort()).toEqual(['long', 'ok']);
      const name = Object.keys(files).find((n) => files[n] === 'long')!;
      expect(name).toContain(long.id);
      expect(name).toMatch(/^L+ .*\.txt$/);
    });
  });

  describe('before it starts', () => {
    beforeEach(async () => {
      await addDocument('a.txt', 'a');
      await copyToDisk(dir, vaultDir());
    });

    it('refuses an output folder inside the vault folder', async () => {
      const { code, output } = await start({ out: join(vaultDir(), 'docs', 'out') });
      expect(output).toContain('The output folder is inside the vault folder');
      expect(code).toBe(1);
      expect(await readdir(join(vaultDir(), 'docs'))).not.toContain('out');
    });

    it('refuses it also when the vault is reached through a link', async () => {
      const real = join(tmp, 'real');
      await copyToDisk(dir, real);
      await rm(vaultDir(), { recursive: true });
      await symlink(real, vaultDir(), 'junction');

      const { code, output } = await start({ out: join(vaultDir(), 'new', 'out') });

      expect(output).toContain('The output folder is inside the vault folder');
      expect(code).toBe(1);
      expect(await readdir(real)).not.toContain('new');
    });

    // The vault was written with hash-wasm. Node has Argon2id of its own from 24.7 on, and the script uses that.
    it('derives the same key with the Argon2id of Node and with hash-wasm', async () => {
      expect((await start()).code).toBe(0);
      await rm(outDir(), { recursive: true });
      expect((await start({ env: { LOX_ARGON2: 'hash-wasm' } })).code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a' });
    });

    // A copy outside the workspace finds no node_modules, so it has only what Node brings.
    it.runIf(NODE_HAS_ARGON2)('needs no package where Node has Argon2id', async () => {
      const script = join(tmp, 'lox-decrypt.mjs');
      await copyFile(SCRIPT, script);
      const { code, output } = await start({ script });
      expect(output).toContain('Every document decrypted and checked.');
      expect(code).toBe(0);
      expect(await recovered()).toEqual({ 'a.txt': 'a' });
    });

    it('says how to get hash-wasm when it needs it and it is missing', async () => {
      const script = join(tmp, 'lox-decrypt.mjs');
      await copyFile(SCRIPT, script);
      const { code, output } = await start({ script, env: { LOX_ARGON2: 'hash-wasm' } });
      expect(output).toContain('npm install hash-wasm@4');
      expect(output).not.toMatch(/ERR_MODULE_NOT_FOUND|node:internal/);
      expect(code).toBe(1);
      expect(await written()).toEqual({});
    });
  });
});
