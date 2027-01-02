import { vi } from 'vitest';
import { generateOwnerKey, importSigner, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { VaultCipher } from '../crypto/vault-cipher';
import { signMeta } from '../sharing/vault-trust';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';
import { BackupEngine, type WriteLock } from './backup-engine';
import type { BackupManifest, BackupResult, SyncRunOptions } from './backup.types';
import { ManifestMerger } from './manifest-merger';
import { VaultFileVerifier } from './vault-file-verifier';

/**
 * What a run has to get right when nobody started it: it stays within a limit,
 * can be stopped, and carries no mass deletion that nobody confirmed, in either
 * direction.
 */

const VAULT_ID = 'vault-1';
const HOUR = 60 * 60 * 1000;
const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
const range = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => `d${from + i}`);
const paths = (ids: string[]) => ids.map((id) => `docs/${id}.enc`).sort();

interface Item {
  id: string;
  updatedAt: string;
  deletedAt?: string;
  restoredAt?: string;
}

describe('BackupEngine in runs nobody started', () => {
  let cipher: VaultCipher;
  let ownerKey: OwnerPublicKey;
  let vaultJson: (extra?: Record<string, unknown>) => Promise<string>;
  let backup: InMemoryDirectoryHandle;
  let a: Device;
  let b: Device;
  let now: number;

  const docsOf = (dir: InMemoryDirectoryHandle) => dir.getDirectoryHandle('docs', { create: true });

  const bytesOf = async (dir: InMemoryDirectoryHandle, name: string) =>
    new Uint8Array((await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer()) as ArrayBuffer);

  async function itemsOf(dir: InMemoryDirectoryHandle): Promise<Item[]> {
    return (await cipher.openJson('manifest', 'manifest.enc', (await bytesOf(dir, 'manifest.enc')).buffer)).items;
  }

  /** The ids an index lists, and apart from them those it marks as deleted. */
  async function indexOf(dir: InMemoryDirectoryHandle) {
    const items = await itemsOf(dir);
    return {
      listed: items.filter((i) => !i.deletedAt).map((i) => i.id).sort(),
      deleted: items.filter((i) => i.deletedAt).map((i) => i.id).sort(),
    };
  }

  async function filesIn(dir: InMemoryDirectoryHandle): Promise<string[]> {
    const names: string[] = [];
    for await (const [name] of await docsOf(dir)) names.push(name.replace('.enc', ''));
    return names.sort();
  }

  /** One device: its vault, and what it remembers of the backup. */
  class Device {
    dir: InMemoryDirectoryHandle;
    manifest: BackupManifest = { version: 1, vaultId: VAULT_ID, backupType: 'test', files: {}, lastSyncedAt: '' };
    lock?: WriteLock;
    readOnly = false;
    mirror = false;
    store?: (manifest: BackupManifest) => Promise<void>;
    engine!: BackupEngine;

    constructor(name: string) {
      this.dir = new InMemoryDirectoryHandle(name);
    }

    async sync(opts: SyncRunOptions = {}, onProgress?: (p: { done: number }) => void): Promise<BackupResult> {
      this.engine = new BackupEngine(
        asHandle(this.dir),
        asHandle(backup),
        this.manifest,
        this.mirror,
        this.readOnly,
        new ManifestMerger(cipher, ownerKey),
        new VaultFileVerifier(cipher, ownerKey),
        this.lock,
        this.store,
      );
      const result = await this.engine.sync(onProgress, opts);
      this.manifest = this.engine.getManifest();
      return result;
    }

    async saveIndex(items: Item[]): Promise<void> {
      const sealed = new Uint8Array(await cipher.sealJson('manifest', 'manifest.enc', { version: 2, items, collections: [] }));
      // Through the handle, as a run that already listed the file sees it.
      const writable = await (await this.dir.getFileHandle('manifest.enc', { create: true })).createWritable();
      await writable.write(sealed);
      await writable.close();
    }

    async add(...ids: string[]): Promise<void> {
      const docs = await docsOf(this.dir);
      for (const id of ids) {
        docs.addFile(`${id}.enc`, new Uint8Array(await cipher.seal('doc', id, new TextEncoder().encode(`document ${id}`))));
      }
      const items = this.dir.hasFile('manifest.enc') ? await itemsOf(this.dir) : [];
      await this.saveIndex([...items, ...ids.map((id) => ({ id, updatedAt: '2026-01-01T00:00:00.000Z' }))]);
    }

    /** What the app does: mark them in the index, then remove the files. */
    async delete(...ids: string[]): Promise<void> {
      const at = new Date().toISOString();
      const items = await itemsOf(this.dir);
      await this.saveIndex(items.map((i) => (ids.includes(i.id) ? { ...i, updatedAt: at, deletedAt: at } : i)));
      const docs = await docsOf(this.dir);
      for (const id of ids) await docs.removeEntry(`${id}.enc`);
    }
  }

  /** Two devices and a backup, all with the documents d0 … d<n-1>. */
  async function inSync(n: number): Promise<void> {
    a.dir.addFile('vault.json', await vaultJson());
    await a.add(...range(0, n));
    await a.sync();
    b.dir.addFile('vault.json', await a.dir.readFile('vault.json'));
    await b.sync();
    expect(await filesIn(b.dir)).toHaveLength(n);
  }

  /** Counts the files written to or removed from a folder. */
  async function snapshot(dir: InMemoryDirectoryHandle): Promise<string> {
    const out: string[] = [];
    const walk = async (d: InMemoryDirectoryHandle, prefix: string): Promise<void> => {
      for await (const [name, entry] of d) {
        if (entry.kind === 'directory') await walk(entry as InMemoryDirectoryHandle, `${prefix}${name}/`);
        else out.push(`${prefix}${name}@${(await (entry as never as { getFile(): Promise<File> }).getFile()).lastModified}`);
      }
    };
    await walk(dir, '');
    return out.sort().join('\n');
  }

  beforeEach(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.useFakeTimers({ toFake: ['Date'] });
    now = Date.parse('2027-01-02T12:00:00.000Z');
    vi.setSystemTime(now);
    cipher = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
    const key = await generateOwnerKey();
    const signer = await importSigner(key);
    ownerKey = publicOf(key);
    vaultJson = async (extra = {}) => {
      const meta = { version: 4 as const, id: VAULT_ID, keyId: 'k-1', name: 'Papers', ownerKey, ...extra };
      return JSON.stringify({ ...meta, metaSig: await signMeta(signer, meta as never), keys: [] });
    };
    backup = new InMemoryDirectoryHandle('backup');
    a = new Device('a');
    b = new Device('b');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  /** Runs `task` once, while the next run uploads the file at `path`. */
  function duringUploadOf(path: string, task: () => Promise<unknown>): void {
    const verify = VaultFileVerifier.prototype.verify;
    let done = false;
    vi.spyOn(VaultFileVerifier.prototype, 'verify').mockImplementation(async function (this: VaultFileVerifier, p, data) {
      if (p === path && !done) {
        done = true;
        await task();
      }
      return verify.call(this, p, data);
    });
  }

  /** Another device marks these in the backup's index and leaves their files where they are. */
  async function markInBackup(...ids: string[]): Promise<void> {
    const at = new Date().toISOString();
    await changeInBackup(ids, { updatedAt: at, deletedAt: at });
  }

  async function changeInBackup(ids: string[], change: Partial<Item>): Promise<void> {
    const items = (await itemsOf(backup)).map((i) => (ids.includes(i.id) ? { ...i, ...change } : i));
    const sealed = await cipher.sealJson('manifest', 'manifest.enc', { version: 2, items, collections: [] });
    const writable = await (await backup.getFileHandle('manifest.enc')).createWritable();
    await writable.write(new Uint8Array(sealed));
    await writable.close();
  }

  const pass = (ms: number) => vi.setSystemTime((now += ms));

  describe('the limit', () => {
    it('stops a run that would copy more, before it changed anything', async () => {
      await inSync(2);
      await a.add('x', 'y', 'z');
      const [manifest, here, there] = [structuredClone(a.manifest), await snapshot(a.dir), await snapshot(backup)];

      const result = await a.sync({ limit: { files: 3, bytes: 1e9 } });

      // Three documents and the index.
      expect(result.exceeded?.files).toBe(4);
      expect(result).toMatchObject({ pushed: [], pulled: [], merged: [], held: [], errors: [] });
      expect(a.manifest).toEqual(manifest);
      expect(await snapshot(a.dir)).toBe(here);
      expect(await snapshot(backup)).toBe(there);
    });

    it('counts bytes as well, and lets a run through that just fits', async () => {
      await inSync(2);
      await a.add('x');
      const { exceeded } = await a.sync({ limit: { files: 99, bytes: 10 } });
      const docSize = (await bytesOf(await docsOf(a.dir), 'x.enc')).byteLength;
      const indexSize = (await bytesOf(a.dir, 'manifest.enc')).byteLength;
      expect(exceeded).toEqual({ files: 2, bytes: docSize + indexSize });

      const result = await a.sync({ limit: exceeded! });
      expect(result.exceeded).toBeNull();
      expect(result.pushed.sort()).toEqual(['docs/x.enc', 'manifest.enc']);
    });

    it('a run without one copies everything', async () => {
      await inSync(2);
      await a.add(...range(100, 160));
      expect((await a.sync()).pushed).toHaveLength(61);
    });

    it('takes an emptied backup folder for a full upload, and nothing is uploaded when it is back', async () => {
      await inSync(5);
      const full = backup;
      backup = new InMemoryDirectoryHandle('backup');
      const result = await a.sync({ limit: { files: 6, bytes: 1e9 } });
      expect(result.exceeded?.files).toBe(7);

      backup = full;
      expect(await a.sync()).toMatchObject({ pushed: [], pulled: [], merged: [], errors: [] });
    });

    it('counts documents the backup lost as uploads', async () => {
      await inSync(20);
      await backup.removeEntry('docs');
      expect((await a.sync({ limit: { files: 19, bytes: 1e9 } })).exceeded?.files).toBe(20);
    });

    it('does not count deletions, in either direction', async () => {
      await inSync(20);
      await a.delete('d0', 'd1', 'd2');
      const first = await a.sync({ limit: { files: 1, bytes: 1e9 } });
      expect(first.exceeded).toBeNull();
      const second = await b.sync({ limit: { files: 1, bytes: 1e9 } });
      expect(second.exceeded).toBeNull();
      expect(second.trashed).toHaveLength(3);
    });

    it('counts downloads, and a file that changed on both sides once with its larger size', async () => {
      await inSync(3);
      await a.add('x', 'y');
      await a.sync();
      await b.add('z');
      const size = async (dir: InMemoryDirectoryHandle, name: string) => (await bytesOf(dir, name)).byteLength;
      const docs = await docsOf(backup);
      const expected = {
        files: 4,
        bytes:
          (await size(docs, 'x.enc')) +
          (await size(docs, 'y.enc')) +
          (await size(await docsOf(b.dir), 'z.enc')) +
          Math.max(await size(b.dir, 'manifest.enc'), await size(backup, 'manifest.enc')),
      };
      expect((await b.sync({ limit: { files: 0, bytes: 0 } })).exceeded).toEqual(expected);
    });

    it('counts what "keep" downloads, and the question stays when it is too much', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      const result = await a.sync({ outgoingDeletion: 'keep', limit: { files: 12, bytes: 1e9 } });
      // The documents and the index.
      expect(result.exceeded?.files).toBe(13);
      expect((await a.sync()).heldOutgoing).toHaveLength(12);
    });

    it('stops a reader from downloading and a mirror from uploading', async () => {
      await inSync(3);
      await b.add('x', 'y');
      await b.sync();
      a.readOnly = true;
      const read = await a.sync({ limit: { files: 0, bytes: 0 } });
      expect(read.exceeded?.files).toBe(3);
      expect(read.exceeded!.bytes).toBeGreaterThan(0);
      expect(await filesIn(a.dir)).toHaveLength(3);
      b.mirror = true;
      await b.add('z');
      const mirrored = await b.sync({ limit: { files: 0, bytes: 0 } });
      expect(mirrored.exceeded?.files).toBe(2);
      expect(await filesIn(backup)).not.toContain('z');
    });

    it('does not count what a reader or a mirror never copies', async () => {
      await inSync(3);
      b.readOnly = true;
      await b.add('mine');
      expect((await b.sync({ limit: { files: 0, bytes: 0 } })).exceeded).toBeNull();

      a.mirror = true;
      (await docsOf(backup)).addFile('foreign.enc', 'x');
      expect((await a.sync({ limit: { files: 0, bytes: 0 } })).exceeded).toBeNull();
    });
  });

  describe('deletions made in the vault', () => {
    it('ten that nobody confirmed stay in the backup and its index until they are answered', async () => {
      await inSync(30);
      await a.delete(...range(0, 10));
      await a.add('new');

      const result = await a.sync();

      expect(result.heldOutgoing.sort()).toEqual(paths(range(0, 10)));
      expect(result.held).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(31);
      expect((await indexOf(backup)).deleted).toEqual([]);
      expect(result.pushed).toEqual(['docs/new.enc']);
      // And again in the next run.
      expect((await a.sync()).heldOutgoing).toHaveLength(10);
    });

    it('nine go with the run that finds them', async () => {
      await inSync(12);
      await a.delete(...range(0, 9));
      const result = await a.sync();
      expect(result.heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toEqual(['d10', 'd11', 'd9']);
      expect((await indexOf(backup)).deleted).toHaveLength(9);
    });

    it('"apply" deletes them in the backup, and the next device hears of it', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();

      const result = await a.sync({ outgoingDeletion: 'apply' });

      expect(result.heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(18);
      expect((await b.sync()).held.sort()).toEqual(paths(range(0, 12)));
      // Nothing is left to ask about.
      const after = await a.sync();
      expect(after).toMatchObject({ heldOutgoing: [], held: [], pushed: [], errors: [] });
      expect(a.manifest.approvedDeletions).toBeUndefined();
      expect(a.manifest.recentDeletions).toBeUndefined();
    });

    it('"keep" brings files and entries back here, and the other device keeps them', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();

      const result = await a.sync({ outgoingDeletion: 'keep' });

      expect(result.heldOutgoing).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(30);
      expect(await indexOf(a.dir)).toEqual({ listed: range(0, 30).sort(), deleted: [] });
      expect(a.manifest.bringBack).toBeUndefined();
      expect((await b.sync()).held).toEqual([]);
      expect(await indexOf(b.dir)).toEqual({ listed: range(0, 30).sort(), deleted: [] });
      expect(await filesIn(b.dir)).toHaveLength(30);
    });

    it('"keep" is stored before the first file comes back, and the next run finishes it', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      let stored: BackupManifest | undefined;
      a.store = async (m) => {
        expect(await filesIn(a.dir)).toHaveLength(18);
        stored ??= structuredClone(m);
      };
      // The app is closed in the middle: the run never gets to its index.
      a.lock = () => new Promise(() => {});
      void a.sync({ outgoingDeletion: 'keep' });
      await vi.waitFor(async () => expect(await filesIn(a.dir)).toHaveLength(30));

      expect(stored!.bringBack).toHaveLength(12);
      a.lock = undefined;
      a.manifest = stored!;
      const result = await a.sync();
      expect(result).toMatchObject({ held: [], heldOutgoing: [], errors: [] });
      expect((await indexOf(a.dir)).deleted).toEqual([]);
      expect((await indexOf(backup)).deleted).toEqual([]);
    });

    it('"keep" with one damaged file brings the others back, and "apply" gives that one up', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      (await docsOf(backup)).addFile('d3.enc', new Uint8Array(50));

      const result = await a.sync({ outgoingDeletion: 'keep' });

      expect(result.rejected).toEqual(['docs/d3.enc']);
      expect(result.heldOutgoing).toEqual(['docs/d3.enc']);
      expect((await indexOf(a.dir)).deleted).toEqual(['d3']);
      expect((await docsOf(backup)).hasFile('d3.enc')).toBe(true);
      // Tried again, without holding anything up.
      await a.add('new');
      const again = await a.sync();
      expect(again.heldOutgoing).toEqual(['docs/d3.enc']);
      expect((await indexOf(backup)).listed).toContain('new');
      expect((await docsOf(backup)).hasFile('d3.enc')).toBe(true);

      const last = await a.sync({ outgoingDeletion: 'apply' });
      expect(last.heldOutgoing).toEqual([]);
      expect((await docsOf(backup)).hasFile('d3.enc')).toBe(false);
      expect((await a.sync()).heldOutgoing).toEqual([]);
    });

    it('"keep" gets back a file that could be read after all', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      const good = await bytesOf(await docsOf(backup), 'd3.enc');
      (await docsOf(backup)).addFile('d3.enc', new Uint8Array(50));
      await a.sync({ outgoingDeletion: 'keep' });
      (await docsOf(backup)).addFile('d3.enc', good);

      const result = await a.sync();

      expect(result.heldOutgoing).toEqual([]);
      expect((await indexOf(a.dir)).listed).toContain('d3');
      expect(a.manifest.heldDeletions?.outgoing).toEqual([]);
    });

    it('"keep" does not depend on the clock that set the deletion', async () => {
      await inSync(30);
      pass(1000 * HOUR);
      await a.delete(...range(0, 12));
      pass(-1000 * HOUR);
      await a.sync();
      await a.sync({ outgoingDeletion: 'keep' });
      expect((await indexOf(a.dir)).deleted).toEqual([]);
    });

    it('a document that came back, was deleted here again and lost its file is not brought back twice', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      a.lock = async () => {
        throw new Error('interrupted');
      };
      await a.sync({ outgoingDeletion: 'keep' });
      expect(a.manifest.bringBack).toHaveLength(12);
      a.lock = undefined;
      pass(HOUR);
      await a.delete('d3');

      await a.sync();

      expect((await indexOf(a.dir)).deleted).toEqual(['d3']);
      expect((await docsOf(backup)).hasFile('d3.enc')).toBe(false);
    });

    it('a document "keep" downloaded stays when its file then vanishes from the backup', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.sync();
      a.lock = async () => {
        throw new Error('interrupted');
      };
      expect((await a.sync({ outgoingDeletion: 'keep' })).errors).toEqual(['manifest.enc']);
      a.lock = undefined;
      await (await docsOf(backup)).removeEntry('d3.enc');

      const result = await a.sync();

      expect(result.trashed).toEqual([]);
      expect((await docsOf(a.dir)).hasFile('d3.enc')).toBe(true);
      expect((await docsOf(backup)).hasFile('d3.enc')).toBe(true);
      expect((await indexOf(a.dir)).deleted).toEqual([]);
    });

    it('confirmed by the app, they go without a question and do not count', async () => {
      await inSync(30);
      await a.sync();
      a.engine.approveDeletions(range(0, 12));
      a.manifest = structuredClone(a.engine.getManifest());
      await a.delete(...range(0, 12));

      const result = await a.sync();

      expect(result.heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(18);
      expect(a.manifest.recentDeletions).toBeUndefined();
      expect(a.manifest.approvedDeletions).toBeUndefined();
      // Nine more are not too many now.
      await a.delete(...range(12, 21));
      expect((await a.sync()).heldOutgoing).toEqual([]);
    });

    it('confirmed and then not deleted, they are forgotten', async () => {
      await inSync(3);
      await a.sync();
      a.engine.approveDeletions(['d0']);
      await a.sync();
      expect(a.manifest.approvedDeletions).toBeUndefined();
      expect((await docsOf(backup)).hasFile('d0.enc')).toBe(true);
    });

    it('confirmed during a run that turns out to be over the limit, they are not lost', async () => {
      await inSync(30);
      await a.add('big');
      // The first look at the index comes before the listing, when the run has
      // nothing to take back yet. This is about the second.
      const reading = vi
        .spyOn(ManifestMerger.prototype, 'deletionTimes')
        .mockImplementationOnce(async () => new Map())
        .mockImplementationOnce(async () => {
          a.engine.approveDeletions(['d0']);
          return new Map();
        });
      expect((await a.sync({ limit: { files: 0, bytes: 0 } })).exceeded).not.toBeNull();
      expect(reading.mock.calls.length).toBeGreaterThanOrEqual(2);
      expect(a.manifest.approvedDeletions).toEqual(['d0']);
    });

    it('made while a long upload was going stay in the index of the backup, and are held', async () => {
      await inSync(30);
      await a.add('x', 'y');
      duringUploadOf('docs/y.enc', () => a.delete(...range(0, 12)));

      const result = await a.sync();

      expect(result.pushed.sort()).toEqual(['docs/x.enc', 'docs/y.enc']);
      expect((await indexOf(backup)).deleted).toEqual([]);
      expect((await a.sync()).heldOutgoing).toHaveLength(12);
      expect(await filesIn(backup)).toHaveLength(32);
    });
  });

  describe('deletions made here while a run is going', () => {
    it('are held when they fall into the listing of the backup', async () => {
      await inSync(30);
      await a.add('x');
      const real = backup;
      // The vault is listed by then; the cloud takes its time.
      const entries = InMemoryDirectoryHandle.prototype[Symbol.asyncIterator];
      let deleted = false;
      real[Symbol.asyncIterator] = async function* () {
        if (!deleted) {
          deleted = true;
          await new Promise((resolve) => setTimeout(resolve, 30));
          await a.delete(...range(0, 12));
        }
        yield* entries.call(real);
      };

      await a.sync();

      expect(deleted).toBe(true);
      expect((await indexOf(backup)).deleted).toEqual([]);
      expect((await a.sync()).heldOutgoing).toHaveLength(12);
    });

    it('add up with those from before it', async () => {
      await inSync(30);
      await a.delete(...range(0, 6));
      await a.add('x');
      duringUploadOf('docs/x.enc', () => a.delete(...range(6, 12)));
      await a.sync();
      expect((await indexOf(backup)).deleted).toEqual([]);
      expect((await a.sync()).heldOutgoing).toHaveLength(12);
    });

    it('add up with those of the last 24 hours', async () => {
      await inSync(30);
      await a.delete(...range(0, 6));
      await a.sync();
      await a.add('x');
      duringUploadOf('docs/x.enc', () => a.delete(...range(6, 12)));
      await a.sync();
      expect((await indexOf(backup)).deleted).toHaveLength(6);
      expect((await a.sync()).heldOutgoing).toHaveLength(6);
    });

    it('go without a question when they were confirmed during it', async () => {
      await inSync(30);
      await a.add('x');
      duringUploadOf('docs/x.enc', async () => {
        a.engine.approveDeletions(range(0, 12));
        await a.delete(...range(0, 12));
      });
      expect((await a.sync()).heldOutgoing).toEqual([]);
      expect((await a.sync()).heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(19);
    });

    it('may be confirmed during it and made after it', async () => {
      await inSync(30);
      await a.add('x');
      duringUploadOf('docs/x.enc', async () => a.engine.approveDeletions(range(0, 12)));
      await a.sync();
      expect(a.manifest.approvedDeletions).toHaveLength(12);
      await a.delete(...range(0, 12));
      expect((await a.sync()).heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(19);
    });
  });

  it.each(['apply', 'keep'] as const)('documents marked here whose files are not removed yet are held, then "%s"', async (choice) => {
    await inSync(30);
    const docs = await docsOf(a.dir);
    const remove = vi.spyOn(docs, 'removeEntry').mockResolvedValue(undefined as never);
    await a.delete(...range(0, 12));
    remove.mockRestore();
    expect(await filesIn(a.dir)).toHaveLength(30);

    expect((await a.sync()).heldOutgoing).toHaveLength(12);
    expect((await indexOf(backup)).deleted).toEqual([]);
    await a.sync({ outgoingDeletion: choice });
    expect((await indexOf(backup)).deleted).toHaveLength(choice === 'apply' ? 12 : 0);
    expect((await a.sync()).heldOutgoing).toEqual([]);
  });

  it('a file is not deleted in the backup when the listing missed the index that marks it', async () => {
    await inSync(5);
    const file = await a.dir.getFileHandle('manifest.enc');
    const old = await file.getFile();
    await a.delete('d0');
    // The listing had read the size and time of the index before the app saved it,
    // and came to the documents after. The look before the listing takes two reads.
    const getFile = file.getFile.bind(file);
    let calls = 0;
    const spy = vi.spyOn(file, 'getFile').mockImplementation(async () => {
      const live = await getFile();
      if (++calls !== 3) return live;
      return { ...live, size: old.size, lastModified: old.lastModified, arrayBuffer: () => live.arrayBuffer() };
    });
    await a.sync();
    // The index did not go, so neither does the file.
    expect((await indexOf(backup)).listed).toContain('d0');
    expect(await filesIn(backup)).toHaveLength(5);
    spy.mockRestore();
    await a.sync();
    expect(await filesIn(backup)).toHaveLength(4);
    expect((await indexOf(backup)).deleted).toEqual(['d0']);
  });

  it('a document deleted elsewhere and then here during the run is no error', async () => {
    await inSync(5);
    await b.delete('d0');
    await b.add('x');
    await b.sync();
    duringUploadOf('docs/x.enc', () => a.delete('d0'));
    const result = await a.sync();
    expect(result.errors).toEqual([]);
    expect(result.trashed).toEqual([]);
    expect(a.manifest.files).not.toHaveProperty('docs/d0.enc');
  });

  it('deletions confirmed right before a run, and saved after it, are not asked about', async () => {
    await inSync(30);
    const engine = new BackupEngine(
      asHandle(a.dir), asHandle(backup), a.manifest, false, false,
      new ManifestMerger(cipher, ownerKey), new VaultFileVerifier(cipher, ownerKey),
    );
    engine.approveDeletions(range(0, 12));
    await engine.sync();
    await a.delete(...range(0, 12));
    expect((await engine.sync()).heldOutgoing).toEqual([]);
    expect(await filesIn(backup)).toHaveLength(18);
  });

  it('a document to bring back is given up when its file is gone from both sides', async () => {
    await inSync(30);
    await a.delete(...range(0, 12));
    await a.sync();
    (await docsOf(backup)).addFile('d3.enc', 'damaged');
    expect((await a.sync({ outgoingDeletion: 'keep' })).heldOutgoing).toEqual(['docs/d3.enc']);
    await (await docsOf(backup)).removeEntry('d3.enc');
    expect((await a.sync()).heldOutgoing).toEqual([]);
    expect(a.manifest.bringBack).toBeUndefined();
  });

  it('a deletion waits when the backup holds an index under another key', async () => {
    await inSync(5);
    await a.delete('d0');
    const other = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
    backup.addFile('manifest.enc', new Uint8Array(await other.sealJson('manifest', 'manifest.enc', { version: 2, items: [], collections: [] })));
    expect((await a.sync()).rejected).toEqual(['manifest.enc']);
    expect(await filesIn(backup)).toHaveLength(5);
  });

  it('a document deleted here whose file changed in the backup counts as deleted', async () => {
    await inSync(30);
    await a.delete(...range(0, 10));
    (await docsOf(backup)).addFile('d3.enc', new Uint8Array(await cipher.seal('doc', 'd3', new Uint8Array(99))));
    expect((await a.sync()).heldOutgoing).toHaveLength(10);
  });

  it('"keep" offers a document whose file cannot be downloaded again, and "apply" gives it up', async () => {
    await inSync(30);
    await a.delete(...range(0, 12));
    await a.sync();
    const file = await (await docsOf(backup)).getFileHandle('d3.enc');
    const real = await file.getFile();
    vi.spyOn(file, 'getFile').mockImplementation(async () => ({
      ...real,
      arrayBuffer: async () => Promise.reject(new Error('503')),
    }));
    const result = await a.sync({ outgoingDeletion: 'keep' });
    expect(result.errors).toEqual(['docs/d3.enc']);
    expect(result.heldOutgoing).toEqual(['docs/d3.enc']);
    expect((await docsOf(backup)).hasFile('d3.enc')).toBe(true);
    await a.sync({ outgoingDeletion: 'apply' });
    expect((await docsOf(backup)).hasFile('d3.enc')).toBe(false);
  });

  describe('an index in the backup that marks more than it should', () => {
    it('in portions whose files stay: the second one is asked about', async () => {
      await inSync(60);
      await markInBackup(...range(0, 9));
      expect((await a.sync()).held).toEqual([]);
      await markInBackup(...range(9, 18));
      expect((await a.sync()).held).toHaveLength(9);
      expect((await indexOf(a.dir)).deleted).toHaveLength(9);
    });

    it('counts a document once, when it leaves the list and not again when its file goes', async () => {
      await inSync(60);
      await markInBackup(...range(0, 9));
      await a.sync();
      for (const id of range(0, 9)) await (await docsOf(backup)).removeEntry(`${id}.enc`);
      const result = await a.sync();
      expect(result.held).toEqual([]);
      expect(result.trashed).toHaveLength(9);
      expect(a.manifest.recentDeletions).toEqual([{ at: now, count: 9, side: 'incoming' }]);
      expect(a.manifest.approvedDeletions).toBeUndefined();
    });

    it.each([false, true])('while the run is uploading: nothing leaves the list (reader: %s)', async (readOnly) => {
      await inSync(30);
      // Something that makes the run take in the backup's index at all.
      await b.add('x', 'y');
      await b.sync();
      a.readOnly = readOnly;
      duringUploadOf('docs/y.enc', () => markInBackup(...range(0, 12)));

      const result = await a.sync();

      expect(result.held).toHaveLength(12);
      expect(result.errors).toEqual([]);
      expect((await indexOf(a.dir)).deleted).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(32);
      // And the question stays, and can be answered.
      expect((await a.sync()).held).toHaveLength(12);
      expect((await a.sync({ massDeletion: 'apply' })).held).toEqual([]);
      expect((await indexOf(a.dir)).deleted).toHaveLength(12);
    });

    it('that cannot be downloaded ends the run instead of reading as nothing deleted', async () => {
      await inSync(30);
      await markInBackup(...range(0, 12));
      for (const id of range(0, 12)) await (await docsOf(backup)).removeEntry(`${id}.enc`);
      const file = await backup.getFileHandle('manifest.enc');
      const real = await file.getFile();
      const read = vi.spyOn(file, 'getFile');
      read.mockImplementationOnce(async () => real); // the listing
      read.mockImplementationOnce(async () => Promise.reject(new Error('503')));
      await expect(a.sync()).rejects.toThrow('503');
      expect(await filesIn(backup)).toHaveLength(18);
      expect((await a.sync()).held).toHaveLength(12);
    });

    it('only once the run is going, for documents it had looked at before: they are asked about', async () => {
      await inSync(30);
      const ids = range(0, 12);
      // Deleted once, and brought back later than that.
      await changeInBackup(ids, { restoredAt: '2027-01-02T10:00:00.000Z', updatedAt: '2027-01-02T10:00:00.000Z' });
      await a.sync();
      await changeInBackup(ids, { deletedAt: '2027-01-02T09:00:00.000Z', restoredAt: undefined });
      await a.add('x');
      duringUploadOf('docs/x.enc', () => markInBackup(...ids));

      expect((await a.sync()).held).toHaveLength(12);
      expect((await indexOf(a.dir)).deleted).toEqual([]);
    });

    it('a deletion made here waits while the index is held', async () => {
      await inSync(30);
      await b.add('y');
      await b.sync();
      await a.delete('d20');
      duringUploadOf('docs/y.enc', () => markInBackup(...range(0, 12)));
      expect((await a.sync()).held).toHaveLength(12);
      expect(await filesIn(backup)).toContain('d20');
      await a.sync({ massDeletion: 'apply' });
      expect(await filesIn(backup)).not.toContain('d20');
    });

    it('a deletion both indexes know of waits as well while the index is held', async () => {
      await inSync(30);
      await markInBackup('d20');
      await a.sync();
      await (await docsOf(backup)).removeEntry('d20.enc');
      await b.add('y');
      await b.sync();
      duringUploadOf('docs/y.enc', () => markInBackup(...range(0, 12)));
      const result = await a.sync();
      expect(result.held).toHaveLength(12);
      expect(result.trashed).toEqual([]);
      expect(await filesIn(a.dir)).toContain('d20');
    });

    it('"keep" for a reader carries nothing over, so nothing counts', async () => {
      await inSync(30);
      a.readOnly = true;
      await b.delete(...range(0, 12));
      await b.sync({});
      await b.sync({ outgoingDeletion: 'apply' });
      expect((await a.sync()).held).toHaveLength(12);
      await a.sync({ massDeletion: 'keep' });
      expect(a.manifest.recentDeletions).toBeUndefined();
      expect(a.manifest.approvedDeletions).toBeUndefined();
      await b.delete('d20');
      await b.sync();
      const result = await a.sync();
      expect(result.held).toEqual([]);
      expect(result.trashed).toEqual(['docs/d20.enc']);
      expect(await filesIn(a.dir)).toHaveLength(29);
    });

    it.each(['apply', 'keep'] as const)(
      'deletions made here stay a question as well when vault.json vanishes, and "%s" still works',
      async (choice) => {
        await inSync(30);
        await a.delete(...range(0, 12));
        expect((await a.sync()).heldOutgoing).toHaveLength(12);
        await backup.removeEntry('vault.json');
        const result = await a.sync();
        expect(result.heldOutgoing).toHaveLength(12);
        expect(result.pulled).toEqual([]);
        expect((await indexOf(backup)).deleted).toEqual([]);
        await a.sync({ outgoingDeletion: choice });
        const left = choice === 'apply' ? 18 : 30;
        expect(await filesIn(a.dir)).toHaveLength(left);
        expect(await filesIn(backup)).toHaveLength(left);
        expect((await indexOf(backup)).listed).toHaveLength(left);
      },
    );

    it('stays a question when vault.json vanishes from the backup', async () => {
      await inSync(30);
      await markInBackup(...range(0, 12));
      expect((await a.sync()).held).toHaveLength(12);
      await backup.removeEntry('vault.json');
      const result = await a.sync();
      expect(result.held).toHaveLength(12);
      expect((await indexOf(a.dir)).deleted).toEqual([]);
      expect(backup.hasFile('vault.json')).toBe(true);
    });
  });

  describe('a backup that lost its index', () => {
    const lose = async (...names: string[]) => {
      for (const name of names) await backup.removeEntry(name);
    };

    describe.each([[['vault.json', 'manifest.enc']], [['manifest.enc']]])('with %j gone', (names) => {
      it.each(['apply', 'keep'] as const)('still asks about deletions made here, and "%s" works', async (choice) => {
        await inSync(30);
        await a.delete(...range(0, 12));
        expect((await a.sync()).heldOutgoing).toHaveLength(12);
        await lose(...names);
        for (let run = 0; run < 2; run++) {
          const result = await a.sync();
          expect(result.heldOutgoing).toHaveLength(12);
          expect(result.pulled).toEqual([]);
          expect(await filesIn(backup)).toHaveLength(30);
          pass(25 * HOUR);
        }
        await a.sync({ outgoingDeletion: choice });
        // The index has to be there before entries can come back in it.
        await a.sync();
        const left = choice === 'apply' ? 18 : 30;
        expect(await filesIn(a.dir)).toHaveLength(left);
        expect(await filesIn(backup)).toHaveLength(left);
        expect((await indexOf(a.dir)).listed).toHaveLength(left);
        expect((await indexOf(backup)).listed).toHaveLength(left);
        expect((await a.sync()).heldOutgoing).toEqual([]);
      });

      it('still asks about one whose file is not removed here yet', async () => {
        await inSync(30);
        const docs = await docsOf(a.dir);
        const files = await Promise.all(range(0, 12).map(async (id) => [id, await bytesOf(docs, `${id}.enc`)] as const));
        await a.delete(...range(0, 12));
        for (const [id, bytes] of files) docs.addFile(`${id}.enc`, bytes);
        expect((await a.sync()).heldOutgoing).toHaveLength(12);
        await lose(...names);
        expect((await a.sync()).heldOutgoing).toHaveLength(12);
        expect((await a.sync()).heldOutgoing).toHaveLength(12);
      });

      it('still counts the deletions of the last 24 hours', async () => {
        await inSync(40);
        await a.delete(...range(0, 6));
        await a.sync();
        await lose(...names);
        await a.sync();
        await a.delete(...range(6, 12));
        expect((await a.sync()).heldOutgoing).toHaveLength(6);
      });

      it('still gets the deletions the user confirmed', async () => {
        await inSync(30);
        a.engine.approveDeletions(range(0, 12));
        await a.delete(...range(0, 12));
        await lose(...names);
        expect((await a.sync()).heldOutgoing).toEqual([]);
        expect(await filesIn(backup)).toHaveLength(18);
        expect(await filesIn(a.dir)).toHaveLength(18);
      });

      it('keeps the documents here whose deletion over there was a question', async () => {
        await inSync(30);
        await markInBackup(...range(0, 12));
        for (const id of range(0, 12)) await (await docsOf(backup)).removeEntry(`${id}.enc`);
        expect((await a.sync()).held).toHaveLength(12);
        await lose(...names);
        // Nothing says any more that they were deleted, so there is nothing to ask.
        expect((await a.sync()).held).toEqual([]);
        expect(await filesIn(a.dir)).toHaveLength(30);
        expect(await filesIn(backup)).toHaveLength(30);
      });
    });
  });

  it('an emptied backup folder is filled again, and keeps the count', async () => {
    await inSync(40);
    await a.delete(...range(0, 6));
    await a.sync();
    await a.delete(...range(6, 12));
    expect((await a.sync()).heldOutgoing).toHaveLength(6);
    backup = new InMemoryDirectoryHandle('backup');
    // There is no file left to ask about.
    const result = await a.sync();
    expect(result).toMatchObject({ held: [], heldOutgoing: [], errors: [], pulled: [] });
    expect(await filesIn(backup)).toHaveLength(28);
    expect(a.manifest.recentDeletions).toEqual([{ at: now, count: 6, side: 'outgoing' }]);
  });

  it('an answer about deletions made here does not cover those that came after the question', async () => {
    await inSync(40);
    await a.delete(...range(0, 12));
    await a.sync();
    await a.delete(...range(12, 22));
    expect((await a.sync({ outgoingDeletion: 'apply' })).heldOutgoing.sort()).toEqual(paths(range(12, 22)));
    expect(await filesIn(backup)).toHaveLength(40);
    await a.sync({ outgoingDeletion: 'apply' });
    expect(await filesIn(backup)).toHaveLength(18);
  });

  it.each([true, false])('deletions that reach the backup index during a run add up with earlier ones (carried over: %s)', async (before) => {
    await inSync(40);
    await b.delete(...range(0, 6));
    await b.add('y');
    await b.sync();
    if (before) {
      await a.sync();
      await b.add('y2');
      await b.sync();
    }
    duringUploadOf(before ? 'docs/y2.enc' : 'docs/y.enc', () => markInBackup(...range(6, 12)));
    expect((await a.sync()).held.length).toBeGreaterThanOrEqual(6);
    expect((await indexOf(a.dir)).deleted).toHaveLength(before ? 6 : 0);
  });

  it('half of a small vault is asked about, also one document at a time whose file stays', async () => {
    await inSync(8);
    let held = 0;
    let run = 0;
    for (; run < 8 && !held; run++) {
      await markInBackup(`d${run}`);
      held = (await a.sync()).held.length;
    }
    // vault.json and the index count as files: the fifth of ten.
    expect(run).toBe(5);
    expect((await indexOf(a.dir)).deleted).toHaveLength(4);
  });

  it('deletes in the same run that merged the index, when a file reports another time right after a write', async () => {
    await inSync(5);
    await b.add('x');
    await b.sync();
    await a.delete('d0');
    // Like the native storage: the handle that wrote says now, a later look says what the disk has.
    const fresh = a.dir.getFileHandle.bind(a.dir);
    vi.spyOn(a.dir, 'getFileHandle').mockImplementation(async (name, options) => {
      const handle = await fresh(name, options);
      let wrote = false;
      return new Proxy(handle, {
        get(target, key) {
          const value = Reflect.get(target, key, target);
          if (typeof value !== 'function') return value;
          if (key === 'createWritable') return (...args: []) => ((wrote = true), value.apply(target, args));
          if (key !== 'getFile') return value.bind(target);
          return async () => {
            const file = await value.call(target);
            return wrote ? { ...file, lastModified: file.lastModified + 0.5 } : file;
          };
        },
      });
    });
    const result = await a.sync();
    expect(result.merged).toEqual(['manifest.enc']);
    expect(await filesIn(backup)).not.toContain('d0');
  });

  it.each(['before its upload', 'before the deletions'])('an index that cannot be read %s does not lose what the run did', async (when) => {
    await inSync(5);
    await a.delete('d0');
    await a.add('x');
    const fresh = a.dir.getFileHandle.bind(a.dir);
    let broken = false;
    vi.spyOn(a.dir, 'getFileHandle').mockImplementation(async (name, options) => {
      if (broken && name === 'manifest.enc') throw new DOMException('busy', 'NoModificationAllowedError');
      return fresh(name, options);
    });
    if (when === 'before its upload') duringUploadOf('docs/x.enc', async () => (broken = true));
    const result = await a.sync({}, ({ done }) => {
      // vault.json, six documents, the index.
      if (when === 'before the deletions' && done === 8) broken = true;
    });
    expect(broken).toBe(true);
    expect(result.pushed).toContain('docs/x.enc');
    expect(result.errors).toEqual(['manifest.enc']);
    expect(await filesIn(backup)).toContain('d0');
    broken = false;
    await a.sync();
    expect(await filesIn(backup)).toEqual(['d1', 'd2', 'd3', 'd4', 'x']);
  });

  it('the limit counts the index that a document coming back rewrites', async () => {
    await inSync(30);
    await a.delete(...range(0, 12));
    await a.sync();
    const docs = await docsOf(backup);
    const good = await bytesOf(docs, 'd3.enc');
    docs.addFile('d3.enc', 'damaged');
    await a.sync({ outgoingDeletion: 'keep' });
    docs.addFile('d3.enc', good);
    expect((await a.sync({ limit: { files: 1, bytes: 1e9 } })).exceeded?.files).toBe(2);
    await a.sync({ limit: { files: 2, bytes: 1e9 } });
    expect((await indexOf(backup)).deleted).toEqual([]);
  });

  describe('deletions in portions', () => {
    it('count over 24 hours on their way to the backup, and stay held after that', async () => {
      await inSync(40);
      await a.delete(...range(0, 6));
      expect((await a.sync()).heldOutgoing).toEqual([]);
      pass(HOUR);
      await a.delete(...range(6, 12));
      expect((await a.sync()).heldOutgoing.sort()).toEqual(paths(range(6, 12)));
      pass(25 * HOUR);
      expect((await a.sync()).heldOutgoing.sort()).toEqual(paths(range(6, 12)));
      expect((await indexOf(backup)).deleted).toHaveLength(6);

      await a.sync({ outgoingDeletion: 'apply' });
      await a.delete(...range(12, 18));
      expect((await a.sync()).heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(22);
    });

    it('count over 24 hours on their way into the vault, and stay held after that', async () => {
      await inSync(40);
      // The other device deletes in portions that it was asked about.
      const deleteThere = async (...ids: string[]) => {
        await b.sync();
        b.engine.approveDeletions(ids);
        await b.delete(...ids);
        await b.sync();
      };
      await deleteThere(...range(0, 6));
      expect((await a.sync()).trashed).toHaveLength(6);
      pass(HOUR);
      await deleteThere(...range(6, 12));
      expect((await a.sync()).held.sort()).toEqual(paths(range(6, 12)));
      pass(25 * HOUR);
      expect((await a.sync()).held.sort()).toEqual(paths(range(6, 12)));
      expect((await indexOf(a.dir)).deleted).toHaveLength(6);

      await a.sync({ massDeletion: 'apply' });
      await deleteThere(...range(12, 18));
      expect((await a.sync()).held).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(22);
    });

    it('do not add up once they are more than 24 hours apart, or dated in the future', async () => {
      await inSync(40);
      await a.delete(...range(0, 6));
      await a.sync();
      pass(25 * HOUR);
      await a.delete(...range(6, 12));
      expect((await a.sync()).heldOutgoing).toEqual([]);
      pass(-5 * HOUR);
      await a.delete(...range(12, 18));
      expect((await a.sync()).heldOutgoing).toEqual([]);
      expect(a.manifest.recentDeletions).toEqual([{ at: now, count: 6, side: 'outgoing' }]);
    });
  });

  describe('deletions made in the backup', () => {
    it('that come after the question are not covered by the answer', async () => {
      await inSync(40);
      await b.delete(...range(0, 12));
      await b.sync();
      await b.sync({ outgoingDeletion: 'apply' });
      expect((await a.sync()).held).toHaveLength(12);
      // Ten more, before the user gets to answer.
      await b.delete(...range(12, 22));
      await b.sync();
      await b.sync({ outgoingDeletion: 'apply' });

      const result = await a.sync({ massDeletion: 'apply' });

      expect(result.held.sort()).toEqual(paths(range(12, 22)));
      expect(await filesIn(a.dir)).toHaveLength(40);
      // The answer is kept until the rest is answered too.
      const last = await a.sync({ massDeletion: 'apply' });
      expect(last.held).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(18);
    });

    it('are asked about before they leave the list, also when their files are still there', async () => {
      await inSync(30);
      await b.sync();
      b.engine.approveDeletions(range(0, 12));
      await b.delete(...range(0, 12));
      const stop = new AbortController();
      // Stopped between its index and its deletions.
      const total = 32;
      const first = await b.sync({ signal: stop.signal }, ({ done }) => done === total && stop.abort());
      expect(first.aborted).toBe(true);
      expect((await indexOf(backup)).deleted).toHaveLength(12);
      expect(await filesIn(backup)).toHaveLength(30);

      const held = await a.sync();
      expect(held.held.sort()).toEqual(paths(range(0, 12)));
      expect((await indexOf(a.dir)).deleted).toEqual([]);

      // Answered once: when the files go later, nobody is asked again.
      await a.sync({ massDeletion: 'apply' });
      expect((await indexOf(a.dir)).deleted).toHaveLength(12);
      await b.sync();
      expect(await filesIn(backup)).toHaveLength(18);
      const last = await a.sync();
      expect(last.held).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(18);
    });

    it('a reader is asked as well, and never about its own', async () => {
      await inSync(30);
      b.readOnly = true;
      await b.delete(...range(20, 30));
      const own = await b.sync();
      expect(own.heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(30);

      await a.sync();
      a.engine.approveDeletions(range(0, 12));
      await a.delete(...range(0, 12));
      await a.sync();
      expect((await b.sync()).held).toHaveLength(12);
    });
  });

  describe('both directions at once', () => {
    async function bothHeld(): Promise<void> {
      await inSync(40);
      await b.sync();
      b.engine.approveDeletions(range(0, 12));
      await b.delete(...range(0, 12));
      await b.sync();
      await a.delete(...range(12, 24));
      const result = await a.sync();
      expect(result.held).toHaveLength(12);
      expect(result.heldOutgoing).toHaveLength(12);
    }

    it('are answered one by one, and nothing goes before both are', async () => {
      await bothHeld();

      const first = await a.sync({ massDeletion: 'apply' });
      expect(first.held).toEqual([]);
      expect(first.heldOutgoing).toHaveLength(12);
      expect(await filesIn(a.dir)).toHaveLength(28);
      expect((await indexOf(a.dir)).deleted).toEqual(range(12, 24).sort());

      const second = await a.sync({ outgoingDeletion: 'apply' });
      expect(second).toMatchObject({ held: [], heldOutgoing: [] });
      expect(await filesIn(a.dir)).toHaveLength(16);
      expect(await filesIn(backup)).toHaveLength(16);
    });

    it('confirmed ones wait with the other direction, and go after the answer', async () => {
      await inSync(40);
      await b.sync();
      b.engine.approveDeletions(range(0, 12));
      await b.delete(...range(0, 12));
      await b.sync();
      await a.sync();
      a.engine.approveDeletions(range(12, 24));
      await a.delete(...range(12, 24));

      const waiting = await a.sync();
      expect(waiting.held).toHaveLength(12);
      expect(waiting.heldOutgoing).toEqual([]);
      expect(await filesIn(backup)).toHaveLength(28);

      await a.sync({ massDeletion: 'keep' });
      expect(await filesIn(backup)).toEqual([...range(0, 12), ...range(24, 40)].sort());
      expect((await indexOf(a.dir)).deleted).toEqual(range(12, 24).sort());
    });
  });

  describe('the index goes ahead of every deletion', () => {
    it('nothing is deleted, here or there, when it did not get through', async () => {
      await inSync(20);
      await b.delete('d0', 'd1');
      await b.sync();
      await a.delete('d2', 'd3');
      a.lock = async () => {
        throw new Error('interrupted');
      };

      const result = await a.sync();

      expect(result.errors).toEqual(['manifest.enc']);
      expect(result.trashed).toEqual([]);
      expect(await filesIn(a.dir)).toHaveLength(18);
      expect((await docsOf(backup)).hasFile('d2.enc')).toBe(true);
      a.lock = undefined;
      await a.sync();
      expect(await filesIn(a.dir)).toHaveLength(16);
      expect(await filesIn(backup)).toHaveLength(16);
    });

    it('a confirmed deletion is dropped when another device brought the document back', async () => {
      await inSync(20);
      await a.sync();
      a.engine.approveDeletions(['d0', 'd1']);
      await a.delete('d0', 'd1');
      // The other device deleted it earlier, and its user took that back since.
      const restoredAt = new Date(now + HOUR).toISOString();
      const items = (await itemsOf(b.dir)).map((i) => (i.id === 'd0' ? { ...i, updatedAt: restoredAt, restoredAt } : i));
      await b.saveIndex(items);
      await b.sync();

      await a.sync();
      await a.sync();

      expect((await docsOf(backup)).hasFile('d0.enc')).toBe(true);
      expect((await docsOf(backup)).hasFile('d1.enc')).toBe(false);
      expect((await docsOf(a.dir)).hasFile('d0.enc')).toBe(true);
      expect((await indexOf(a.dir)).listed).toContain('d0');
      expect(a.manifest.approvedDeletions).toBeUndefined();
    });

    it('a deletion taken back after the run had looked is not carried out', async () => {
      await inSync(20);
      // A change that makes this run merge the index, not just upload its own.
      await b.add('other');
      await b.sync();
      await a.delete('d1');
      const restoredAt = new Date(now + HOUR).toISOString();
      const merge = ManifestMerger.prototype.merge;
      vi.spyOn(ManifestMerger.prototype, 'merge').mockImplementationOnce(async function (this: ManifestMerger, ...args) {
        const merged = await merge.apply(this, args);
        const items = (await itemsOf(b.dir)).map((i) => (i.id === 'd1' ? { ...i, updatedAt: restoredAt, restoredAt } : i));
        await b.saveIndex(items);
        const writable = await (await backup.getFileHandle('manifest.enc')).createWritable();
        await writable.write(await bytesOf(b.dir, 'manifest.enc'));
        await writable.close();
        return merged;
      });

      await a.sync();

      expect((await indexOf(a.dir)).listed).toContain('d1');
      expect((await docsOf(backup)).hasFile('d1.enc')).toBe(true);
      await a.sync();
      expect((await docsOf(a.dir)).hasFile('d1.enc')).toBe(true);
    });
  });

  describe('a one-way destination', () => {
    it('a mirror never holds and never takes a document from the vault', async () => {
      a.mirror = true;
      a.dir.addFile('vault.json', await vaultJson());
      await a.add(...range(0, 30));
      await a.sync();
      await a.delete(...range(0, 12));
      const outgoing = await a.sync();
      expect(outgoing).toMatchObject({ held: [], heldOutgoing: [] });
      expect(await filesIn(backup)).toHaveLength(18);

      const docs = await docsOf(backup);
      for (const id of range(12, 30)) await docs.removeEntry(`${id}.enc`);
      const incoming = await a.sync();
      expect(incoming).toMatchObject({ held: [], trashed: [] });
      expect(await filesIn(a.dir)).toHaveLength(18);
    });
  });

  it('a file marked as deleted that the manifest does not know is deleted on neither side', async () => {
    await inSync(3);
    await a.delete('d0');
    await a.sync();
    await b.sync();
    const doc = new Uint8Array(await cipher.seal('doc', 'd0', new Uint8Array(4)));
    (await docsOf(backup)).addFile('d0.enc', doc);
    const c = new Device('c');
    c.dir.addFile('vault.json', await a.dir.readFile('vault.json'));
    await c.sync();
    expect((await docsOf(c.dir)).hasFile('d0.enc')).toBe(true);
    expect((await docsOf(backup)).hasFile('d0.enc')).toBe(true);

    await (await docsOf(backup)).removeEntry('d0.enc');
    delete c.manifest.files['docs/d0.enc'];
    await c.sync();
    expect((await docsOf(c.dir)).hasFile('d0.enc')).toBe(true);
  });

  describe('stopping', () => {
    it('ends after the file it is copying; the next run copies only the rest', async () => {
      await inSync(2);
      await a.add(...range(10, 15));
      const stop = new AbortController();
      let seen = 0;
      const first = await a.sync({ signal: stop.signal }, ({ done }) => {
        seen = done;
        // vault.json, two known documents, two new ones.
        if (done === 5) stop.abort();
      });
      expect(first.aborted).toBe(true);
      expect(seen).toBe(5);
      const second = await a.sync();
      expect(first.pushed.filter((p) => second.pushed.includes(p))).toEqual([]);
      expect([...first.pushed, ...second.pushed].sort()).toEqual([...paths(range(10, 15)), 'manifest.enc']);
      expect(first.pushed).toHaveLength(2);
    });

    it('before the index leaves every deletion to the next run', async () => {
      await inSync(30);
      await b.delete('d0', 'd1', 'd2');
      await b.sync();
      await a.delete('d3', 'd4', 'd5');
      const stop = new AbortController();
      await a.sync({ signal: stop.signal }, ({ done }) => done === 1 && stop.abort());
      expect(await filesIn(a.dir)).toHaveLength(27);
      expect(await filesIn(backup)).toHaveLength(27);
      await a.sync();
      expect(await filesIn(a.dir)).toEqual(range(6, 30).sort());
      expect(await filesIn(backup)).toEqual(range(6, 30).sort());
    });

    it('between two deletions leaves the rest to the next run', async () => {
      await inSync(30);
      await a.delete('d0', 'd1', 'd2');
      const stop = new AbortController();
      const docs = await docsOf(backup);
      const removeEntry = docs.removeEntry.bind(docs);
      vi.spyOn(docs, 'removeEntry').mockImplementation(async (name) => {
        await removeEntry(name);
        stop.abort();
      });
      expect((await a.sync({ signal: stop.signal })).aborted).toBe(true);
      expect(await filesIn(backup)).toHaveLength(29);
      expect(a.manifest.recentDeletions).toEqual([{ at: now, count: 1, side: 'outgoing' }]);
      await a.sync();
      expect(await filesIn(backup)).toHaveLength(27);
    });

    it('before the start, nothing is even listed', async () => {
      await inSync(2);
      const stop = new AbortController();
      stop.abort();
      const walk = vi.spyOn(backup, Symbol.asyncIterator as never);
      const before = structuredClone(a.manifest);
      expect((await a.sync({ signal: stop.signal })).aborted).toBe(true);
      expect(walk).not.toHaveBeenCalled();
      expect(a.manifest).toEqual(before);
    });

    it('does not count as a clean run', async () => {
      await inSync(2);
      await a.add('x');
      a.manifest.lastSyncedAt = 'before';
      const stop = new AbortController();
      await a.sync({ signal: stop.signal }, ({ done }) => done === 1 && stop.abort());
      expect(a.manifest.lastSyncedAt).toBe('before');
    });
  });

  describe('only vault.json', () => {
    it('uploads the change and nothing else, whatever waits', async () => {
      await inSync(30);
      await a.delete(...range(0, 12));
      await a.add('x');
      await a.sync({ limit: { files: 0, bytes: 0 } });
      const renamed = await vaultJson({ name: 'Renamed', renamedAt: '2027-01-01T00:00:00.000Z' });
      a.dir.addFile('vault.json', renamed);
      const lastSynced = a.manifest.lastSyncedAt;

      const result = await a.sync({ only: 'descriptor', limit: { files: 0, bytes: 0 } });

      expect(result).toMatchObject({ pushed: ['vault.json'], heldOutgoing: [], exceeded: null, aborted: false });
      expect(await backup.readFile('vault.json')).toBe(renamed);
      expect((await docsOf(backup)).hasFile('x.enc')).toBe(false);
      expect(await filesIn(backup)).toHaveLength(30);
      expect(a.manifest.lastSyncedAt).toBe(lastSynced);
      expect((await a.sync()).heldOutgoing).toHaveLength(12);
    });
  });

  it('an index another device replaced gets its entries back in the next run, and then both are quiet', async () => {
    await inSync(2);
    // Both read the backup before either of them uploads.
    const before = await bytesOf(backup, 'manifest.enc');
    await a.add('from-a');
    await a.sync();
    backup.addFile('manifest.enc', before);
    await b.add('from-b');
    b.manifest.files['manifest.enc'].backupLastModified = (
      await (await backup.getFileHandle('manifest.enc')).getFile()
    ).lastModified;
    await b.sync();
    expect((await indexOf(backup)).listed).not.toContain('from-a');

    await a.sync();
    expect((await indexOf(backup)).listed).toEqual(['d0', 'd1', 'from-a', 'from-b']);
    expect((await b.sync()).pushed).toEqual([]);
    expect((await indexOf(b.dir)).listed).toEqual(['d0', 'd1', 'from-a', 'from-b']);
    expect((await a.sync()).pushed).toEqual([]);
  });
});
