import { generateOwnerKey, importSigner, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { VaultCipher } from '../crypto/vault-cipher';
import { signMeta } from '../sharing/vault-trust';
import { BackupEngine } from './backup-engine';
import { BackupManifest, VAULT_TRASH_DIR } from './backup.types';
import { ManifestMerger } from './manifest-merger';
import { VaultFileVerifier } from './vault-file-verifier';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';

/**
 * The vault or the backup lost or damaged files, and nobody deleted anything.
 * A run must never carry that loss over to the good copy.
 */

const VAULT_ID = 'vault-1';
const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;

interface Item {
  id: string;
  updatedAt: string;
  deletedAt?: string;
}

describe('BackupEngine when files are lost or damaged', () => {
  let cipher: VaultCipher;
  let ownerKey: OwnerPublicKey;
  let vaultJson: (extra?: Record<string, unknown>) => Promise<string>;
  let primary: InMemoryDirectoryHandle;
  let backup: InMemoryDirectoryHandle;
  let manifest: BackupManifest;
  let items: Item[];

  beforeEach(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    cipher = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
    const key = await generateOwnerKey();
    const signer = await importSigner(key);
    ownerKey = publicOf(key);
    vaultJson = async (extra = {}) => {
      const meta = { version: 4 as const, id: VAULT_ID, keyId: 'k-1', name: 'Papers', ownerKey, ...extra };
      return JSON.stringify({ ...meta, metaSig: await signMeta(signer, meta as never), keys: [] });
    };
    primary = new InMemoryDirectoryHandle('primary');
    backup = new InMemoryDirectoryHandle('backup');
    manifest = { version: 1, vaultId: VAULT_ID, backupType: 'test', files: {}, lastSyncedAt: '' };
    items = [];
  });

  afterEach(() => vi.restoreAllMocks());

  const sync = (opts: { mirror?: boolean; readOnly?: boolean } = {}) =>
    new BackupEngine(
      asHandle(primary),
      asHandle(backup),
      manifest,
      !!opts.mirror,
      !!opts.readOnly,
      new ManifestMerger(cipher, ownerKey),
      new VaultFileVerifier(cipher, ownerKey),
    ).sync();

  const docsOf = (dir: InMemoryDirectoryHandle) => dir.getDirectoryHandle('docs', { create: true });
  const countDocs = async (dir: InMemoryDirectoryHandle) => {
    let n = 0;
    for await (const _ of await docsOf(dir)) n++;
    return n;
  };
  const sealManifest = async (list: Item[]) =>
    new Uint8Array(await cipher.sealJson('manifest', 'manifest.enc', { version: 2, items: list, collections: [] }));
  const readBytes = async (dir: InMemoryDirectoryHandle, name: string) =>
    (await (await dir.getFileHandle(name)).getFile()).arrayBuffer() as Promise<ArrayBuffer>;
  const idsIn = async (dir: InMemoryDirectoryHandle) =>
    (await cipher.openJson('manifest', 'manifest.enc', await readBytes(dir, 'manifest.enc'))).items
      .map((i: Item) => i.id)
      .sort();
  const opens = async (dir: InMemoryDirectoryHandle, id: string) =>
    cipher.open('doc', id, await readBytes(await docsOf(dir), `${id}.enc`)).then(
      () => true,
      () => false,
    );

  /** A vault with `n` documents, already in sync. */
  async function synced(n: number, opts: { mirror?: boolean } = {}): Promise<void> {
    primary.addFile('vault.json', await vaultJson());
    const docs = await docsOf(primary);
    for (let i = 0; i < n; i++) {
      docs.addFile(`d${i}.enc`, new Uint8Array(await cipher.seal('doc', `d${i}`, new TextEncoder().encode(`doc ${i}`))));
      items.push({ id: `d${i}`, updatedAt: '2026-01-01T00:00:00.000Z' });
    }
    primary.addFile('manifest.enc', await sealManifest(items));
    await sync(opts);
    expect(await countDocs(backup)).toBe(n);
  }

  const tombstone = async (dir: InMemoryDirectoryHandle, ...ids: string[]) => {
    const at = '2026-02-01T00:00:00.000Z';
    dir.addFile(
      'manifest.enc',
      await sealManifest(items.map((i) => (ids.includes(i.id) ? { ...i, updatedAt: at, deletedAt: at } : i))),
    );
  };

  describe('documents missing from the vault', () => {
    it('come back from the backup when nobody deleted them', async () => {
      await synced(20);
      const docs = await docsOf(primary);
      for (const { id } of items) await docs.removeEntry(`${id}.enc`);

      const result = await sync();

      expect(await countDocs(backup)).toBe(20);
      expect(await countDocs(primary)).toBe(20);
      expect(result.pulled.length).toBe(20);
    });

    it('come back together with an index that is gone too', async () => {
      await synced(3);
      primary.removeEntry('docs');
      await primary.removeEntry('manifest.enc');

      await sync();

      expect(await countDocs(primary)).toBe(3);
      expect(await idsIn(primary)).toEqual(['d0', 'd1', 'd2']);
      expect(await idsIn(backup)).toEqual(['d0', 'd1', 'd2']);
    });

    it('stay in a local mirror, and the run says so', async () => {
      await synced(5, { mirror: true });
      await (await docsOf(primary)).removeEntry('d1.enc');

      const result = await sync({ mirror: true });

      expect(await countDocs(backup)).toBe(5);
      expect(result.damaged).toEqual(['docs/d1.enc']);
    });

    it('are deleted from the backup when the index says they were deleted', async () => {
      await synced(5);
      await (await docsOf(primary)).removeEntry('d1.enc');
      await tombstone(primary, 'd1');

      await sync();

      expect((await docsOf(backup)).hasFile('d1.enc')).toBe(false);
      expect(await countDocs(backup)).toBe(4);
    });
  });

  describe('documents missing from the backup', () => {
    it('are put back when nobody deleted them', async () => {
      await synced(5);
      await (await docsOf(backup)).removeEntry('d2.enc');

      const result = await sync();

      expect(result.trashed).toEqual([]);
      expect((await docsOf(primary)).hasFile('d2.enc')).toBe(true);
      expect((await docsOf(backup)).hasFile('d2.enc')).toBe(true);
    });

    it('stay in the vault of a reader, who cannot put them back', async () => {
      await synced(5);
      await (await docsOf(backup)).removeEntry('d2.enc');
      const result = await sync({ readOnly: true });
      expect(result.trashed).toEqual([]);
      expect((await docsOf(primary)).hasFile('d2.enc')).toBe(true);
    });

    it('are trashed in the vault when the other device deleted them', async () => {
      await synced(5);
      await (await docsOf(backup)).removeEntry('d2.enc');
      await tombstone(backup, 'd2');

      const result = await sync();

      expect(result.trashed).toEqual(['docs/d2.enc']);
      expect((await docsOf(primary)).hasFile('d2.enc')).toBe(false);
    });
  });

  describe('a damaged file in the vault', () => {
    const damage = async (id: string) => {
      const docs = await docsOf(primary);
      docs.addFile(`${id}.enc`, new Uint8Array((await readBytes(docs, `${id}.enc`)).byteLength));
    };

    it('is replaced by the good backup copy, and kept in the trash', async () => {
      await synced(3);
      await damage('d1');

      const result = await sync();

      expect(await opens(backup, 'd1')).toBe(true);
      expect(await opens(primary, 'd1')).toBe(true);
      expect(result.pulled).toEqual(['docs/d1.enc']);
      expect(await names(await primary.getDirectoryHandle(VAULT_TRASH_DIR))).toHaveLength(1);
    });

    it('does not reach a local mirror', async () => {
      await synced(3, { mirror: true });
      await damage('d1');
      const result = await sync({ mirror: true });
      expect(await opens(backup, 'd1')).toBe(true);
      expect(result.damaged).toEqual(['docs/d1.enc']);
    });

    it('an index stays when it may only be under a key this device does not have yet', async () => {
      await synced(2);
      const newer = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
      const index = new Uint8Array(await newer.sealJson('manifest', 'manifest.enc', { version: 2, items: [] }));
      primary.addFile('manifest.enc', index);

      const result = await sync();

      expect(result.damaged).toEqual(['manifest.enc']);
      expect(new Uint8Array(await readBytes(primary, 'manifest.enc'))).toEqual(index);
      expect(await idsIn(backup)).toEqual(['d0', 'd1']);
    });

    it('a document that still looks like one but does not open is replaced by the copy last synced', async () => {
      await synced(2);
      const good = new Uint8Array(await readBytes(await docsOf(primary), 'd1.enc'));
      // A flipped bit in the middle: the header is whole, the content is not.
      const rotten = good.slice();
      rotten[rotten.length - 3] ^= 1;
      (await docsOf(primary)).addFile('d1.enc', rotten);

      const result = await sync();

      expect(result.damaged).toEqual([]);
      expect(result.pulled).toEqual(['docs/d1.enc']);
      expect(new Uint8Array(await readBytes(await docsOf(primary), 'd1.enc'))).toEqual(good);
      // What was there is kept, in case it was more than damage.
      const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR);
      for await (const [, run] of trash) {
        const kept = await readBytes(await docsOf(run as InMemoryDirectoryHandle), 'd1.enc');
        expect(new Uint8Array(kept)).toEqual(rotten);
      }
      expect((await sync()).pulled).toEqual([]);
    });

    it('a document that does not open stays when the backup copy is not the one last synced', async () => {
      await synced(2);
      const newer = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
      const doc = new Uint8Array(await newer.seal('doc', 'd1', new Uint8Array(9)));
      (await docsOf(primary)).addFile('d1.enc', doc);
      // The backup's copy changed as well, and opens: nothing says it is the same document.
      (await docsOf(backup)).addFile('d1.enc', new Uint8Array(await cipher.seal('doc', 'd1', new Uint8Array(5))));

      const result = await sync();

      expect(result.damaged).toEqual(['docs/d1.enc']);
      expect(new Uint8Array(await readBytes(await docsOf(primary), 'd1.enc'))).toEqual(doc);
    });

    it('an index the app saved again in the meantime is merged with, not replaced', async () => {
      await synced(2);
      const handle = await primary.getFileHandle('manifest.enc');
      const save = async (data: Uint8Array) => {
        const writable = await handle.createWritable();
        await writable.write(data);
        await writable.close();
      };
      // Not a vault file any more: the run sets out to replace it with the backup's.
      await save(new Uint8Array(64));
      const fresh = [...items, { id: 'fresh', updatedAt: '2026-03-01T00:00:00.000Z' }];
      let turns = 0;
      const result = await new BackupEngine(
        asHandle(primary),
        asHandle(backup),
        manifest,
        false,
        false,
        new ManifestMerger(cipher, ownerKey),
        new VaultFileVerifier(cipher, ownerKey),
        async (task) => {
          // The app's save came first.
          if (!turns++) await save(await sealManifest(fresh));
          return task();
        },
      ).sync();

      expect(result.errors).toEqual([]);
      expect(await idsIn(primary)).toEqual(['d0', 'd1', 'fresh']);
      expect(await idsIn(backup)).toEqual(['d0', 'd1', 'fresh']);
    });

    it('a vault.json from a newer LOX is not taken for a damaged one', async () => {
      await synced(1);
      const newer = JSON.stringify({ ...JSON.parse(await vaultJson()), version: 5 });
      primary.addFile('vault.json', newer);
      const result = await sync();
      expect(result.damaged).toEqual(['vault.json']);
      expect(await primary.readFile('vault.json')).toBe(newer);
    });

    it('that was never backed up is reported, not uploaded', async () => {
      await synced(1);
      const stamp = manifest.lastSyncedAt;
      (await docsOf(primary)).addFile('new.enc', new Uint8Array(100));
      const result = await sync();
      expect(result.damaged).toEqual(['docs/new.enc']);
      expect((await docsOf(backup)).hasFile('new.enc')).toBe(false);
      expect(manifest.lastSyncedAt).toBe(stamp);
    });

    it('an index does not replace the good one', async () => {
      await synced(3);
      primary.addFile('manifest.enc', new Uint8Array(200));
      await sync();
      expect(await idsIn(backup)).toEqual(['d0', 'd1', 'd2']);
      expect(await idsIn(primary)).toEqual(['d0', 'd1', 'd2']);
    });
  });

  describe('an index that lost entries', () => {
    it('is merged with the backup, not copied over it', async () => {
      await synced(20);
      primary.addFile('manifest.enc', await sealManifest([]));
      await sync();
      expect((await idsIn(backup)).length).toBe(20);
      expect((await idsIn(primary)).length).toBe(20);
    });

    it('does not reach a local mirror', async () => {
      await synced(5, { mirror: true });
      primary.addFile('manifest.enc', await sealManifest([]));
      const result = await sync({ mirror: true });
      expect((await idsIn(backup)).length).toBe(5);
      expect(result.damaged).toEqual(['manifest.enc']);
    });

    it('is uploaded as it is when it only gained entries', async () => {
      await synced(2);
      primary.addFile('manifest.enc', await sealManifest([...items, { id: 'x', updatedAt: '2026-03-01' }]));
      const mine = new Uint8Array(await readBytes(primary, 'manifest.enc'));
      const result = await sync();
      expect(new Uint8Array(await readBytes(backup, 'manifest.enc'))).toEqual(mine);
      expect(result.pushed).toEqual(['manifest.enc']);
    });
  });

  describe('the order of an upload', () => {
    /** Names in the order the backup received them. */
    function recordWrites(): string[] {
      const order: string[] = [];
      const real = backup.getDirectoryHandle.bind(backup);
      const watch = (dir: InMemoryDirectoryHandle, prefix: string) => {
        const get = dir.getFileHandle.bind(dir);
        vi.spyOn(dir, 'getFileHandle').mockImplementation(async (name, options) => {
          if (options?.create) order.push(prefix + name);
          return get(name, options);
        });
      };
      watch(backup, '');
      const watched = new Set<string>();
      vi.spyOn(backup, 'getDirectoryHandle').mockImplementation(async (name, options) => {
        const dir = await real(name, options);
        if (!watched.has(name)) watch(dir, `${name}/`);
        watched.add(name);
        return dir;
      });
      return order;
    }

    async function fill(): Promise<void> {
      primary.addFile('manifest.enc', await sealManifest([{ id: 'a', updatedAt: '2026-01-01' }]));
      (await docsOf(primary)).addFile('a.enc', new Uint8Array(await cipher.seal('doc', 'a', new Uint8Array(3))));
      primary.addFile('vault.json', await vaultJson());
    }

    it('is the keys, then the documents, then the index', async () => {
      await fill();
      const order = recordWrites();
      await sync();
      expect(order).toEqual(['vault.json', 'docs/a.enc', 'manifest.enc']);
    });

    it('stops when the keys do not arrive', async () => {
      await fill();
      backup.failWrites(new Error('offline'));
      const result = await sync();
      expect(result.errors).toEqual(['vault.json']);
      expect(await countDocs(backup)).toBe(0);
    });
  });

  async function names(dir: InMemoryDirectoryHandle): Promise<string[]> {
    const out: string[] = [];
    for await (const [name] of dir) out.push(name);
    return out;
  }
});
