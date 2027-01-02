import { VaultVersionError } from '@birch-ave/encrypted-storage/local-file-vault';
import {
  generateOwnerKey,
  importSigner,
  publicOf,
  type OwnerPrivateKey,
  type OwnerPublicKey,
} from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher, VaultCipherError } from '../crypto/vault-cipher';
import { signSlot, type UnsignedSlot } from '../sharing/key-slots';
import { signMeta } from '../sharing/vault-trust';
import {
  VaultFormatUnsupportedError,
  VaultKeyMismatchError,
  VaultTamperedError,
  type VaultInfo,
  type VaultKeySlot,
} from '../vault.types';
import { ManifestMerger } from './manifest-merger';

const VAULT_ID = 'vault-1';
const KEY_ID = 'k-1';

describe('ManifestMerger', () => {
  let rawDek: Uint8Array<ArrayBuffer>;
  let cipher: VaultCipher;
  let merger: ManifestMerger;

  beforeEach(async () => {
    rawDek = globalThis.crypto.getRandomValues(new Uint8Array(32));
    cipher = await VaultCipher.create(rawDek, VAULT_ID);
    merger = new ManifestMerger(cipher);
  });

  /** Encrypts a JSON object as the vault file `path` (format 4, bound to its name). */
  async function encryptJson(obj: any, path = 'manifest.enc'): Promise<ArrayBuffer> {
    return cipher.sealJson(purposeOfFile(path), path, obj);
  }

  async function decryptJson(data: ArrayBuffer, path = 'manifest.enc'): Promise<any> {
    return cipher.openJson(purposeOfFile(path), path, data);
  }

  // ---------------------------------------------------------------------------
  // manifest.enc merging
  // ---------------------------------------------------------------------------

  describe('manifest.enc merge', () => {
    it('should union items by id', async () => {
      const primary = await encryptJson({
        version: 1,
        items: [{ id: 'a', name: 'A', updatedAt: '2024-01-01' }],
      });
      const backup = await encryptJson({
        version: 1,
        items: [{ id: 'b', name: 'B', updatedAt: '2024-01-01' }],
      });

      const merged = await merger.merge('manifest.enc', primary, backup);
      const result = await decryptJson(merged);

      expect(result.items.length).toBe(2);
      expect(result.items.map((i: any) => i.id).sort()).toEqual(['a', 'b']);
    });

    // Re-encrypting a side that already holds the union gives new bytes for
    // the same content; every other device would read them as a change, merge
    // and upload again, for ever.
    it('returns the backup copy itself when it already holds the union', async () => {
      const primary = await encryptJson({ version: 1, items: [{ id: 'a', updatedAt: '2024-01-01' }] });
      const backup = await encryptJson({
        version: 1,
        items: [
          { id: 'b', updatedAt: '2024-01-01' },
          { id: 'a', updatedAt: '2024-01-01' },
        ],
      });

      expect(await merger.merge('manifest.enc', primary, backup)).toBe(backup);
    });

    it('returns the vault copy itself when the backup holds nothing new (a rollback)', async () => {
      const primary = await encryptJson({
        version: 1,
        items: [
          { id: 'a', updatedAt: '2024-02-01', deletedAt: '2024-02-01' },
          { id: 'b', updatedAt: '2024-01-01' },
        ],
      });
      const old = await encryptJson({ version: 1, items: [{ id: 'a', updatedAt: '2024-01-01' }] });

      expect(await merger.merge('manifest.enc', primary, old)).toBe(primary);
    });

    it('should pick the latest updatedAt for duplicate ids', async () => {
      const primary = await encryptJson({
        version: 1,
        items: [{ id: 'x', name: 'old', updatedAt: '2024-01-01' }],
      });
      const backup = await encryptJson({
        version: 1,
        items: [{ id: 'x', name: 'newer', updatedAt: '2024-06-01' }],
      });

      const merged = await merger.merge('manifest.enc', primary, backup);
      const result = await decryptJson(merged);

      expect(result.items.length).toBe(1);
      expect(result.items[0].name).toBe('newer');
    });

    it('resolves a document filed on one device and still in the inbox on the other to filed', async () => {
      // Device B (primary) still has the document in the inbox; device A filed
      // it later — the whole newer item wins, so the `inbox` key goes with it.
      const primary = await encryptJson({
        version: 2,
        items: [
          {
            id: 'x',
            fileName: 'scan0003.pdf',
            updatedAt: '2026-03-01T10:00:00.000Z',
            inbox: { addedAt: '2026-03-01T10:00:00.000Z', source: 'scan' },
          },
        ],
        collections: [],
      });
      const backup = await encryptJson({
        version: 2,
        items: [
          {
            id: 'x',
            fileName: 'Tax notice.pdf',
            updatedAt: '2026-03-02T09:00:00.000Z',
            collectionId: 'taxes',
          },
        ],
        collections: [],
      });

      const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));

      expect(result.items.length).toBe(1);
      expect(result.items[0].collectionId).toBe('taxes');
      expect('inbox' in result.items[0]).toBe(false);
    });

    it('should keep primary version when updatedAt is equal', async () => {
      const primary = await encryptJson({
        version: 1,
        items: [{ id: 'x', name: 'primary', updatedAt: '2024-01-01' }],
      });
      const backup = await encryptJson({
        version: 1,
        items: [{ id: 'x', name: 'backup', updatedAt: '2024-01-01' }],
      });

      const merged = await merger.merge('manifest.enc', primary, backup);
      const result = await decryptJson(merged);

      expect(result.items[0].name).toBe('primary');
    });

    it('should handle empty item arrays', async () => {
      const primary = await encryptJson({ version: 1, items: [] });
      const backup = await encryptJson({ version: 1, items: [] });

      const merged = await merger.merge('manifest.enc', primary, backup);
      const result = await decryptJson(merged);

      expect(result.items).toEqual([]);
    });

    it('should handle missing items key gracefully', async () => {
      const primary = await encryptJson({ version: 1 });
      const backup = await encryptJson({ version: 1, items: [{ id: 'a', updatedAt: '2024-01-01' }] });

      const merged = await merger.merge('manifest.enc', primary, backup);
      const result = await decryptJson(merged);

      expect(result.items.length).toBe(1);
      expect(result.items[0].id).toBe('a');
    });

    it('writes the result as a format-4 manifest bound to its name', async () => {
      const merged = await merger.merge(
        'manifest.enc',
        await encryptJson({ version: 2, items: [] }),
        await encryptJson({ version: 2, items: [] }),
      );

      expect([...new Uint8Array(merged).subarray(0, 5)]).toEqual([0x4c, 0x4f, 0x58, 0x04, 2]);
      await expect(cipher.open('manifest', 'assets.enc', merged)).rejects.toBeInstanceOf(VaultCipherError);
    });

    it('refuses a document ciphertext re-labelled as manifest.enc', async () => {
      const primary = await encryptJson({ version: 2, items: [{ id: 'a', updatedAt: '2024-01-01' }] });
      // A document whose plaintext happens to be manifest-shaped JSON, moved
      // into the manifest's place and given the manifest's purpose byte.
      const doc = new Uint8Array(
        await cipher.seal('doc', 'doc-1', new TextEncoder().encode('{"items":[{"id":"evil"}]}')),
      );
      doc[4] = 2;

      await expect(merger.merge('manifest.enc', primary, doc.buffer)).rejects.toBeInstanceOf(VaultCipherError);
    });

    it('refuses a manifest copied from another vault with the same key', async () => {
      const other = await VaultCipher.create(rawDek, 'vault-2');
      const primary = await encryptJson({ version: 2, items: [] });
      const foreign = await other.seal('manifest', 'manifest.enc', new TextEncoder().encode('{"items":[]}'));

      await expect(merger.merge('manifest.enc', primary, foreign)).rejects.toBeInstanceOf(VaultCipherError);
    });

    it('refuses a manifest with a flipped byte', async () => {
      const primary = await encryptJson({ version: 2, items: [] });
      const damaged = new Uint8Array(await encryptJson({ version: 2, items: [] }));
      damaged[damaged.length - 1] ^= 1;

      await expect(merger.merge('manifest.enc', primary, damaged.buffer)).rejects.toBeInstanceOf(
        VaultCipherError,
      );
    });

    it('loses no entry and undoes no deletion when an older manifest is merged in', async () => {
      const older = await encryptJson({
        version: 2,
        items: [
          { id: 'a', name: 'A', updatedAt: '2024-01-01' },
          { id: 'b', name: 'B', updatedAt: '2024-01-01' },
        ],
        collections: [],
      });
      const current = await encryptJson({
        version: 2,
        items: [
          { id: 'a', name: 'A renamed', updatedAt: '2024-03-01' },
          { id: 'b', name: 'B', updatedAt: '2024-01-01', deletedAt: '2024-02-01' },
          { id: 'c', name: 'C', updatedAt: '2024-03-01' },
        ],
        collections: [],
      });

      for (const [primary, backup] of [[current, older], [older, current]]) {
        const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));
        const byId = Object.fromEntries(result.items.map((i: any) => [i.id, i]));
        expect(Object.keys(byId).sort()).toEqual(['a', 'b', 'c']);
        expect(byId['a'].name).toBe('A renamed');
        expect(byId['b'].deletedAt).toBe('2024-02-01');
      }
    });
  });

  // ---------------------------------------------------------------------------
  // assets.enc merging
  // ---------------------------------------------------------------------------

  describe('assets.enc merge', () => {
    const enc = (obj: any) => encryptJson(obj, 'assets.enc');
    const dec = (data: ArrayBuffer) => decryptJson(data, 'assets.enc');

    it('should union insurances, banks, and assets by id', async () => {
      const primary = await enc({
        version: 1,
        insurances: [{ id: 'i1', name: 'Ins1' }],
        banks: [{ id: 'b1', name: 'Bank1' }],
        assets: [{ id: 'a1', name: 'Asset1' }],
      });
      const backup = await enc({
        version: 1,
        insurances: [{ id: 'i2', name: 'Ins2' }],
        banks: [{ id: 'b2', name: 'Bank2' }],
        assets: [{ id: 'a2', name: 'Asset2' }],
      });

      const result = await dec(await merger.merge('assets.enc', primary, backup));

      expect(result.insurances.length).toBe(2);
      expect(result.banks.length).toBe(2);
      expect(result.assets.length).toBe(2);
    });

    it('should keep primary version for duplicate ids (primary-wins)', async () => {
      const primary = await enc({
        version: 1,
        insurances: [{ id: 'dup', name: 'primary-ins' }],
        banks: [],
        assets: [],
      });
      const backup = await enc({
        version: 1,
        insurances: [{ id: 'dup', name: 'backup-ins' }],
        banks: [],
        assets: [],
      });

      const result = await dec(await merger.merge('assets.enc', primary, backup));

      expect(result.insurances.length).toBe(1);
      expect(result.insurances[0].name).toBe('primary-ins');
    });

    it('should take the higher version number', async () => {
      const primary = await enc({ version: 2, insurances: [], banks: [], assets: [] });
      const backup = await enc({ version: 5, insurances: [], banks: [], assets: [] });

      const result = await dec(await merger.merge('assets.enc', primary, backup));

      expect(result.version).toBe(5);
    });

    it('should handle missing collection keys', async () => {
      const primary = await enc({ version: 1 });
      const backup = await enc({ version: 1, insurances: [{ id: 'i1' }] });

      const merged = await merger.merge('assets.enc', primary, backup);
      const result = await dec(merged);

      expect(result.insurances.length).toBe(1);
      // Lists neither side has stay absent, so the union is the backup's copy.
      expect(result.banks).toBeUndefined();
      expect(result.assets).toBeUndefined();
      expect(merged).toBe(backup);
    });

    it('refuses a manifest presented as assets.enc', async () => {
      const primary = await enc({ version: 1 });
      const manifest = await encryptJson({ version: 1, insurances: [] }, 'manifest.enc');

      await expect(merger.merge('assets.enc', primary, manifest)).rejects.toBeInstanceOf(VaultCipherError);
    });
  });

  // ---------------------------------------------------------------------------
  // Tombstones
  // ---------------------------------------------------------------------------
  //
  // A deletion has to survive the merge. Union-by-id alone would let a peer
  // holding an older manifest resurrect the entry, pointing at an encrypted
  // file that has already been deleted everywhere.

  describe('manifest.enc deletions', () => {
    it('are listed with the time each was made', async () => {
      const data = await encryptJson({
        version: 2,
        items: [
          { id: 'a', updatedAt: '2024-01-01' },
          { id: 'b', updatedAt: '2024-02-01', deletedAt: '2024-02-01' },
          { id: 'c', updatedAt: '2024-04-01', deletedAt: '2024-03-01' },
        ],
      });
      expect(await merger.deletionTimes(data)).toEqual(new Map([['b', '2024-02-01'], ['c', '2024-03-01']]));
      expect(await merger.deletedDocuments(data)).toEqual(new Set(['b', 'c']));
    });

    it('are none in an index without a list', async () => {
      expect((await merger.deletionTimes(await encryptJson({ version: 2 }))).size).toBe(0);
    });

    it('keeps a tombstone even when the other side still lists the item', async () => {
      const primary = await encryptJson({
        version: 2,
        items: [{ id: 'x', name: 'gone', updatedAt: '2024-01-01', deletedAt: '2024-02-01' }],
        collections: [],
      });
      const backup = await encryptJson({
        version: 2,
        items: [{ id: 'x', name: 'still here', updatedAt: '2024-01-01' }],
        collections: [],
      });

      const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));

      expect(result.items.length).toBe(1);
      expect(result.items[0].deletedAt).toBe('2024-02-01');
    });

    describe('a document the user brought back', () => {
      const deleted = { id: 'x', name: 'gone', updatedAt: '2024-02-01', deletedAt: '2024-02-01T00:00:00.000Z' };
      const index = (...items: object[]) => encryptJson({ version: 1, items });
      const merged = async (a: ArrayBuffer, b: ArrayBuffer) =>
        (await decryptJson(await merger.merge('manifest.enc', a, b))).items[0];

      it('wins over the deletion it was brought back from, whichever side has it', async () => {
        const live = { id: 'x', name: 'back', updatedAt: '2024-03-01', restoredAt: '2024-03-01T00:00:00.000Z' };

        for (const [a, b] of [
          [live, deleted],
          [deleted, live],
        ]) {
          const result = await merged(await index(a), await index(b));
          expect(result.deletedAt).toBeUndefined();
          expect(result.name).toBe('back');
        }
      });

      it('stays deleted when it was deleted again after that', async () => {
        const live = { id: 'x', name: 'back', updatedAt: '2024-03-01', restoredAt: '2024-03-01T00:00:00.000Z' };
        const again = { ...live, updatedAt: '2024-04-01', deletedAt: '2024-04-01T00:00:00.000Z' };

        expect((await merged(await index(live), await index(again))).deletedAt).toBe(again.deletedAt);
        expect((await merged(await index(again), await index(live))).deletedAt).toBe(again.deletedAt);
      });

      it('stays deleted when it was deleted again by a clock that is behind', async () => {
        const live = { id: 'x', name: 'back', updatedAt: '2024-03-02', restoredAt: '2024-03-02T00:00:00.000Z' };
        const again = { ...live, updatedAt: '2024-03-01', deletedAt: '2024-03-01T00:00:00.000Z' };

        expect((await merged(await index(live), await index(again))).deletedAt).toBe(again.deletedAt);
        expect((await merged(await index(again), await index(live))).deletedAt).toBe(again.deletedAt);
        // Also after a merge with the first deletion, by a clock further ahead.
        const both = await merged(await index(again), await index({ ...deleted, updatedAt: '2024-05-01' }));
        expect((await merged(await index(both), await index(live))).deletedAt).toBeDefined();
        // And the user can still keep it once more.
        const kept = await decryptJson(
          await merger.mergeReviving('manifest.enc', await index(live), await index(again), new Set(['x'])),
        );
        expect(kept.items[0].deletedAt).toBeUndefined();
        expect((await merged(await index(kept.items[0]), await index(again))).deletedAt).toBeUndefined();
      });

      it('is not brought back by a copy that merely still lists it', async () => {
        const stale = { id: 'x', name: 'old', updatedAt: '2024-05-01' };
        expect((await merged(await index(stale), await index(deleted))).deletedAt).toBe(deleted.deletedAt);
      });

      it('keeps restoredAt through a later edit on a device that never saw the deletion', async () => {
        const live = { id: 'x', name: 'back', updatedAt: '2024-03-01', restoredAt: '2024-03-01T00:00:00.000Z' };
        const edited = { id: 'x', name: 'renamed', updatedAt: '2024-06-01' };

        const result = await merged(await index(live), await index(edited));
        expect(result.name).toBe('renamed');
        expect(result.restoredAt).toBe(live.restoredAt);
        // So the device that deleted it still loses to it.
        const everywhere = await merged(await index(result), await index(deleted));
        expect(everywhere.deletedAt).toBeUndefined();
      });

      it('mergeReviving brings the named documents back, and only those', async () => {
        const other = { id: 'y', name: 'also gone', updatedAt: '2024-02-01', deletedAt: '2024-02-01T00:00:00.000Z' };
        const mine = await index({ id: 'x', name: 'mine', updatedAt: '2024-01-01' }, other);
        const theirs = await index(deleted, other);

        const result = await decryptJson(await merger.mergeReviving('manifest.enc', mine, theirs, new Set(['x'])));

        const byId = Object.fromEntries(result.items.map((i: any) => [i.id, i]));
        expect(byId['x'].deletedAt).toBeUndefined();
        expect(byId['x'].name).toBe('mine');
        expect(byId['x'].restoredAt > deleted.deletedAt).toBe(true);
        expect(byId['y'].deletedAt).toBe(other.deletedAt);
      });

      it('mergeReviving brings back a document both copies mark as deleted', async () => {
        const ahead = { ...deleted, deletedAt: '2999-01-01T00:00:00.000Z' };

        const result = await decryptJson(
          await merger.mergeReviving('manifest.enc', await index(deleted), await index(ahead), new Set(['x'])),
        );

        expect(result.items[0].deletedAt).toBeUndefined();
        // Later than a deletion stamped by a clock that ran ahead.
        expect(result.items[0].restoredAt > ahead.deletedAt).toBe(true);
      });

      it('mergeReviving refuses anything but the document index', async () => {
        const assets = await encryptJson({ version: 1, assets: [] }, 'assets.enc');
        await expect(merger.mergeReviving('assets.enc', assets, assets, new Set(['x']))).rejects.toThrow();
      });
    });

    it('keeps a tombstone that arrives from the backup side', async () => {
      const primary = await encryptJson({
        version: 2,
        items: [{ id: 'x', name: 'still here', updatedAt: '2024-01-01' }],
        collections: [],
      });
      const backup = await encryptJson({
        version: 2,
        items: [{ id: 'x', name: 'gone', updatedAt: '2024-01-01', deletedAt: '2024-02-01' }],
        collections: [],
      });

      const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));

      expect(result.items[0].deletedAt).toBe('2024-02-01');
    });

    it('unions collections instead of dropping the backup side', async () => {
      const primary = await encryptJson({
        version: 2,
        items: [],
        collections: [{ id: 'c1', name: 'Mine', updatedAt: '2024-01-01' }],
      });
      const backup = await encryptJson({
        version: 2,
        items: [],
        collections: [{ id: 'c2', name: 'Theirs', updatedAt: '2024-01-01' }],
      });

      const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));

      expect(result.collections.map((c: any) => c.id).sort()).toEqual(['c1', 'c2']);
    });

    it('takes the later rename of a collection', async () => {
      const primary = await encryptJson({
        version: 2,
        items: [],
        collections: [{ id: 'c1', name: 'Old', updatedAt: '2024-01-01' }],
      });
      const backup = await encryptJson({
        version: 2,
        items: [],
        collections: [{ id: 'c1', name: 'New', updatedAt: '2024-06-01' }],
      });

      const result = await decryptJson(await merger.merge('manifest.enc', primary, backup));

      expect(result.collections.length).toBe(1);
      expect(result.collections[0].name).toBe('New');
    });
  });

  // ---------------------------------------------------------------------------
  // What else an app keeps in an index
  // ---------------------------------------------------------------------------
  //
  // The content of an index is the app's. A key the merge doesn't carry over is
  // deleted on every device, since the merge is what they all sync to.

  describe('document types and keys the merger does not know', () => {
    const base = { version: 2, items: [], collections: [] };
    const type = (id: string, name: string, updatedAt: string, more = {}) => ({ id, name, updatedAt, ...more });

    /** Merges both ways round; the result must not depend on which side is the vault. */
    async function bothWays(a: object, b: object): Promise<any> {
      const [x, y] = [await encryptJson(a), await encryptJson(b)];
      const one = await decryptJson(await merger.merge('manifest.enc', x, y));
      const other = await decryptJson(await merger.merge('manifest.enc', y, x));
      const sorted = (m: any) => ({
        ...m,
        docTypes: m.docTypes && [...m.docTypes].sort((p: any, q: any) => (p.id < q.id ? -1 : 1)),
      });
      expect(sorted(other)).toEqual(sorted(one));
      return sorted(one);
    }

    it('leaves two equal copies as they are', async () => {
      const manifest = { ...base, docTypes: [type('t', 'Warranty', '2026-01-01')], theme: { a: 1 } };
      const backup = await encryptJson(manifest);
      expect(await merger.merge('manifest.enc', await encryptJson(manifest), backup)).toBe(backup);
    });

    it('keeps the document types only one side has', async () => {
      const docTypes = [type('t', 'Warranty', '2026-01-01')];
      const result = await bothWays(
        { ...base, docTypes },
        { ...base, items: [{ id: 'a', updatedAt: '2026-01-02' }] },
      );
      expect(result.docTypes).toEqual(docTypes);
      expect(result.items.length).toBe(1);
    });

    it('unions document types: the later change wins, a deletion always', async () => {
      const result = await bothWays(
        {
          ...base,
          docTypes: [
            type('a', 'Old name', '2026-01-01'),
            type('b', 'Deleted', '2026-01-01', { deletedAt: '2026-01-01' }),
            type('c', 'Mine', '2026-01-01'),
          ],
        },
        {
          ...base,
          docTypes: [
            type('a', 'New name', '2026-02-01'),
            type('b', 'Still here', '2026-03-01'),
            type('d', 'Theirs', '2026-01-01'),
          ],
        },
      );
      expect(result.docTypes.map((t: any) => t.name)).toEqual(['New name', 'Deleted', 'Mine', 'Theirs']);
    });

    it('unions a list of records it does not know', async () => {
      const result = await decryptJson(
        await merger.merge(
          'manifest.enc',
          await encryptJson({ ...base, labels: [{ id: 'x', updatedAt: '2026-01-01' }] }),
          await encryptJson({ ...base, labels: [{ id: 'y', updatedAt: '2026-01-01' }] }),
        ),
      );
      expect(result.labels.map((l: any) => l.id)).toEqual(['x', 'y']);
    });

    it('keeps other values, and settles on the same one on every device when they differ', async () => {
      const result = await bothWays(
        { ...base, onlyHere: true, same: ['x'], differs: { sort: 'date' } },
        { ...base, onlyThere: 0, same: ['x'], differs: { sort: 'name' } },
      );
      expect(result).toMatchObject({ onlyHere: true, onlyThere: 0, same: ['x'] });
      expect(['date', 'name']).toContain(result.differs.sort);
    });

    it('does the same for assets.enc', async () => {
      const result = await decryptJson(
        await merger.merge(
          'assets.enc',
          await encryptJson({ version: 1, assets: [], vehicles: [{ id: 'v' }] }, 'assets.enc'),
          await encryptJson({ version: 1, assets: [{ id: 'a' }] }, 'assets.enc'),
        ),
        'assets.enc',
      );
      expect(result).toEqual({ version: 1, assets: [{ id: 'a' }], vehicles: [{ id: 'v' }] });
    });
  });

  // ---------------------------------------------------------------------------
  // vault.json
  // ---------------------------------------------------------------------------

  describe('vault.json merge', () => {
    let owner: OwnerPrivateKey;
    let signer: CryptoKey;
    let ownerKey: OwnerPublicKey;

    beforeEach(async () => {
      owner = await generateOwnerKey();
      signer = await importSigner(owner);
      ownerKey = publicOf(owner);
    });

    /** vault.json is plaintext — it is what holds the wrapped keys. */
    function plain(obj: any): ArrayBuffer {
      return new TextEncoder().encode(JSON.stringify(obj)).buffer as ArrayBuffer;
    }
    function readPlain(data: ArrayBuffer): any {
      return JSON.parse(new TextDecoder().decode(data));
    }

    const envelope = { v: 1, algo: 'AES-GCM', iv: 'aXY=', data: 'ZA==' };

    /** The owner slot's fields. Never unwrapped here; the merge only checks its signature. */
    function ownerSlotFields(): UnsignedSlot {
      return {
        id: 'owner',
        kind: 'passphrase',
        role: 'owner',
        kdf: 'ARGON2ID',
        memoryKiB: 1024,
        passes: 1,
        parallelism: 1,
        saltB64: 'c2FsdA==',
        wrappedDek: envelope,
        wrappedSigningKey: envelope,
        createdAt: '2024-01-01T00:00:00.000Z',
      } as UnsignedSlot;
    }

    function inviteFields(id: string, extra: Record<string, unknown> = {}): UnsignedSlot {
      return {
        id,
        kind: 'recipient',
        role: 'writer',
        kdf: 'HKDF-SHA256',
        saltB64: 'c2FsdA==',
        wrappedDek: envelope,
        createdAt: '2024-02-01T00:00:00.000Z',
        ...extra,
      } as UnsignedSlot;
    }

    function revokedInviteFields(id: string, revokedAt: string): UnsignedSlot {
      return { id, kind: 'recipient', role: 'writer', createdAt: '2024-02-01T00:00:00.000Z', revokedAt } as UnsignedSlot;
    }

    async function signed(fields: UnsignedSlot, keyId = KEY_ID, by = signer): Promise<VaultKeySlot> {
      return signSlot(by, { id: VAULT_ID, keyId }, fields);
    }

    /**
     * A format-4 vault.json signed by the owner. `meta` overrides the signed
     * descriptive fields; `keys` are taken as given.
     */
    async function v4(
      opts: {
        meta?: Partial<Pick<VaultInfo, 'keyId' | 'name' | 'renamedAt' | 'type'>>;
        keys?: VaultKeySlot[];
        by?: CryptoKey;
        key?: OwnerPublicKey;
      } = {},
    ): Promise<VaultInfo> {
      const meta = {
        version: 4 as const,
        id: VAULT_ID,
        keyId: KEY_ID,
        name: 'v',
        ownerKey: opts.key ?? ownerKey,
        ...opts.meta,
      };
      return { ...meta, metaSig: await signMeta(opts.by ?? signer, meta), keys: opts.keys ?? [] };
    }

    it('keeps slots added on either side', async () => {
      const ownerSlot = await signed(ownerSlotFields());
      const primary = plain(await v4({ keys: [ownerSlot, await signed(inviteFields('a'))] }));
      const backup = plain(await v4({ keys: [ownerSlot, await signed(inviteFields('b'))] }));

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.keys.map((k: any) => k.id).sort()).toEqual(['a', 'b', 'owner']);
    });

    it('keeps a revocation recorded on only one side, whichever side it is', async () => {
      const live = plain(await v4({ keys: [await signed(inviteFields('a'))] }));
      const revoked = plain(
        await v4({ keys: [await signed(revokedInviteFields('a', '2024-03-01T00:00:00.000Z'))] }),
      );

      for (const [primary, backup] of [[live, revoked], [revoked, live]]) {
        const result = readPlain(await merger.merge('vault.json', primary, backup));
        expect(result.keys.length).toBe(1);
        expect(result.keys[0].revokedAt).toBe('2024-03-01T00:00:00.000Z');
        expect(result.keys[0].wrappedDek).toBeUndefined();
      }
    });

    it('keeps the local copy of the scalar fields', async () => {
      const primary = plain(await v4({ meta: { name: 'local name', type: 'dox' } }));
      const backup = plain(await v4({ meta: { name: 'remote name', type: 'pix' } }));

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.name).toBe('local name');
      expect(result.type).toBe('dox');
    });

    it('takes a rename from the other side, with its signature', async () => {
      const primary = plain(await v4({ meta: { name: 'old' } }));
      const renamed = await v4({ meta: { name: 'new', renamedAt: '2026-01-01T00:00:00.000Z' } });

      const result = readPlain(await merger.merge('vault.json', primary, plain(renamed)));

      expect(result.name).toBe('new');
      expect(result.renamedAt).toBe('2026-01-01T00:00:00.000Z');
      expect(result.metaSig).toBe(renamed.metaSig);
    });

    it('keeps the later of two renames, whichever side it is on', async () => {
      const earlier = plain(await v4({ meta: { name: 'first', renamedAt: '2026-01-01T00:00:00.000Z' } }));
      const later = plain(await v4({ meta: { name: 'second', renamedAt: '2026-02-01T00:00:00.000Z' } }));

      expect(readPlain(await merger.merge('vault.json', earlier, later)).name).toBe('second');
      expect(readPlain(await merger.merge('vault.json', later, earlier)).name).toBe('second');
    });

    it('ignores an unsigned slot on the other side', async () => {
      const ownerSlot = await signed(ownerSlotFields());
      const primary = plain(await v4({ keys: [ownerSlot] }));
      // A recipient promoting itself: an owner slot nobody signed.
      const forged = { ...(ownerSlotFields() as object), id: 'forged', sig: 'AAAA' } as VaultKeySlot;
      const backup = plain(await v4({ keys: [ownerSlot, forged] }));

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.keys.map((k: any) => k.id)).toEqual(['owner']);
    });

    it('ignores a slot whose signed fields were changed (a role raised)', async () => {
      const invite = await signed(inviteFields('a'));
      const primary = plain(await v4({ keys: [invite] }));
      const backup = plain(await v4({ keys: [{ ...invite, role: 'owner' } as VaultKeySlot] }));

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.keys.map((k: any) => [k.id, k.role])).toEqual([['a', 'writer']]);
    });

    it('ignores an unsigned tombstone over the owner slot', async () => {
      const ownerSlot = await signed(ownerSlotFields());
      const primary = plain(await v4({ keys: [ownerSlot] }));
      const tomb = {
        id: 'owner',
        kind: 'passphrase',
        role: 'owner',
        createdAt: '2024-01-01T00:00:00.000Z',
        revokedAt: '2024-05-01T00:00:00.000Z',
        sig: 'AAAA',
      } as VaultKeySlot;
      const backup = plain(await v4({ keys: [tomb] }));

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.keys.length).toBe(1);
      expect(result.keys[0].revokedAt).toBeUndefined();
      expect(result.keys[0].wrappedDek).toBeDefined();
    });

    it('takes nothing from a copy whose descriptive fields were changed without the owner', async () => {
      const ownerSlot = await signed(ownerSlotFields());
      const primary = plain(await v4({ meta: { name: 'mine' }, keys: [ownerSlot] }));
      const tampered = await v4({ keys: [ownerSlot, await signed(inviteFields('b'))] });
      tampered.name = 'renamed by someone else';
      tampered.renamedAt = '2030-01-01T00:00:00.000Z';

      const result = readPlain(await merger.merge('vault.json', primary, plain(tampered)));

      expect(result.name).toBe('mine');
      expect(result.keys.map((k: any) => k.id)).toEqual(['owner']);
    });

    it('takes nothing from a copy re-signed under another owner key', async () => {
      const ownerSlot = await signed(ownerSlotFields());
      const primary = plain(await v4({ keys: [ownerSlot] }));
      const intruder = await generateOwnerKey();
      const intruderSigner = await importSigner(intruder);
      const backup = plain(
        await v4({
          by: intruderSigner,
          key: publicOf(intruder),
          keys: [await signed(ownerSlotFields(), KEY_ID, intruderSigner), await signed(inviteFields('x'), KEY_ID, intruderSigner)],
        }),
      );

      const result = readPlain(await merger.merge('vault.json', primary, backup));

      expect(result.ownerKey).toEqual(ownerKey);
      expect(result.keys.map((k: any) => k.id)).toEqual(['owner']);
    });

    it('checks against the trusted owner key rather than the local copy, when it has one', async () => {
      const trusted = new ManifestMerger(cipher, ownerKey);
      const intruder = await generateOwnerKey();
      const intruderSigner = await importSigner(intruder);
      // The local copy was replaced by one under the intruder's key.
      const primary = plain(
        await v4({ by: intruderSigner, key: publicOf(intruder), keys: [await signed(inviteFields('x'), KEY_ID, intruderSigner)] }),
      );
      const backup = plain(await v4({ keys: [await signed(ownerSlotFields())] }));

      const result = readPlain(await trusted.merge('vault.json', primary, backup));

      expect(result.ownerKey).toEqual(ownerKey);
      expect(result.keys.map((k: any) => k.id)).toEqual(['owner']);
    });

    it('refuses when neither copy checks out', async () => {
      const bad = await v4();
      bad.name = 'tampered';
      const worse = await v4();
      worse.metaSig = 'AAAA';

      await expect(merger.merge('vault.json', plain(bad), plain(worse))).rejects.toBeInstanceOf(
        VaultTamperedError,
      );
    });

    it('refuses to merge copies that name different keys', async () => {
      const primary = plain(await v4({ meta: { keyId: 'k-1' } }));
      const backup = plain(await v4({ meta: { keyId: 'k-2' } }));

      await expect(merger.merge('vault.json', primary, backup)).rejects.toBeInstanceOf(
        VaultKeyMismatchError,
      );
    });

    it('refuses to merge a copy made by a newer LOX, on either side', async () => {
      const current = await v4();
      const newer = plain({ ...current, version: 5 });

      await expect(merger.merge('vault.json', plain(current), newer)).rejects.toBeInstanceOf(
        VaultVersionError,
      );
      await expect(merger.merge('vault.json', newer, plain(current))).rejects.toBeInstanceOf(
        VaultVersionError,
      );
    });

    it('refuses to merge a copy in an older format', async () => {
      const current = plain(await v4());
      const format3 = plain({ version: 3, id: VAULT_ID, keyId: KEY_ID, name: 'v', keys: [] });

      await expect(merger.merge('vault.json', current, format3)).rejects.toBeInstanceOf(
        VaultFormatUnsupportedError,
      );
    });

    it('merges vault.json without a cipher, before the vault is unlocked', async () => {
      const locked = new ManifestMerger(null);
      const primary = plain(await v4({ keys: [await signed(inviteFields('a'))] }));
      const backup = plain(await v4({ keys: [await signed(inviteFields('b'))] }));

      const result = readPlain(await locked.merge('vault.json', primary, backup));

      expect(result.keys.map((k: any) => k.id).sort()).toEqual(['a', 'b']);
    });
  });

  // ---------------------------------------------------------------------------
  // Unknown files
  // ---------------------------------------------------------------------------

  describe('unknown file types', () => {
    it('does not claim to merge a path it has no format for', () => {
      expect(merger.canMerge('docs/abc.enc')).toBe(false);
      expect(merger.canMerge('unknown.bin')).toBe(false);
    });

    it('claims the three structured files', () => {
      expect(merger.canMerge('manifest.enc')).toBe(true);
      expect(merger.canMerge('assets.enc')).toBe(true);
      expect(merger.canMerge('vault.json')).toBe(true);
    });

    it('claims only vault.json without a cipher, and refuses an encrypted path', async () => {
      const locked = new ManifestMerger(null);
      expect(locked.canMerge('manifest.enc')).toBe(false);
      expect(locked.canMerge('vault.json')).toBe(true);
      const data = await encryptJson({ version: 1, items: [] });
      await expect(locked.merge('manifest.enc', data, data)).rejects.toThrow('no key');
    });

    it('throws rather than silently picking a side for an unmergeable path', async () => {
      // The engine checks canMerge first, so getting here is a caller bug.
      // Returning the primary would hide it behind a silent overwrite.
      const primary = new TextEncoder().encode('primary-data').buffer as ArrayBuffer;
      const backup = new TextEncoder().encode('backup-data').buffer as ArrayBuffer;

      await expect(merger.merge('unknown.bin', primary, backup)).rejects.toThrow(
        'cannot merge',
      );
    });
  });
});
