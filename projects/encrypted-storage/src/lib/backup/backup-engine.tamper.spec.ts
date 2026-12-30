import { generateOwnerKey, importSigner, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher } from '../crypto/vault-cipher';
import { signMeta } from '../sharing/vault-trust';
import { BackupEngine, type WriteLock } from './backup-engine';
import { BackupManifest, MassDeletionChoice, TRASH_RETENTION_MS, VAULT_TRASH_DIR } from './backup.types';
import { sha256Hex } from './hash';
import { ManifestMerger } from './manifest-merger';
import { VaultFileVerifier } from './vault-file-verifier';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';

/**
 * The sync engine against a backup that someone else controls. The backup
 * tampers, rolls back and deletes; the vault must come through each case with
 * its data.
 */

const VAULT_ID = 'vault-1';
const asHandle = (d: InMemoryDirectoryHandle) => d as unknown as FileSystemDirectoryHandle;
const bytes = (b: ArrayBufferLike) => new Uint8Array(b as ArrayBuffer);

function emptyManifest(): BackupManifest {
  return { version: 1, vaultId: VAULT_ID, backupType: 'test', files: {}, lastSyncedAt: '' };
}

describe('BackupEngine against a hostile backup', () => {
  afterEach(() => vi.restoreAllMocks());

  let cipher: VaultCipher;
  let ownerKey: OwnerPublicKey;
  let signer: CryptoKey;
  let primary: InMemoryDirectoryHandle;
  let backup: InMemoryDirectoryHandle;
  let manifest: BackupManifest;

  beforeEach(async () => {
    cipher = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
    const key = await generateOwnerKey();
    ownerKey = publicOf(key);
    signer = await importSigner(key);
    primary = new InMemoryDirectoryHandle('primary');
    backup = new InMemoryDirectoryHandle('backup');
    manifest = emptyManifest();
  });

  function engine(
    opts: {
      readOnly?: boolean;
      dir?: InMemoryDirectoryHandle;
      manifest?: BackupManifest;
      lock?: WriteLock;
      cipher?: VaultCipher;
      store?: (manifest: BackupManifest) => Promise<void>;
    } = {},
  ): BackupEngine {
    return new BackupEngine(
      asHandle(opts.dir ?? primary),
      asHandle(backup),
      opts.manifest ?? manifest,
      false,
      !!opts.readOnly,
      new ManifestMerger(opts.cipher ?? cipher, ownerKey),
      new VaultFileVerifier(opts.cipher ?? cipher, ownerKey),
      opts.lock,
      opts.store,
    );
  }

  const sync = (massDeletion?: MassDeletionChoice) => engine().sync(undefined, { massDeletion });

  async function vaultInfo(extra: Record<string, unknown> = {}): Promise<string> {
    const meta = { version: 4 as const, id: VAULT_ID, keyId: 'k-1', name: 'Papers', ownerKey, ...extra };
    return JSON.stringify({ ...meta, metaSig: await signMeta(signer, meta as never), keys: [] });
  }

  async function encManifest(items: { id: string; updatedAt: string; deletedAt?: string }[]) {
    return bytes(await cipher.sealJson('manifest', 'manifest.enc', { version: 1, items }));
  }

  async function readManifest(dir: InMemoryDirectoryHandle): Promise<string[]> {
    const data = await (await (await dir.getFileHandle('manifest.enc')).getFile()).arrayBuffer();
    const m = await cipher.openJson(purposeOfFile('manifest.enc'), 'manifest.enc', bytes(data));
    return m.items.map((i: { id: string; deletedAt?: string }) => (i.deletedAt ? `-${i.id}` : i.id)).sort();
  }

  const docBytes = async (id: string, text = `document ${id}`) =>
    bytes(await cipher.seal('doc', id, new TextEncoder().encode(text)));

  async function docs(dir: InMemoryDirectoryHandle): Promise<InMemoryDirectoryHandle> {
    return dir.getDirectoryHandle('docs', { create: true });
  }

  async function readBytes(dir: InMemoryDirectoryHandle, name: string): Promise<Uint8Array> {
    return bytes(await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer());
  }

  /** Saves over a file the way an app does: through its handle, as a run that holds one sees it. */
  async function save(dir: InMemoryDirectoryHandle, name: string, data: Uint8Array): Promise<void> {
    const writable = await (await dir.getFileHandle(name)).createWritable();
    await writable.write(data);
    await writable.close();
  }

  /** The entries of an index, by id. */
  async function entries(dir: InMemoryDirectoryHandle): Promise<Map<string, Record<string, string>>> {
    const data = bytes((await readBytes(dir, 'manifest.enc')).buffer);
    const m = await cipher.openJson('manifest', 'manifest.enc', data);
    return new Map(m.items.map((i: { id: string }) => [i.id, i]));
  }

  /** A vault with `n` documents, synced once so the backup matches it. */
  async function syncedVault(n = 2): Promise<void> {
    primary.addFile('vault.json', await vaultInfo());
    const ids = Array.from({ length: n }, (_, i) => `d${i}`);
    primary.addFile('manifest.enc', await encManifest(ids.map((id) => ({ id, updatedAt: '2026-01-01' }))));
    const d = await docs(primary);
    for (const id of ids) d.addFile(`${id}.enc`, await docBytes(id));
    const first = await sync();
    expect(first.errors).toEqual([]);
  }

  /** The files under this vault's trash, as `<path>` without the run folder. */
  async function trashed(): Promise<string[]> {
    const out: string[] = [];
    const walk = async (dir: InMemoryDirectoryHandle, prefix: string) => {
      for await (const [name, entry] of dir) {
        const path = prefix ? `${prefix}/${name}` : name;
        if (entry.kind === 'file') out.push(path);
        else await walk(entry as InMemoryDirectoryHandle, path);
      }
    };
    const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR).catch(() => null);
    if (!trash) return out;
    for await (const [, run] of trash) await walk(run as InMemoryDirectoryHandle, '');
    return out.sort();
  }

  describe('tampering', () => {
    it('does not take in an altered document, and puts the vault copy back in its place', async () => {
      await syncedVault();
      const original = await readBytes(await docs(primary), 'd0.enc');
      const altered = original.slice();
      altered[altered.length - 1] ^= 1;
      (await docs(backup)).addFile('d0.enc', altered);

      const result = await sync();

      // The vault's copy is the one last synced and it opens: the backup's is the damaged one.
      expect(result.rejected).toEqual([]);
      expect(result.pulled).toEqual([]);
      expect(result.pushed).toEqual(['docs/d0.enc']);
      expect(await readBytes(await docs(primary), 'd0.enc')).toEqual(original);
      expect(await readBytes(await docs(backup), 'd0.enc')).toEqual(original);
      expect((await sync()).pushed).toEqual([]);
    });

    it('puts back a document swapped for another one of the same vault', async () => {
      await syncedVault();
      const d0 = await readBytes(await docs(primary), 'd0.enc');
      (await docs(backup)).addFile('d0.enc', await readBytes(await docs(primary), 'd1.enc'));

      const result = await sync();

      expect(result.rejected).toEqual([]);
      expect(await readBytes(await docs(primary), 'd0.enc')).toEqual(d0);
      expect(await readBytes(await docs(backup), 'd0.enc')).toEqual(d0);
    });

    it('leaves an altered document alone when the vault copy does not open either', async () => {
      await syncedVault();
      const altered = (await readBytes(await docs(primary), 'd0.enc')).slice();
      altered[altered.length - 1] ^= 1;
      (await docs(backup)).addFile('d0.enc', altered);
      // This run cannot open the vault's copy, so it cannot tell which is the good one.
      const other = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);

      const result = await new BackupEngine(
        asHandle(primary),
        asHandle(backup),
        manifest,
        false,
        false,
        undefined,
        new VaultFileVerifier(other, ownerKey),
      ).sync();

      expect(result.rejected).toContain('docs/d0.enc');
      expect(await readBytes(await docs(backup), 'd0.enc')).toEqual(altered);
    });

    it('does not let in a new document from another vault', async () => {
      await syncedVault();
      const stampBefore = (manifest.lastSyncedAt = 'before');
      const foreign = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
      (await docs(backup)).addFile('planted.enc', bytes(await foreign.seal('doc', 'planted', new Uint8Array(8))));

      const result = await sync();

      expect(result.rejected).toEqual(['docs/planted.enc']);
      expect((await docs(primary)).hasFile('planted.enc')).toBe(false);
      // Not stamped as a clean run, and still rejected the next time.
      expect(manifest.lastSyncedAt).toBe(stampBefore);
      expect((await sync()).rejected).toEqual(['docs/planted.enc']);
    });

    it('does not replace an index in the backup that it cannot open', async () => {
      await syncedVault(1);
      const stampBefore = (manifest.lastSyncedAt = 'before');
      // The backup's index is the one last synced, under a key this run does not
      // hold: the vault folder was put back from before a key change.
      const later = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
      const theirs = bytes(
        await later.sealJson('manifest', 'manifest.enc', {
          version: 1,
          items: [
            { id: 'd0', updatedAt: '2026-01-01' },
            { id: 'theirs', updatedAt: '2026-03-01' },
          ],
        }),
      );
      backup.addFile('manifest.enc', theirs);
      manifest.files['manifest.enc'] = { baseSha256: await sha256Hex(theirs.buffer as ArrayBuffer), size: theirs.byteLength };
      primary.addFile(
        'manifest.enc',
        await encManifest([
          { id: 'd0', updatedAt: '2026-01-01' },
          { id: 'mine', updatedAt: '2026-03-01' },
        ]),
      );

      const result = await sync();

      expect(result.rejected).toEqual(['manifest.enc']);
      expect(result.pushed).toEqual([]);
      expect(await readBytes(backup, 'manifest.enc')).toEqual(theirs);
      expect(manifest.lastSyncedAt).toBe(stampBefore);
    });

    it('does not let in a file a vault never holds', async () => {
      await syncedVault();
      backup.addFile('index.html', '<script>alert(1)</script>');

      const result = await sync();

      expect(result.rejected).toEqual(['index.html']);
      expect(primary.hasFile('index.html')).toBe(false);
    });

    it('rejects a document re-encoded as the manifest', async () => {
      await syncedVault();
      const before = await readManifest(primary);
      backup.addFile('manifest.enc', await readBytes(await docs(primary), 'd0.enc'));

      const result = await sync();

      expect(result.rejected).toEqual(['manifest.enc']);
      expect(await readManifest(primary)).toEqual(before);
    });

    it('rejects a vault.json the owner did not sign', async () => {
      await syncedVault();
      const mine = await primary.readFile('vault.json');
      const forged = JSON.parse(await vaultInfo());
      forged.name = 'Pwned';
      backup.addFile('vault.json', JSON.stringify(forged));

      const result = await sync();

      expect(result.rejected).toEqual(['vault.json']);
      expect(await primary.readFile('vault.json')).toBe(mine);
    });

    it('rejects a vault.json signed by another owner key', async () => {
      await syncedVault();
      const mine = await primary.readFile('vault.json');
      const other = await generateOwnerKey();
      const meta = { version: 4 as const, id: VAULT_ID, keyId: 'k-1', name: 'Papers', ownerKey: publicOf(other) };
      backup.addFile(
        'vault.json',
        JSON.stringify({ ...meta, metaSig: await signMeta(await importSigner(other), meta), keys: [] }),
      );

      const result = await sync();

      expect(result.rejected).toEqual(['vault.json']);
      expect(await primary.readFile('vault.json')).toBe(mine);
    });

    describe('a damaged vault.json that was in the backup all along', () => {
      const retired = { id: 'k-1', wrappedDek: { iv: 'AA', ciphertext: 'AA' }, retiredAt: '2026-04-01T00:00:00Z' };

      /** As after a restore: the damaged copy is the base, and the unlock has signed the vault's again. */
      async function damagedBase(mine: string): Promise<string> {
        await syncedVault();
        const damaged = JSON.stringify({ ...JSON.parse(await vaultInfo()), metaSig: 'AAAA' });
        backup.addFile('vault.json', damaged);
        const { size, lastModified } = await (await backup.getFileHandle('vault.json')).getFile();
        manifest.files['vault.json'] = {
          baseSha256: await sha256Hex(new TextEncoder().encode(damaged).buffer as ArrayBuffer),
          size,
          backupLastModified: lastModified,
        };
        primary.addFile('vault.json', mine);
        (await docs(primary)).addFile('new.enc', await docBytes('new'));
        return damaged;
      }

      it('is replaced by the vault copy, also after a key change', async () => {
        const mine = await vaultInfo({ keyId: 'k-2', retiredKeys: [retired] });
        await damagedBase(mine);

        const result = await sync();

        expect(result.rejected).toEqual([]);
        expect(await backup.readFile('vault.json')).toBe(mine);
        expect(await trashed()).toEqual(['vault.json']);
        expect((await docs(backup)).hasFile('new.enc')).toBe(true);
      });

      it('ends the run when the vault does not hold its key', async () => {
        const damaged = await damagedBase(await vaultInfo({ keyId: 'k-9' }));

        const result = await sync();

        expect(result.rejected).toEqual(['vault.json']);
        expect(await backup.readFile('vault.json')).toBe(damaged);
        // It would be under a key that the backup has no copy of.
        expect((await docs(backup)).hasFile('new.enc')).toBe(false);
      });
    });

    it('a reader still checks what it pulls', async () => {
      await syncedVault();
      const altered = (await readBytes(await docs(primary), 'd1.enc')).slice();
      altered[10] ^= 1;
      (await docs(backup)).addFile('d1.enc', altered);
      backup.addFile('notes.txt', 'planted');

      const result = await engine({ readOnly: true }).sync();

      expect(result.rejected.sort()).toEqual(['docs/d1.enc', 'notes.txt']);
      expect(primary.hasFile('notes.txt')).toBe(false);
    });
  });

  describe('rollback', () => {
    it('an old manifest put back into the backup removes nothing', async () => {
      await syncedVault(2);
      const old = await readBytes(backup, 'manifest.enc');
      // The vault moves on: a third document, and d0 deleted.
      primary.addFile(
        'manifest.enc',
        await encManifest([
          { id: 'd0', updatedAt: '2026-02-01', deletedAt: '2026-02-01' },
          { id: 'd1', updatedAt: '2026-01-01' },
          { id: 'd2', updatedAt: '2026-02-01' },
        ]),
      );
      await sync();
      // Then the backup is rolled back to the old, validly encrypted copy.
      backup.addFile('manifest.enc', old);

      const result = await sync();

      expect(result.rejected).toEqual([]);
      expect(await readManifest(primary)).toEqual(['-d0', 'd1', 'd2']);
      // The backup gets the vault's copy back.
      expect(result.pushed).toContain('manifest.enc');
      expect(await readManifest(backup)).toEqual(['-d0', 'd1', 'd2']);
    });

    it('an old vault.json put back into the backup does not undo a rename', async () => {
      await syncedVault();
      const old = await backup.readFile('vault.json');
      primary.addFile('vault.json', await vaultInfo({ name: 'Taxes', renamedAt: '2026-03-01T00:00:00Z' }));
      await sync();
      backup.addFile('vault.json', old);

      const result = await sync();

      expect(result.rejected).toEqual([]);
      expect(JSON.parse(await primary.readFile('vault.json')).name).toBe('Taxes');
      expect(JSON.parse(await backup.readFile('vault.json')).name).toBe('Taxes');
    });

    describe('a vault.json from before a key change', () => {
      const retired = { id: 'k-1', wrappedDek: { iv: 'AA', ciphertext: 'AA' }, retiredAt: '2026-04-01T00:00:00Z' };

      /** Another device moved the vault to a new key, and this one followed. */
      async function rekeyed(): Promise<{ older: string; later: string }> {
        await syncedVault();
        const older = await primary.readFile('vault.json');
        const later = await vaultInfo({ keyId: 'k-2', retiredKeys: [retired] });
        backup.addFile('vault.json', later);
        await sync();
        expect(JSON.parse(await primary.readFile('vault.json')).keyId).toBe('k-2');
        return { older, later };
      }

      it('put back into the vault is not copied over the later one in the backup', async () => {
        const { older, later } = await rekeyed();
        // The vault folder is put back from an older copy: validly signed, one key behind.
        primary.addFile('vault.json', older);

        const result = await sync();

        expect(result.errors).toEqual([]);
        expect(await backup.readFile('vault.json')).toBe(later);
        // The vault gets the later one back.
        expect(JSON.parse(await primary.readFile('vault.json')).keyId).toBe('k-2');
        expect(result.pulled).toEqual(['vault.json']);
        expect(result.pushed).toEqual([]);
      });

      it('in a local mirror leaves the mirror its later one, and the run says so', async () => {
        const { older, later } = await rekeyed();
        primary.addFile('vault.json', older);

        const result = await new BackupEngine(
          asHandle(primary),
          asHandle(backup),
          manifest,
          true,
          false,
          new ManifestMerger(cipher, ownerKey),
          new VaultFileVerifier(cipher, ownerKey),
        ).sync();

        expect(await backup.readFile('vault.json')).toBe(later);
        expect(await primary.readFile('vault.json')).toBe(older);
        expect(result.damaged).toEqual(['vault.json']);
      });

      it('still uploads a change made on the same key', async () => {
        await rekeyed();
        primary.addFile(
          'vault.json',
          await vaultInfo({ keyId: 'k-2', retiredKeys: [retired], name: 'Taxes', renamedAt: '2026-05-01T00:00:00Z' }),
        );

        const result = await sync();

        expect(result.pushed).toEqual(['vault.json']);
        expect(JSON.parse(await backup.readFile('vault.json')).name).toBe('Taxes');
      });

      it('ends the run when the two keys do not know each other', async () => {
        await syncedVault();
        primary.addFile('vault.json', await vaultInfo({ keyId: 'k-9' }));
        (await docs(primary)).addFile('new.enc', await docBytes('new'));
        const theirs = await backup.readFile('vault.json');

        const result = await sync();

        expect(result.errors).toEqual(['vault.json']);
        expect(await backup.readFile('vault.json')).toBe(theirs);
        expect((await docs(backup)).hasFile('new.enc')).toBe(false);
      });
    });

    it('merges an index with what the app saved while the run was under way', async () => {
      await syncedVault(1);
      const d0 = { id: 'd0', updatedAt: '2026-01-01' };
      primary.addFile('manifest.enc', await encManifest([d0, { id: 'a', updatedAt: '2026-02-01' }]));
      backup.addFile('manifest.enc', await encManifest([d0, { id: 'b', updatedAt: '2026-02-01' }]));
      // The app's save holds the lock first; the run's turn comes after it.
      let turns = 0;
      const lock: WriteLock = async (task) => {
        if (!turns++) {
          const saved = [d0, { id: 'a', updatedAt: '2026-02-01' }, { id: 'c', updatedAt: '2026-02-02' }];
          await save(primary, 'manifest.enc', await encManifest(saved));
        }
        return task();
      };

      const result = await engine({ lock }).sync();

      expect(turns).toBeGreaterThan(0);
      expect(result.merged).toEqual(['manifest.enc']);
      expect(await readManifest(primary)).toEqual(['a', 'b', 'c', 'd0']);
      expect(await readManifest(backup)).toEqual(['a', 'b', 'c', 'd0']);
    });

    it('merges with an index the app saved where the vault had none', async () => {
      await syncedVault(1);
      // The vault lost its index; the backup still has it.
      await primary.removeEntry('manifest.enc');
      const lock: WriteLock = async (task) => {
        if (!primary.hasFile('manifest.enc')) {
          primary.addFile('manifest.enc', await encManifest([{ id: 'fresh', updatedAt: '2026-02-01' }]));
        }
        return task();
      };

      await engine({ lock }).sync();

      expect(await readManifest(primary)).toEqual(['d0', 'fresh']);
    });

    it('a manifest another device extended is taken as it is, with no upload back', async () => {
      await syncedVault(1);
      primary.addFile('manifest.enc', await encManifest([{ id: 'd0', updatedAt: '2026-01-01' }]));
      await sync();
      // Another device adds d1 and uploads its manifest: a superset of ours.
      const theirs = await encManifest([
        { id: 'd0', updatedAt: '2026-01-01' },
        { id: 'd1', updatedAt: '2026-02-01' },
      ]);
      backup.addFile('manifest.enc', theirs);

      const result = await sync();

      expect(result.pulled).toEqual(['manifest.enc']);
      expect(result.pushed).toEqual([]);
      expect(await readBytes(primary, 'manifest.enc')).toEqual(theirs);
    });

    it('two devices adding at once converge in one round, then stay quiet', async () => {
      await syncedVault(1);
      const other = new InMemoryDirectoryHandle('other');
      const otherManifest = emptyManifest();
      // The other device starts as a copy of the backup.
      other.addFile('vault.json', await backup.readFile('vault.json'));
      other.addFile('manifest.enc', await readBytes(backup, 'manifest.enc'));
      (await docs(other)).addFile('d0.enc', await readBytes(await docs(backup), 'd0.enc'));
      await engine({ dir: other, manifest: otherManifest }).sync();

      primary.addFile('manifest.enc', await encManifest([{ id: 'd0', updatedAt: '2026-01-01' }, { id: 'a', updatedAt: '2026-02-01' }]));
      other.addFile('manifest.enc', await encManifest([{ id: 'd0', updatedAt: '2026-01-01' }, { id: 'b', updatedAt: '2026-02-01' }]));

      await sync(); // pushes a
      const merge = await engine({ dir: other, manifest: otherManifest }).sync(); // merges a + b
      expect(merge.merged).toEqual(['manifest.enc']);
      const settle = await sync(); // takes the union as it is
      expect(settle.pushed).toEqual([]);

      const quietA = await sync();
      const quietB = await engine({ dir: other, manifest: otherManifest }).sync();
      for (const r of [quietA, quietB]) {
        expect([...r.pushed, ...r.pulled, ...r.merged]).toEqual([]);
      }
      expect(await readManifest(primary)).toEqual(['a', 'b', 'd0']);
      expect(await readManifest(other)).toEqual(['a', 'b', 'd0']);
    });
  });

  describe('deletions', () => {
    /** Another device deleted these: their files are gone, and the backup's index says so. */
    async function deleteInBackup(...ids: string[]): Promise<void> {
      const data = bytes((await readBytes(backup, 'manifest.enc')).buffer);
      const m = await cipher.openJson('manifest', 'manifest.enc', data);
      const at = '2030-01-01T00:00:00.000Z';
      backup.addFile(
        'manifest.enc',
        await encManifest(
          m.items.map((i: { id: string }) => (ids.includes(i.id) ? { ...i, updatedAt: at, deletedAt: at } : i)),
        ),
      );
      for (const id of ids) await (await docs(backup)).removeEntry(`${id}.enc`);
    }

    it('moves a file the backup deleted into the trash instead of deleting it', async () => {
      await syncedVault(4);
      const d1 = await readBytes(await docs(primary), 'd1.enc');
      await deleteInBackup('d1');

      const result = await sync();

      expect(result.trashed).toEqual(['docs/d1.enc']);
      expect((await docs(primary)).hasFile('d1.enc')).toBe(false);
      expect(await trashed()).toEqual(['docs/d1.enc']);
      const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR);
      for await (const [, run] of trash) {
        const copy = await readBytes(await (run as InMemoryDirectoryHandle).getDirectoryHandle('docs'), 'd1.enc');
        expect(copy).toEqual(d1);
      }
    });

    it('puts back an index file the backup lost instead of trashing the index', async () => {
      await syncedVault(4);
      const before = await readManifest(primary);
      await backup.removeEntry('manifest.enc');

      const result = await sync();

      expect(result.trashed).toEqual([]);
      expect(await readManifest(primary)).toEqual(before);
      expect(await readManifest(backup)).toEqual(before);
    });

    it('a reader keeps an index file the backup lost', async () => {
      await syncedVault(4);
      const before = await readManifest(primary);
      await backup.removeEntry('manifest.enc');

      const result = await engine({ readOnly: true }).sync();

      expect(result.trashed).toEqual([]);
      expect(result.errors).toEqual([]);
      expect(await readManifest(primary)).toEqual(before);
      expect(backup.hasFile('manifest.enc')).toBe(false);
    });

    it('never backs up the trash', async () => {
      await syncedVault(4);
      await deleteInBackup('d1');
      await sync();

      await sync();

      await expect(backup.getDirectoryHandle(VAULT_TRASH_DIR)).rejects.toThrow();
    });

    it('moves a document the backup overwrote into the trash', async () => {
      await syncedVault();
      const mine = await readBytes(await docs(primary), 'd0.enc');
      (await docs(backup)).addFile('d0.enc', await docBytes('d0', 'a newer scan'));

      const result = await sync();

      expect(result.pulled).toEqual(['docs/d0.enc']);
      expect(await trashed()).toEqual(['docs/d0.enc']);
      expect(await readBytes(await docs(primary), 'd0.enc')).not.toEqual(mine);
    });

    describe('a mass deletion in the backup', () => {
      const IDS = Array.from({ length: 12 }, (_, i) => `d${i}`);

      async function allDeleted(): Promise<void> {
        await syncedVault(12);
        await deleteInBackup(...IDS);
      }

      it('nobody asked for is undone: the backup gets the files back', async () => {
        await syncedVault(12);
        // Everything but vault.json: the folder still looks like the vault.
        await backup.removeEntry('docs');
        await backup.removeEntry('manifest.enc');

        const result = await sync();

        expect(result.held).toEqual([]);
        expect(result.trashed).toEqual([]);
        expect(result.pushed.length).toBe(13);
        expect((await docs(backup)).hasFile('d11.enc')).toBe(true);
        expect(await readManifest(backup)).toHaveLength(12);
      });

      it('is held for the user, and the vault keeps everything', async () => {
        await allDeleted();
        const stampBefore = (manifest.lastSyncedAt = 'before');

        const result = await sync();

        expect(result.held.length).toBe(12);
        expect(result.trashed).toEqual([]);
        // The index waits as well: nothing is marked as deleted before the user answered.
        expect(await readManifest(primary)).toEqual([...IDS].sort());
        expect((await docs(primary)).hasFile('d11.enc')).toBe(true);
        expect(manifest.lastSyncedAt).toBe(stampBefore);
        // Asked again on the next run, not forgotten.
        expect((await sync()).held.length).toBe(12);
        expect(await readManifest(primary)).toEqual([...IDS].sort());
      });

      it('held does not keep a new document out of the backup', async () => {
        await allDeleted();
        (await docs(primary)).addFile('new.enc', await docBytes('new'));

        const result = await sync();

        expect(result.pushed).toEqual(['docs/new.enc']);
      });

      it('"keep" puts the vault\'s files back into the backup', async () => {
        await allDeleted();

        const result = await sync('keep');

        expect(result.held).toEqual([]);
        expect(result.pushed.length).toBe(12);
        expect((await docs(backup)).hasFile('d11.enc')).toBe(true);
        expect([...(await sync()).pushed, ...(await sync()).pulled]).toEqual([]);
      });

      it('"keep" brings the documents back in the index, on both sides', async () => {
        await allDeleted();

        await sync('keep');

        for (const side of [primary, backup]) {
          expect(await readManifest(side)).toEqual([...IDS].sort());
          const d3 = (await entries(side)).get('d3')!;
          expect(d3['deletedAt']).toBeUndefined();
          expect(d3['restoredAt'] > '2030-01-01T00:00:00.000Z').toBe(true);
        }
      });

      it('"keep" still holds when the run does not get as far as the index', async () => {
        await allDeleted();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        let failed = false;
        const failing: WriteLock = async (task) => {
          if (failed) return task();
          failed = true;
          throw new Error('interrupted');
        };

        const first = await engine({ lock: failing }).sync(undefined, { massDeletion: 'keep' });
        expect(first.errors).toEqual(['manifest.enc']);
        expect(manifest.revive?.length).toBe(12);
        // The next run is an ordinary one: nobody is asked again.
        const second = await sync();

        expect(second.held).toEqual([]);
        expect(second.trashed).toEqual([]);
        expect(await readManifest(primary)).toEqual([...IDS].sort());
        expect(await readManifest(backup)).toEqual([...IDS].sort());
        expect(manifest.revive).toBeUndefined();
      });

      it('"keep" is stored before the first file is put back', async () => {
        await allDeleted();
        let stored: BackupManifest | null = null;
        const store = async (m: BackupManifest) => {
          expect((await docs(backup)).hasFile('d0.enc')).toBe(false);
          stored = structuredClone(m);
        };

        // The app is closed once the files are up: what the run knew is gone, the stored manifest is not.
        const closed: WriteLock = () => new Promise(() => {});
        void engine({ lock: closed, store }).sync(undefined, { massDeletion: 'keep' });
        await vi.waitFor(async () => expect((await docs(backup)).hasFile('d9.enc')).toBe(true));
        await vi.waitFor(async () => expect((await docs(backup)).hasFile('d11.enc')).toBe(true));
        expect(stored!.revive?.length).toBe(12);
        const second = await engine({ manifest: stored! }).sync();

        expect(second.trashed).toEqual([]);
        expect(await readManifest(primary)).toEqual([...IDS].sort());
        expect(await readManifest(backup)).toEqual([...IDS].sort());
      });

      it('"keep" does not bring back a document the user deletes before the index is done', async () => {
        await allDeleted();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        const failing: WriteLock = async () => {
          throw new Error('interrupted');
        };
        await engine({ lock: failing }).sync(undefined, { massDeletion: 'keep' });
        const at = new Date().toISOString();
        const items = [...(await entries(primary)).values()] as unknown as { id: string; updatedAt: string }[];
        await save(
          primary,
          'manifest.enc',
          await encManifest(items.map((i) => (i.id === 'd3' ? { ...i, updatedAt: at, deletedAt: at } : i))),
        );
        await (await docs(primary)).removeEntry('d3.enc');

        await sync();

        const expected = IDS.map((id) => (id === 'd3' ? '-d3' : id)).sort();
        expect(await readManifest(primary)).toEqual(expected);
        expect(await readManifest(backup)).toEqual(expected);
        expect((await docs(backup)).hasFile('d3.enc')).toBe(false);
        expect((await docs(backup)).hasFile('d4.enc')).toBe(true);
      });

      it('"keep" still holds when the files could not be put back at first', async () => {
        await allDeleted();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        (await docs(backup)).failWrites(new Error('offline'));

        const first = await sync('keep');
        expect(first.errors.length).toBe(12);
        (await docs(backup)).failWrites(null);
        const second = await sync();

        expect(second.held).toEqual([]);
        expect(second.trashed).toEqual([]);
        expect((await docs(primary)).hasFile('d11.enc')).toBe(true);
        expect((await docs(backup)).hasFile('d11.enc')).toBe(true);
        expect(await readManifest(primary)).toEqual([...IDS].sort());
      });

      it('"keep" holds on a device that still has the deletions', async () => {
        await allDeleted();
        // The device that deleted them: its index marks them, and its files are gone.
        const other = new InMemoryDirectoryHandle('other');
        const otherManifest = emptyManifest();
        other.addFile('vault.json', await backup.readFile('vault.json'));
        other.addFile('manifest.enc', await readBytes(backup, 'manifest.enc'));
        await engine({ dir: other, manifest: otherManifest }).sync();
        expect(await readManifest(other)).toEqual(IDS.map((id) => `-${id}`).sort());

        await sync('keep');
        await engine({ dir: other, manifest: otherManifest }).sync();

        expect(await readManifest(other)).toEqual([...IDS].sort());
        expect((await docs(other)).hasFile('d11.enc')).toBe(true);
        // And its old index does not delete them again anywhere.
        await sync();
        expect(await readManifest(primary)).toEqual([...IDS].sort());
        expect((await docs(primary)).hasFile('d11.enc')).toBe(true);
      });

      it('"apply" carries the deletions over, into the trash', async () => {
        await allDeleted();

        const result = await sync('apply');

        expect(result.trashed.length).toBe(12);
        expect((await docs(primary)).hasFile('d11.enc')).toBe(false);
        expect(await trashed()).toContain('docs/d11.enc');
        // The index itself is never deleted, only merged.
        expect(await readManifest(primary)).toEqual(IDS.map((id) => `-${id}`).sort());
      });

      it('"apply" removes only what an index marks as deleted', async () => {
        await syncedVault(24);
        primary.addFile('notes.enc', bytes(await cipher.seal('file', 'notes.enc', new Uint8Array(8))));
        await sync();
        // Twelve deleted on another device; twelve more, and a file of the app, just gone.
        await deleteInBackup(...IDS);
        for (let i = 12; i < 24; i++) await (await docs(backup)).removeEntry(`d${i}.enc`);
        await backup.removeEntry('notes.enc');

        const result = await sync('apply');

        expect(result.trashed.length).toBe(12);
        expect((await docs(primary)).hasFile('d3.enc')).toBe(false);
        expect((await docs(primary)).hasFile('d20.enc')).toBe(true);
        expect((await docs(backup)).hasFile('d20.enc')).toBe(true);
        expect(primary.hasFile('notes.enc')).toBe(true);
        expect(backup.hasFile('notes.enc')).toBe(true);
      });

      it('counts half the vault as a mass deletion too', async () => {
        await syncedVault(2); // vault.json, manifest.enc, two documents
        await deleteInBackup('d0', 'd1');

        const result = await sync();

        expect(result.held.sort()).toEqual(['docs/d0.enc', 'docs/d1.enc']);
        expect((await docs(primary)).hasFile('d0.enc')).toBe(true);
      });
    });

    describe('the trash of earlier runs', () => {
      const LONG_AGO = () => Date.now() - TRASH_RETENTION_MS - 60_000;

      /** A run's folder in the trash, named `stamp`, with one file last written at `fileTime`. */
      async function trashRun(stamp: number, fileTime: number): Promise<InMemoryDirectoryHandle> {
        const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR, { create: true });
        const run = await trash.getDirectoryHandle(String(stamp), { create: true });
        const inDocs = await run.getDirectoryHandle('docs', { create: true });
        inDocs.addFile('x.enc', 'kept');
        inDocs.setFileTime('x.enc', fileTime);
        return trash;
      }

      const has = (trash: InMemoryDirectoryHandle, stamp: number) =>
        trash.getDirectoryHandle(String(stamp)).then(
          () => true,
          () => false,
        );

      it('is purged once name, files and first sighting are all past the retention period', async () => {
        await syncedVault();
        const old = LONG_AGO();
        const recent = Date.now() - 60_000;
        const trash = await trashRun(old, old);
        await trashRun(recent, recent);
        manifest.trashSeen = { [old]: old, [recent]: recent };

        await sync();

        expect(await has(trash, old)).toBe(false);
        expect(await has(trash, recent)).toBe(true);
        expect(Object.keys(manifest.trashSeen!)).toEqual([String(recent)]);
      });

      it('is kept when its name says old but its files were written lately', async () => {
        await syncedVault();
        const old = LONG_AGO();
        const trash = await trashRun(old, Date.now() - 60_000);
        manifest.trashSeen = { [old]: old };

        await sync();

        expect(await has(trash, old)).toBe(true);
      });

      it('is kept for the full period from the first run that sees it', async () => {
        await syncedVault();
        // Made while the clock was set back: name and files both say long ago.
        const old = LONG_AGO();
        const trash = await trashRun(old, old);

        await sync();
        await sync();

        expect(await has(trash, old)).toBe(true);
        expect(manifest.trashSeen![old]).toBeGreaterThan(Date.now() - 60_000);
      });

      it('is kept while the clock is behind the newest run', async () => {
        await syncedVault();
        const old = LONG_AGO();
        const ahead = Date.now() + 24 * 60 * 60 * 1000;
        const trash = await trashRun(old, old);
        await trashRun(ahead, old);
        manifest.trashSeen = { [old]: old, [ahead]: old };

        await sync();

        expect(await has(trash, old)).toBe(true);
        expect(await has(trash, ahead)).toBe(true);
      });
    });

    it('keeps the backup copy it replaces in the trash, and the run does not count as clean', async () => {
      await syncedVault();
      const stampBefore = (manifest.lastSyncedAt = 'before');
      // Both sides changed a document: nothing can merge the two.
      const theirs = await docBytes('d0', 'their scan');
      (await docs(primary)).addFile('d0.enc', await docBytes('d0', 'my scan'));
      (await docs(backup)).addFile('d0.enc', theirs);

      const result = await sync();

      expect(result.conflicts).toEqual(['docs/d0.enc']);
      expect(await trashed()).toEqual(['docs/d0.enc']);
      const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR);
      for await (const [, run] of trash) {
        const kept = await readBytes(await (run as InMemoryDirectoryHandle).getDirectoryHandle('docs'), 'd0.enc');
        expect(kept).toEqual(theirs);
      }
      expect(manifest.lastSyncedAt).toBe(stampBefore);
      // Settled: the next run is a clean one.
      expect((await sync()).conflicts).toEqual([]);
      expect(manifest.lastSyncedAt).not.toBe(stampBefore);
    });

    it('puts back a file of the app that the backup lost, since nothing marks it as deleted', async () => {
      await syncedVault(4);
      primary.addFile('notes.enc', bytes(await cipher.seal('file', 'notes.enc', new Uint8Array(8))));
      await sync();
      await backup.removeEntry('notes.enc');

      const result = await sync();

      expect(result.trashed).toEqual([]);
      expect(primary.hasFile('notes.enc')).toBe(true);
      expect(backup.hasFile('notes.enc')).toBe(true);
    });

    it('gets back a file of the app that the vault lost', async () => {
      await syncedVault(4);
      primary.addFile('notes.enc', bytes(await cipher.seal('file', 'notes.enc', new Uint8Array(8))));
      await sync();
      await primary.removeEntry('notes.enc');

      await sync();

      expect(primary.hasFile('notes.enc')).toBe(true);
      expect(backup.hasFile('notes.enc')).toBe(true);
    });
  });
});
