import { generateOwnerKey, importSigner, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher } from '../crypto/vault-cipher';
import { signMeta } from '../sharing/vault-trust';
import { BackupEngine } from './backup-engine';
import { BackupManifest, MassDeletionChoice, TRASH_RETENTION_MS, VAULT_TRASH_DIR } from './backup.types';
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
    opts: { readOnly?: boolean; dir?: InMemoryDirectoryHandle; manifest?: BackupManifest } = {},
  ): BackupEngine {
    return new BackupEngine(
      asHandle(opts.dir ?? primary),
      asHandle(backup),
      opts.manifest ?? manifest,
      false,
      !!opts.readOnly,
      new ManifestMerger(cipher, ownerKey),
      new VaultFileVerifier(cipher, ownerKey),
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
    it('rejects an altered document and leaves the vault copy alone', async () => {
      await syncedVault();
      const stampBefore = (manifest.lastSyncedAt = 'before');
      const original = await readBytes(await docs(primary), 'd0.enc');
      const altered = original.slice();
      altered[altered.length - 1] ^= 1;
      (await docs(backup)).addFile('d0.enc', altered);

      const result = await sync();

      expect(result.rejected).toEqual(['docs/d0.enc']);
      expect(result.pulled).toEqual([]);
      expect(await readBytes(await docs(primary), 'd0.enc')).toEqual(original);
      // Not stamped as a clean run, and still rejected the next time.
      expect(manifest.lastSyncedAt).toBe(stampBefore);
      expect((await sync()).rejected).toEqual(['docs/d0.enc']);
    });

    it('rejects a document swapped for another one of the same vault', async () => {
      await syncedVault();
      const d0 = await readBytes(await docs(primary), 'd0.enc');
      (await docs(backup)).addFile('d0.enc', await readBytes(await docs(primary), 'd1.enc'));

      const result = await sync();

      expect(result.rejected).toEqual(['docs/d0.enc']);
      expect(await readBytes(await docs(primary), 'd0.enc')).toEqual(d0);
    });

    it('does not let in a new document from another vault', async () => {
      await syncedVault();
      const foreign = await VaultCipher.create(crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
      (await docs(backup)).addFile('planted.enc', bytes(await foreign.seal('doc', 'planted', new Uint8Array(8))));

      const result = await sync();

      expect(result.rejected).toEqual(['docs/planted.enc']);
      expect((await docs(primary)).hasFile('planted.enc')).toBe(false);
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
        expect(await readManifest(primary)).toHaveLength(12);
        expect((await docs(primary)).hasFile('d11.enc')).toBe(true);
        expect(manifest.lastSyncedAt).toBe(stampBefore);
        // Asked again on the next run, not forgotten.
        expect((await sync()).held.length).toBe(12);
      });

      it('"keep" puts the vault\'s files back into the backup', async () => {
        await allDeleted();

        const result = await sync('keep');

        expect(result.held).toEqual([]);
        expect(result.pushed.length).toBe(12);
        expect((await docs(backup)).hasFile('d11.enc')).toBe(true);
        expect([...(await sync()).pushed, ...(await sync()).pulled]).toEqual([]);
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

      it('counts half the vault as a mass deletion too', async () => {
        await syncedVault(2); // vault.json, manifest.enc, two documents
        await deleteInBackup('d0', 'd1');

        const result = await sync();

        expect(result.held.sort()).toEqual(['docs/d0.enc', 'docs/d1.enc']);
        expect((await docs(primary)).hasFile('d0.enc')).toBe(true);
      });
    });

    it('purges trash older than the retention period and keeps the rest', async () => {
      await syncedVault();
      const trash = await primary.getDirectoryHandle(VAULT_TRASH_DIR, { create: true });
      const old = String(Date.now() - TRASH_RETENTION_MS - 60_000);
      const recent = String(Date.now() - 60_000);
      (await trash.getDirectoryHandle(old, { create: true })).addFile('x.enc', 'old');
      (await trash.getDirectoryHandle(recent, { create: true })).addFile('y.enc', 'recent');

      await sync();

      await expect(trash.getDirectoryHandle(old)).rejects.toThrow();
      expect((await trash.getDirectoryHandle(recent)).hasFile('y.enc')).toBe(true);
    });
  });
});
