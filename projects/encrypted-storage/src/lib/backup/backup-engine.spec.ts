import { generateOwnerKey, importSigner, publicOf } from '../crypto/owner-signature';
import { signMeta } from '../sharing/vault-trust';
import { BackupEngine, FileMerger } from './backup-engine';
import { BackupManifest, MAX_DRIFT_ITEMS } from './backup.types';
import { ManifestMerger } from './manifest-merger';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

function emptyManifest(): BackupManifest {
  return { version: 1, vaultId: 'test', backupType: 'test', files: {}, lastSyncedAt: '' };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('BackupEngine', () => {
  let primary: InMemoryDirectoryHandle;
  let backup: InMemoryDirectoryHandle;

  beforeEach(() => {
    primary = new InMemoryDirectoryHandle('primary');
    backup = new InMemoryDirectoryHandle('backup');
  });

  // -------------------------------------------------------------------------
  // Folders shared by a third-party sync client
  // -------------------------------------------------------------------------

  describe('external sync artifacts', () => {
    function engineFor(manifest: BackupManifest): BackupEngine {
      return new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
      );
    }

    it('should not copy a sync client\'s bookkeeping into the backup', async () => {
      primary.addFile('doc.enc', 'real content');
      primary.addFile('.stignore', 'gdrive-token.enc');
      primary.addFile('.DS_Store', 'junk');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed).toEqual(['doc.enc']);
      expect(backup.hasFile('.stignore')).toBe(false);
      expect(backup.hasFile('.DS_Store')).toBe(false);
    });

    it('should not descend into a version-history directory', async () => {
      // `.stversions` can hold a copy of every blob the vault ever had —
      // walking it would push the vault's whole history into the user's cloud.
      const versions = await primary.getDirectoryHandle('.stversions', { create: true });
      versions.addFile('doc~20260902-101500.enc', 'an old copy');
      primary.addFile('doc.enc', 'current');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed).toEqual(['doc.enc']);
      expect(result.errors).toEqual([]);
      await expect(
        backup.getDirectoryHandle('.stversions', { create: false }),
      ).rejects.toThrow();
    });

    it('should not copy in-flight write temporaries', async () => {
      primary.addFile('manifest.enc.tmp-4821-7', 'half a write');
      primary.addFile('manifest.enc', 'a whole one');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed).toEqual(['manifest.enc']);
      expect(backup.hasFile('manifest.enc.tmp-4821-7')).toBe(false);
    });

    it('should not copy conflict copies to the backup', async () => {
      // They stay in the vault folder for the healer, but a conflict copy is
      // never something the cloud backup should carry.
      primary.addFile('manifest.enc', 'winner');
      primary.addFile('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', 'loser');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed).toEqual(['manifest.enc']);
      expect(backup.hasFile('manifest.sync-conflict-20260902-101500-ABCDEFG.enc')).toBe(false);
      // Still on disk where the healer will find it.
      expect(primary.hasFile('manifest.sync-conflict-20260902-101500-ABCDEFG.enc')).toBe(true);
    });

    it('should not copy the conflict copies of desktop sync clients either', async () => {
      const copies = ["manifest (Ann's conflicted copy 2026-09-02).enc", 'vault-DESKTOP-4KJ2L1M.json'];
      primary.addFile('manifest.enc', 'winner');
      for (const copy of copies) primary.addFile(copy, 'loser');
      // Not a copy of a vault file: a file like any other.
      primary.addFile('report (1).enc', 'a report');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed.sort()).toEqual(['manifest.enc', 'report (1).enc']);
      for (const copy of copies) {
        expect(backup.hasFile(copy), copy).toBe(false);
        expect(primary.hasFile(copy), copy).toBe(true);
      }
    });

    it('should forget entries recorded before these paths were excluded', async () => {
      // A vault that was already inside a sync client has the client's files in
      // its backup manifest. They are no longer walked, so without pruning
      // `inspect()` would count them as pending deletions for ever.
      const manifest = emptyManifest();
      manifest.files['.stfolder'] = { baseSha256: 'x', size: 0 };
      manifest.files['doc.enc'] = { baseSha256: 'y', size: 1 };
      primary.addFile('doc.enc', 'a');

      const engine = engineFor(manifest);
      await engine.sync();

      expect(Object.keys(engine.getManifest().files)).not.toContain('.stfolder');

      const drift = await engine.inspect({ includeRemote: true });
      expect(drift.localPending).toBe(0);
      expect(drift.remotePending).toBe(0);
    });
  });

  it('should push new files from primary to backup', async () => {
    primary.addFile('doc.enc', 'hello');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );

    const result = await engine.sync();

    expect(result.pushed).toContain('doc.enc');
    expect(result.pulled).toEqual([]);
    expect(result.errors).toEqual([]);
    expect(await backup.readFile('doc.enc')).toBe('hello');
  });

  it('should pull new files from backup to primary', async () => {
    backup.addFile('remote.enc', 'from backup');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );

    const result = await engine.sync();

    expect(result.pulled).toContain('remote.enc');
    expect(await primary.readFile('remote.enc')).toBe('from backup');
  });

  it('should push changed files when primary changed and backup matches base', async () => {
    // First sync to establish base
    primary.addFile('file.enc', 'v1');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    await engine.sync();

    // Now change primary only
    primary.addFile('file.enc', 'v2');
    const result = await engine.sync();

    expect(result.pushed).toContain('file.enc');
    expect(await backup.readFile('file.enc')).toBe('v2');
  });

  it('should pull changed files when backup changed and primary matches base', async () => {
    // First sync to establish base
    primary.addFile('file.enc', 'v1');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    await engine.sync();

    // Now change backup only
    backup.addFile('file.enc', 'v2-remote');
    const result = await engine.sync();

    expect(result.pulled).toContain('file.enc');
    expect(await primary.readFile('file.enc')).toBe('v2-remote');
  });

  it('should resolve conflicts by primary-wins', async () => {
    // First sync to establish base
    primary.addFile('conflict.enc', 'base');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    await engine.sync();

    // Both sides change
    primary.addFile('conflict.enc', 'primary-wins');
    backup.addFile('conflict.enc', 'backup-loses');
    const result = await engine.sync();

    expect(result.pushed).toContain('conflict.enc');
    expect(await backup.readFile('conflict.enc')).toBe('primary-wins');
  });

  it('should skip excluded files (cloud provider tokens) but mirror vault.json', async () => {
    // Provider OAuth tokens are device-local and must never leave the device.
    primary.addFile('gdrive-token.enc', 'secret-token');
    // vault.json must be mirrored so the backup is self-describing and can be
    // restored on a new device (restore reads vault.json from the backup).
    primary.addFile('vault.json', '{}');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );

    const result = await engine.sync();

    expect(result.pushed).not.toContain('gdrive-token.enc');
    expect(backup.hasFile('gdrive-token.enc')).toBe(false);
    expect(result.pushed).toContain('vault.json');
    expect(backup.hasFile('vault.json')).toBe(true);
  });

  it('should delete from backup when file removed from primary', async () => {
    // Establish base with both sides having the file
    primary.addFile('old.enc', 'data');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    await engine.sync();

    expect(backup.hasFile('old.enc')).toBe(true);

    // Remove from primary — simulate by creating a new primary without the file
    const primary2 = new InMemoryDirectoryHandle('primary');
    const engine2 = new BackupEngine(
      primary2 as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      engine.getManifest(),
    );
    const result = await engine2.sync();

    expect(result.pushed).toContain('old.enc');
    expect(backup.hasFile('old.enc')).toBe(false);
  });

  it('should delete from primary when file removed from backup', async () => {
    primary.addFile('gone.enc', 'data');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    await engine.sync();

    // Remove from backup
    const backup2 = new InMemoryDirectoryHandle('backup');
    const engine2 = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup2 as unknown as FileSystemDirectoryHandle,
      engine.getManifest(),
    );
    const result = await engine2.sync();

    expect(result.pulled).toContain('gone.enc');
    expect(primary.hasFile('gone.enc')).toBe(false);
  });

  it('should push, not wipe the vault, when the backup no longer holds vault.json', async () => {
    // A manifest that outlived its backup, synced against a fresh folder: every
    // file it lists is "missing on the backup". Read as deletions, that empties
    // the vault — this is how a re-added backup once destroyed one.
    primary.addFile('vault.json', '{}');
    primary.addFile('docs/a.enc', 'a');
    primary.addFile('manifest.enc', 'm');
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      emptyManifest(),
    );
    await engine.sync();

    const fresh = new InMemoryDirectoryHandle('fresh');
    const result = await new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      fresh as unknown as FileSystemDirectoryHandle,
      engine.getManifest(),
    ).sync();

    expect(result.pulled).toEqual([]);
    expect(primary.hasFile('vault.json')).toBe(true);
    expect(primary.hasFile('manifest.enc')).toBe(true);
    expect(fresh.hasFile('vault.json')).toBe(true);
    expect(fresh.hasFile('manifest.enc')).toBe(true);
    expect(result.pushed).toContain('docs/a.enc');
  });

  it('should handle files identical on both sides (no action)', async () => {
    primary.addFile('same.enc', 'identical');
    backup.addFile('same.enc', 'identical');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );

    const result = await engine.sync();

    expect(result.pushed).toEqual([]);
    expect(result.pulled).toEqual([]);
    expect(result.errors).toEqual([]);
  });

  it('should report progress over every path, excluded files left out', async () => {
    primary.addFile('a.enc', 'a');
    primary.addFile('b.enc', 'b');
    primary.addFile('gdrive-token.enc', 'secret');
    backup.addFile('c.enc', 'c');

    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      emptyManifest(),
    );
    const reports: { done: number; total: number }[] = [];
    await engine.sync(p => reports.push(p));

    expect(reports).toEqual([
      { done: 0, total: 3 },
      { done: 1, total: 3 },
      { done: 2, total: 3 },
      { done: 3, total: 3 },
    ]);
  });

  it('should update lastSyncedAt in the manifest', async () => {
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );
    expect(manifest.lastSyncedAt).toBe('');

    await engine.sync();

    expect(manifest.lastSyncedAt).toBeTruthy();
    expect(new Date(manifest.lastSyncedAt).getTime()).not.toBeNaN();
  });

  it('should track file hashes in the manifest after sync', async () => {
    primary.addFile('tracked.enc', 'content');
    const manifest = emptyManifest();
    const engine = new BackupEngine(
      primary as unknown as FileSystemDirectoryHandle,
      backup as unknown as FileSystemDirectoryHandle,
      manifest,
    );

    await engine.sync();

    const entry = manifest.files['tracked.enc'];
    expect(entry).toBeDefined();
    expect(entry.baseSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(entry.size).toBeGreaterThan(0);
  });

  // A local-folder backup runs with protectPrimary=true: the vault
  // (primary/OPFS) is the source of truth and must never be mutated by the
  // backup, even when that folder is empty, stale, or tampered with.
  describe('protectPrimary (one-way local-folder backup)', () => {
    it('re-pushes instead of deleting from primary when the backup folder is empty', async () => {
      // Establish a base where the vault file exists on both sides.
      primary.addFile('vault-data.enc', 'secret');
      const base = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
        true,
      );
      await base.sync();
      expect(backup.hasFile('vault-data.enc')).toBe(true);

      // Reconnect to a different, empty folder while reusing the stale manifest
      // (the exact reconnect-a-different-folder scenario that previously wiped the vault).
      const emptyFolder = new InMemoryDirectoryHandle('backup');
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        emptyFolder as unknown as FileSystemDirectoryHandle,
        base.getManifest(),
        true,
      );
      const result = await engine.sync();

      // The vault file must survive and be re-pushed, never deleted.
      expect(primary.hasFile('vault-data.enc')).toBe(true);
      expect(await primary.readFile('vault-data.enc')).toBe('secret');
      expect(result.pulled).not.toContain('vault-data.enc');
      expect(result.pushed).toContain('vault-data.enc');
      expect(await emptyFolder.readFile('vault-data.enc')).toBe('secret');
    });

    it('never imports a backup-only file into primary', async () => {
      backup.addFile('stray.enc', 'not part of the vault');
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
        true,
      );

      const result = await engine.sync();

      expect(primary.hasFile('stray.enc')).toBe(false);
      expect(result.pulled).toEqual([]);
    });

    it('restores a drifted backup file from primary instead of pulling', async () => {
      primary.addFile('file.enc', 'canonical');
      const base = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
        true,
      );
      await base.sync();

      // Backup edited externally — must be overwritten from the vault, not pulled.
      backup.addFile('file.enc', 'tampered');
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        base.getManifest(),
        true,
      );
      const result = await engine.sync();

      expect(await primary.readFile('file.enc')).toBe('canonical');
      expect(await backup.readFile('file.enc')).toBe('canonical');
      expect(result.pushed).toContain('file.enc');
      expect(result.pulled).not.toContain('file.enc');
    });
  });

  // A vault opened through a reader invite runs with protectBackup=true: the
  // owner's copy is the source of truth and this side may only ever pull. The
  // provider rejects a reader's writes anyway; this keeps the client from
  // queueing work that can only fail, and from clobbering the owner's vault if
  // the permissions were ever looser than the role.
  describe('protectBackup (pull-only reader)', () => {
    function readerEngine(manifest = emptyManifest()): BackupEngine {
      return new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        false,
        true,
      );
    }

    /** Syncs once with a writable engine, so both sides share a base. */
    async function establishBase(): Promise<BackupManifest> {
      const manifest = emptyManifest();
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
      );
      await engine.sync();
      return manifest;
    }

    it('pulls new files from the owner', async () => {
      backup.addFile('theirs.enc', 'from the owner');

      const result = await readerEngine().sync();

      expect(result.pulled).toContain('theirs.enc');
      expect(await primary.readFile('theirs.enc')).toBe('from the owner');
    });

    it('never pushes a local addition', async () => {
      primary.addFile('mine.enc', 'local only');

      const result = await readerEngine().sync();

      expect(backup.hasFile('mine.enc')).toBe(false);
      expect(result.pushed).toEqual([]);
    });

    it('never pushes a local edit, and keeps counting it as pending', async () => {
      primary.addFile('shared.enc', 'v1');
      const manifest = await establishBase();

      primary.addFile('shared.enc', 'v2-local');
      const engine = readerEngine(manifest);
      const result = await engine.sync();

      expect(await backup.readFile('shared.enc')).toBe('v1');
      expect(result.pushed).toEqual([]);
      // The change is real and it is not in the backup, so drift must say so.
      expect((await engine.inspect({ includeRemote: false })).localPending).toBe(1);
    });

    it('restores a file the reader deleted locally', async () => {
      primary.addFile('shared.enc', 'owned');
      const manifest = await establishBase();

      await primary.removeEntry('shared.enc');
      const result = await readerEngine(manifest).sync();

      expect(backup.hasFile('shared.enc')).toBe(true);
      expect(await primary.readFile('shared.enc')).toBe('owned');
      expect(result.pulled).toContain('shared.enc');
    });

    it('propagates the owner\'s deletion into the reader\'s copy', async () => {
      primary.addFile('shared.enc', 'owned');
      const manifest = await establishBase();

      await backup.removeEntry('shared.enc');
      await readerEngine(manifest).sync();

      expect(primary.hasFile('shared.enc')).toBe(false);
    });

    it('takes the owner\'s copy when both sides changed', async () => {
      primary.addFile('shared.enc', 'v1');
      const manifest = await establishBase();

      primary.addFile('shared.enc', 'mine');
      backup.addFile('shared.enc', 'theirs');
      const result = await readerEngine(manifest).sync();

      expect(await primary.readFile('shared.enc')).toBe('theirs');
      expect(await backup.readFile('shared.enc')).toBe('theirs');
      expect(result.pulled).toContain('shared.enc');
      expect(result.conflicts).toEqual([]);
    });
  });

  // Structured files are indexes every device appends to. Overwriting one drops
  // whatever the other side added, which in a shared vault is routine.
  describe('merger (structured files that changed on both sides)', () => {
    /** Merges by concatenating both sides, which is enough to prove routing. */
    const merger = {
      canMerge: (path: string) => path === 'manifest.enc',
      merge: async (_path: string, a: ArrayBuffer, b: ArrayBuffer) => {
        const text = new TextDecoder().decode(a) + '+' + new TextDecoder().decode(b);
        return new TextEncoder().encode(text).buffer as ArrayBuffer;
      },
    };

    async function divergedManifest(): Promise<BackupManifest> {
      primary.addFile('manifest.enc', 'base');
      const manifest = emptyManifest();
      await new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
      ).sync();

      primary.addFile('manifest.enc', 'mine');
      backup.addFile('manifest.enc', 'theirs');
      return manifest;
    }

    it('merges both sides and leaves them identical', async () => {
      const manifest = await divergedManifest();

      const result = await new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        false,
        false,
        merger,
      ).sync();

      expect(result.merged).toContain('manifest.enc');
      expect(await primary.readFile('manifest.enc')).toBe('mine+theirs');
      expect(await backup.readFile('manifest.enc')).toBe('mine+theirs');
      expect(result.conflicts).toEqual([]);
    });

    it('settles: a second run finds nothing left to do', async () => {
      const manifest = await divergedManifest();
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        false,
        false,
        merger,
      );
      await engine.sync();

      const second = await engine.sync();

      expect(second.merged).toEqual([]);
      expect(second.pushed).toEqual([]);
      expect(second.pulled).toEqual([]);
    });

    it('reports a conflict rather than silently overwriting an unmergeable file', async () => {
      // A document blob: opaque, and write-once in normal operation, so the
      // merger does not claim it. Divergence here means something outside the
      // app touched the vault, and that must not read as a clean backup.
      primary.addFile('blob.enc', 'v1');
      const manifest = emptyManifest();
      await new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
      ).sync();

      primary.addFile('blob.enc', 'mine');
      backup.addFile('blob.enc', 'theirs');
      const result = await new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        false,
        false,
        merger,
      ).sync();

      // The vault's copy still wins — but the run says so instead of looking clean.
      expect(result.conflicts).toContain('blob.enc');
      expect(await backup.readFile('blob.enc')).toBe('mine');
    });

    it('does not merge into a protected primary — a local mirror stays one-way', async () => {
      const manifest = await divergedManifest();

      const result = await new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        true,
        false,
        merger,
      ).sync();

      expect(result.merged).toEqual([]);
      expect(await primary.readFile('manifest.enc')).toBe('mine');
      expect(await backup.readFile('manifest.enc')).toBe('mine');
    });

    // vault.json copies the merger must not combine — a different DEK, or a
    // format from a newer LOX — are reported against the path, and the run
    // carries on with both copies exactly as they were.
    for (const [label, theirs, pushed] of [
      // Files under this vault's key would be of no use to who opens the backup.
      ['name a different key', { keyId: 'k-other' }, []],
      ['come from a newer LOX', { version: 5 }, ['other.enc']],
    ] as const) {
      it(`reports, and leaves alone, vault.json copies that ${label}`, async () => {
        const key = await generateOwnerKey();
        const meta = { version: 4 as const, id: 'vault-1', keyId: 'k-1', name: 'v', ownerKey: publicOf(key) };
        const base = { ...meta, metaSig: await signMeta(await importSigner(key), meta), keys: [] };
        primary.addFile('vault.json', JSON.stringify(base));
        const manifest = emptyManifest();
        await new BackupEngine(
          primary as unknown as FileSystemDirectoryHandle,
          backup as unknown as FileSystemDirectoryHandle,
          manifest,
        ).sync();

        const mine = JSON.stringify({ ...base, name: 'mine' });
        const other = JSON.stringify({ ...base, ...theirs });
        primary.addFile('vault.json', mine);
        backup.addFile('vault.json', other);
        primary.addFile('other.enc', 'other');

        const result = await new BackupEngine(
          primary as unknown as FileSystemDirectoryHandle,
          backup as unknown as FileSystemDirectoryHandle,
          manifest,
          false,
          false,
          new ManifestMerger(null),
        ).sync();

        expect(result.errors).toEqual(['vault.json']);
        expect(result.merged).toEqual([]);
        expect(await primary.readFile('vault.json')).toBe(mine);
        expect(await backup.readFile('vault.json')).toBe(other);
        expect(result.pushed).toEqual(pushed);
      });
    }
  });

  describe('inspect', () => {
    /** Builds an engine and syncs it, so the manifest reflects a clean state. */
    async function syncedEngine(protectPrimary = false): Promise<BackupEngine> {
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
        protectPrimary,
      );
      await engine.sync();
      return engine;
    }

    it('reports nothing pending straight after a sync', async () => {
      primary.addFile('a.enc', 'one');
      primary.addFile('b.enc', 'two');
      const engine = await syncedEngine();

      const drift = await engine.inspect({ includeRemote: true });

      expect(drift).toEqual({ localPending: 0, remotePending: 0, oldestPendingAt: null, items: [] });
    });

    it('counts a changed primary file and reports its mtime', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      primary.addFile('a.enc', 'one-changed');
      const drift = await engine.inspect({ includeRemote: false });

      expect(drift.localPending).toBe(1);
      expect(drift.oldestPendingAt).toBeGreaterThan(0);
    });

    it('counts a file added to the vault', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      primary.addFile('new.enc', 'fresh');
      expect((await engine.inspect({ includeRemote: false })).localPending).toBe(1);
    });

    it('counts a file deleted from the vault', async () => {
      primary.addFile('a.enc', 'one');
      primary.addFile('b.enc', 'two');
      const engine = await syncedEngine();

      await primary.removeEntry('a.enc');
      const drift = await engine.inspect({ includeRemote: false });

      expect(drift.localPending).toBe(1);
      // Nothing on the primary side is dirty, so there is no mtime to report.
      expect(drift.oldestPendingAt).toBeNull();
    });

    it('treats a touched-but-identical file as pending', async () => {
      // Deliberate upper bound: a false "pending" costs a no-op backup run,
      // a false "up to date" costs the user their data.
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      await primary.touchFile('a.enc');

      expect((await engine.inspect({ includeRemote: false })).localPending).toBe(1);
    });

    it('detects a backup file that went missing — the case a remote probe exists for', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      await backup.removeEntry('a.enc');
      const drift = await engine.inspect({ includeRemote: true });

      expect(drift.localPending).toBe(0);
      expect(drift.remotePending).toBe(1);
    });

    it('detects a backup file edited behind our back', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      backup.addFile('a.enc', 'tampered');

      expect((await engine.inspect({ includeRemote: true })).remotePending).toBe(1);
    });

    it('returns remotePending: null and never walks the backup when not probing', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();
      backup.addFile('a.enc', 'tampered');

      const drift = await engine.inspect({ includeRemote: false });

      expect(drift.remotePending).toBeNull();
      expect(drift.localPending).toBe(0);
    });

    it('ignores excluded files on both sides', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      primary.addFile('gdrive-token.enc', 'secret');
      backup.addFile('dropbox-token.enc', 'secret');

      expect(await engine.inspect({ includeRemote: true })).toEqual({
        localPending: 0,
        remotePending: 0,
        oldestPendingAt: null,
        items: [],
      });
    });

    it('writes nothing — inspect is a read-only observer', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();
      primary.addFile('only-here.enc', 'fresh');

      await engine.inspect({ includeRemote: true });

      expect(backup.hasFile('only-here.enc')).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // The reasons behind the count
  // -------------------------------------------------------------------------

  describe('inspect items', () => {
    async function syncedEngine(protectPrimary = false, protectBackup = false): Promise<BackupEngine> {
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
        protectPrimary,
        protectBackup,
      );
      await engine.sync();
      return engine;
    }

    it('names each pending file and why it is pending', async () => {
      primary.addFile('kept.enc', 'one');
      primary.addFile('gone.enc', 'two');
      const engine = await syncedEngine();

      primary.addFile('fresh.enc', 'new');
      primary.addFile('kept.enc', 'edited');
      await primary.removeEntry('gone.enc');
      backup.addFile('stray.enc', 'theirs');

      const { items } = await engine.inspect({ includeRemote: true });

      expect(items).toContainEqual(
        expect.objectContaining({ path: 'fresh.enc', side: 'local', reason: 'added' }),
      );
      expect(items).toContainEqual(
        expect.objectContaining({ path: 'kept.enc', side: 'local', reason: 'changed' }),
      );
      // The backup still holds it — the work is the deletion, reported once.
      expect(items).toContainEqual(
        expect.objectContaining({ path: 'gone.enc', side: 'local', reason: 'removed' }),
      );
      expect(items).toContainEqual(
        expect.objectContaining({ path: 'stray.enc', side: 'remote', reason: 'added' }),
      );
      expect(items.length).toBe(4);
    });

    it('reports a file missing from the backup as remote drift', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();

      await backup.removeEntry('a.enc');

      const { items } = await engine.inspect({ includeRemote: true });

      expect(items).toEqual([
        expect.objectContaining({ path: 'a.enc', side: 'remote', reason: 'removed' }),
      ]);
    });

    it('leaves items unmarked when a run will clear them', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine();
      primary.addFile('b.enc', 'two');

      const { items } = await engine.inspect({ includeRemote: true });

      expect(items.every(i => !i.blocked)).toBe(true);
    });

    it('marks a backup-only file a one-way mirror will never import', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine(true);
      backup.addFile('stray.enc', 'not ours');

      const { items } = await engine.inspect({ includeRemote: true });

      expect(items).toEqual([
        expect.objectContaining({ path: 'stray.enc', side: 'remote', blocked: true }),
      ]);
      // And the run really does leave it there, which is what `blocked` claims.
      await engine.sync();
      expect((await engine.inspect({ includeRemote: true })).remotePending).toBe(1);
    });

    it("marks a reader's local edit, which has nowhere to push", async () => {
      backup.addFile('owned.enc', 'theirs');
      const engine = await syncedEngine(false, true);

      primary.addFile('owned.enc', 'my edit');

      const { items } = await engine.inspect({ includeRemote: true });

      expect(items).toEqual([
        expect.objectContaining({ path: 'owned.enc', side: 'local', reason: 'changed', blocked: true }),
      ]);
    });

    it('never claims blocked without having probed the other side', async () => {
      primary.addFile('a.enc', 'one');
      const engine = await syncedEngine(false, true);
      primary.addFile('a.enc', 'edited');

      const { items } = await engine.inspect({ includeRemote: false });

      expect(items.every(i => !i.blocked)).toBe(true);
    });

    it('caps the list but keeps the count exact', async () => {
      const engine = await syncedEngine();
      for (let i = 0; i < MAX_DRIFT_ITEMS + 5; i++) primary.addFile(`f${i}.enc`, 'x');

      const drift = await engine.inspect({ includeRemote: false });

      expect(drift.localPending).toBe(MAX_DRIFT_ITEMS + 5);
      expect(drift.items.length).toBe(MAX_DRIFT_ITEMS);
    });
  });

  // -------------------------------------------------------------------------
  // Manifest entries that outlived their file
  // -------------------------------------------------------------------------

  describe('orphaned manifest entries', () => {
    it('forgets a path both sides have lost, instead of counting it forever', async () => {
      primary.addFile('a.enc', 'one');
      primary.addFile('doomed.enc', 'two');
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
      );
      await engine.sync();

      // Gone from the vault and from the backup without a run in between —
      // e.g. the backup folder was reconnected after the file was deleted.
      await primary.removeEntry('doomed.enc');
      await backup.removeEntry('doomed.enc');

      // Before the run it reads as drift on both sides: that is the "2 not
      // backed up" the user sees.
      const before = await engine.inspect({ includeRemote: true });
      expect(before.localPending + (before.remotePending ?? 0)).toBe(2);

      await engine.sync();

      expect(engine.getManifest().files['doomed.enc']).toBeUndefined();
      expect(await engine.inspect({ includeRemote: true })).toEqual({
        localPending: 0,
        remotePending: 0,
        oldestPendingAt: null,
        items: [],
      });
    });
  });

  // -------------------------------------------------------------------------
  // Failed writes and deletes must not lose data
  // -------------------------------------------------------------------------

  describe('failed writes', () => {
    function engineFor(manifest: BackupManifest): BackupEngine {
      return new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
      );
    }

    it('leaves nothing behind when a pull fails, and the next run does not push an empty file', async () => {
      backup.addFile('doc.enc', 'remote content');
      primary.failWrites(new Error('QuotaExceededError'));
      const manifest = emptyManifest();
      const engine = engineFor(manifest);

      const failed = await engine.sync();

      expect(failed.errors).toEqual(['doc.enc']);
      expect(failed.pulled).toEqual([]);
      // No empty placeholder survives the failure, and nothing is recorded as synced.
      expect(primary.hasFile('doc.enc')).toBe(false);
      expect(manifest.files['doc.enc']).toBeUndefined();
      expect(manifest.lastSyncedAt).toBe('');

      primary.failWrites(null);
      const retried = await engine.sync();

      expect(retried.errors).toEqual([]);
      expect(retried.pushed).toEqual([]);
      expect(retried.pulled).toEqual(['doc.enc']);
      expect(await primary.readFile('doc.enc')).toBe('remote content');
      expect(await backup.readFile('doc.enc')).toBe('remote content');
      expect(manifest.lastSyncedAt).toBeTruthy();
    });

    it('leaves nothing behind in the backup when a push fails', async () => {
      primary.addFile('doc.enc', 'local content');
      backup.failWrites(new Error('network down'));
      const engine = engineFor(emptyManifest());

      const failed = await engine.sync();

      expect(failed.errors).toEqual(['doc.enc']);
      expect(backup.hasFile('doc.enc')).toBe(false);

      backup.failWrites(null);
      await engine.sync();
      expect(await backup.readFile('doc.enc')).toBe('local content');
    });

    it('keeps the existing file when overwriting it fails', async () => {
      primary.addFile('doc.enc', 'v1');
      const manifest = emptyManifest();
      const engine = engineFor(manifest);
      await engine.sync();
      const base = { ...manifest.files['doc.enc'] };

      primary.addFile('doc.enc', 'v2');
      backup.failWrites(new Error('network down'));
      const failed = await engine.sync();

      expect(failed.errors).toEqual(['doc.enc']);
      expect(await backup.readFile('doc.enc')).toBe('v1');
      expect(manifest.files['doc.enc']).toEqual(base);
    });
  });

  describe('empty files', () => {
    function engineFor(
      manifest: BackupManifest,
      opts: { protectPrimary?: boolean; protectBackup?: boolean; merger?: FileMerger } = {},
    ): BackupEngine {
      return new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        manifest,
        opts.protectPrimary ?? false,
        opts.protectBackup ?? false,
        opts.merger,
      );
    }

    it('takes the non-empty backup over a leftover empty file in the vault (no base)', async () => {
      // What a killed pull leaves behind: an empty file in the vault, no
      // manifest entry. Primary-wins used to push it over the good backup.
      primary.addFile('doc.enc', '');
      backup.addFile('doc.enc', 'good');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pulled).toEqual(['doc.enc']);
      expect(result.pushed).toEqual([]);
      expect(result.conflicts).toEqual([]);
      expect(await primary.readFile('doc.enc')).toBe('good');
      expect(await backup.readFile('doc.enc')).toBe('good');
    });

    it('takes the non-empty vault file over a leftover empty file in the backup (no base)', async () => {
      primary.addFile('doc.enc', 'good');
      backup.addFile('doc.enc', '');

      const result = await engineFor(emptyManifest()).sync();

      expect(result.pushed).toEqual(['doc.enc']);
      expect(result.conflicts).toEqual([]);
      expect(await backup.readFile('doc.enc')).toBe('good');
    });

    it('does not pull an empty backup file over a vault file that matches the base', async () => {
      primary.addFile('doc.enc', 'good');
      const engine = engineFor(emptyManifest());
      await engine.sync();

      backup.addFile('doc.enc', '');
      const result = await engine.sync();

      expect(result.pulled).toEqual([]);
      expect(result.pushed).toEqual(['doc.enc']);
      expect(await primary.readFile('doc.enc')).toBe('good');
      expect(await backup.readFile('doc.enc')).toBe('good');
    });

    it('does not push an empty vault file over a backup that matches the base', async () => {
      primary.addFile('doc.enc', 'good');
      const engine = engineFor(emptyManifest());
      await engine.sync();

      primary.addFile('doc.enc', '');
      const result = await engine.sync();

      expect(result.pushed).toEqual([]);
      expect(result.pulled).toEqual(['doc.enc']);
      expect(await backup.readFile('doc.enc')).toBe('good');
      expect(await primary.readFile('doc.enc')).toBe('good');
    });

    it('never hands an empty side to the merger', async () => {
      const merge = vi.fn(async (_p: string, a: ArrayBuffer, _b: ArrayBuffer) => a);
      const merger: FileMerger = { canMerge: p => p === 'manifest.enc', merge };
      primary.addFile('manifest.enc', '');
      backup.addFile('manifest.enc', 'their manifest');

      const result = await engineFor(emptyManifest(), { merger }).sync();

      expect(merge).not.toHaveBeenCalled();
      expect(result.errors).toEqual([]);
      expect(result.pulled).toEqual(['manifest.enc']);
      expect(await primary.readFile('manifest.enc')).toBe('their manifest');
    });

    it('a local mirror neither pulls nor pushes an empty vault file', async () => {
      primary.addFile('doc.enc', '');
      backup.addFile('doc.enc', 'good');

      const result = await engineFor(emptyManifest(), { protectPrimary: true }).sync();

      expect(result.pushed).toEqual([]);
      expect(result.pulled).toEqual([]);
      expect(await backup.readFile('doc.enc')).toBe('good');
      expect(await primary.readFile('doc.enc')).toBe('');
    });

    it('a pull-only reader does not pull an empty backup file over its copy', async () => {
      primary.addFile('doc.enc', 'good');
      backup.addFile('doc.enc', '');

      const result = await engineFor(emptyManifest(), { protectBackup: true }).sync();

      expect(result.pulled).toEqual([]);
      expect(await primary.readFile('doc.enc')).toBe('good');
    });
  });

  describe('failed deletes', () => {
    async function synced(): Promise<BackupEngine> {
      primary.addFile('keep.enc', 'k');
      primary.addFile('gone.enc', 'g');
      const engine = new BackupEngine(
        primary as unknown as FileSystemDirectoryHandle,
        backup as unknown as FileSystemDirectoryHandle,
        emptyManifest(),
      );
      await engine.sync();
      return engine;
    }

    it('keeps the manifest entry and reports an error when the backup delete fails', async () => {
      const engine = await synced();
      await primary.removeEntry('gone.enc');
      backup.failRemoves(new Error('503 Service Unavailable'));

      const result = await engine.sync();

      expect(result.errors).toEqual(['gone.enc']);
      expect(engine.getManifest().files['gone.enc']).toBeDefined();
      expect(backup.hasFile('gone.enc')).toBe(true);

      // Once the provider recovers, the deletion goes through — the file is
      // not pulled back into the vault as if it were new.
      backup.failRemoves(null);
      const retried = await engine.sync();

      expect(retried.errors).toEqual([]);
      expect(retried.pulled).toEqual([]);
      expect(backup.hasFile('gone.enc')).toBe(false);
      expect(primary.hasFile('gone.enc')).toBe(false);
      expect(engine.getManifest().files['gone.enc']).toBeUndefined();
    });

    it('keeps the manifest entry and reports an error when the vault delete fails', async () => {
      const engine = await synced();
      await backup.removeEntry('gone.enc');
      primary.failRemoves(new Error('EBUSY'));

      const result = await engine.sync();

      expect(result.errors).toEqual(['gone.enc']);
      expect(engine.getManifest().files['gone.enc']).toBeDefined();

      primary.failRemoves(null);
      const retried = await engine.sync();

      expect(retried.pushed).toEqual([]);
      expect(primary.hasFile('gone.enc')).toBe(false);
      expect(backup.hasFile('gone.enc')).toBe(false);
    });

    it('treats a file that is already gone as deleted', async () => {
      const engine = await synced();
      await primary.removeEntry('gone.enc');
      backup.failRemoves(new DOMException('Entry not found', 'NotFoundError'));

      const result = await engine.sync();

      expect(result.errors).toEqual([]);
      expect(engine.getManifest().files['gone.enc']).toBeUndefined();
    });
  });
});
