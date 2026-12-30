import {
  conflictOriginal,
  isExternalSyncArtifact,
  isSyncConflictCopy,
  originalNameForClientConflict,
  originalNameForConflict,
  RECOMMENDED_STIGNORE,
} from './external-sync';

describe('external-sync', () => {
  describe('isSyncConflictCopy / originalNameForConflict', () => {
    it('should recognise a conflict copy of an encrypted index', () => {
      const name = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
      expect(isSyncConflictCopy(name)).toBe(true);
      expect(originalNameForConflict(name)).toBe('manifest.enc');
    });

    it('should recognise a conflict copy of vault.json', () => {
      const name = 'vault.sync-conflict-20260902-101500-7XKQ2ZP.json';
      expect(isSyncConflictCopy(name)).toBe(true);
      expect(originalNameForConflict(name)).toBe('vault.json');
    });

    it('should handle a name with no extension', () => {
      expect(originalNameForConflict('NOTES.sync-conflict-20260902-101500-ABCDEFG')).toBe('NOTES');
    });

    it('should peel a copy that itself conflicted', () => {
      const nested =
        'manifest.sync-conflict-20260901-090000-AAAAAAA.sync-conflict-20260902-101500-BBBBBBB.enc';
      expect(originalNameForConflict(nested)).toBe('manifest.enc');
    });

    it('should not claim ordinary vault files', () => {
      for (const name of ['manifest.enc', 'vault.json', 'assets.enc', 'a1b2c3.enc']) {
        expect(isSyncConflictCopy(name), name).toBe(false);
        expect(originalNameForConflict(name), name).toBeNull();
      }
    });

    it('should not match a name that merely mentions the suffix', () => {
      expect(isSyncConflictCopy('my.sync-conflict-notes.enc')).toBe(false);
    });
  });

  describe('conflict copies of desktop sync clients', () => {
    const DOC = '3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b';

    it('should recognise what Dropbox, OneDrive, Google Drive and iCloud Drive leave', () => {
      const copies: [name: string, original: string][] = [
        // Dropbox, also in the client's language, and the second of a day.
        ["manifest (Ann's conflicted copy 2026-09-02).enc", 'manifest.enc'],
        ['manifest (conflicted copy 2026-09-02).enc', 'manifest.enc'],
        ['manifest (In Konflikt stehende Kopie von Ann 2026-09-02).enc', 'manifest.enc'],
        ["assets (Ann's conflicted copy 2026-09-02 (1)).enc", 'assets.enc'],
        ["vault (Ann's conflicted copy 2026-09-02).json", 'vault.json'],
        // OneDrive: the computer name, then a number.
        ['manifest-DESKTOP-4KJ2L1M.enc', 'manifest.enc'],
        ['vault-LAPTOP-9QX.json', 'vault.json'],
        ['assets-ANNS-PC-2.enc', 'assets.enc'],
        // Google Drive for desktop, and its older client.
        ['manifest (1).enc', 'manifest.enc'],
        ['manifest[Conflict].enc', 'manifest.enc'],
        ['manifest[Conflict 1].enc', 'manifest.enc'],
        // iCloud Drive.
        ['manifest 2.enc', 'manifest.enc'],
        // Anything that says so.
        ['manifest_DiskStation_Sep-02-101500-2026_Conflict.enc', 'manifest.enc'],
        // A document, by its id.
        [`${DOC} (1).enc`, `${DOC}.enc`],
        [`${DOC}-DESKTOP-4KJ2L1M.enc`, `${DOC}.enc`],
      ];
      for (const [name, original] of copies) {
        expect(originalNameForClientConflict(name), name).toBe(original);
        expect(conflictOriginal(name), name).toBe(original);
        expect(isSyncConflictCopy(name), name).toBe(true);
        expect(isExternalSyncArtifact(name), name).toBe(true);
      }
    });

    it('should not take a file of the app or the user for one', () => {
      for (const name of [
        // Not next to a vault file's name.
        'report (1).enc',
        'notes-DESKTOP-4KJ2L1M.enc',
        "letter (Ann's conflicted copy 2026-09-02).enc",
        'a1b2c3 (1).enc',
        // Names an app may give a file of its own.
        'assets-archive.enc',
        'assets-2025.enc',
        'manifest-v2.enc',
        'manifest2.enc',
        'manifestation.enc',
        'vault-data.enc',
        'vault-settings.json',
        // The extension belongs to the name.
        'vault (1).enc',
        'manifest (1).json',
        `${DOC}.enc`,
        `${DOC}.pdf`,
      ]) {
        expect(originalNameForClientConflict(name), name).toBeNull();
        expect(isSyncConflictCopy(name), name).toBe(false);
        expect(isExternalSyncArtifact(name), name).toBe(false);
      }
    });

    it('should not hang on a name made to be slow', () => {
      const started = performance.now();
      for (const part of ['(a)', ' (a)', '[a]', ' [a]', '(', '[', '-A', ' 1', '_conflic']) {
        const name = `manifest${part.repeat(Math.floor(240 / part.length))}x.enc`;
        expect(originalNameForClientConflict(name), name).toBeNull();
      }
      expect(performance.now() - started).toBeLessThan(1000);
      expect(originalNameForClientConflict('manifest (1) (2).enc')).toBe('manifest.enc');
    });

    it('should leave Syncthing copies to originalNameForConflict', () => {
      const name = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
      expect(originalNameForClientConflict(name)).toBeNull();
      expect(conflictOriginal(name)).toBe('manifest.enc');
      // Deleting a vault goes by this one, which stays with Syncthing's names.
      expect(originalNameForConflict('manifest (1).enc')).toBeNull();
    });
  });

  describe('isExternalSyncArtifact', () => {
    it('should claim sync-client bookkeeping', () => {
      for (const name of ['.stfolder', '.stignore', '.stversions', '.syncthing.manifest.enc.tmp']) {
        expect(isExternalSyncArtifact(name), name).toBe(true);
      }
    });

    it('should claim our own atomic-write temporaries', () => {
      expect(isExternalSyncArtifact('manifest.enc.tmp-4821-7')).toBe(true);
    });

    it('should claim conflict copies and platform junk', () => {
      expect(isExternalSyncArtifact('manifest.sync-conflict-20260902-101500-ABCDEFG.enc')).toBe(true);
      expect(isExternalSyncArtifact('.DS_Store')).toBe(true);
      expect(isExternalSyncArtifact('desktop.ini')).toBe(true);
      expect(isExternalSyncArtifact('Thumbs.db')).toBe(true);
    });

    it('should leave every real vault entry alone', () => {
      for (const name of [
        'vault.json',
        'manifest.enc',
        'assets.enc',
        'docs',
        'a1b2c3d4.enc',
        'gdrive-token.enc',
      ]) {
        expect(isExternalSyncArtifact(name), name).toBe(false);
      }
    });
  });

  describe('RECOMMENDED_STIGNORE', () => {
    it('should ignore per-device credentials and write temporaries', () => {
      expect(RECOMMENDED_STIGNORE).toContain('gdrive-token.enc');
      expect(RECOMMENDED_STIGNORE).toContain('dropbox-token.enc');
      expect(RECOMMENDED_STIGNORE).toContain('onedrive-token.enc');
      expect(RECOMMENDED_STIGNORE).toContain('*.tmp-*');
    });

    it('should not ignore conflict copies — a peer can only heal what it receives', () => {
      expect(RECOMMENDED_STIGNORE).not.toContain('sync-conflict');
    });
  });
});
