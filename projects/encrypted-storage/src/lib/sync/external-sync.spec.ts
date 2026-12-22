import {
  isExternalSyncArtifact,
  isSyncConflictCopy,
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
