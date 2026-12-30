import { copyBackupIntoVault, RestoreWrite } from './restore-copy';
import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';

const asHandle = (dir: InMemoryDirectoryHandle) => dir as unknown as FileSystemDirectoryHandle;

const write: RestoreWrite = async (handle, data) => {
  const writable = await handle.createWritable();
  await writable.write(data);
  await writable.close();
};

/**
 * The names in a backup folder are chosen by whoever can write to it — the
 * storage side, which this library does not trust. The in-memory handle keeps
 * any string as a name, like a native backend that joins paths as strings, so
 * what a restore asks the destination for is exactly what would be written.
 */
describe('copyBackupIntoVault', () => {
  let backup: InMemoryDirectoryHandle;
  let vault: InMemoryDirectoryHandle;

  beforeEach(async () => {
    backup = new InMemoryDirectoryHandle('backup');
    vault = new InMemoryDirectoryHandle('vault');
    backup.addFile('vault.json', '{"version":1}');
    (await backup.getDirectoryHandle('docs', { create: true })).addFile('a.enc', 'hello');
  });

  it('never asks the vault for a name that is not a plain entry name', async () => {
    backup.addFile('../other-vault/vault.json', 'planted');
    backup.addFile('..\\other-vault\\vault.json', 'planted');
    backup.addFile('nested/vault.json', 'planted');
    backup.addFile('..', 'planted');
    backup.addFile('.', 'planted');
    backup.addFile('', 'planted');
    backup.addFile('nul\0byte', 'planted');
    (await backup.getDirectoryHandle('..', { create: true })).addFile('vault.json', 'planted');
    (await backup.getDirectoryHandle('docs/../..', { create: true })).addFile('vault.json', 'planted');

    const asked: string[] = [];
    const record = (dir: InMemoryDirectoryHandle) => {
      const getFile = dir.getFileHandle.bind(dir);
      const getDir = dir.getDirectoryHandle.bind(dir);
      dir.getFileHandle = async (name, options) => {
        asked.push(name);
        return getFile(name, options);
      };
      dir.getDirectoryHandle = async (name, options) => {
        asked.push(name);
        const sub = await getDir(name, options);
        record(sub);
        return sub;
      };
    };
    record(vault);

    const copied = await copyBackupIntoVault(asHandle(backup), asHandle(vault), write);

    expect([...new Set(asked)].sort()).toEqual(['a.enc', 'docs', 'vault.json']);
    expect(Object.keys(copied).sort()).toEqual(['docs/a.enc', 'vault.json']);
    expect(await vault.readFile('vault.json')).toBe('{"version":1}');
  });

  it('leaves sync artifacts in the backup behind', async () => {
    backup.addFile('vault.sync-conflict-20260101-120000-ABCDEFG.json', 'another vault.json');
    backup.addFile('manifest.enc.tmp-1234-5', 'half a write');
    backup.addFile('.DS_Store', 'junk');
    backup.addFile('desktop.ini', 'junk');
    (await backup.getDirectoryHandle('.stfolder', { create: true })).addFile('marker', '');

    const copied = await copyBackupIntoVault(asHandle(backup), asHandle(vault), write);

    expect(Object.keys(copied).sort()).toEqual(['docs/a.enc', 'vault.json']);
    expect(vault.hasFile('vault.sync-conflict-20260101-120000-ABCDEFG.json')).toBe(false);
    expect(vault.hasFile('manifest.enc.tmp-1234-5')).toBe(false);
    expect(vault.hasFile('.DS_Store')).toBe(false);
    expect(vault.hasFile('desktop.ini')).toBe(false);
    await expect(vault.getDirectoryHandle('.stfolder')).rejects.toThrow();
  });

  it('leaves the conflict copies of desktop sync clients behind as well', async () => {
    backup.addFile("vault (Ann's conflicted copy 2026-01-01).json", 'another vault.json');
    backup.addFile('manifest-DESKTOP-4KJ2L1M.enc', 'another index');

    const copied = await copyBackupIntoVault(asHandle(backup), asHandle(vault), write);

    expect(Object.keys(copied).sort()).toEqual(['docs/a.enc', 'vault.json']);
  });

  it('takes a file that changed after it was listed', async () => {
    // Like a cloud handle, the listed one keeps the size from the listing.
    const listed = await backup.getFileHandle('vault.json');
    const { size, lastModified } = await listed.getFile();
    const stale = {
      kind: 'file',
      name: 'vault.json',
      getFileInfo: async () => ({ size, lastModified }),
      getFile: async () => (await backup.getFileHandle('vault.json')).getFile(),
    };
    const src = {
      getFileHandle: backup.getFileHandle.bind(backup),
      async *[Symbol.asyncIterator]() {
        yield ['vault.json', stale];
      },
    };
    backup.addFile('vault.json', '{"version":1,"longer":true}');

    const copied = await copyBackupIntoVault(src as unknown as FileSystemDirectoryHandle, asHandle(vault), write);

    expect(await vault.readFile('vault.json')).toBe('{"version":1,"longer":true}');
    // Seen as changed by the next run, which then compares the contents.
    expect(copied['vault.json'].backupLastModified).toBe(lastModified);
  });

  describe('a download that ends early', () => {
    /** Makes the first `short` downloads of `docs/a.enc` end after two bytes, without an error. */
    async function cutShort(short: number): Promise<{ downloads: () => number }> {
      const docs = await backup.getDirectoryHandle('docs');
      const handle = await docs.getFileHandle('a.enc');
      const getFile = handle.getFile.bind(handle);
      let downloads = 0;
      handle.getFile = async () => {
        const file = await getFile();
        return {
          ...file,
          arrayBuffer: async () => {
            const whole = await file.arrayBuffer();
            return downloads++ < short ? whole.slice(0, 2) : whole;
          },
        };
      };
      // The listing still says what the file really has.
      (handle as unknown as { getFileInfo: () => Promise<unknown> }).getFileInfo = async () => {
        const { size, lastModified } = await getFile();
        return { size, lastModified };
      };
      return { downloads: () => downloads };
    }

    it('is tried again', async () => {
      const { downloads } = await cutShort(1);

      const copied = await copyBackupIntoVault(asHandle(backup), asHandle(vault), write);

      expect(downloads()).toBe(2);
      expect(copied['docs/a.enc'].size).toBe(5);
      expect(await (await vault.getDirectoryHandle('docs')).readFile('a.enc')).toBe('hello');
    });

    it('stops the restore, and nothing short is written', async () => {
      await cutShort(Infinity);

      await expect(copyBackupIntoVault(asHandle(backup), asHandle(vault), write)).rejects.toThrow(
        /"docs\/a\.enc" did not arrive whole: 2 of 5 bytes/,
      );

      expect((await vault.getDirectoryHandle('docs')).hasFile('a.enc')).toBe(false);
      // Not a vault yet, so nothing opens it as one.
      expect(vault.hasFile('vault.json')).toBe(false);
    });
  });
});
