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
});
