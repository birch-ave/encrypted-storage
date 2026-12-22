import { InMemoryDirectoryHandle } from './__test__/in-memory-fs';
import {
  backupFolderName,
  pickableBackupDestinations,
  resolveBackupFolder,
} from './backup-destination';
import { BackupDestination, VaultFolder } from '../storage/storage-provider';
import { isVaultInfoShape, VaultInfo } from '../vault.types';

/**
 * A backup destination is a folder that *holds* backups, not a vault: the vault
 * gets its own subfolder inside it, so one folder can take the backups of
 * several vaults. These tests pin the three cases that decide which subfolder a
 * vault lands in — a fresh one, its own from a previous device, and somebody
 * else's, which must never be written into.
 */

/** A format-4 vault.json. Only the id matters here; nothing is verified. */
function vaultInfo(name: string, id: string): VaultInfo {
  return {
    version: 4,
    id,
    keyId: `k-${id}`,
    name,
    ownerKey: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
    metaSig: '',
    keys: [],
  };
}

/** The format-3 file an older build wrote: no longer opened, so not a vault here. */
function vaultInfoV3(name: string, id: string): unknown {
  return { version: 3, id, keyId: `k-${id}`, name, keys: [] };
}

/** Writes a vault.json so `readInfo` recognises the folder as a vault. */
function makeVault(dir: InMemoryDirectoryHandle, info: unknown): InMemoryDirectoryHandle {
  dir.addFile('vault.json', JSON.stringify(info));
  return dir;
}

async function readInfo(dir: FileSystemDirectoryHandle): Promise<VaultInfo | null> {
  try {
    const fh = await dir.getFileHandle('vault.json', { create: false });
    // Like VaultService.readVaultInfo: an older format reads as no vault.
    const info: unknown = JSON.parse(await (await fh.getFile()).text());
    return isVaultInfoShape(info) ? info : null;
  } catch {
    return null;
  }
}

const resolve = (destination: InMemoryDirectoryHandle, vault: InMemoryDirectoryHandle) =>
  resolveBackupFolder(
    destination as unknown as FileSystemDirectoryHandle,
    vault as unknown as FileSystemDirectoryHandle,
    readInfo,
  );

describe('resolveBackupFolder', () => {
  let destination: InMemoryDirectoryHandle;
  let vault: InMemoryDirectoryHandle;

  beforeEach(() => {
    destination = new InMemoryDirectoryHandle('Backups');
    vault = makeVault(new InMemoryDirectoryHandle('vault-1'), vaultInfo('Papers', 'id-a'));
  });

  it('creates a folder named after the vault inside the destination', async () => {
    const folder = await resolve(destination, vault);

    expect(folder.name).toBe('Papers');
    expect(await destination.getDirectoryHandle('Papers')).toBe(folder);
  });

  it('leaves other vaults in the destination alone', async () => {
    const other = makeVault(
      await destination.getDirectoryHandle('Taxes', { create: true }),
      vaultInfo('Taxes', 'id-b'),
    );

    const folder = await resolve(destination, vault);

    expect(folder.name).toBe('Papers');
    expect(await other.readFile('vault.json')).toContain('id-b');
  });

  it('adopts the folder that already holds this vault, so a second device does not duplicate it', async () => {
    const existing = makeVault(
      await destination.getDirectoryHandle('Papers', { create: true }),
      // Same id, renamed since: identity is the id, not the name.
      vaultInfo('Papers (old name)', 'id-a'),
    );

    const folder = await resolve(destination, vault);

    expect(folder).toBe(existing);
  });

  it('finds this vault under the name its backup was made with, after a rename', async () => {
    const existing = makeVault(
      await destination.getDirectoryHandle('Old name', { create: true }),
      vaultInfo('Papers', 'id-a'),
    );

    const folder = await resolve(destination, vault);

    expect(folder).toBe(existing);
    expect(await destination.getDirectoryHandle('Papers').catch(() => null)).toBeNull();
  });

  it('matches a vault by its id wherever its folder is', async () => {
    const withId = makeVault(new InMemoryDirectoryHandle('vault-2'), vaultInfo('Papers', 'id-1'));
    const existing = makeVault(
      await destination.getDirectoryHandle('Elsewhere', { create: true }),
      vaultInfo('Renamed', 'id-1'),
    );

    expect(await resolve(destination, withId)).toBe(existing);
  });

  it('never adopts a folder holding an older-format vault, even with the same id and name', async () => {
    const old = makeVault(
      await destination.getDirectoryHandle('Papers', { create: true }),
      vaultInfoV3('Papers', 'id-a'),
    );

    const folder = await resolve(destination, vault);

    expect(folder).not.toBe(old);
    expect(folder.name).toBe('Papers-2');
    expect(await old.readFile('vault.json')).toContain('"version":3');
  });

  it('steps past a folder of the same name holding a different vault', async () => {
    makeVault(
      await destination.getDirectoryHandle('Papers', { create: true }),
      vaultInfo('Papers', 'someone-elses-id'),
    );

    const folder = await resolve(destination, vault);

    expect(folder.name).toBe('Papers-2');
  });

  it('steps past a same-named folder holding unrelated files', async () => {
    const occupied = await destination.getDirectoryHandle('Papers', { create: true });
    occupied.addFile('holiday.jpg', 'not a vault');

    const folder = await resolve(destination, vault);

    expect(folder.name).toBe('Papers-2');
  });

  it('reuses a same-named empty folder rather than creating a second one', async () => {
    const empty = await destination.getDirectoryHandle('Papers', { create: true });

    const folder = await resolve(destination, vault);

    expect(folder).toBe(empty);
  });

  it('keeps using a destination that is this vault’s own folder (a backup from before destinations)', async () => {
    const legacy = makeVault(new InMemoryDirectoryHandle('Papers'), vaultInfo('Papers', 'id-a'));

    const folder = await resolve(legacy, vault);

    expect(folder).toBe(legacy);
  });

  it('refuses a destination that is somebody else’s vault folder', async () => {
    const foreign = makeVault(new InMemoryDirectoryHandle('Taxes'), vaultInfo('Taxes', 'id-b'));

    await expect(resolve(foreign, vault)).rejects.toThrow(
      'dox.app.settings.backup.error-destination-is-vault',
    );
  });

  it('falls back to the folder name when the vault has no vault.json yet', async () => {
    const uninitialized = new InMemoryDirectoryHandle('scratch-vault');

    const folder = await resolve(destination, uninitialized);

    expect(folder.name).toBe('scratch-vault');
  });
});

describe('pickableBackupDestinations', () => {
  const own = vaultInfo('Papers', 'id-a');
  const destinations: BackupDestination[] = [
    { id: 'd1', name: 'b24' },
    { id: 'd2', name: 'B24-FamilyVault' },
  ];

  /** The provider's vault listing, with a reader that answers from the same map. */
  function listing(vaults: { folder: VaultFolder; info: VaultInfo | null }[]) {
    const byId = new Map(vaults.map(v => [v.folder.id, v.info]));
    return {
      folders: vaults.map(v => v.folder),
      read: async (folder: VaultFolder) => byId.get(folder.id) ?? null,
    };
  }

  it('keeps folders that hold no vault at all', async () => {
    const { folders, read } = listing([]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual(destinations);
  });

  it('drops a folder holding another vault', async () => {
    const { folders, read } = listing([
      { folder: { id: 'v1', name: 'Taxes', path: 'b24/Taxes' }, info: vaultInfo('Taxes', 'id-b') },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual([
      { id: 'd2', name: 'B24-FamilyVault' },
    ]);
  });

  it('keeps a folder holding this vault, so another device can reattach to it', async () => {
    const { folders, read } = listing([
      // Same vault, renamed since the other device backed it up: the id decides.
      { folder: { id: 'v1', name: 'Papers', path: 'b24/Papers' }, info: vaultInfo('Docs', 'id-a') },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual(destinations);
  });

  it('drops a folder holding this vault next to another one', async () => {
    const { folders, read } = listing([
      { folder: { id: 'v1', name: 'Papers', path: 'b24/Papers' }, info: own },
      { folder: { id: 'v2', name: 'Taxes', path: 'b24/Taxes' }, info: vaultInfo('Taxes', 'id-b') },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual([
      { id: 'd2', name: 'B24-FamilyVault' },
    ]);
  });

  it('drops a folder whose nested vault cannot be read', async () => {
    const { folders, read } = listing([
      { folder: { id: 'v1', name: 'Taxes', path: 'b24/Taxes' }, info: null },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual([
      { id: 'd2', name: 'B24-FamilyVault' },
    ]);
  });

  it('drops every occupied folder when this vault has no vault.json yet', async () => {
    const { folders, read } = listing([
      { folder: { id: 'v1', name: 'Papers', path: 'b24/Papers' }, info: own },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, null, read)).toEqual([
      { id: 'd2', name: 'B24-FamilyVault' },
    ]);
  });

  it('ignores vaults at the provider root, which sit beside destinations', async () => {
    const { folders, read } = listing([
      { folder: { id: 'v1', name: 'b24', path: 'b24' }, info: vaultInfo('b24', 'id-b') },
      { folder: { id: 'v2', name: 'B24-FamilyVault' }, info: vaultInfo('Family', 'id-c') },
    ]);

    expect(await pickableBackupDestinations(destinations, folders, own, read)).toEqual(destinations);
  });
});

describe('backupFolderName', () => {
  it('strips characters a provider cannot put in a folder name', async () => {
    expect(backupFolderName('Tax: 2024/2025 *final*')).toBe('Tax- 2024-2025 -final');
  });

  it('falls back to a usable name when nothing is left', async () => {
    expect(backupFolderName('///')).toBe('vault');
    expect(backupFolderName('   ')).toBe('vault');
  });
});
