import { ConnectOptions, ProviderConfig, StorageProvider, VaultListing } from '../../storage-provider';
import { isVaultInfoShape } from '../../../vault.types';

export class OpfsStorageProvider implements StorageProvider {
  readonly type = 'opfs';
  readonly displayName = 'Browser Storage';
  readonly crossDevice = false;

  async connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    const root = await navigator.storage.getDirectory();
    const vaultId = options?.folderId ?? `vault-${crypto.randomUUID()}`;
    const dir = await root.getDirectoryHandle(vaultId, { create: true });
    await this.ensurePersisted();
    return dir;
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    const vaultId = config['vaultId'] as string;
    if (!vaultId) throw new Error('Cannot restore OPFS vault: no vaultId in config');
    const root = await navigator.storage.getDirectory();
    const dir = await root.getDirectoryHandle(vaultId, { create: false });
    await this.ensurePersisted();
    return dir;
  }

  /**
   * Re-asserts persistent storage so the browser won't evict the vault's OPFS
   * data under storage pressure. Granting persistence only on vault creation is
   * not enough: a vault may have been created before the PWA earned the
   * engagement/installation heuristics that unlock it, or the grant may lapse.
   * Safe to call on every open — in Chromium it resolves silently. Returns the
   * resulting persisted state (false when the API is unavailable).
   */
  async ensurePersisted(): Promise<boolean> {
    if (!navigator.storage?.persist) return false;
    try {
      if (await navigator.storage.persisted?.()) return true;
      return await navigator.storage.persist();
    } catch {
      return false;
    }
  }

  /** Lists all OPFS directories that contain a valid vault.json. */
  async listVaults(): Promise<VaultListing[]> {
    const root = await navigator.storage.getDirectory();
    const vaults: VaultListing[] = [];
    for await (const [name, entry] of root as any) {
      if (entry.kind !== 'directory') continue;
      try {
        const dir = entry as FileSystemDirectoryHandle;
        const fh = await dir.getFileHandle('vault.json', { create: false });
        const text = await (await fh.getFile()).text();
        const info = JSON.parse(text);
        if (isVaultInfoShape(info)) {
          vaults.push({ id: name, name: info.name, type: info.type ?? 'dox', handle: dir });
        }
      } catch {
        // Not a vault directory — skip
      }
    }
    return vaults;
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    return { vaultId: handle.name };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    return !!a['vaultId'] && a['vaultId'] === b['vaultId'];
  }

  async deleteVaultData(config: ProviderConfig): Promise<void> {
    const vaultId = config['vaultId'] as string;
    if (!vaultId) return;
    const root = await navigator.storage.getDirectory();
    try {
      await root.removeEntry(vaultId, { recursive: true });
    } catch {
      /* already gone */
    }
  }
}
