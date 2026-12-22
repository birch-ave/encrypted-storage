// The File System Access types this file relies on (permission queries).
import '../../../filesystem-access';
import { ConnectOptions, ProviderConfig, StorageProvider } from '../../storage-provider';

export class LocalStorageProvider implements StorageProvider {
  readonly type = 'local';
  readonly displayName = 'Local Folder';
  readonly crossDevice = true;

  async connect(_options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    const dir = await window.showDirectoryPicker!({ mode: 'readwrite' });
    await dir.requestPermission({ mode: 'readwrite' });
    return dir;
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    if (config['vaultHandle']) {
      const handle = config['vaultHandle'] as FileSystemDirectoryHandle;
      const perm = await handle.queryPermission({ mode: 'readwrite' });
      if (perm !== 'granted') {
        const requested = await handle.requestPermission({ mode: 'readwrite' });
        if (requested !== 'granted') {
          throw new Error('Permission denied for local folder');
        }
      }
      return handle;
    }
    throw new Error('Cannot restore local vault: no handle in config');
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    return { vaultHandle: handle };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    return !!a['vaultHandle'] && a['vaultHandle'] === b['vaultHandle'];
  }

  async deleteVaultData(config: ProviderConfig): Promise<void> {
    const handle = config['vaultHandle'] as FileSystemDirectoryHandle | undefined;
    if (!handle) return;
    const perm = await handle.queryPermission({ mode: 'readwrite' });
    if (perm !== 'granted') {
      const requested = await handle.requestPermission({ mode: 'readwrite' });
      if (requested !== 'granted') {
        throw new Error('Permission denied for local folder');
      }
    }
    for await (const [name] of handle as any) {
      await (handle as any).removeEntry(name, { recursive: true }).catch(() => {});
    }
  }
}
