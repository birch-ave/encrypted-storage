import { BackupDestination, ConnectOptions, ProviderConfig, StorageProvider, VaultFolder, StoredTokenUnusableError } from '../../storage-provider';
import { OneDriveApiService } from './onedrive-api.service';
import { OneDriveAuthService } from './onedrive-auth.service';
import { OneDriveTokenService } from './onedrive-token.service';
import { OneDriveDirectoryHandle } from './onedrive-handle';

const DEFAULT_VAULT_NAME = 'dox-vault';

export class OneDriveStorageProvider implements StorageProvider {
  readonly type = 'onedrive';
  readonly displayName = 'OneDrive';
  readonly crossDevice = true;

  #api: OneDriveApiService;
  #auth: OneDriveAuthService;
  #tokens: OneDriveTokenService;
  #authenticated = false;

  constructor(api: OneDriveApiService, auth: OneDriveAuthService, tokens: OneDriveTokenService) {
    this.#api = api;
    this.#auth = auth;
    this.#tokens = tokens;
  }

  /** Run OAuth flow and set up token management. Does NOT open/create a vault folder. */
  async authenticate(): Promise<void> {
    const tokens = await this.#auth.authorize();
    this.#tokens.setTokens(tokens.access_token, tokens.refresh_token, tokens.expires_in);
    this.#api.setAccessToken(tokens.access_token);
    this.#api.setTokenRefreshCallback(() => this.#tokens.getValidAccessToken({ forceRefresh: true }));
    this.#authenticated = true;
  }

  /**
   * Every vault folder in the app folder: the ones sitting at its root, plus
   * the ones inside a backup destination that holds several vaults.
   * Requires prior `authenticate()`.
   */
  async listVaultFolders(): Promise<VaultFolder[]> {
    await this.#api.ensureAppRoot();
    const results: VaultFolder[] = [];
    for (const folder of await this.#folders('')) {
      if (await this.#isVaultFolder(folder.name)) {
        results.push({ id: folder.id, name: folder.name, path: folder.name });
        continue;
      }
      for (const child of await this.#folders(folder.name)) {
        const path = `${folder.name}/${child.name}`;
        if (await this.#isVaultFolder(path)) {
          results.push({ id: child.id, name: child.name, path });
        }
      }
    }
    return results;
  }

  /**
   * Folders in the app folder that can take a backup — everything except the
   * folders that are vaults themselves. Requires prior `authenticate()`.
   */
  async listBackupDestinations(): Promise<BackupDestination[]> {
    await this.#api.ensureAppRoot();
    const destinations: BackupDestination[] = [];
    for (const folder of await this.#folders('')) {
      if (await this.#isVaultFolder(folder.name)) continue;
      destinations.push({ id: folder.id, name: folder.name, path: folder.name });
    }
    return destinations;
  }

  /** Create a new backup destination folder in the app folder. Requires prior `authenticate()`. */
  async createBackupDestination(name: string): Promise<BackupDestination> {
    await this.#api.ensureAppRoot();
    const created = await this.#api.createFolderAtRoot(name);
    return { id: created.id, name: created.name, path: created.name };
  }

  async connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    if (!this.#authenticated) {
      await this.authenticate();
    }

    await this.#api.ensureAppRoot();

    let folderId: string;
    let folderName: string;
    let relativePath: string;

    if (options?.folderId) {
      folderId = options.folderId;
      folderName = options.name ?? DEFAULT_VAULT_NAME;
      // Graph addresses content by path, so a folder inside a backup
      // destination is only reachable through its full path, not its name.
      relativePath = options.path ?? folderName;
    } else {
      folderName = options?.name ?? DEFAULT_VAULT_NAME;
      const folder = await this.#findOrCreateVaultFolder(folderName);
      folderId = folder.id;
      folderName = folder.name;
      relativePath = folder.name;
    }

    return new OneDriveDirectoryHandle(this.#api, folderId, folderName, relativePath) as any;
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    const folderId = config['folderId'] as string;
    const folderName = (config['folderName'] as string) ?? DEFAULT_VAULT_NAME;
    // Configs written before backups moved into destination folders carry no
    // path — those vaults sit at the app root, where name and path are equal.
    const relativePath = (config['relativePath'] as string) ?? folderName;

    if (!folderId) throw new Error('No folderId in OneDrive vault config');

    this.#api.setTokenRefreshCallback(() => this.#tokens.getValidAccessToken({ forceRefresh: true }));

    return new OneDriveDirectoryHandle(this.#api, folderId, folderName, relativePath) as any;
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    const onedriveHandle = handle as any as OneDriveDirectoryHandle;
    return {
      folderId: onedriveHandle._folderId,
      folderName: onedriveHandle.name,
      relativePath: onedriveHandle._relativePath,
    };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    return !!a['folderId'] && a['folderId'] === b['folderId'];
  }

  async deleteVaultData(config: ProviderConfig): Promise<void> {
    const folderId = config['folderId'] as string;
    if (!folderId) return;
    if (!this.#authenticated) {
      await this.authenticate();
    }
    await this.#api.deleteItem(folderId);
  }

  /** Stores the refresh token encrypted with master key (called after vault unlock). */
  async storeRefreshToken(
    masterKey: CryptoKey,
    folderId: string,
    refreshToken = this.#tokens.refreshToken,
  ): Promise<void> {
    await this.#tokens.storeRefreshToken(refreshToken, masterKey, folderId);
  }

  /** The refresh token of this device's current session, or `''` when signed out. */
  get sessionRefreshToken(): string {
    return this.#tokens.refreshToken;
  }

  /** Ends the session on this device: the next `connect()` signs in again. Revokes nothing. */
  signOut(): void {
    this.#authenticated = false;
    this.#tokens.clear();
    this.#api.setAccessToken('');
  }

  /** Forgets the refresh token stored for one destination, on this device only. */
  async deleteStoredToken(folderId: string): Promise<void> {
    await this.#tokens.deleteRefreshToken(folderId);
  }

  /** Loads and activates the stored refresh token (called after vault unlock). */
  async activateStoredToken(masterKey: CryptoKey, folderId: string): Promise<void> {
    const refreshToken = await this.#tokens.loadRefreshToken(masterKey, folderId).catch((e) => {
      throw new StoredTokenUnusableError('The stored OneDrive token does not open with this key', {
        cause: e,
      });
    });
    if (!refreshToken) throw new StoredTokenUnusableError('No stored refresh token for this OneDrive vault');
    const accessToken = await this.#tokens.activateRefreshToken(refreshToken);
    this.#api.setAccessToken(accessToken);
  }

  async #folders(relativePath: string): Promise<{ id: string; name: string }[]> {
    const children = await this.#api.listChildren(relativePath);
    return children.filter(c => c.folder).map(c => ({ id: c.id, name: c.name }));
  }

  async #isVaultFolder(relativePath: string): Promise<boolean> {
    try {
      await this.#api.getItem(`${relativePath}/vault.json`);
      return true;
    } catch {
      return false;
    }
  }

  async #findOrCreateVaultFolder(name: string): Promise<{ id: string; name: string }> {
    const children = await this.#api.listChildren('');
    const existing = children.find(c => c.name === name && c.folder);
    if (existing) return { id: existing.id, name: existing.name };

    const created = await this.#api.createFolderAtRoot(name);
    return { id: created.id, name: created.name };
  }
}
