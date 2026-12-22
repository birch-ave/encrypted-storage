import { BackupDestination, ConnectOptions, ProviderConfig, StorageProvider, VaultFolder, StoredTokenUnusableError } from '../../storage-provider';
import { VaultShare } from '../../sharing.types';
import { DropboxApiService } from './dropbox-api.service';
import { DropboxAuthService } from './dropbox-auth.service';
import { DropboxTokenService } from './dropbox-token.service';
import { DropboxDirectoryHandle } from './dropbox-handle';

const DEFAULT_VAULT_NAME = 'dox-vault';

export class DropboxStorageProvider implements StorageProvider {
  readonly type = 'dropbox';
  readonly displayName = 'Dropbox';
  readonly crossDevice = true;

  #api: DropboxApiService;
  #auth: DropboxAuthService;
  #tokens: DropboxTokenService;
  #authenticated = false;

  constructor(api: DropboxApiService, auth: DropboxAuthService, tokens: DropboxTokenService) {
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
    const results: VaultFolder[] = [];
    for (const entry of await this.#folders('')) {
      if (await this.#isVaultFolder(entry.path_display)) {
        results.push({ id: entry.path_display, name: entry.name });
        continue;
      }
      for (const child of await this.#folders(entry.path_display)) {
        if (await this.#isVaultFolder(child.path_display)) {
          results.push({
            id: child.path_display,
            name: child.name,
            path: `${entry.name}/${child.name}`,
          });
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
    const destinations: BackupDestination[] = [];
    for (const entry of await this.#folders('')) {
      if (await this.#isVaultFolder(entry.path_display)) continue;
      destinations.push({ id: entry.path_display, name: entry.name });
    }
    return destinations;
  }

  /** Create a new backup destination folder in the app folder. Requires prior `authenticate()`. */
  async createBackupDestination(name: string): Promise<BackupDestination> {
    const created = await this.#api.createFolder(`/${name}`);
    return { id: created.path_display, name: created.name };
  }

  async connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    if (!this.#authenticated) {
      await this.authenticate();
    }

    let folderPath: string;
    let folderName: string;

    if (options?.folderId) {
      folderPath = options.folderId;
      folderName = options.name ?? DEFAULT_VAULT_NAME;
    } else {
      folderName = options?.name ?? DEFAULT_VAULT_NAME;
      folderPath = await this.#findOrCreateVaultFolder(folderName);
    }

    return new DropboxDirectoryHandle(this.#api, folderPath, folderName) as any;
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    const folderPath = config['folderPath'] as string;
    const folderName = (config['folderName'] as string) ?? DEFAULT_VAULT_NAME;

    if (!folderPath) throw new Error('No folderPath in Dropbox vault config');

    this.#api.setTokenRefreshCallback(() => this.#tokens.getValidAccessToken({ forceRefresh: true }));

    return new DropboxDirectoryHandle(this.#api, folderPath, folderName) as any;
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    const dropboxHandle = handle as any as DropboxDirectoryHandle;
    return {
      folderPath: dropboxHandle._folderPath,
      folderName: dropboxHandle.name,
    };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    const pathA = (a['folderPath'] as string)?.toLowerCase();
    const pathB = (b['folderPath'] as string)?.toLowerCase();
    return !!pathA && pathA === pathB;
  }

  async deleteVaultData(config: ProviderConfig): Promise<void> {
    const folderPath = config['folderPath'] as string;
    if (!folderPath) return;
    if (!this.#authenticated) {
      await this.authenticate();
    }
    await this.#api.deleteFile(folderPath);
  }

  /** Stores the refresh token encrypted with master key (called after vault unlock). */
  async storeRefreshToken(
    masterKey: CryptoKey,
    folderPath: string,
    refreshToken = this.#tokens.refreshToken,
  ): Promise<void> {
    await this.#tokens.storeRefreshToken(refreshToken, masterKey, folderPath);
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
  async deleteStoredToken(folderPath: string): Promise<void> {
    await this.#tokens.deleteRefreshToken(folderPath);
  }

  /**
   * Loads and activates the stored refresh token (called after vault unlock).
   *
   * Leaves the provider signed in: a working refresh token is as good a
   * session as a fresh OAuth flow, and without the flag every later call that
   * checks it — sharing, for one, which the app reads right after unlock —
   * would open the Dropbox sign-in although nothing is wrong.
   */
  async activateStoredToken(masterKey: CryptoKey, folderPath: string): Promise<void> {
    const refreshToken = await this.#tokens.loadRefreshToken(masterKey, folderPath).catch((e) => {
      throw new StoredTokenUnusableError('The stored Dropbox token does not open with this key', {
        cause: e,
      });
    });
    if (!refreshToken) throw new StoredTokenUnusableError('No stored refresh token for this Dropbox vault');
    const accessToken = await this.#tokens.activateRefreshToken(refreshToken);
    this.#api.setAccessToken(accessToken);
    this.#api.setTokenRefreshCallback(() => this.#tokens.getValidAccessToken({ forceRefresh: true }));
    this.#authenticated = true;
  }

  // ---------------------------------------------------------------------------
  // Sharing
  // ---------------------------------------------------------------------------

  /**
   * Adds a member to the vault folder. If the folder hasn't been upgraded to a
   * Dropbox shared folder yet, upgrades it first and returns the updated
   * provider config with `sharedFolderId` populated. Caller persists the new
   * config so subsequent share operations skip the upgrade.
   */
  async shareVaultFolder(
    config: ProviderConfig,
    email: string,
    role: 'reader' | 'writer',
  ): Promise<ProviderConfig> {
    if (!this.#authenticated) {
      await this.authenticate();
    }
    const sharedFolderId = await this.#ensureSharedFolder(config);
    await this.#api.addFolderMember(sharedFolderId, email, role);
    return { ...config, sharedFolderId };
  }

  /**
   * Never signs in on its own: the app reads this in the background, and a
   * sign-in window nobody asked for is worse than a list that fails with 401.
   */
  async listVaultShares(config: ProviderConfig): Promise<VaultShare[]> {
    const sharedFolderId = config['sharedFolderId'] as string | undefined;
    if (!sharedFolderId) return [];
    const members = await this.#api.listFolderMembers(sharedFolderId);
    return members
      .filter((m) => !!m.email)
      .map<VaultShare>((m) => ({
        id: m.email!,
        providerType: 'dropbox',
        emailAddress: m.email,
        displayName: m.displayName,
        role: m.accessLevel === 'editor' ? 'writer' : 'reader',
        pending: m.kind === 'invitee',
      }));
  }

  async revokeVaultShare(config: ProviderConfig, share: VaultShare): Promise<void> {
    if (!this.#authenticated) {
      await this.authenticate();
    }
    const sharedFolderId = config['sharedFolderId'] as string | undefined;
    if (!sharedFolderId) throw new Error('Folder is not yet shared');
    await this.#api.removeFolderMember(sharedFolderId, share.id);
  }

  async #ensureSharedFolder(config: ProviderConfig): Promise<string> {
    const existing = config['sharedFolderId'] as string | undefined;
    if (existing) return existing;
    const folderPath = config['folderPath'] as string;
    if (!folderPath) throw new Error('No folderPath in Dropbox vault config');
    const { sharedFolderId } = await this.#api.shareFolder(folderPath);
    return sharedFolderId;
  }

  async #folders(path: string): Promise<{ name: string; path_display: string }[]> {
    const entries = await this.#api.listFolder(path);
    return entries.filter(e => e['.tag'] === 'folder');
  }

  async #isVaultFolder(path: string): Promise<boolean> {
    try {
      await this.#api.getMetadata(`${path}/vault.json`);
      return true;
    } catch {
      return false;
    }
  }

  async #findOrCreateVaultFolder(name: string): Promise<string> {
    const folderPath = `/${name}`;
    try {
      const meta = await this.#api.getMetadata(folderPath);
      if (meta['.tag'] === 'folder') return meta.path_display;
    } catch {
      // Folder doesn't exist, create it
    }
    const created = await this.#api.createFolder(folderPath);
    return created.path_display;
  }
}
