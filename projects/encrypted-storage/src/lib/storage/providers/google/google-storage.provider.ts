import { ConnectOptions, ProviderConfig, StorageProvider, VaultFolder, StoredTokenUnusableError } from '../../storage-provider';
import { VaultShare } from '../../sharing.types';
import { DriveFile, DrivePermission, driveQueryString, GDriveApiService, pickTwin } from './gdrive-api.service';
import { GDriveAuthService } from './gdrive-auth.service';
import { GDriveTokenService } from './gdrive-token.service';
import { GoogleDriveDirectoryHandle } from './gdrive-handle';

/** The one root-level Drive folder that holds every vault's backup subfolder. */
const BACKUP_ROOT_NAME = '.lox';
/** Name shown for a restored handle whose config predates `folderName`. */
const DEFAULT_VAULT_NAME = 'dox-vault';
const FOLDER_MIME = 'application/vnd.google-apps.folder';

export class GoogleStorageProvider implements StorageProvider {
  readonly type = 'google';
  readonly displayName = 'Google Drive';
  readonly crossDevice = true;

  #api: GDriveApiService;
  #auth: GDriveAuthService;
  #tokens: GDriveTokenService;
  #authenticated = false;

  constructor(api: GDriveApiService, auth: GDriveAuthService, tokens: GDriveTokenService) {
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
   * Every vault folder in the Drive, wherever it sits: at the root, or inside
   * a backup destination that holds several vaults. Found by asking for the
   * `vault.json` files rather than by walking folders, so the cost is one
   * query plus one metadata read per vault instead of one per folder.
   *
   * Requires prior `authenticate()`.
   */
  async listVaultFolders(): Promise<VaultFolder[]> {
    const vaultFiles = await this.#api.listFiles(
      `name = 'vault.json' and trashed = false`,
      'files(id,parents)',
    );
    const folderIds = [...new Set(vaultFiles.flatMap(f => f.parents ?? []))];
    const cache = new Map<string, DriveFile | null>();

    const results: VaultFolder[] = [];
    for (const id of folderIds) {
      const folder = await this.#folder(id, cache);
      if (!folder) continue;
      const parentId = folder.parents?.[0];
      const parent = parentId ? await this.#folder(parentId, cache) : null;
      // A folder directly in the Drive root has no parent worth naming: Drive
      // calls that parent "My Drive", which says nothing about the vault.
      const nested = parent && parent.parents?.length;
      results.push({
        id: folder.id,
        name: folder.name,
        path: nested ? `${parent!.name}/${folder.name}` : folder.name,
      });
    }
    return results;
  }

  // No `listBackupDestinations` / `createBackupDestination`: Drive backups are
  // not placed by the user. Each vault gets its own subfolder of one app
  // folder (`.lox/<vault>`) instead of a folder of the user's choosing in the
  // Drive root, so a handful of vaults no longer litters My Drive — and with it
  // every machine that syncs Drive to disk. Without the picker,
  // `VaultService.addBackup` connects with no options, which lands here on
  // `BACKUP_ROOT_NAME`. Backups configured before this keep their folder: the
  // config addresses them by id, not by where they sit.

  /**
   * Connect to a Google Drive vault folder.
   * - If `options.folderId` is set, opens that folder directly.
   * - If `options.name` is set, finds or creates a folder with that name.
   * - If neither is set, opens the app's backup root and runs OAuth if needed.
   */
  async connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    if (!this.#authenticated) {
      await this.authenticate();
    }

    let folderId: string;
    let folderName: string;

    if (options?.folderId) {
      folderId = options.folderId;
      folderName = options.name ?? DEFAULT_VAULT_NAME;
    } else {
      folderName = options?.name ?? BACKUP_ROOT_NAME;
      folderId = await this.#findOrCreateVaultFolder(folderName);
    }

    return new GoogleDriveDirectoryHandle(this.#api, folderId, folderName) as any;
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    const folderId = config['folderId'] as string;
    const folderName = (config['folderName'] as string) ?? DEFAULT_VAULT_NAME;

    if (!folderId) throw new Error('No folderId in Google Drive vault config');

    // Token activation happens in vault.service.ts after master key is derived.
    // For now just set up the handle — API calls will work once tokens are activated.
    this.#api.setTokenRefreshCallback(() => this.#tokens.getValidAccessToken({ forceRefresh: true }));

    return new GoogleDriveDirectoryHandle(this.#api, folderId, folderName) as any;
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    const driveHandle = handle as any as GoogleDriveDirectoryHandle;
    return {
      folderId: driveHandle._folderId,
      folderName: driveHandle.name,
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
    // To the trash, where the other providers put it too: a plain delete skips it
    // and takes everything in the folder along for good.
    await this.#api.trashFile(folderId);
  }

  // ---------------------------------------------------------------------------
  // Sharing
  // ---------------------------------------------------------------------------

  /** Grants access and returns the share that was created. */
  async shareVaultFolder(folderId: string, email: string, role: 'reader' | 'writer'): Promise<VaultShare> {
    const permission = await this.#api.shareFile(folderId, email, role);
    // Drive answers with the permission it stored, but a response missing the
    // id would leave a share that cannot be revoked. Fall back to the email we
    // asked for, which is what a later listing would key it by anyway.
    return this.#toShare({ ...permission, emailAddress: permission.emailAddress ?? email });
  }

  async listVaultShares(folderId: string): Promise<VaultShare[]> {
    const all = await this.#api.listPermissions(folderId);
    return all.filter((p: DrivePermission) => p.role !== 'owner').map((p) => this.#toShare(p));
  }

  async revokeVaultShare(folderId: string, permissionId: string): Promise<void> {
    await this.#api.removePermission(folderId, permissionId);
  }

  #toShare(p: DrivePermission): VaultShare {
    return {
      id: p.id,
      providerType: 'google',
      emailAddress: p.emailAddress,
      displayName: p.displayName,
      role: p.role === 'writer' ? 'writer' : 'reader',
    };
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
      throw new StoredTokenUnusableError('The stored Google Drive token does not open with this key', {
        cause: e,
      });
    });
    if (!refreshToken) throw new StoredTokenUnusableError('No stored refresh token for this Google Drive vault');
    const accessToken = await this.#tokens.activateRefreshToken(refreshToken);
    this.#api.setAccessToken(accessToken);
  }

  /** Folder metadata, remembered per call chain — parents repeat across vaults. */
  async #folder(id: string, cache: Map<string, DriveFile | null>): Promise<DriveFile | null> {
    if (cache.has(id)) return cache.get(id)!;
    let folder: DriveFile | null = null;
    try {
      folder = await this.#api.getFileMetadata(id);
    } catch {
      // Shared or deleted out from under us — not something we can offer.
    }
    cache.set(id, folder);
    return folder;
  }

  async #findOrCreateVaultFolder(name: string): Promise<string> {
    const existing = await this.#api.listFiles(
      `name = ${driveQueryString(name)} and 'root' in parents and mimeType = '${FOLDER_MIME}' and trashed = false`,
    );
    // Of several folders with this name, the one every device and every run settles on.
    const folder = pickTwin(existing);
    if (folder) return folder.id;

    const created = await this.#api.createFolder(name, 'root');
    return created.id;
  }
}
