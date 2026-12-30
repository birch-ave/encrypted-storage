import { VaultType } from '../vault.types';

/**
 * A cloud destination has no refresh token stored on this device, or none the
 * given key opens. Unlike a network or sign-in failure, this says there is no
 * good token here to lose: storing one anew is safe.
 */
export class StoredTokenUnusableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'StoredTokenUnusableError';
  }
}

/** Where a vault's files physically are, for showing the user in Settings. */
export interface StorageLocation {
  /** Leaf folder name, e.g. `Tax Papers`. */
  folderName: string;
  /** Path relative to the provider's root, e.g. `LOX/Tax Papers`. */
  relativePath: string;
  /** Full path on disk, when the platform can name one. */
  absolutePath: string | null;
  /** Whether the folder can be opened in the OS file manager. */
  canReveal: boolean;
}

/**
 * A folder on a backup provider that holds vault backups.
 *
 * A destination is a container, not a vault: the vault backed up to it gets
 * its own subfolder inside. Folders that are themselves vault folders are
 * never offered as destinations — a second vault's files written next to
 * another vault's would merge the two into one directory — and neither are
 * folders already holding another vault's backup, which are that vault's.
 */
export interface BackupDestination {
  /** Provider-opaque id: a Drive/OneDrive item id, a Dropbox path. */
  id: string;
  /** Folder name, for display and for `connect()`. */
  name: string;
  /**
   * Provider-opaque path from the provider's root, for providers that address
   * content by path (OneDrive). Also what the UI shows for a nested vault.
   */
  path?: string;
}

/** A vault folder found on a provider: at its root, or inside a backup destination. */
export type VaultFolder = BackupDestination;

/** A vault discovered on this device by `StorageProvider.listVaults()`. */
export interface VaultListing {
  id: string;
  name: string;
  type: VaultType;
  handle: FileSystemDirectoryHandle;
}

/**
 * What `StorageProvider.lookup()` found at the folder a stored config names.
 *
 * - `found`: the folder is there; the handle addresses it.
 * - `unreachable`: it can't be reached right now, but may come back (a drive
 *   that is unplugged, a grant missing on this run). Keep remembering it. With
 *   `reason: 'permission'` the folder was refused, not missing: the app has lost
 *   its access to it, and the user gets it back by picking the folder again.
 * - `gone`: it was in a place that is always reachable and is not there any
 *   more, so it was deleted or moved away. Safe to forget.
 */
export type StoredVaultLookup =
  | { status: 'found'; handle: FileSystemDirectoryHandle }
  | { status: 'unreachable'; reason?: 'permission' }
  | { status: 'gone' };

/**
 * Abstract contract for vault storage backends.
 * Each provider adapts a specific storage system (local fs, Google Drive, etc.)
 * to the FileSystemDirectoryHandle interface used by VaultService.
 */
export interface StorageProvider {
  readonly type: string;
  readonly displayName: string;
  /** Whether this provider can restore a vault on a new device (e.g. cloud providers). */
  readonly crossDevice: boolean;

  /** Connect/authenticate and return a directory handle for the vault root. */
  connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle>;

  /** Restore a previously connected vault from persisted IDB data. */
  restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle>;

  /**
   * Looks for the folder a stored config names without creating anything,
   * unlike `restore`. Used where merely looking must not change the disk, such
   * as building the vault list. Left undefined where `restore` never creates.
   */
  lookup?(config: ProviderConfig): Promise<StoredVaultLookup>;

  /** Serialize provider-specific state for IDB persistence. */
  serialize(handle: FileSystemDirectoryHandle): ProviderConfig;

  /** Compare two configs to check if they point to the same vault. */
  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean;

  /**
   * Rewrites a config into this provider's canonical form, so two configs that
   * name the same vault by different routes compare equal. Implemented where a
   * vault can be addressed more than one way (the native store: by absolute
   * path, or relative to its default root); left undefined where a config has
   * only one shape. Callers that compare stored configs should canonicalize
   * both sides — old entries were written before the rule existed.
   */
  canonicalizeConfig?(config: ProviderConfig): Promise<ProviderConfig>;

  /**
   * Permanently delete the vault's data at the given config. A provider whose
   * folders the user can put other files in must leave those alone; see
   * `deleteVaultFiles`.
   * Providers that require authentication (cloud) must request it here.
   * Best-effort: providers that cannot delete should throw a descriptive error.
   */
  deleteVaultData(config: ProviderConfig): Promise<void>;

  /**
   * Enumerates vaults this provider can see without unlocking them — used by
   * the vault-list screen. Implemented by the on-device providers (a directory
   * scan); cloud providers expose an equivalent through their own APIs and
   * leave this undefined.
   */
  listVaults?(): Promise<VaultListing[]>;

  /**
   * Vault folders this provider can see: at its root, or inside a backup
   * destination holding one. Implemented by the providers the user browses
   * remotely (the cloud ones); the on-device providers answer the equivalent
   * question through `listVaults()` and leave this undefined.
   */
  listVaultFolders?(): Promise<VaultFolder[]>;

  /**
   * Folders at this provider's root the user can point a backup at, minus the
   * ones that are vault folders themselves. Folders taken by another vault's
   * backup are dropped one level up, in `VaultService.listBackupDestinations`,
   * where the current vault's identity is known. Implemented by the providers
   * the user browses remotely (the cloud ones); the local-folder picker has
   * the OS dialog instead and leaves this undefined.
   */
  listBackupDestinations?(): Promise<BackupDestination[]>;

  /** Creates a new backup destination folder at this provider's root. */
  createBackupDestination?(name: string): Promise<BackupDestination>;

  /**
   * Re-asserts browser persistent storage, returning the resulting state.
   * OPFS-only: real filesystem backends cannot be evicted and omit it.
   */
  ensurePersisted?(): Promise<boolean>;

  /**
   * Where the vault's files physically live. Implemented by backends that sit on
   * a real filesystem; OPFS and the cloud providers have no path to show.
   */
  describeLocation?(config: ProviderConfig): Promise<StorageLocation>;

  /** Opens the vault's folder in the OS file manager, where the platform can. */
  reveal?(config: ProviderConfig): Promise<void>;

  /** Whether this provider can offer the user a choice of vault location. */
  canPickLocation?(): boolean;

  /**
   * Asks the user for a folder to keep a vault in, returning its absolute path
   * or `null` if they cancelled. Must be called from a user gesture.
   */
  pickLocation?(defaultPath?: string): Promise<string | null>;

  /** The default location new vaults go in when the user doesn't choose one. */
  describeRoot?(): Promise<StorageLocation>;

  /** Opens an existing vault folder at an absolute, user-granted path. */
  openAt?(absolutePath: string): Promise<FileSystemDirectoryHandle>;

  /**
   * Forgets this provider's session on this device: the signed-in flag and
   * every token held in memory, so the next `connect()` asks the user to sign
   * in again. Local only — the grant is not revoked at the provider. Called
   * when a vault locks and when a backup destination is removed. Implemented
   * by the providers that sign in (the cloud ones).
   */
  signOut?(): void;

  /**
   * Deletes the encrypted refresh token stored on this device for one backup
   * destination (`tokenKey` as `storeRefreshToken` was given it). Local only,
   * like `signOut`. Implemented by the providers that sign in.
   */
  deleteStoredToken?(tokenKey: string): Promise<void>;
}

/** Provider-specific config stored alongside vault entries in IndexedDB. */
export type ProviderConfig = Record<string, unknown>;

/** Options passed to `StorageProvider.connect()`. */
export interface ConnectOptions {
  /** Vault name (used as folder name for new vaults). */
  name?: string;
  /** Existing folder/vault ID to open directly (skips creation). */
  folderId?: string;
  /**
   * Provider-opaque path of the folder named by `folderId`, for providers that
   * address content by path rather than by id (OneDrive). Ignored elsewhere.
   */
  path?: string;
  /**
   * Absolute path of a folder the user chose to keep this vault in. Only
   * meaningful for providers on a real filesystem; the vault folder is created
   * inside it. Omit to use the provider's default location.
   */
  parentPath?: string;
}
