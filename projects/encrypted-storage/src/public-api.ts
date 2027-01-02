/*
 * Public API Surface of @birch-ave/encrypted-storage
 */

// Global type augmentations for File System Access API
import './lib/filesystem-access';

// Provider function
export { provideEncryptedStorage, ENABLED_BACKUP_PROVIDERS } from './lib/provide-encrypted-storage';
export type { EncryptedStorageConfig } from './lib/provide-encrypted-storage';

// Crypto, mnemonic, quick unlock and the local-file vault live in the
// Capacitor-free secondary entry point; re-exported so `@birch-ave/encrypted-storage`
// stays a complete barrel.
export * from '@birch-ave/encrypted-storage/local-file-vault';

// Core services
export {
  VaultService,
  ReadOnlyVaultError,
  NoRecipientSlotError,
} from './lib/vault.service';
export type { InviteView, JoinKeyView } from './lib/vault.service';

// Format 4 crypto: errors the app may want to tell apart, and the KDF cost
// (tests provide a tiny one).
export { VaultCipherError } from './lib/crypto/vault-cipher';
export { VAULT_KDF_PARAMS, DEFAULT_ARGON2, KeyDerivationError } from './lib/crypto/passphrase-kdf';
export type { Argon2Params } from './lib/crypto/passphrase-kdf';

// Vault sharing.
//
// Only the codecs of the two share messages are exported: the app shows and
// reads join requests and invites. Key-slot wrapping and the merge rules stay
// internal — `VaultService` is the only intended caller, and this barrel is
// re-exported wholesale into the app's initial bundle, so every name added
// here is weight every user downloads.
export {
  buildInvite,
  buildJoinRequest,
  encodeShareText,
  parseInvite,
  parseJoinRequest,
} from './lib/sharing/invite';
export type { ParsedInvite, ParsedJoinRequest, ShareProvider } from './lib/sharing/invite';
export { recipientCheckCode } from './lib/sharing/recipient-key';
export type { RecipientPublicKey } from './lib/sharing/recipient-key';

// Types
export type {
  VaultType,
  VaultInfo,
  VaultCredentials,
  VaultRole,
  VaultKeySlot,
  PassphraseKeySlot,
  RecipientKeySlot,
  OpenFolderResult,
  RestoreResult,
  Vault,
  VaultBackup,
  VaultDirectory,
  VaultInbox,
  IDBVault,
} from './lib/vault.types';
export {
  vaultIdOf,
  isSameVault,
  VaultFormatUnsupportedError,
  VaultKeyMismatchError,
  VaultTamperedError,
  VaultAccessEndedError,
} from './lib/vault.types';
// A vault.json from a newer LOX throws `VaultVersionError` (re-exported above
// from '@birch-ave/encrypted-storage/local-file-vault'): the app should ask for an update.

// OAuth authorization-code clients (web popup / Electron loopback / Capacitor native deep link)
export {
  PopupAuthorizationClient,
  getAuthorizationClient,
} from './lib/storage/oauth/authorization-code-client';
export type {
  AuthorizationCodeClient,
  AuthCodeRequest,
} from './lib/storage/oauth/authorization-code-client';
export { makeNativeAuthorizationClient } from './lib/storage/oauth/native-oauth';
export {
  DesktopLoopbackAuthorizationClient,
  desktopOAuth,
} from './lib/storage/oauth/desktop-oauth';
export { oauthTokenRequest } from './lib/storage/oauth/token-request';
export { newOAuthState } from './lib/storage/oauth/oauth-state';
export type { DesktopOAuthBridge } from './lib/storage/oauth/desktop-oauth';

// Storage
export type {
  StorageProvider,
  ProviderConfig,
  ConnectOptions,
  BackupDestination,
  VaultFolder,
  VaultListing,
  StorageLocation,
  StoredVaultLookup,
} from './lib/storage/storage-provider';
export { StorageService } from './lib/storage/storage.service';
export type { VaultShare } from './lib/storage/sharing.types';

// Providers
export { OpfsStorageProvider } from './lib/storage/providers/opfs/opfs-storage.provider';
export { LocalStorageProvider } from './lib/storage/providers/local/local-storage.provider';

// Device-filesystem provider (Capacitor iOS/Android + Electron desktop shells)
export { NativeStorageProvider, toFolderName } from './lib/storage/providers/native/native-storage.provider';
export type { NativeStorageOptions } from './lib/storage/providers/native/native-storage.provider';
export {
  NativeDirectoryHandle,
  NativeFileHandle,
  NativeWritableStream,
} from './lib/storage/providers/native/native-fs-handle';
export type { NativeFs, NativeDirEntry } from './lib/storage/providers/native/native-fs';
export { FileTooLargeError } from './lib/storage/providers/native/native-fs';
export { VAULT_COPIES_DIR } from './lib/recovery/vault-copies';
export { createCapacitorFs, atomicFileExtras } from './lib/storage/providers/native/capacitor-fs';
export type {
  AtomicFilePlugin,
  AtomicReplace,
  CapacitorFilesystemPlugin,
  CapacitorFsExtras,
} from './lib/storage/providers/native/capacitor-fs';
export { electronFs, isElectronFsAvailable } from './lib/storage/providers/native/electron-fs';
export type { NativeFsBridge } from './lib/storage/providers/native/electron-fs';
export { GoogleStorageProvider } from './lib/storage/providers/google/google-storage.provider';
export { GDriveApiService } from './lib/storage/providers/google/gdrive-api.service';
export type { DriveFile, DrivePermission } from './lib/storage/providers/google/gdrive-api.service';
export {
  DriveAccessRevokedError,
  DriveApiError,
  DriveFolderTrashedError,
} from './lib/storage/providers/google/gdrive-api.service';
export { OneDriveApiError } from './lib/storage/providers/onedrive/onedrive-api.service';
export {
  GDriveAuthService,
  GDRIVE_CONFIG,
  reversedClientIdRedirectUri,
  gdriveClientForPlatform,
} from './lib/storage/providers/google/gdrive-auth.service';
export type {
  GDriveConfig,
  GDriveTokens,
  GDriveClient,
} from './lib/storage/providers/google/gdrive-auth.service';
export { GDriveTokenService } from './lib/storage/providers/google/gdrive-token.service';
export { GoogleDriveDirectoryHandle, GoogleDriveFileHandle } from './lib/storage/providers/google/gdrive-handle';

// Dropbox provider
export { DropboxStorageProvider } from './lib/storage/providers/dropbox/dropbox-storage.provider';
export { DropboxApiService } from './lib/storage/providers/dropbox/dropbox-api.service';
export type { DropboxEntry, DropboxAccessLevel, DropboxFolderMember } from './lib/storage/providers/dropbox/dropbox-api.service';
export { DropboxAuthService, DROPBOX_CONFIG } from './lib/storage/providers/dropbox/dropbox-auth.service';
export type { DropboxConfig, DropboxTokens } from './lib/storage/providers/dropbox/dropbox-auth.service';
export { DropboxTokenService } from './lib/storage/providers/dropbox/dropbox-token.service';
export { DropboxDirectoryHandle, DropboxFileHandle } from './lib/storage/providers/dropbox/dropbox-handle';

// OneDrive provider
export { OneDriveStorageProvider } from './lib/storage/providers/onedrive/onedrive-storage.provider';
export { OneDriveApiService } from './lib/storage/providers/onedrive/onedrive-api.service';
export type { OneDriveItem } from './lib/storage/providers/onedrive/onedrive-api.service';
export { OneDriveAuthService, ONEDRIVE_CONFIG } from './lib/storage/providers/onedrive/onedrive-auth.service';
export type { OneDriveConfig, OneDriveTokens } from './lib/storage/providers/onedrive/onedrive-auth.service';
export { OneDriveTokenService } from './lib/storage/providers/onedrive/onedrive-token.service';
export { OneDriveDirectoryHandle, OneDriveFileHandle } from './lib/storage/providers/onedrive/onedrive-handle';

// External sync (a vault folder shared by Syncthing / Dropbox desktop / Drive for
// Desktop) is handled entirely inside the library — `VaultService` heals conflict
// copies on unlock and `BackupEngine` skips the client's own files. Nothing in
// `lib/sync/` is exported, per the note above: the app never calls it, and every
// name here is weight in the initial bundle.

// Backup
export { BackupService } from './lib/backup/backup.service';
export type { SyncOptions, SyncReport } from './lib/backup/backup.service';
export { BackupEngine } from './lib/backup/backup-engine';
export type { FileMerger, FileVerifier } from './lib/backup/backup-engine';
export type {
  BackupManifest,
  BackupFileEntry,
  BackupStatus,
  BackupProgress,
  BackupResult,
  ProviderBackupState,
  BackupDrift,
  BackupDriftItem,
  DriftSide,
  DriftReason,
  BackupFreshness,
  FreshnessState,
  FileInfo,
  DeletionSide,
  MassDeletionChoice,
  RunSize,
  SyncRunOptions,
} from './lib/backup/backup.types';
export {
  CLOUD_PROVIDER_TYPES,
  MAX_DRIFT_ITEMS,
  STALE_AFTER_MS,
  TRASH_RETENTION_MS,
  needsNetwork,
} from './lib/backup/backup.types';

