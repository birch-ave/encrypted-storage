/*
 * Public API Surface of @birch-ave/encrypted-storage/local-file-vault
 *
 * A single encrypted vault file behind an injectable `VaultIO` (Electron, Tauri,
 * or any other host that can pick, read and write a file), plus the crypto,
 * mnemonic and quick-unlock pieces it is built from.
 *
 * This entry point must stay free of Capacitor and cloud-provider imports: apps
 * that only need a local vault file install it with `idb` as their sole extra
 * peer dependency. The primary `@birch-ave/encrypted-storage` entry re-exports everything
 * here, so existing imports keep working.
 */

export { CryptoService } from './crypto.service';
export type { AesGcmEnvelope } from './envelope';
export { entropyToMnemonic, mnemonicToEntropy } from './mnemonic';
export { PersistenceService } from './persistence.service';
export {
  QuickUnlockService,
  NoQuickUnlockError,
  WrongPinError,
  QuickUnlockLockedOutError,
  WeakPinError,
  QuickUnlockUnavailableError,
  QUICK_UNLOCK_BACKEND,
} from './quick-unlock.service';
export type { QuickUnlockBackend, QuickUnlockResult } from './quick-unlock.service';

export { LocalFileVault } from './local-file-vault.service';
export type { VaultFileNotice } from './local-file-vault.service';
export { VAULT_IO } from './vault-io';
export type { VaultIO, VaultWriteOptions } from './vault-io';
export { LOCAL_FILE_VAULT_CONFIG } from './vault-config';
export type { LocalFileVaultConfig } from './vault-config';
export {
  VaultFormatMismatchError,
  VaultCorruptError,
  VaultVersionError,
  IncorrectPassphraseError,
  VaultNotFoundError,
  VaultExistsError,
  VaultDamagedError,
  VaultSaveFailedError,
  VaultChangedOutsideError,
} from './errors';
