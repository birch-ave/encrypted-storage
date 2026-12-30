import { InjectionToken } from '@angular/core';

/** How {@link VaultIO.write} replaces the vault file. */
export interface VaultWriteOptions {
  /**
   * False when the file about to be replaced is not a whole vault (it is
   * missing or damaged, and the session was opened from the backup): the
   * backup is then the only good copy on disk and must stay as it is.
   * Default true.
   */
  keepBackup?: boolean;
}

/**
 * Platform-agnostic file I/O contract used by {@link LocalFileVault}. An
 * Electron app provides an implementation that bridges to its preload-exposed
 * APIs; a browser app could in principle provide one backed by the File System
 * Access API.
 */
export interface VaultIO {
  pickNewVaultLocation(opts: {
    defaultFilename: string;
    filterName: string;
  }): Promise<{ filePath: string } | { canceled: true }>;

  pickExistingVault(opts: {
    filterName: string;
  }): Promise<{ filePath: string } | { canceled: true }>;

  read(filePath: string): Promise<ArrayBuffer>;

  /**
   * Replaces the vault file with `bytes`, all or nothing: after a crash the
   * file holds the old content or the new, never part of either.
   *
   * An implementation should also keep the file it replaces as the backup
   * (`<file>.bak`), unless `options.keepBackup` is false, and offer it through
   * {@link readBackup}. Moving the old file there, rather than copying it,
   * keeps a version whose bytes reached the disk long ago.
   */
  write(filePath: string, bytes: ArrayBuffer, options?: VaultWriteOptions): Promise<void>;

  /**
   * Whether the vault file is there. False only when it certainly is not: an
   * implementation that could not look (a locked file, a drive that does not
   * answer) must reject. A vault taken for missing is one a new vault gets
   * written over.
   */
  exists(filePath: string): Promise<boolean>;

  /**
   * The version of the vault file that the last {@link write} replaced, or
   * null when there is none. Optional: without it, a vault file that is lost
   * or damaged cannot be opened from its backup.
   */
  readBackup?(filePath: string): Promise<ArrayBuffer | null>;

  /**
   * Keeps `bytes` next to the vault file under a name of its own, never over an
   * existing file, and returns that name or path for the user. `damaged` is a
   * vault file that does not open, `conflict` a version something else wrote
   * while the vault was open. Optional: without it, a damaged file is not
   * replaced by its backup, and a save refuses to overwrite a file that
   * changed.
   */
  keepAside?(filePath: string, bytes: ArrayBuffer, kind: 'damaged' | 'conflict'): Promise<string>;

  getLastPath(): Promise<string | null>;
  setLastPath(filePath: string): Promise<void>;
  clearLastPath(): Promise<void>;
}

export const VAULT_IO = new InjectionToken<VaultIO>('VAULT_IO');
