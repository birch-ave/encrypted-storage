import { InjectionToken } from '@angular/core';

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
  write(filePath: string, bytes: ArrayBuffer): Promise<void>;
  exists(filePath: string): Promise<boolean>;

  getLastPath(): Promise<string | null>;
  setLastPath(filePath: string): Promise<void>;
  clearLastPath(): Promise<void>;
}

export const VAULT_IO = new InjectionToken<VaultIO>('VAULT_IO');
