import { InjectionToken } from '@angular/core';

/**
 * Per-app configuration for {@link LocalFileVault}. Each Electron app that
 * embeds the vault provides its own values via {@link LOCAL_FILE_VAULT_CONFIG}.
 */
export interface LocalFileVaultConfig {
  /** 8-character ASCII magic written at the start of the vault file. */
  formatMagic: string;
  /** Suggested filename shown in the Save-As dialog when creating a vault. */
  defaultFilename: string;
  /** Human-readable label for the Save-As / Open-As dialog file filter. */
  fileLabel: string;
}

export const LOCAL_FILE_VAULT_CONFIG = new InjectionToken<LocalFileVaultConfig>(
  'LOCAL_FILE_VAULT_CONFIG',
);
