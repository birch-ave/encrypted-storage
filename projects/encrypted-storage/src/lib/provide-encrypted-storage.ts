import { InjectionToken, makeEnvironmentProviders, EnvironmentProviders, Provider } from '@angular/core';
import { GDriveConfig, GDRIVE_CONFIG } from './storage/providers/google/gdrive-auth.service';
import { DropboxConfig, DROPBOX_CONFIG } from './storage/providers/dropbox/dropbox-auth.service';
import { OneDriveConfig, ONEDRIVE_CONFIG } from './storage/providers/onedrive/onedrive-auth.service';

/** Lists the provider type strings that have been configured (always includes 'local'). */
export const ENABLED_BACKUP_PROVIDERS = new InjectionToken<string[]>('ENABLED_BACKUP_PROVIDERS');

export interface EncryptedStorageConfig {
  gdrive?: GDriveConfig;
  dropbox?: DropboxConfig;
  onedrive?: OneDriveConfig;
}

export function provideEncryptedStorage(config: EncryptedStorageConfig = {}): EnvironmentProviders {
  const providers: Provider[] = [];
  const enabled: string[] = ['local'];

  if (config.gdrive) {
    providers.push({ provide: GDRIVE_CONFIG, useValue: config.gdrive });
    enabled.push('google');
  }
  if (config.dropbox) {
    providers.push({ provide: DROPBOX_CONFIG, useValue: config.dropbox });
    enabled.push('dropbox');
  }
  if (config.onedrive) {
    providers.push({ provide: ONEDRIVE_CONFIG, useValue: config.onedrive });
    enabled.push('onedrive');
  }

  providers.push({ provide: ENABLED_BACKUP_PROVIDERS, useValue: enabled });

  return makeEnvironmentProviders(providers);
}
