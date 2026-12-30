import { inject, Injectable } from '@angular/core';
import { Capacitor, registerPlugin } from '@capacitor/core';
import { Filesystem } from '@capacitor/filesystem';
import { StorageProvider } from './storage-provider';
import { OpfsStorageProvider } from './providers/opfs/opfs-storage.provider';
import { LocalStorageProvider } from './providers/local/local-storage.provider';
import { NativeStorageProvider } from './providers/native/native-storage.provider';
import { NativeFs } from './providers/native/native-fs';
import {
  AtomicFilePlugin,
  CapacitorFilesystemPlugin,
  CapacitorFsExtras,
  atomicFileExtras,
  createCapacitorFs,
} from './providers/native/capacitor-fs';
import { electronFs, isElectronFsAvailable } from './providers/native/electron-fs';
import { GoogleStorageProvider } from './providers/google/google-storage.provider';
import { GDriveApiService } from './providers/google/gdrive-api.service';
import { GDriveAuthService } from './providers/google/gdrive-auth.service';
import { GDriveTokenService } from './providers/google/gdrive-token.service';
import { DropboxStorageProvider } from './providers/dropbox/dropbox-storage.provider';
import { DropboxApiService } from './providers/dropbox/dropbox-api.service';
import { DropboxAuthService } from './providers/dropbox/dropbox-auth.service';
import { DropboxTokenService } from './providers/dropbox/dropbox-token.service';
import { OneDriveStorageProvider } from './providers/onedrive/onedrive-storage.provider';
import { OneDriveApiService } from './providers/onedrive/onedrive-api.service';
import { OneDriveAuthService } from './providers/onedrive/onedrive-auth.service';
import { OneDriveTokenService } from './providers/onedrive/onedrive-token.service';
import { ENABLED_BACKUP_PROVIDERS } from '../provide-encrypted-storage';

/**
 * Picks the device-filesystem backend for the current shell, or `null` on plain
 * web (no native host).
 *
 * Runtime detection rather than a build-time flag, on purpose: `ng build dox`
 * emits a single renderer bundle that both the browser and the Electron shell
 * load, so nothing available at bootstrap distinguishes them. Capacitor is
 * checked first — a Capacitor WebView never exposes `window.nativeFs`.
 */
function resolveNativeFs(): NativeFs | null {
  if (Capacitor.getPlatform() !== 'web') {
    return createCapacitorFs(Filesystem as unknown as CapacitorFilesystemPlugin, resolveAtomicFile());
  }
  if (isElectronFsAvailable()) return electronFs();
  return null;
}

/**
 * What an `AtomicFile` plugin adds, if the app brings one: a replace that is one
 * step, and a `stat` and a listing that say when they could not look. None of it
 * is part of `@capacitor/filesystem`, so an app has to ship it itself. A method
 * an older plugin lacks is done without (see `createCapacitorFs`).
 */
function resolveAtomicFile(): CapacitorFsExtras | undefined {
  if (!Capacitor.isPluginAvailable('AtomicFile')) return undefined;
  return atomicFileExtras(registerPlugin<AtomicFilePlugin>('AtomicFile'));
}

@Injectable({ providedIn: 'root' })
export class StorageService {
  #providers = new Map<string, StorageProvider>();
  #enabled = inject(ENABLED_BACKUP_PROVIDERS, { optional: true }) ?? ['local'];

  constructor() {
    const native = resolveNativeFs();

    if (native) {
      // Native shell (Capacitor iOS/Android or the Electron desktop app): a
      // vault is a folder, and that folder *is* the vault. No app-private copy,
      // no sync engine between two locations: what the user sees in Finder /
      // Explorer / Files is the real, encrypted thing. A real filesystem can't
      // be evicted, so the second copy the OPFS era needed no longer earns its
      // cost.
      //
      // `crossDevice` stays false: there is no "restore from here" flow to
      // offer when the vault already lives there. Copying a vault folder in
      // from another machine is enough — it either lands in the scanned root or
      // the user points at it.
      this.register(
        new NativeStorageProvider(native, {
          // Where vaults go unless the user says otherwise.
          directory: 'DOCUMENTS',
          root: 'LOX',
          // ...and they can say otherwise: `allowAbsolute` lets this instance
          // own vaults at any path the user grants through the native folder
          // dialog. Desktop offers that dialog; mobile has none, so mobile
          // vaults always land in the default root above.
          allowAbsolute: true,
        }),
      );
    } else {
      // Web PWA / `ng serve` (no native shell): browser-managed OPFS, which is
      // evictable — hence `LocalStorageProvider`, offered here as an *optional*
      // folder backup rather than a mandatory one.
      this.register(new OpfsStorageProvider());
      this.register(new LocalStorageProvider());
    }

    if (this.#enabled.includes('google')) {
      const api = inject(GDriveApiService);
      const auth = inject(GDriveAuthService);
      const tokens = inject(GDriveTokenService);
      this.register(new GoogleStorageProvider(api, auth, tokens));
    }

    if (this.#enabled.includes('dropbox')) {
      const api = inject(DropboxApiService);
      const auth = inject(DropboxAuthService);
      const tokens = inject(DropboxTokenService);
      this.register(new DropboxStorageProvider(api, auth, tokens));
    }

    if (this.#enabled.includes('onedrive')) {
      const api = inject(OneDriveApiService);
      const auth = inject(OneDriveAuthService);
      const tokens = inject(OneDriveTokenService);
      this.register(new OneDriveStorageProvider(api, auth, tokens));
    }
  }

  register(provider: StorageProvider): void {
    this.#providers.set(provider.type, provider);
  }

  get(type: string): StorageProvider {
    const provider = this.#providers.get(type);
    if (!provider) throw new Error(`Unknown storage provider: ${type}`);
    return provider;
  }

  /**
   * Returns the primary storage backend for new vaults: the device filesystem
   * on any native shell, OPFS on the web PWA. `native` is only registered when
   * a native filesystem is present, so web resolves to OPFS.
   */
  getPrimaryProvider(): StorageProvider {
    return this.#providers.get('native') ?? this.get('opfs');
  }

  /** True when vaults are stored on the device's real filesystem. */
  isNativeStorage(): boolean {
    return this.#providers.has('native');
  }

  /**
   * Returns providers the user can add as *optional* backups. That is every
   * registered provider except the one the vault already lives in — on native,
   * the cloud providers; on web, those plus the local-folder picker.
   */
  getBackupProviders(): StorageProvider[] {
    const primary = this.getPrimaryProvider();
    return this.list().filter(p => p !== primary);
  }

  /** Returns providers that support restoring a vault on a new device. */
  getCrossDeviceProviders(): StorageProvider[] {
    return this.list().filter(p => p.crossDevice);
  }

  list(): StorageProvider[] {
    return [...this.#providers.values()];
  }

  getDisplayName(type: string): string {
    return this.#providers.get(type)?.displayName ?? type;
  }
}
