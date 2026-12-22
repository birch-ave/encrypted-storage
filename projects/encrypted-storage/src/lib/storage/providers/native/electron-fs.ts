import { NativeFs } from './native-fs';

/**
 * The bridge the Electron preload exposes on `window.nativeFs`. The seven
 * filesystem methods are intentionally the same shape as `NativeFs` — Electron
 * IPC structured-clones `Uint8Array` for free, so no encoding step is needed on
 * either side — plus two desktop-only extras used to show the user where their
 * files live.
 *
 * The app supplies the main-process side, which must own root mapping, path
 * containment and atomic writes: the renderer is the untrusted half of this
 * channel and names arbitrary relative paths.
 */
export interface NativeFsBridge extends NativeFs {
  /** Absolute on-disk path for a (directory key, relative path) pair. */
  describe(options: { path?: string; directory?: string }): Promise<{ absolutePath: string }>;
  /** Opens the folder in Finder / Explorer / the desktop file manager. */
  reveal(options: { path?: string; directory?: string }): Promise<void>;
  /** Native directory dialog; also grants access to whatever the user picks. */
  pickDirectory(options?: { defaultPath?: string }): Promise<{ absolutePath: string } | null>;
}

declare global {
  interface Window {
    nativeFs?: NativeFsBridge;
  }
}

/** True when running inside the Electron shell with the fs bridge wired up. */
export function isElectronFsAvailable(): boolean {
  return typeof window !== 'undefined' && !!window.nativeFs;
}

/**
 * Returns the Electron-backed filesystem bridge. Throws when it is absent — a
 * missing preload is a broken build, not a case to silently fall back from.
 */
export function electronFs(): NativeFsBridge {
  const bridge = typeof window !== 'undefined' ? window.nativeFs : undefined;
  if (!bridge) throw new Error('Electron native filesystem bridge is not available');
  return bridge;
}
