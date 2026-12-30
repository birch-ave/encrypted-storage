/**
 * The filesystem contract every native shell implements.
 *
 * Seven methods, deliberately small: `@capacitor/filesystem` on iOS/Android and
 * an Electron IPC bridge on desktop both satisfy it, so a single provider +
 * handle implementation serves both platforms (see `native-fs-handle.ts`).
 *
 * All paths are POSIX-style and relative to an opaque `directory` key that each
 * backend maps to a real root:
 *
 * | key         | Capacitor              | Electron                    |
 * |-------------|------------------------|-----------------------------|
 * | `DATA`      | `Directory.Data`       | `app.getPath('userData')`   |
 * | `DOCUMENTS` | `Directory.Documents`  | `app.getPath('documents')`  |
 * | `CACHE`     | `Directory.Cache`      | `<userData>/cache`          |
 */

import { FileInfo } from '../../../backup/backup.types';

export type { FileInfo };

export interface NativeDirEntry {
  name: string;
  type: 'file' | 'directory';
  size: number;
  /** ms since epoch. */
  mtime?: number;
}

export interface NativeFs {
  mkdir(options: { path: string; directory?: string; recursive?: boolean }): Promise<void>;
  rmdir(options: { path: string; directory?: string; recursive?: boolean }): Promise<void>;
  readdir(options: { path: string; directory?: string }): Promise<{ files: NativeDirEntry[] }>;
  /**
   * Reads a whole file. The union is a concession to the backends: Electron
   * hands back `Uint8Array` over structured clone, the Capacitor plugin's web
   * fallback hands back a `Blob`, and a plain `string` is **base64** (what the
   * plugin returns on-device). `readAsBytes` normalises all three.
   */
  readFile(options: { path: string; directory?: string }): Promise<{ data: string | Blob | Uint8Array }>;
  /**
   * Writes a whole file, creating parent directories when `recursive`. Bytes go
   * out as `Uint8Array` — base64 inflates a PDF-heavy vault by a third on every
   * single write, so the encoding (where a backend needs one) belongs in that
   * backend's adapter, not here.
   */
  writeFile(options: {
    path: string;
    data: Uint8Array;
    directory?: string;
    recursive?: boolean;
  }): Promise<{ uri: string }>;
  deleteFile(options: { path: string; directory?: string }): Promise<void>;
  stat(options: {
    path: string;
    directory?: string;
  }): Promise<{ type: 'file' | 'directory'; size: number; mtime?: number }>;

  /**
   * The absolute on-disk path, for showing the user where their files are.
   * Optional: a backend that cannot name a real path simply omits it.
   */
  describe?(options: { path?: string; directory?: string }): Promise<{ absolutePath: string }>;

  /**
   * Opens the folder in the OS file manager. Optional — desktop has Finder /
   * Explorer, mobile has no dependable equivalent, so the UI hides the action
   * when this is absent.
   */
  reveal?(options: { path?: string; directory?: string }): Promise<void>;

  /**
   * Asks the user to choose a folder, returning its absolute path (or `null` if
   * they cancelled). Picking also grants access to that folder, so paths under
   * it become addressable with `directory: 'ABSOLUTE'`.
   *
   * Optional: desktop has a native directory dialog, mobile does not, so the UI
   * only offers a location choice where this exists.
   */
  pickDirectory?(options?: { defaultPath?: string }): Promise<{ absolutePath: string } | null>;
}

/**
 * Directory key for a path the user explicitly granted, addressed by its full
 * absolute path rather than relative to a built-in root.
 */
export const ABSOLUTE_DIRECTORY = 'ABSOLUTE';

export function joinPath(base: string, name: string): string {
  if (!base) return name;
  return `${base.replace(/\/+$/, '')}/${name}`;
}

/** What `@capacitor/filesystem` rejects with for a path that is not there, and for a folder that is. */
const CAPACITOR_NOT_FOUND = 'OS-PLUG-FILE-0008';
const CAPACITOR_ALREADY_EXISTS = 'OS-PLUG-FILE-0010';
const CAPACITOR_PERMISSION_DENIED = 'OS-PLUG-FILE-0007';
/** Its code for "something else went wrong": the cause is only in the words that follow. */
const CAPACITOR_OTHER = 'OS-PLUG-FILE-0013';

/**
 * The code a backend gave for a failure, or null when it only gave words.
 *
 * A Capacitor plugin rejects with `code`. Electron loses everything but the
 * message on the way from the main process, and Node starts that with the code
 * (`ENOENT: no such file or directory, stat 'C:\…'`), so the first code in the
 * message is taken: it stands before the path, which could spell one too.
 */
function errorCode(err: unknown): string | null {
  const code = (err as { code?: unknown } | null)?.code;
  if (typeof code === 'string' && code) return code;
  const message = String((err as { message?: unknown } | null)?.message ?? err ?? '');
  return /(?:^|[\s:])(E[A-Z][A-Z0-9]{2,}):/.exec(message)?.[1] ?? null;
}

/** The message of a failure without anything it quotes, and without `path`: both are the user's words. */
function wordsOf(err: unknown, path?: string): string {
  let message = String((err as { message?: unknown } | null)?.message ?? err ?? '');
  if (path) message = message.split(path).join(' ');
  return message.replace(/'[^']*'|"[^"]*"/g, ' ').toLowerCase();
}

/**
 * True only when the backend said the path is not there. "Could not look" (no
 * permission, a file that is busy, a drive that failed) is false: whoever takes
 * that for a missing file writes a new one over it.
 *
 * Decided from the backend's code where it gives one. A backend that only has
 * words is taken at them, minus the path, since a vault can be named "not found".
 *
 * @param path - the path that was asked for, when the caller knows it.
 */
export function isNotFound(err: unknown, path?: string): boolean {
  if ((err as { name?: unknown } | null)?.name === 'NotFoundError') return true;
  const code = errorCode(err);
  // ENOTDIR: a part of the path is a file, so nothing can be below it.
  if (code === 'ENOENT' || code === 'ENOTDIR' || code === CAPACITOR_NOT_FOUND) return true;
  if (code && code !== CAPACITOR_OTHER) return false;
  const words = wordsOf(err, path);
  return (
    words.includes('does not exist') ||
    words.includes('not exist') ||
    words.includes('not found') ||
    words.includes('no such file') ||
    words.includes('enoent')
  );
}

/** True when the backend refused the path: no permission, or a folder the user has not granted. */
export function isPermissionDenied(err: unknown): boolean {
  const code = errorCode(err);
  return code === 'EPERM' || code === 'EACCES' || code === CAPACITOR_PERMISSION_DENIED;
}

/** True only when a folder could not be created because it is already there. */
export function isAlreadyExists(err: unknown, path?: string): boolean {
  const code = errorCode(err);
  if (code === 'EEXIST' || code === CAPACITOR_ALREADY_EXISTS) return true;
  if (code && code !== CAPACITOR_OTHER) return false;
  const words = wordsOf(err, path);
  return words.includes('already exist') || words.includes('eexist');
}

/**
 * A file the device cannot move in one piece: a native shell that passes whole
 * files to the WebView has an upper bound. Nothing was written.
 */
export class FileTooLargeError extends Error {
  override readonly name = 'FileTooLargeError';

  /**
   * @param size - the file's size in bytes.
   * @param limit - the largest size that can work, when the shell could say.
   */
  constructor(
    readonly size: number,
    readonly limit?: number,
  ) {
    super(
      limit === undefined
        ? `A file of ${size} bytes is too large for this device`
        : `A file of ${size} bytes is too large for this device (at most ${limit})`,
    );
  }
}

export function notFoundError(name: string): DOMException {
  return new DOMException(`A requested file or directory could not be found: ${name}`, 'NotFoundError');
}

// ---- base64 <-> bytes (WebView-safe, chunked to avoid call-stack limits) ----

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function toBytes(data: BlobPart | BufferSource | Blob | string): Promise<Uint8Array> {
  if (typeof data === 'string') return new TextEncoder().encode(data);
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  // Blob
  return new Uint8Array(await (data as Blob).arrayBuffer());
}

/** Normalises whatever a backend's `readFile` returned into bytes. */
export async function readAsBytes(data: string | Blob | Uint8Array): Promise<Uint8Array> {
  if (typeof data === 'string') return base64ToBytes(data);
  if (data instanceof Uint8Array) return data;
  return new Uint8Array(await data.arrayBuffer());
}
