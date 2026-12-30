/**
 * `NativeFs`-backed implementations of the File System Access API handles.
 *
 * Mirrors the cloud handle shims (gdrive-handle.ts etc.) but routes all I/O
 * through a `NativeFs` backend, so a vault can live on real device storage
 * while the rest of the app keeps speaking the standard
 * `FileSystemDirectoryHandle` / `FileSystemFileHandle` interface.
 */
import {
  FileInfo,
  NativeDirEntry,
  NativeFs,
  isNotFound,
  joinPath,
  notFoundError,
  readAsBytes,
  toBytes,
} from './native-fs';
import { assertValidEntryName } from '../../entry-name';

export type { FileInfo } from './native-fs';

export class NativeWritableStream {
  #fs: NativeFs;
  #directory: string;
  #path: string;
  #chunks: Uint8Array[] = [];
  #truncateAt: number | null = null;
  #onResult: (info: FileInfo) => void;

  constructor(
    fs: NativeFs,
    directory: string,
    path: string,
    seed: Uint8Array | null,
    onResult: (info: FileInfo) => void,
  ) {
    this.#fs = fs;
    this.#directory = directory;
    this.#path = path;
    this.#onResult = onResult;
    if (seed && seed.byteLength) this.#chunks.push(seed);
  }

  async write(data: BlobPart | BufferSource | Blob | string): Promise<void> {
    this.#chunks.push(await toBytes(data));
  }

  async truncate(size: number): Promise<void> {
    this.#truncateAt = size;
  }

  async close(): Promise<void> {
    let total = 0;
    for (const c of this.#chunks) total += c.byteLength;
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const c of this.#chunks) {
      combined.set(c, offset);
      offset += c.byteLength;
    }
    const bytes = this.#truncateAt != null ? combined.subarray(0, this.#truncateAt) : combined;
    await this.#fs.writeFile({
      path: this.#path,
      directory: this.#directory,
      data: bytes,
      recursive: true,
    });
    this.#chunks = [];
    this.#onResult({ size: bytes.byteLength, lastModified: Date.now() });
  }
}

export class NativeFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  readonly _path: string;
  /** Directory key this handle is rooted in (`DATA` / `DOCUMENTS` / `CACHE`). */
  readonly _directory: string;
  #fs: NativeFs;
  #directory: string;
  #info: FileInfo | null;

  constructor(fs: NativeFs, directory: string, path: string, name: string, info: FileInfo | null = null) {
    this.#fs = fs;
    this.#directory = directory;
    this._directory = directory;
    this._path = path;
    this.name = name;
    this.#info = info;
  }

  /** Returns cached size/mtime without reading the body when possible. */
  async getFileInfo(): Promise<FileInfo> {
    if (this.#info) return this.#info;
    const st = await this.#fs.stat({ path: this._path, directory: this.#directory });
    this.#info = { size: st.size, lastModified: st.mtime ?? 0 };
    return this.#info;
  }

  /**
   * Reads the body as raw bytes, bypassing `File`/`Blob`. Callers that only
   * want the content (vault.json probes, listings) should prefer this — it
   * avoids a copy and works in test realms whose `Blob` has no `.arrayBuffer()`.
   */
  async readBytes(): Promise<Uint8Array> {
    const { data } = await this.#fs.readFile({ path: this._path, directory: this.#directory });
    const bytes = await readAsBytes(data);
    this.#info = { size: bytes.byteLength, lastModified: this.#info?.lastModified ?? Date.now() };
    return bytes;
  }

  async getFile(): Promise<File> {
    const bytes = await this.readBytes();
    const lastModified = this.#info?.lastModified ?? Date.now();
    return new File([bytes as unknown as BlobPart], this.name, { lastModified });
  }

  async createWritable(options?: { keepExistingData?: boolean }): Promise<NativeWritableStream> {
    let seed: Uint8Array | null = null;
    if (options?.keepExistingData) {
      try {
        seed = await this.readBytes();
      } catch (err) {
        // Only a file that is not there has nothing to keep. One that could not
        // be read still holds it, and writing now would replace it with the rest.
        if (!isNotFound(err, this._path)) throw err;
      }
    }
    return new NativeWritableStream(this.#fs, this.#directory, this._path, seed, info => {
      this.#info = info;
    });
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: unknown): Promise<boolean> {
    return other instanceof NativeFileHandle && other._path === this._path;
  }
}

export class NativeDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  readonly _path: string;
  /** Directory key this handle is rooted in (`DATA` / `DOCUMENTS` / `CACHE`). */
  readonly _directory: string;
  #fs: NativeFs;
  #directory: string;

  constructor(fs: NativeFs, directory: string, path: string, name: string) {
    this.#fs = fs;
    this.#directory = directory;
    this._directory = directory;
    this._path = path;
    this.name = name;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<NativeFileHandle> {
    assertValidEntryName(name);
    const path = joinPath(this._path, name);
    let st: Awaited<ReturnType<NativeFs['stat']>> | null;
    try {
      st = await this.#fs.stat({ path, directory: this.#directory });
    } catch (err) {
      // Only "not there" may lead to a new file. A file that could not be looked
      // at is still the vault's, and creating would put an empty one in its place.
      if (!isNotFound(err, path)) throw err;
      st = null;
    }
    if (st) {
      // A folder of that name: never created over, whatever the caller asked for.
      if (st.type !== 'file') throw notFoundError(name);
      return new NativeFileHandle(this.#fs, this.#directory, path, name, {
        size: st.size,
        lastModified: st.mtime ?? 0,
      });
    }
    if (!options?.create) throw notFoundError(name);
    await this.#fs.writeFile({
      path,
      directory: this.#directory,
      data: new Uint8Array(0),
      recursive: true,
    });
    return new NativeFileHandle(this.#fs, this.#directory, path, name, { size: 0, lastModified: Date.now() });
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<NativeDirectoryHandle> {
    assertValidEntryName(name);
    const path = joinPath(this._path, name);
    let st: Awaited<ReturnType<NativeFs['stat']>> | null;
    try {
      st = await this.#fs.stat({ path, directory: this.#directory });
    } catch (err) {
      if (!isNotFound(err, path)) throw err;
      st = null;
    }
    if (st) {
      if (st.type !== 'directory') throw notFoundError(name);
      return new NativeDirectoryHandle(this.#fs, this.#directory, path, name);
    }
    if (!options?.create) throw notFoundError(name);
    await this.#fs.mkdir({ path, directory: this.#directory, recursive: true });
    return new NativeDirectoryHandle(this.#fs, this.#directory, path, name);
  }

  async removeEntry(name: string, options?: { recursive?: boolean }): Promise<void> {
    assertValidEntryName(name);
    const path = joinPath(this._path, name);
    let type: 'file' | 'directory';
    try {
      type = (await this.#fs.stat({ path, directory: this.#directory })).type;
    } catch (err) {
      if (isNotFound(err, path)) throw notFoundError(name);
      throw err;
    }
    if (type === 'directory') {
      await this.#fs.rmdir({ path, directory: this.#directory, recursive: options?.recursive ?? false });
    } else {
      await this.#fs.deleteFile({ path, directory: this.#directory });
    }
  }

  async *entries(): AsyncGenerator<[string, NativeDirectoryHandle | NativeFileHandle]> {
    const { files } = await this.#fs.readdir({ path: this._path, directory: this.#directory });
    for (const entry of files) {
      yield [entry.name, this.#toHandle(entry)];
    }
  }

  async *values(): AsyncGenerator<NativeDirectoryHandle | NativeFileHandle> {
    const { files } = await this.#fs.readdir({ path: this._path, directory: this.#directory });
    for (const entry of files) {
      yield this.#toHandle(entry);
    }
  }

  async *keys(): AsyncGenerator<string> {
    const { files } = await this.#fs.readdir({ path: this._path, directory: this.#directory });
    for (const entry of files) {
      yield entry.name;
    }
  }

  [Symbol.asyncIterator]() {
    return this.entries();
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: unknown): Promise<boolean> {
    return other instanceof NativeDirectoryHandle && other._path === this._path;
  }

  #toHandle(entry: NativeDirEntry) {
    const path = joinPath(this._path, entry.name);
    return entry.type === 'directory'
      ? new NativeDirectoryHandle(this.#fs, this.#directory, path, entry.name)
      : new NativeFileHandle(this.#fs, this.#directory, path, entry.name, {
          size: entry.size,
          lastModified: entry.mtime ?? 0,
        });
  }
}
