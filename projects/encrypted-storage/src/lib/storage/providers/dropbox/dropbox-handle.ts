import { FileInfo } from '../../../backup/backup.types';
import { DropboxApiService, DropboxEntry, isDropboxNotFound } from './dropbox-api.service';

/**
 * Dropbox-backed implementations of the File System Access API handles.
 * Routes all I/O through the Dropbox REST API using path-based addressing.
 */

function dropboxEntryToInfo(e: DropboxEntry): FileInfo {
  return {
    size: e.size ?? 0,
    lastModified: e.server_modified ? Date.parse(e.server_modified) : 0,
  };
}

function notFound(name: string): DOMException {
  return new DOMException(`A requested file or directory could not be found: ${name}`, 'NotFoundError');
}

function typeMismatch(name: string): DOMException {
  return new DOMException(`The path supplied exists, but was not an entry of requested type: ${name}`, 'TypeMismatchError');
}

export class DropboxDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  readonly _folderPath: string;
  readonly #api: DropboxApiService;

  constructor(api: DropboxApiService, folderPath: string, name: string) {
    this.#api = api;
    this._folderPath = folderPath;
    this.name = name;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const filePath = `${this._folderPath}/${name}`;
    const meta = await this.#lookup(filePath);
    if (meta) {
      if (meta['.tag'] !== 'file') throw typeMismatch(name);
      return new DropboxFileHandle(this.#api, meta.path_display, meta.name, dropboxEntryToInfo(meta));
    }
    if (!options?.create) throw notFound(name);
    // Created lazily: nothing exists remotely until a writable is closed with
    // content. Uploading an empty placeholder here would leave a 0-byte file
    // behind whenever the write that follows fails, and the backup engine
    // would later read that empty file as a real version.
    return new DropboxFileHandle(this.#api, filePath, name, null, true);
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const dirPath = `${this._folderPath}/${name}`;
    const meta = await this.#lookup(dirPath);
    if (meta) {
      if (meta['.tag'] !== 'folder') throw typeMismatch(name);
      return new DropboxDirectoryHandle(this.#api, meta.path_display, meta.name);
    }
    if (!options?.create) throw notFound(name);
    const created = await this.#api.createFolder(dirPath);
    return new DropboxDirectoryHandle(this.#api, created.path_display, created.name);
  }

  async removeEntry(name: string, _options?: { recursive?: boolean }): Promise<void> {
    const childPath = `${this._folderPath}/${name}`;
    try {
      await this.#api.deleteFile(childPath);
    } catch (e) {
      if (isDropboxNotFound(e)) throw notFound(name);
      throw e;
    }
  }

  /** The entry at `path`, or null when Dropbox says nothing is there. Any other failure throws. */
  async #lookup(path: string): Promise<DropboxEntry | null> {
    try {
      return await this.#api.getMetadata(path);
    } catch (e) {
      if (isDropboxNotFound(e)) return null;
      throw e;
    }
  }

  async *values(): AsyncGenerator<any> {
    const entries = await this.#api.listFolder(this._folderPath);
    for (const entry of entries) {
      if (entry['.tag'] === 'folder') {
        yield new DropboxDirectoryHandle(this.#api, entry.path_display, entry.name);
      } else {
        yield new DropboxFileHandle(this.#api, entry.path_display, entry.name, dropboxEntryToInfo(entry));
      }
    }
  }

  [Symbol.asyncIterator]() {
    return this.entries();
  }

  async *entries(): AsyncGenerator<[string, any]> {
    const entries = await this.#api.listFolder(this._folderPath);
    for (const entry of entries) {
      if (entry['.tag'] === 'folder') {
        yield [entry.name, new DropboxDirectoryHandle(this.#api, entry.path_display, entry.name)];
      } else {
        yield [
          entry.name,
          new DropboxFileHandle(this.#api, entry.path_display, entry.name, dropboxEntryToInfo(entry)),
        ];
      }
    }
  }

  async *keys(): AsyncGenerator<string> {
    const entries = await this.#api.listFolder(this._folderPath);
    for (const entry of entries) {
      yield entry.name;
    }
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: any): Promise<boolean> {
    if (other instanceof DropboxDirectoryHandle) {
      return this._folderPath.toLowerCase() === other._folderPath.toLowerCase();
    }
    return false;
  }
}

export class DropboxFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  readonly _filePath: string;
  readonly #api: DropboxApiService;
  /** Cached metadata from the parent listing — avoids a download just to read size/mtime. */
  #info: FileInfo | null;
  /**
   * Handed out by `getFileHandle(name, { create: true })` for a file that does
   * not exist yet. Nothing is on Dropbox until a writable closes; until then
   * the handle reads as an empty file without asking the server.
   */
  #pending: boolean;

  constructor(
    api: DropboxApiService,
    filePath: string,
    name: string,
    info: FileInfo | null = null,
    pending = false,
  ) {
    this.#api = api;
    this._filePath = filePath;
    this.name = name;
    this.#info = info;
    this.#pending = pending;
  }

  /** Returns cached size + Dropbox `server_modified` (ms) without a body download. */
  async getFileInfo(): Promise<FileInfo> {
    if (this.#info) return this.#info;
    if (this.#pending) return { size: 0, lastModified: 0 };
    const meta = await this.#api.getMetadata(this._filePath);
    this.#info = dropboxEntryToInfo(meta);
    return this.#info;
  }

  async getFile(): Promise<File> {
    if (this.#pending) return new File([], this.name, { lastModified: 0 });
    const buffer = await this.#api.downloadFile(this._filePath, this.#info?.size);
    // Carry the server mtime onto the File. Without it the constructor defaults
    // to Date.now(), which can never match the manifest's `backupLastModified` —
    // so every sync would re-hash (and therefore re-download) the whole remote tree.
    const lastModified = this.#info?.lastModified ?? Date.now();
    return new File([buffer], this.name, { lastModified });
  }

  async createWritable(_options?: { keepExistingData?: boolean }): Promise<any> {
    return new DropboxWritableStream(this.#api, this._filePath, info => {
      this.#info = info;
      this.#pending = false;
    });
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: any): Promise<boolean> {
    if (other instanceof DropboxFileHandle) {
      return this._filePath.toLowerCase() === other._filePath.toLowerCase();
    }
    return false;
  }
}

class DropboxWritableStream {
  #api: DropboxApiService;
  #filePath: string;
  #chunks: BlobPart[] = [];
  #onResult: (info: FileInfo) => void;
  #lastResult: FileInfo | null = null;

  constructor(api: DropboxApiService, filePath: string, onResult: (info: FileInfo) => void) {
    this.#api = api;
    this.#filePath = filePath;
    this.#onResult = onResult;
  }

  async write(data: BlobPart | BufferSource | Blob | string): Promise<void> {
    this.#chunks.push(data as BlobPart);
  }

  async truncate(_size: number): Promise<void> {
    // No-op: Dropbox uploads the full blob on close, so truncation is implicit.
  }

  async close(): Promise<void> {
    const blob = new Blob(this.#chunks);
    const result = await this.#api.uploadFile(this.#filePath, blob);
    this.#chunks = [];
    this.#lastResult = dropboxEntryToInfo(result);
    this.#onResult(this.#lastResult);
  }

  /** Backup engine reads the post-upload size/mtime without re-fetching. */
  getWriteResult(): FileInfo | null {
    return this.#lastResult;
  }
}
