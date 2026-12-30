import { FileInfo } from '../../../backup/backup.types';
import { OneDriveApiService, OneDriveItem } from './onedrive-api.service';

/**
 * OneDrive-backed implementations of the File System Access API handles.
 * Routes all I/O through the Microsoft Graph API using item IDs.
 */

function oneDriveItemToInfo(i: OneDriveItem): FileInfo {
  return {
    size: i.size ?? 0,
    lastModified: i.lastModifiedDateTime ? Date.parse(i.lastModifiedDateTime) : 0,
  };
}

export class OneDriveDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  readonly _folderId: string;
  /** Path relative to app root, used for upload/path-based operations. */
  readonly _relativePath: string;
  readonly #api: OneDriveApiService;

  constructor(api: OneDriveApiService, folderId: string, name: string, relativePath: string) {
    this.#api = api;
    this._folderId = folderId;
    this.name = name;
    this._relativePath = relativePath;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const children = await this.#api.listChildren(this._relativePath);
    const existing = children.find(c => c.name === name && c.file);
    if (existing) {
      return new OneDriveFileHandle(
        this.#api, existing.id, existing.name,
        this._relativePath ? `${this._relativePath}/${existing.name}` : existing.name,
        oneDriveItemToInfo(existing),
      );
    }
    if (!options?.create) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    // Created lazily: uploads are path-addressed, so the item can come into
    // being when a writable closes with content. Uploading an empty placeholder
    // here would leave a 0-byte file behind whenever the write that follows
    // fails, and the backup engine would later read it as a real version.
    const filePath = this._relativePath ? `${this._relativePath}/${name}` : name;
    return new OneDriveFileHandle(this.#api, '', name, filePath, null, true);
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const children = await this.#api.listChildren(this._relativePath);
    const existing = children.find(c => c.name === name && c.folder);
    if (existing) {
      return new OneDriveDirectoryHandle(
        this.#api, existing.id, existing.name,
        this._relativePath ? `${this._relativePath}/${existing.name}` : existing.name,
      );
    }
    if (!options?.create) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    const created = await this.#api.createFolder(name, this._folderId);
    return new OneDriveDirectoryHandle(
      this.#api, created.id, created.name,
      this._relativePath ? `${this._relativePath}/${created.name}` : created.name,
    );
  }

  async removeEntry(name: string, _options?: { recursive?: boolean }): Promise<void> {
    const children = await this.#api.listChildren(this._relativePath);
    const child = children.find(c => c.name === name);
    if (!child) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    await this.#api.deleteItem(child.id);
  }

  async *values(): AsyncGenerator<any> {
    const children = await this.#api.listChildren(this._relativePath);
    for (const child of children) {
      const childPath = this._relativePath ? `${this._relativePath}/${child.name}` : child.name;
      if (child.folder) {
        yield new OneDriveDirectoryHandle(this.#api, child.id, child.name, childPath);
      } else {
        yield new OneDriveFileHandle(this.#api, child.id, child.name, childPath, oneDriveItemToInfo(child));
      }
    }
  }

  [Symbol.asyncIterator]() {
    return this.entries();
  }

  async *entries(): AsyncGenerator<[string, any]> {
    const children = await this.#api.listChildren(this._relativePath);
    for (const child of children) {
      const childPath = this._relativePath ? `${this._relativePath}/${child.name}` : child.name;
      if (child.folder) {
        yield [child.name, new OneDriveDirectoryHandle(this.#api, child.id, child.name, childPath)];
      } else {
        yield [
          child.name,
          new OneDriveFileHandle(this.#api, child.id, child.name, childPath, oneDriveItemToInfo(child)),
        ];
      }
    }
  }

  async *keys(): AsyncGenerator<string> {
    const children = await this.#api.listChildren(this._relativePath);
    for (const child of children) {
      yield child.name;
    }
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: any): Promise<boolean> {
    if (other instanceof OneDriveDirectoryHandle) {
      return this._folderId === other._folderId;
    }
    return false;
  }
}

export class OneDriveFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  /** Empty while the handle is pending (see the constructor); set by the first successful close. */
  _fileId: string;
  readonly _relativePath: string;
  readonly #api: OneDriveApiService;
  /** Cached metadata from the parent listing — avoids a download just to read size/mtime. */
  #info: FileInfo | null;
  /**
   * Handed out by `getFileHandle(name, { create: true })` for a file that does
   * not exist yet. Nothing is on OneDrive until a writable closes; until then
   * the handle reads as an empty file without asking the server.
   */
  #pending: boolean;

  constructor(
    api: OneDriveApiService,
    fileId: string,
    name: string,
    relativePath: string,
    info: FileInfo | null = null,
    pending = false,
  ) {
    this.#api = api;
    this._fileId = fileId;
    this.name = name;
    this._relativePath = relativePath;
    this.#info = info;
    this.#pending = pending;
  }

  /** Returns cached size + Graph `lastModifiedDateTime` (ms) without a body download. */
  async getFileInfo(): Promise<FileInfo> {
    if (this.#info) return this.#info;
    if (this.#pending) return { size: 0, lastModified: 0 };
    const item = await this.#api.getItem(this._relativePath);
    this.#info = oneDriveItemToInfo(item);
    return this.#info;
  }

  async getFile(): Promise<File> {
    if (this.#pending) return new File([], this.name, { lastModified: 0 });
    const buffer = await this.#api.downloadFile(this._fileId, this.#info?.size);
    // Carry the server mtime onto the File — see the matching note in dropbox-handle.ts.
    const lastModified = this.#info?.lastModified ?? Date.now();
    return new File([buffer], this.name, { lastModified });
  }

  async createWritable(_options?: { keepExistingData?: boolean }): Promise<any> {
    return new OneDriveWritableStream(this.#api, this._relativePath, item => {
      this.#info = oneDriveItemToInfo(item);
      if (item.id) this._fileId = item.id;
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
    if (other instanceof OneDriveFileHandle) {
      return this._fileId !== '' && this._fileId === other._fileId;
    }
    return false;
  }
}

class OneDriveWritableStream {
  #api: OneDriveApiService;
  #relativePath: string;
  #chunks: BlobPart[] = [];
  #onResult: (item: OneDriveItem) => void;
  #lastResult: FileInfo | null = null;

  constructor(api: OneDriveApiService, relativePath: string, onResult: (item: OneDriveItem) => void) {
    this.#api = api;
    this.#relativePath = relativePath;
    this.#onResult = onResult;
  }

  async write(data: BlobPart | BufferSource | Blob | string): Promise<void> {
    this.#chunks.push(data as BlobPart);
  }

  async truncate(_size: number): Promise<void> {
    // No-op: OneDrive uploads the full blob on close, so truncation is implicit.
  }

  async close(): Promise<void> {
    const blob = new Blob(this.#chunks);
    const result = await this.#api.uploadFile(this.#relativePath, blob);
    this.#chunks = [];
    this.#lastResult = oneDriveItemToInfo(result);
    this.#onResult(result);
  }

  /** Backup engine reads the post-upload size/mtime without re-fetching. */
  getWriteResult(): FileInfo | null {
    return this.#lastResult;
  }
}
