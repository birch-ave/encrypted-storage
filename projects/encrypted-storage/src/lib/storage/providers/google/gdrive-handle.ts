import { FileInfo } from '../../../backup/backup.types';
import { DriveFile, driveQueryString, GDriveApiService } from './gdrive-api.service';

export type { FileInfo };

function driveFileToInfo(f: { size?: string; modifiedTime?: string }): FileInfo {
  return {
    size: f.size ? Number(f.size) : 0,
    lastModified: f.modifiedTime ? Date.parse(f.modifiedTime) : 0,
  };
}

/**
 * Google Drive-backed implementations of the File System Access API handles.
 * Mirrors node-fs-handle.ts but routes all I/O through the Drive REST API.
 */

export class GoogleDriveDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  readonly _folderId: string;
  readonly #api: GDriveApiService;

  constructor(api: GDriveApiService, folderId: string, name: string) {
    this.#api = api;
    this._folderId = folderId;
    this.name = name;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const existing = await this.#findChild(name, false);
    if (existing) {
      return new GoogleDriveFileHandle(this.#api, existing.id, existing.name, driveFileToInfo(existing));
    }
    if (!options?.create) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    // Created lazily: the Drive file comes into being when a writable closes
    // with content. Creating an empty placeholder here would leave a 0-byte
    // file behind whenever the write that follows fails, and the backup engine
    // would later read that empty file as a real version.
    return GoogleDriveFileHandle.pending(this.#api, this._folderId, name);
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const existing = await this.#findChild(name, true);
    if (existing) {
      return new GoogleDriveDirectoryHandle(this.#api, existing.id, existing.name);
    }
    if (!options?.create) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    const created = await this.#api.createFolder(name, this._folderId);
    return new GoogleDriveDirectoryHandle(this.#api, created.id, created.name);
  }

  async removeEntry(name: string, _options?: { recursive?: boolean }): Promise<void> {
    const child = await this.#findChild(name);
    if (!child) {
      throw new DOMException(
        `A requested file or directory could not be found: ${name}`,
        'NotFoundError',
      );
    }
    await this.#api.deleteFile(child.id);
  }

  async *values(): AsyncGenerator<any> {
    const children = await this.#listChildren();
    for (const child of children) {
      if (child.mimeType === 'application/vnd.google-apps.folder') {
        yield new GoogleDriveDirectoryHandle(this.#api, child.id, child.name);
      } else {
        yield new GoogleDriveFileHandle(this.#api, child.id, child.name, driveFileToInfo(child));
      }
    }
  }

  [Symbol.asyncIterator]() {
    return this.entries();
  }

  async *entries(): AsyncGenerator<[string, any]> {
    const children = await this.#listChildren();
    for (const child of children) {
      if (child.mimeType === 'application/vnd.google-apps.folder') {
        yield [child.name, new GoogleDriveDirectoryHandle(this.#api, child.id, child.name)];
      } else {
        yield [child.name, new GoogleDriveFileHandle(this.#api, child.id, child.name, driveFileToInfo(child))];
      }
    }
  }

  async *keys(): AsyncGenerator<string> {
    const children = await this.#listChildren();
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
    if (other instanceof GoogleDriveDirectoryHandle) {
      return this._folderId === other._folderId;
    }
    return false;
  }

  async #findChild(name: string, isFolder?: boolean): Promise<DriveFile | undefined> {
    let query = `name = ${driveQueryString(name)} and ${driveQueryString(this._folderId)} in parents and trashed = false`;
    if (isFolder === true) {
      query += ` and mimeType = 'application/vnd.google-apps.folder'`;
    } else if (isFolder === false) {
      query += ` and mimeType != 'application/vnd.google-apps.folder'`;
    }
    const files = await this.#api.listFiles(query);
    return files[0];
  }

  async #listChildren(): Promise<DriveFile[]> {
    return this.#api.listFiles(`${driveQueryString(this._folderId)} in parents and trashed = false`);
  }
}

export class GoogleDriveFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  /** Empty while the handle is pending (see `pending`); set by the first successful close. */
  _fileId: string;
  readonly #api: GDriveApiService;
  /** Cached metadata from the parent listing — avoids a download just to read size/mtime. */
  #info: FileInfo | null;
  /** Parent folder for a file that does not exist on Drive yet. */
  #pendingParentId: string | null = null;

  constructor(api: GDriveApiService, fileId: string, name: string, info: FileInfo | null = null) {
    this.#api = api;
    this._fileId = fileId;
    this.name = name;
    this.#info = info;
  }

  /**
   * A handle to a file not yet on Drive. Nothing is created until a writable
   * closes; until then the handle reads as an empty file without asking Drive.
   */
  static pending(api: GDriveApiService, parentId: string, name: string): GoogleDriveFileHandle {
    const handle = new GoogleDriveFileHandle(api, '', name);
    handle.#pendingParentId = parentId;
    return handle;
  }

  /** Returns cached size + Drive `modifiedTime` (ms) without a body download. */
  async getFileInfo(): Promise<FileInfo> {
    if (this.#info) return this.#info;
    if (this.#pendingParentId !== null) return { size: 0, lastModified: 0 };
    const meta = await this.#api.getFileMetadata(this._fileId);
    this.#info = driveFileToInfo(meta);
    return this.#info;
  }

  async getFile(): Promise<File> {
    if (this.#pendingParentId !== null) return new File([], this.name, { lastModified: 0 });
    const buffer = await this.#api.downloadFile(this._fileId);
    const lastModified = this.#info?.lastModified ?? Date.now();
    return new File([buffer], this.name, { lastModified });
  }

  async createWritable(_options?: { keepExistingData?: boolean }): Promise<any> {
    return new GoogleDriveWritableStream(blob => this.#commit(blob), info => { this.#info = info; });
  }

  /** Uploads the full content: creates the file on first write if it is still pending. */
  async #commit(blob: Blob): Promise<DriveFile> {
    if (this.#pendingParentId === null) {
      return this.#api.updateFileContent(this._fileId, blob);
    }
    const created = await this.#api.createFile(
      this.name,
      this.#pendingParentId,
      'application/octet-stream',
      blob,
    );
    this._fileId = created.id;
    this.#pendingParentId = null;
    return created;
  }

  async queryPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async requestPermission(_descriptor?: { mode?: 'read' | 'readwrite' }): Promise<PermissionState> {
    return 'granted';
  }

  async isSameEntry(other: any): Promise<boolean> {
    if (other instanceof GoogleDriveFileHandle) {
      return this._fileId !== '' && this._fileId === other._fileId;
    }
    return false;
  }
}

class GoogleDriveWritableStream {
  #commit: (blob: Blob) => Promise<DriveFile>;
  #chunks: BlobPart[] = [];
  #onResult: (info: FileInfo) => void;
  #lastResult: FileInfo | null = null;

  constructor(commit: (blob: Blob) => Promise<DriveFile>, onResult: (info: FileInfo) => void) {
    this.#commit = commit;
    this.#onResult = onResult;
  }

  async write(data: BlobPart | BufferSource | Blob | string): Promise<void> {
    this.#chunks.push(data as BlobPart);
  }

  async truncate(_size: number): Promise<void> {
    // No-op: Drive uploads the full blob on close, so truncation is implicit.
  }

  async close(): Promise<void> {
    const blob = new Blob(this.#chunks);
    const result = await this.#commit(blob);
    this.#chunks = [];
    this.#lastResult = driveFileToInfo(result);
    this.#onResult(this.#lastResult);
  }

  /** Backup engine reads the post-upload size/mtime without re-fetching from Drive. */
  getWriteResult(): FileInfo | null {
    return this.#lastResult;
  }
}
