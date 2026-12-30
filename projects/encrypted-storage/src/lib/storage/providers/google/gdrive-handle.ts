import { FileInfo } from '../../../backup/backup.types';
import {
  DriveFile,
  DriveFolderTrashedError,
  driveQueryString,
  GDriveApiService,
  isDriveFolder,
  pickTwin,
} from './gdrive-api.service';

export type { FileInfo };

function driveFileToInfo(f: { size?: string; modifiedTime?: string }): FileInfo {
  return {
    size: f.size ? Number(f.size) : 0,
    lastModified: f.modifiedTime ? Date.parse(f.modifiedTime) : 0,
  };
}

function notFound(name: string): DOMException {
  return new DOMException(`A requested file or directory could not be found: ${name}`, 'NotFoundError');
}

/**
 * Google Drive-backed implementations of the File System Access API handles.
 * Mirrors node-fs-handle.ts but routes all I/O through the Drive REST API.
 *
 * A name stands for one entry here, as it does in a file system. Drive itself
 * allows several entries of one name in a folder; `pickTwin` says which of them
 * the name means, for every lookup and every listing alike.
 */

export class GoogleDriveDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  readonly _folderId: string;
  readonly #api: GDriveApiService;
  /** Settles once this folder is known not to be in the trash; see {@link #assertNotTrashed}. */
  #notTrashed: Promise<void> | null;
  /** False for a folder this handle was opened on by its id: the user can trash it at any time. */
  readonly #knownNotTrashed: boolean;

  /**
   * @param knownNotTrashed - for a folder that a listing just returned or that was just
   * created: Drive lists nothing that is in the trash, so there is nothing to ask.
   */
  constructor(api: GDriveApiService, folderId: string, name: string, knownNotTrashed = false) {
    this.#api = api;
    this._folderId = folderId;
    this.name = name;
    this.#knownNotTrashed = knownNotTrashed;
    this.#notTrashed = knownNotTrashed ? Promise.resolve() : null;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const existing = await this.#findChild(name, false);
    if (existing) {
      return new GoogleDriveFileHandle(this.#api, existing.id, existing.name, driveFileToInfo(existing));
    }
    if (!options?.create) throw notFound(name);
    // Created lazily: the Drive file comes into being when a writable closes
    // with content. Creating an empty placeholder here would leave a 0-byte
    // file behind whenever the write that follows fails, and the backup engine
    // would later read that empty file as a real version.
    return GoogleDriveFileHandle.pending(this.#api, this._folderId, name);
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<any> {
    const existing = await this.#findChild(name, true);
    if (existing) {
      return new GoogleDriveDirectoryHandle(this.#api, existing.id, existing.name, true);
    }
    if (!options?.create) throw notFound(name);
    const created = await this.#api.createFolder(name, this._folderId);
    return new GoogleDriveDirectoryHandle(this.#api, created.id, created.name, true);
  }

  /**
   * Moves the entry to the Drive trash, which keeps it for 30 days. A deletion
   * that a sync carries over by mistake can then still be undone, as it can
   * with the other providers.
   *
   * A folder with something in it goes only with `recursive`.
   */
  async removeEntry(name: string, options?: { recursive?: boolean }): Promise<void> {
    const named = await this.#named(name);
    if (!named.length) throw notFound(name);
    if (!options?.recursive) {
      for (const folder of named.filter(isDriveFolder)) {
        const inside = await this.#api.listFiles(
          `${driveQueryString(folder.id)} in parents and trashed = false`,
          'files(id)',
        );
        if (inside.length) {
          throw new DOMException(`The directory is not empty: ${name}`, 'InvalidModificationError');
        }
      }
    }
    // Every twin of the name: one left behind would bring the entry back.
    for (const child of named) await this.#api.trashFile(child.id);
  }

  async *values(): AsyncGenerator<any> {
    for (const [, handle] of await this.#childHandles()) yield handle;
  }

  [Symbol.asyncIterator]() {
    return this.entries();
  }

  async *entries(): AsyncGenerator<[string, any]> {
    yield* await this.#childHandles();
  }

  async *keys(): AsyncGenerator<string> {
    for (const [name] of await this.#childHandles()) yield name;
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

  async #childHandles(): Promise<[string, any][]> {
    return (await this.#listChildren()).map((child) => [
      child.name,
      isDriveFolder(child)
        ? new GoogleDriveDirectoryHandle(this.#api, child.id, child.name, true)
        : new GoogleDriveFileHandle(this.#api, child.id, child.name, driveFileToInfo(child)),
    ]);
  }

  async #findChild(name: string, isFolder: boolean): Promise<DriveFile | undefined> {
    return pickTwin(await this.#named(name, isFolder));
  }

  /** Everything in this folder that carries `name`: several where Drive holds twins. */
  async #named(name: string, isFolder?: boolean): Promise<DriveFile[]> {
    let query = `name = ${driveQueryString(name)} and ${driveQueryString(this._folderId)} in parents and trashed = false`;
    if (isFolder === true) {
      query += ` and mimeType = 'application/vnd.google-apps.folder'`;
    } else if (isFolder === false) {
      query += ` and mimeType != 'application/vnd.google-apps.folder'`;
    }
    const files = await this.#api.listFiles(query);
    await this.#assertNotTrashed();
    return files;
  }

  /** The folder's entries, one per name and kind. */
  async #listChildren(): Promise<DriveFile[]> {
    const all = await this.#api.listFiles(`${driveQueryString(this._folderId)} in parents and trashed = false`);
    // A handle lives as long as the vault is open, and the folder can be trashed
    // meanwhile. It lists nothing then, so an empty listing is asked about again.
    if (!all.length && !this.#knownNotTrashed) this.#notTrashed = null;
    await this.#assertNotTrashed();
    const byName = new Map<string, DriveFile[]>();
    for (const child of all) {
      const key = `${isDriveFolder(child) ? 'd' : 'f'}/${child.name}`;
      const twins = byName.get(key);
      if (twins) twins.push(child);
      else byName.set(key, [child]);
    }
    return [...byName.values()].map((twins) => pickTwin(twins)!);
  }

  /**
   * Fails when this folder is in the Drive trash.
   *
   * What is in a trashed folder counts as trashed as well, so a query for what
   * is not finds nothing there, and the folder passes for an empty one that can
   * be written to. Asked before anything is made of what a query returned, and
   * once per handle as long as the answer is no.
   */
  #assertNotTrashed(): Promise<void> {
    this.#notTrashed ??= this.#api.getFileMetadata(this._folderId).then((folder) => {
      if (folder?.trashed) throw new DriveFolderTrashedError(this.name);
    });
    // Asked again next time when Drive could not say, and when the folder is in the
    // trash: the user may have taken it out since.
    const asked = this.#notTrashed;
    asked.catch(() => {
      if (this.#notTrashed === asked) this.#notTrashed = null;
    });
    return asked;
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
    const buffer = await this.#api.downloadFile(this._fileId, this.#info?.size);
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
