import { beforeEach, describe, expect, it } from 'vitest';
import {
  DRIVE_FOLDER_MIME,
  DriveAccessRevokedError,
  DriveFile,
  DriveFolderTrashedError,
  GDriveApiService,
} from './gdrive-api.service';
import { GoogleDriveDirectoryHandle, GoogleDriveFileHandle } from './gdrive-handle';
import { GoogleStorageProvider } from './google-storage.provider';

interface Stored extends DriveFile {
  parents: string[];
  trashed: boolean;
  content: string;
}

/**
 * A Drive small enough to read: files with parents, the queries the handles
 * send, and the trash. Like Drive, it keeps any number of files of one name in
 * a folder, and counts what is inside a trashed folder as trashed.
 */
class FakeDrive {
  files: Stored[] = [];
  deletedForGood: string[] = [];
  metadataRequests: string[] = [];
  #nextId = 1;

  add(parent: string, name: string, extra: Partial<Stored> = {}): Stored {
    const file: Stored = {
      id: `f${this.#nextId++}`,
      name,
      mimeType: 'application/octet-stream',
      parents: [parent],
      size: '4',
      modifiedTime: '2026-12-01T00:00:00Z',
      createdTime: '2026-12-01T00:00:00Z',
      trashed: false,
      content: 'body',
      ...extra,
    };
    this.files.push(file);
    return file;
  }

  addFolder(parent: string, name: string, extra: Partial<Stored> = {}): Stored {
    return this.add(parent, name, { mimeType: DRIVE_FOLDER_MIME, size: undefined, ...extra });
  }

  #isTrashed(file: Stored): boolean {
    if (file.trashed) return true;
    const parent = this.files.find((f) => f.id === file.parents[0]);
    return !!parent && this.#isTrashed(parent);
  }

  async listFiles(query: string): Promise<DriveFile[]> {
    const name = /name = '((?:[^'\\]|\\.)*)'/.exec(query)?.[1];
    const parent = /'([^']+)' in parents/.exec(query)?.[1];
    const onlyFolders = query.includes(`mimeType = '${DRIVE_FOLDER_MIME}'`);
    const noFolders = query.includes(`mimeType != '${DRIVE_FOLDER_MIME}'`);
    return this.files
      .filter((f) => !this.#isTrashed(f))
      .filter((f) => parent === undefined || f.parents[0] === parent)
      .filter((f) => name === undefined || f.name === name)
      .filter((f) => !onlyFolders || f.mimeType === DRIVE_FOLDER_MIME)
      .filter((f) => !noFolders || f.mimeType !== DRIVE_FOLDER_MIME)
      .map((f) => ({ ...f }));
  }

  async getFileMetadata(id: string): Promise<DriveFile> {
    this.metadataRequests.push(id);
    const file = this.files.find((f) => f.id === id);
    if (!file) throw new DriveAccessRevokedError(404, '');
    return { ...file, trashed: this.#isTrashed(file) };
  }

  async trashFile(id: string): Promise<void> {
    this.files.find((f) => f.id === id)!.trashed = true;
  }

  async deleteFile(id: string): Promise<void> {
    this.deletedForGood.push(id);
    this.files = this.files.filter((f) => f.id !== id);
  }

  async createFolder(name: string, parent: string): Promise<DriveFile> {
    return this.addFolder(parent, name);
  }

  async createFile(name: string, parent: string, _mime: string, content: Blob): Promise<DriveFile> {
    return this.add(parent, name, { content: await blobText(content), size: String(content.size) });
  }

  async updateFileContent(id: string, content: Blob): Promise<DriveFile> {
    const file = this.files.find((f) => f.id === id)!;
    file.content = await blobText(content);
    file.size = String(content.size);
    file.modifiedTime = '2026-12-30T00:00:00Z';
    return { ...file };
  }

  async downloadFile(id: string): Promise<ArrayBuffer> {
    return new TextEncoder().encode(this.files.find((f) => f.id === id)!.content)
      .buffer as ArrayBuffer;
  }

  live(parent: string): string[] {
    return this.files.filter((f) => f.parents[0] === parent && !f.trashed).map((f) => f.id);
  }
}

/** jsdom's Blob has no text(); FileReader reads it. */
function blobText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

async function write(handle: GoogleDriveFileHandle, text: string): Promise<void> {
  const writable = await handle.createWritable();
  await writable.write(text);
  await writable.close();
}

async function names(dir: GoogleDriveDirectoryHandle): Promise<string[]> {
  const out: string[] = [];
  for await (const name of dir.keys()) out.push(name);
  return out;
}

describe('GoogleDriveDirectoryHandle', () => {
  let drive: FakeDrive;
  let root: Stored;
  let dir: GoogleDriveDirectoryHandle;

  beforeEach(() => {
    drive = new FakeDrive();
    root = drive.addFolder('my-drive', 'vault');
    dir = new GoogleDriveDirectoryHandle(drive as unknown as GDriveApiService, root.id, 'vault');
  });

  describe('removing an entry', () => {
    it('moves a file to the Drive trash instead of deleting it for good', async () => {
      const doc = drive.add(root.id, 'doc.enc');

      await dir.removeEntry('doc.enc');

      expect(drive.deletedForGood).toEqual([]);
      expect(drive.files.find((f) => f.id === doc.id)?.trashed).toBe(true);
      await expect(dir.getFileHandle('doc.enc')).rejects.toMatchObject({ name: 'NotFoundError' });
    });

    it('leaves a folder with something in it alone unless asked to remove it with its contents', async () => {
      const docs = drive.addFolder(root.id, 'docs');
      drive.add(docs.id, 'a.enc');

      await expect(dir.removeEntry('docs')).rejects.toMatchObject({
        name: 'InvalidModificationError',
      });
      expect(drive.files.some((f) => f.trashed)).toBe(false);

      await dir.removeEntry('docs', { recursive: true });
      expect(drive.files.find((f) => f.id === docs.id)?.trashed).toBe(true);
      expect(drive.deletedForGood).toEqual([]);
    });

    it('removes an empty folder without being asked twice', async () => {
      const docs = drive.addFolder(root.id, 'docs');
      const gone = drive.add(docs.id, 'a.enc');
      gone.trashed = true;

      await dir.removeEntry('docs');

      expect(drive.files.find((f) => f.id === docs.id)?.trashed).toBe(true);
    });

    it('reports an entry that is not there', async () => {
      await expect(dir.removeEntry('nothing.enc')).rejects.toMatchObject({ name: 'NotFoundError' });
    });
  });

  describe('two files of one name', () => {
    let older: Stored;
    let newer: Stored;

    beforeEach(() => {
      // Listed in the order that used to decide: the stale one first for a lookup.
      older = drive.add(root.id, 'manifest.enc', {
        modifiedTime: '2026-12-01T00:00:00Z',
        content: 'old',
      });
      newer = drive.add(root.id, 'manifest.enc', {
        modifiedTime: '2026-12-05T00:00:00Z',
        content: 'new',
      });
    });

    it('a lookup and a listing mean the same one, the one written last', async () => {
      const found: GoogleDriveFileHandle = await dir.getFileHandle('manifest.enc');
      const listed: GoogleDriveFileHandle[] = [];
      for await (const [, handle] of dir) listed.push(handle);

      expect(found._fileId).toBe(newer.id);
      expect(listed.map((h) => h._fileId)).toEqual([newer.id]);
      expect(await blobText(await found.getFile())).toBe('new');
      expect(await names(dir)).toEqual(['manifest.enc']);
    });

    it('does not depend on the order Drive lists them in', async () => {
      drive.files.reverse();

      const found: GoogleDriveFileHandle = await dir.getFileHandle('manifest.enc');
      const listed: GoogleDriveFileHandle[] = [];
      for await (const handle of dir.values()) listed.push(handle);

      expect(found._fileId).toBe(newer.id);
      expect(listed.filter((h) => h.kind === 'file').map((h) => h._fileId)).toEqual([newer.id]);
    });

    it('a write goes to the one a read comes from', async () => {
      await write(await dir.getFileHandle('manifest.enc', { create: true }), 'merged');

      const again: GoogleDriveFileHandle = await dir.getFileHandle('manifest.enc');
      expect(again._fileId).toBe(newer.id);
      expect(await blobText(await again.getFile())).toBe('merged');
      expect(drive.files.find((f) => f.id === older.id)?.content).toBe('old');
    });

    it('a removal takes both, so the name does not come back', async () => {
      await dir.removeEntry('manifest.enc');

      expect(drive.live(root.id)).toEqual([]);
      expect(await names(dir)).toEqual([]);
    });
  });

  describe('two folders of one name', () => {
    it('settles on the one created first, for a lookup and for a listing', async () => {
      const second = drive.addFolder(root.id, 'docs', {
        createdTime: '2026-12-02T00:00:00Z',
        modifiedTime: '2026-12-09T00:00:00Z',
      });
      const first = drive.addFolder(root.id, 'docs', { createdTime: '2026-12-01T00:00:00Z' });
      drive.add(first.id, 'a.enc');
      drive.add(second.id, 'b.enc');

      const found: GoogleDriveDirectoryHandle = await dir.getDirectoryHandle('docs', {
        create: true,
      });
      const listed: GoogleDriveDirectoryHandle[] = [];
      for await (const handle of dir.values()) listed.push(handle);

      expect(found._folderId).toBe(first.id);
      expect(listed.map((h) => h._folderId)).toEqual([first.id]);
      expect(await names(found)).toEqual(['a.enc']);
      // No third one either.
      expect(drive.files.filter((f) => f.name === 'docs').length).toBe(2);
    });

    it('keeps a file and a folder of one name apart', async () => {
      drive.add(root.id, 'x');
      drive.addFolder(root.id, 'x');

      const kinds: string[] = [];
      for await (const handle of dir.values()) kinds.push(handle.kind);

      expect(kinds.sort()).toEqual(['directory', 'file']);
    });
  });

  describe('a folder in the Drive trash', () => {
    beforeEach(() => {
      drive.add(root.id, 'vault.json');
      root.trashed = true;
    });

    it('does not pass for an empty backup', async () => {
      const listing = names(dir);

      await expect(listing).rejects.toBeInstanceOf(DriveFolderTrashedError);
      // Handled like a folder that is gone: nothing on the device is deleted for it.
      await expect(names(dir)).rejects.toBeInstanceOf(DriveAccessRevokedError);
    });

    it('takes no new file and no new folder', async () => {
      await expect(dir.getFileHandle('manifest.enc', { create: true })).rejects.toBeInstanceOf(
        DriveFolderTrashedError,
      );
      await expect(dir.getDirectoryHandle('docs', { create: true })).rejects.toBeInstanceOf(
        DriveFolderTrashedError,
      );
      expect(drive.files.some((f) => f.name === 'docs')).toBe(false);
    });

    it('is found out when a folder above it is the one that was trashed', async () => {
      root.trashed = false;
      const inside = drive.addFolder(root.id, 'Tax Papers');
      root.trashed = true;
      const vault = new GoogleDriveDirectoryHandle(
        drive as unknown as GDriveApiService,
        inside.id,
        'Tax Papers',
      );

      await expect(names(vault)).rejects.toThrow(/"Tax Papers" is in the trash/);
    });

    it('is not removed from', async () => {
      await dir.removeEntry('vault.json').catch(() => {});

      expect(drive.files.find((f) => f.name === 'vault.json')?.trashed).toBe(false);
    });

    it('works again with the same handle once the user has taken it out', async () => {
      await expect(names(dir)).rejects.toBeInstanceOf(DriveFolderTrashedError);
      root.trashed = false;

      expect(await names(dir)).toEqual(['vault.json']);
    });

    it('is found out when it is trashed after the handle was used', async () => {
      root.trashed = false;
      await names(dir);
      root.trashed = true;

      await expect(names(dir)).rejects.toBeInstanceOf(DriveFolderTrashedError);
    });
  });

  describe('a folder that is not in the trash', () => {
    it('is asked about once, and the folders found in it not at all', async () => {
      const docs = drive.addFolder(root.id, 'docs');
      drive.add(docs.id, 'a.enc');

      await names(dir);
      const sub: GoogleDriveDirectoryHandle = await dir.getDirectoryHandle('docs');
      await sub.getFileHandle('a.enc');
      await sub.getFileHandle('b.enc', { create: true });
      const made: GoogleDriveDirectoryHandle = await dir.getDirectoryHandle('new', {
        create: true,
      });
      await names(made);

      expect(drive.metadataRequests).toEqual([root.id]);
    });

    it('is asked again when Drive could not say', async () => {
      let fail = true;
      const original = drive.getFileMetadata.bind(drive);
      drive.getFileMetadata = async (id: string) => {
        if (fail) throw new Error('offline');
        return original(id);
      };

      await expect(names(dir)).rejects.toThrow('offline');
      fail = false;
      await expect(names(dir)).resolves.toEqual([]);
    });
  });
});

describe('GoogleStorageProvider', () => {
  it('opens the same root folder on every device when Drive holds two of the name', async () => {
    const drive = new FakeDrive();
    const second = drive.addFolder('root', '.lox', { createdTime: '2026-12-02T00:00:00Z' });
    const first = drive.addFolder('root', '.lox', { createdTime: '2026-12-01T00:00:00Z' });
    const api = Object.assign(drive, { setAccessToken() {}, setTokenRefreshCallback() {} });
    const auth = {
      authorize: async () => ({ access_token: 'a', refresh_token: 'r', expires_in: 3600 }),
    };
    const tokens = { setTokens() {}, getValidAccessToken: async () => 'a' };
    const provider = new GoogleStorageProvider(api as never, auth as never, tokens as never);

    const handle = (await provider.connect()) as unknown as GoogleDriveDirectoryHandle;

    expect(handle._folderId).toBe(first.id);
    expect(handle._folderId).not.toBe(second.id);
    expect(drive.files.length).toBe(2);
  });
});
