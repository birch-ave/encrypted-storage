import {
  DropboxApiError,
  DropboxApiService,
  DropboxEntry,
  dropboxApiArg,
} from './dropbox-api.service';
import { DropboxDirectoryHandle, DropboxFileHandle } from './dropbox-handle';

/**
 * These handles exist so the backup engine can read size + mtime without
 * pulling file bodies. Before they had `getFileInfo()`, `#readFileInfo` fell
 * back to `getFile()` — which downloads — so a single backup walk downloaded
 * the entire remote vault. That regression is what these tests guard.
 */

function fileEntry(name: string, size: number, modified: string): DropboxEntry {
  return {
    '.tag': 'file',
    name,
    path_lower: `/vault/${name.toLowerCase()}`,
    path_display: `/vault/${name}`,
    id: `id:${name}`,
    size,
    server_modified: modified,
  };
}

/** What `DropboxApiService` throws for a path with nothing at it. */
function notFoundError(): DropboxApiError {
  return new DropboxApiError(
    409,
    JSON.stringify({ error_summary: 'path/not_found/..', error: { '.tag': 'path' } }),
  );
}

class FakeDropboxApi {
  downloadCount = 0;
  metadataCount = 0;
  uploads: { path: string; size: number }[] = [];
  entries: DropboxEntry[] = [];
  /** When set, every metadata call fails with this instead of answering. */
  metadataError: Error | null = null;
  deleteError: Error | null = null;

  async listFolder(_path: string): Promise<DropboxEntry[]> {
    return this.entries;
  }

  async getMetadata(path: string): Promise<DropboxEntry> {
    this.metadataCount++;
    if (this.metadataError) throw this.metadataError;
    const name = path.split('/').pop()!;
    const found = this.entries.find((e) => e.name === name);
    if (!found) throw notFoundError();
    return found;
  }

  async downloadFile(_path: string): Promise<ArrayBuffer> {
    this.downloadCount++;
    return new TextEncoder().encode('body').buffer as ArrayBuffer;
  }

  async uploadFile(path: string, content: Blob): Promise<DropboxEntry> {
    this.uploads.push({ path, size: content.size });
    return fileEntry(path.split('/').pop()!, content.size, '2026-02-01T10:00:00Z');
  }

  async deleteFile(_path: string): Promise<void> {
    if (this.deleteError) throw this.deleteError;
  }
}

function makeDir(api: FakeDropboxApi): DropboxDirectoryHandle {
  return new DropboxDirectoryHandle(api as unknown as DropboxApiService, '/vault', 'vault');
}

describe('DropboxFileHandle', () => {
  let api: FakeDropboxApi;

  beforeEach(() => {
    api = new FakeDropboxApi();
    api.entries = [fileEntry('doc.enc', 1234, '2026-01-15T08:30:00Z')];
  });

  it('getFileInfo returns listing metadata without downloading the body', async () => {
    const dir = makeDir(api);

    let handle: DropboxFileHandle | undefined;
    for await (const [, entry] of dir) {
      if (entry.kind === 'file') handle = entry as DropboxFileHandle;
    }

    const info = await handle!.getFileInfo();

    expect(info).toEqual({ size: 1234, lastModified: Date.parse('2026-01-15T08:30:00Z') });
    expect(api.downloadCount).toBe(0);
    // Seeded from the listing, so not even a metadata round-trip is needed.
    expect(api.metadataCount).toBe(0);
  });

  it('getFileInfo falls back to a metadata call when unseeded, still without downloading', async () => {
    const handle = new DropboxFileHandle(
      api as unknown as DropboxApiService,
      '/vault/doc.enc',
      'doc.enc',
    );

    const info = await handle.getFileInfo();

    expect(info.size).toBe(1234);
    expect(api.metadataCount).toBe(1);
    expect(api.downloadCount).toBe(0);
  });

  it('getFile carries the server mtime onto the File', async () => {
    // Without this the File constructor defaults lastModified to Date.now(),
    // which can never match the manifest — so every sync re-hashes everything.
    const dir = makeDir(api);
    const handle = (await dir.getFileHandle('doc.enc')) as DropboxFileHandle;

    const file = await handle.getFile();

    expect(file.lastModified).toBe(Date.parse('2026-01-15T08:30:00Z'));
  });

  it('reports the post-upload size and mtime without re-fetching', async () => {
    const dir = makeDir(api);
    const handle = (await dir.getFileHandle('doc.enc')) as DropboxFileHandle;

    const writable = await handle.createWritable();
    await writable.write(new TextEncoder().encode('new-content'));
    await writable.close();

    expect(writable.getWriteResult()).toEqual({
      size: 11,
      lastModified: Date.parse('2026-02-01T10:00:00Z'),
    });
    // And the handle's own cache is refreshed, so a later getFileInfo is free.
    expect(await handle.getFileInfo()).toEqual(writable.getWriteResult());
  });
});

describe('DropboxDirectoryHandle lookups', () => {
  let api: FakeDropboxApi;

  beforeEach(() => {
    api = new FakeDropboxApi();
    api.entries = [fileEntry('doc.enc', 1234, '2026-01-15T08:30:00Z')];
  });

  for (const [label, error] of [
    ['a 5xx', new DropboxApiError(503, 'Service Unavailable')],
    ['a 429', new DropboxApiError(429, JSON.stringify({ error_summary: 'too_many_requests/..' }))],
    ['a network failure', new TypeError('Failed to fetch')],
  ] as const) {
    it(`getFileHandle rethrows ${label} instead of creating over the file`, async () => {
      // Reading any failure as "missing" used to upload an empty file over
      // the existing one.
      api.metadataError = error;

      await expect(makeDir(api).getFileHandle('doc.enc', { create: true })).rejects.toBe(error);
      expect(api.uploads).toEqual([]);
    });
  }

  it('getFileHandle reports path/not_found as NotFoundError', async () => {
    await expect(makeDir(api).getFileHandle('missing.enc')).rejects.toMatchObject({
      name: 'NotFoundError',
    });
  });

  it('getDirectoryHandle rethrows a non-not-found failure', async () => {
    const error = new DropboxApiError(500, 'Internal Server Error');
    api.metadataError = error;

    await expect(makeDir(api).getDirectoryHandle('docs', { create: true })).rejects.toBe(error);
  });

  it('creates a missing file only when its writable closes, with the content', async () => {
    const handle = (await makeDir(api).getFileHandle('new.enc', { create: true })) as DropboxFileHandle;

    // Nothing on Dropbox yet, and reading the handle does not ask the server.
    expect(api.uploads).toEqual([]);
    const metadataBefore = api.metadataCount;
    expect((await handle.getFile()).size).toBe(0);
    expect(await handle.getFileInfo()).toEqual({ size: 0, lastModified: 0 });
    expect(api.downloadCount).toBe(0);
    expect(api.metadataCount).toBe(metadataBefore);

    const writable = await handle.createWritable();
    await writable.write(new TextEncoder().encode('content'));
    await writable.close();

    expect(api.uploads).toEqual([{ path: '/vault/new.enc', size: 7 }]);
    expect((await handle.getFileInfo()).size).toBe(7);
  });

  it('a write that fails before close leaves nothing on Dropbox', async () => {
    const handle = (await makeDir(api).getFileHandle('new.enc', { create: true })) as DropboxFileHandle;
    const writable = await handle.createWritable();
    await writable.write(new TextEncoder().encode('content'));
    // ...the app is killed here; close() never runs.

    expect(api.uploads).toEqual([]);
  });

  it('removeEntry maps path_lookup/not_found to NotFoundError', async () => {
    api.deleteError = new DropboxApiError(
      409,
      JSON.stringify({ error_summary: 'path_lookup/not_found/..' }),
    );

    await expect(makeDir(api).removeEntry('doc.enc')).rejects.toMatchObject({ name: 'NotFoundError' });
  });

  it('removeEntry rethrows any other failure', async () => {
    const error = new DropboxApiError(503, 'Service Unavailable');
    api.deleteError = error;

    await expect(makeDir(api).removeEntry('doc.enc')).rejects.toBe(error);
  });
});

describe('dropboxApiArg', () => {
  it('escapes every non-ASCII character, astral ones as surrogate pairs', () => {
    const arg = dropboxApiArg({ path: '/Müller/Ärger 😀.enc' });

    expect(arg).toBe('{"path":"/M\\u00fcller/\\u00c4rger \\ud83d\\ude00.enc"}');
    // Pure ASCII, so Headers accepts it, and still the same JSON.
    expect(/^[\x20-\x7e]*$/.test(arg)).toBe(true);
    expect(() => new Headers({ 'Dropbox-API-Arg': arg })).not.toThrow();
    expect(JSON.parse(arg)).toEqual({ path: '/Müller/Ärger 😀.enc' });
  });

  it('escapes DEL (0x7F) as well', () => {
    expect(dropboxApiArg({ path: 'a\u007fb' })).toBe('{"path":"a\\u007fb"}');
  });
});
