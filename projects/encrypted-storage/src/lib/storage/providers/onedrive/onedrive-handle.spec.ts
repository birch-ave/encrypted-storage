import { vi } from 'vitest';
import { OneDriveApiService, OneDriveItem } from './onedrive-api.service';
import { OneDriveDirectoryHandle, OneDriveFileHandle } from './onedrive-handle';

/** See the note in dropbox-handle.spec.ts — same regression, same guard. */

function fileItem(name: string, size: number, modified: string): OneDriveItem {
  return {
    id: `id-${name}`,
    name,
    file: { mimeType: 'application/octet-stream' },
    size,
    lastModifiedDateTime: modified,
  };
}

class FakeOneDriveApi {
  downloadCount = 0;
  itemCount = 0;
  items: OneDriveItem[] = [];

  async listChildren(_relativePath: string): Promise<OneDriveItem[]> {
    return this.items;
  }

  async getItem(relativePath: string): Promise<OneDriveItem> {
    this.itemCount++;
    const name = relativePath.split('/').pop()!;
    const found = this.items.find((i) => i.name === name);
    if (!found) throw new Error(`not found: ${relativePath}`);
    return found;
  }

  async downloadFile(_id: string): Promise<ArrayBuffer> {
    this.downloadCount++;
    return new TextEncoder().encode('body').buffer as ArrayBuffer;
  }

  async uploadFile(path: string, content: Blob): Promise<OneDriveItem> {
    return fileItem(path.split('/').pop()!, content.size, '2026-02-01T10:00:00Z');
  }
}

function makeDir(api: FakeOneDriveApi): OneDriveDirectoryHandle {
  return new OneDriveDirectoryHandle(api as unknown as OneDriveApiService, 'folder-id', 'vault', 'vault');
}

describe('OneDriveFileHandle', () => {
  let api: FakeOneDriveApi;

  beforeEach(() => {
    api = new FakeOneDriveApi();
    api.items = [fileItem('doc.enc', 4321, '2026-01-15T08:30:00Z')];
  });

  it('getFileInfo returns listing metadata without downloading the body', async () => {
    const dir = makeDir(api);

    let handle: OneDriveFileHandle | undefined;
    for await (const [, entry] of dir) {
      if (entry.kind === 'file') handle = entry as OneDriveFileHandle;
    }

    expect(await handle!.getFileInfo()).toEqual({
      size: 4321,
      lastModified: Date.parse('2026-01-15T08:30:00Z'),
    });
    expect(api.downloadCount).toBe(0);
    expect(api.itemCount).toBe(0);
  });

  it('getFileInfo falls back to a metadata call when unseeded, still without downloading', async () => {
    const handle = new OneDriveFileHandle(
      api as unknown as OneDriveApiService,
      'id-doc.enc',
      'doc.enc',
      'vault/doc.enc',
    );

    expect((await handle.getFileInfo()).size).toBe(4321);
    expect(api.itemCount).toBe(1);
    expect(api.downloadCount).toBe(0);
  });

  it('getFile carries the server mtime onto the File', async () => {
    const dir = makeDir(api);
    const handle = (await dir.getFileHandle('doc.enc')) as OneDriveFileHandle;

    expect((await handle.getFile()).lastModified).toBe(Date.parse('2026-01-15T08:30:00Z'));
  });
});

describe('OneDriveApiService.listChildren', () => {
  /**
   * Graph pages at 200 items. Ignoring @odata.nextLink meant the backup walk
   * simply never saw the rest of a large `docs` folder — those files were
   * silently never backed up.
   */
  it('follows @odata.nextLink until the listing is exhausted', async () => {
    const pages = [
      { value: [fileItem('a.enc', 1, '2026-01-01T00:00:00Z')], '@odata.nextLink': 'https://graph/page2' },
      { value: [fileItem('b.enc', 2, '2026-01-01T00:00:00Z')], '@odata.nextLink': 'https://graph/page3' },
      { value: [fileItem('c.enc', 3, '2026-01-01T00:00:00Z')] },
    ];
    const requested: string[] = [];
    let call = 0;

    const api = new OneDriveApiService();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      requested.push(String(input));
      const body = pages[call++];
      return new Response(JSON.stringify(body), { status: 200 });
    });

    const items = await api.listChildren('docs');

    expect(items.map((i) => i.name)).toEqual(['a.enc', 'b.enc', 'c.enc']);
    expect(requested).toHaveLength(3);
    expect(requested[1]).toBe('https://graph/page2');
    expect(requested[2]).toBe('https://graph/page3');

    vi.restoreAllMocks();
  });
});
