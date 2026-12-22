import { vi } from 'vitest';
import { GDriveApiService } from './google/gdrive-api.service';
import { GoogleDriveDirectoryHandle } from './google/gdrive-handle';
import { OneDriveApiService } from './onedrive/onedrive-api.service';

/** Names reach the providers' query and path syntax; none may change what is addressed. */
describe('names in provider requests', () => {
  let urls: string[];

  beforeEach(() => {
    urls = [];
    vi.stubGlobal('fetch', async (url: string) => {
      urls.push(url);
      return new Response(JSON.stringify({ files: [], value: [] }), { status: 200 });
    });
  });

  afterEach(() => vi.unstubAllGlobals());

  it('Google Drive: a backslash cannot end the quoted name early', async () => {
    const dir = new GoogleDriveDirectoryHandle(new GDriveApiService(), 'folder', 'vault');

    await dir.getFileHandle("a\\' or name != '").catch(() => {});

    const query = new URL(urls[0]).searchParams.get('q')!;
    expect(query.startsWith("name = 'a\\\\\\' or name != \\'' and 'folder' in parents")).toBe(true);
  });

  it('OneDrive: a name with URL syntax stays in the path', async () => {
    await new OneDriveApiService().getItem('Taxes #1 50%?/vault.json');

    const url = new URL(urls[0]);
    expect(url.hash).toBe('');
    expect(url.search).toBe('');
    expect(decodeURIComponent(url.pathname)).toBe('/v1.0/me/drive/special/approot:/Taxes #1 50%?/vault.json');
  });
});
