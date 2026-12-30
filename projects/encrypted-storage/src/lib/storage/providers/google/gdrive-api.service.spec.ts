import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DRIVE_FOLDER_MIME,
  DRIVE_RESUMABLE_THRESHOLD,
  DriveApiError,
  DriveFile,
  GDriveApiService,
  pickTwin,
} from './gdrive-api.service';

interface Call {
  method: string;
  url: URL;
  headers: Headers;
  /** The body as text when it is one, else its size in bytes. */
  text: string | null;
  size: number;
  signal: AbortSignal | null | undefined;
}

type Answer = (call: Call) => Response | Promise<Response>;

/** Records every request and answers from a queue; the last answer repeats. */
function stubFetch(answers: Answer[]): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const body = init.body;
    const call: Call = {
      method: init.method ?? 'GET',
      url: new URL(url),
      headers: new Headers(init.headers),
      text: typeof body === 'string' ? body : null,
      size: body instanceof Blob ? body.size : typeof body === 'string' ? body.length : 0,
      signal: init.signal,
    };
    calls.push(call);
    const next = answers.length > 1 ? answers.shift()! : answers[0];
    return next(call);
  });
  return calls;
}

const json =
  (body: unknown, status = 200, headers: Record<string, string> = {}): Answer =>
  () =>
    new Response(JSON.stringify(body), { status, headers });
const status =
  (code: number, body = '', headers: Record<string, string> = {}): Answer =>
  () =>
    new Response(code === 308 ? null : body, { status: code, headers });
const dropped: Answer = () => {
  throw new TypeError('Failed to fetch');
};
const ids = (...values: string[]): Answer => json({ ids: values });

const SESSION =
  'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=s1';
const SESSION_2 =
  'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=s2';
const session =
  (location = SESSION): Answer =>
  () =>
    new Response(null, { status: 200, headers: { Location: location } });

const stored = (id: string, name: string, size: number): DriveFile => ({
  id,
  name,
  mimeType: 'application/octet-stream',
  size: String(size),
  modifiedTime: '2026-12-30T10:00:00.000Z',
});

/** A Blob that can be read as a browser's can: jsdom's has no arrayBuffer(). */
function blob(size: number): Blob {
  const bytes = new Uint8Array(size);
  const made = new Blob([bytes]);
  if (typeof made.arrayBuffer !== 'function') {
    Object.defineProperty(made, 'arrayBuffer', { value: async () => bytes.buffer });
  }
  return made;
}

/** jsdom's Blob has no text() either; FileReader reads it. */
function blobText(body: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsText(body);
  });
}

const small = () => blob(100);
const LARGE = DRIVE_RESUMABLE_THRESHOLD + 300;
const large = () => blob(LARGE);

describe('GDriveApiService', () => {
  let api: GDriveApiService;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    api = new GDriveApiService();
    api.setAccessToken('t1');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function settle<T>(p: Promise<T>): Promise<T> {
    p.catch(() => {});
    await vi.runAllTimersAsync();
    return p;
  }

  describe('creating a file', () => {
    it('creates under an id generated up front', async () => {
      const calls = stubFetch([ids('id-1'), json(stored('id-1', 'a.enc', 100))]);

      const file = await settle(
        api.createFile('a.enc', 'parent', 'application/octet-stream', small()),
      );

      expect(file.id).toBe('id-1');
      expect(calls[0].url.pathname).toBe('/drive/v3/files/generateIds');
      expect(calls[1].method).toBe('POST');
      expect(calls[1].url.searchParams.get('uploadType')).toBe('multipart');
    });

    it('does not make a second file when Drive stored the first attempt and answered with an error', async () => {
      const calls = stubFetch([
        ids('id-1'),
        status(503),
        // The repeat: Drive already holds a file with this id.
        status(409, JSON.stringify({ error: { errors: [{ reason: 'fileIdInUse' }] } })),
        json(stored('id-1', 'a.enc', 100)),
      ]);

      const file = await settle(
        api.createFile('a.enc', 'parent', 'application/octet-stream', small()),
      );

      expect(file).toMatchObject({ id: 'id-1', name: 'a.enc' });
      const creates = calls.filter((c) => c.method === 'POST');
      expect(creates.length).toBe(2);
      // The file the first attempt made is looked up, not created a third time.
      expect(calls[3].method).toBe('GET');
      expect(calls[3].url.pathname).toBe('/drive/v3/files/id-1');
    });

    it('sends the same id with every attempt of one create', async () => {
      const bodies: string[] = [];
      vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
        if (url.includes('generateIds'))
          return new Response(JSON.stringify({ ids: ['id-1', 'id-2'] }));
        bodies.push(await blobText(init.body as Blob));
        return bodies.length < 3
          ? new Response('', { status: 500 })
          : new Response(JSON.stringify(stored('x', 'a.enc', 100)));
      });

      await settle(api.createFile('a.enc', 'parent', 'application/octet-stream', small()));

      const sent = bodies.map((b) => /"id":"([^"]+)"/.exec(b)?.[1]);
      expect(sent.length).toBe(3);
      expect(new Set(sent).size).toBe(1);
      expect(sent[0]).toBeTruthy();
    });

    it('creates a folder under a generated id as well', async () => {
      const calls = stubFetch([
        ids('id-9'),
        status(500),
        status(409),
        json({ id: 'id-9', name: 'docs', mimeType: DRIVE_FOLDER_MIME }),
      ]);

      const folder = await settle(api.createFolder('docs', 'parent'));

      expect(folder.id).toBe('id-9');
      expect(JSON.parse(calls[1].text!)).toMatchObject({
        id: 'id-9',
        name: 'docs',
        mimeType: DRIVE_FOLDER_MIME,
      });
      expect(JSON.parse(calls[2].text!).id).toBe('id-9');
    });

    it('refuses a 409 when the file under the id is not the one it sent', async () => {
      stubFetch([ids('id-1'), status(409), json(stored('id-1', 'other.enc', 100))]);

      await expect(
        settle(api.createFile('a.enc', 'parent', 'application/octet-stream', small())),
      ).rejects.toThrow(/another file/);
    });

    it('asks for ids in batches, and again for another account', async () => {
      const calls = stubFetch([
        ids('id-1', 'id-2'),
        json(stored('id-2', 'a', 100)),
        json(stored('id-1', 'b', 100)),
        ids('id-3'),
        json(stored('id-3', 'c', 100)),
      ]);

      await settle(api.createFile('a', 'p', 'application/octet-stream', small()));
      await settle(api.createFile('b', 'p', 'application/octet-stream', small()));
      api.setAccessToken('another-account');
      await settle(api.createFile('c', 'p', 'application/octet-stream', small()));

      expect(calls.filter((c) => c.url.pathname.endsWith('/generateIds')).length).toBe(2);
    });

    it('reports other failures with their status', async () => {
      stubFetch([ids('id-1'), status(400, 'bad')]);

      const error = await settle(
        api.createFile('a', 'p', 'application/octet-stream', small()),
      ).catch((e) => e);

      expect(error).toBeInstanceOf(DriveApiError);
      expect(error.status).toBe(400);
      expect(error.message).toBe('Google Drive API error 400: bad');
    });
  });

  describe('uploading a large file', () => {
    it('goes through an upload session', async () => {
      const calls = stubFetch([
        ids('id-1'),
        session(),
        json(stored('id-1', 'big.enc', LARGE), 201),
      ]);

      const file = await settle(
        api.createFile('big.enc', 'parent', 'application/octet-stream', large()),
      );

      expect(file.id).toBe('id-1');
      const [, start, put] = calls;
      expect(start.method).toBe('POST');
      expect(start.url.searchParams.get('uploadType')).toBe('resumable');
      expect(start.headers.get('X-Upload-Content-Length')).toBe(String(LARGE));
      expect(JSON.parse(start.text!)).toMatchObject({
        id: 'id-1',
        name: 'big.enc',
        parents: ['parent'],
      });
      expect(put.method).toBe('PUT');
      expect(put.url.href).toBe(SESSION);
      expect(put.headers.get('Content-Range')).toBe(`bytes 0-${LARGE - 1}/${LARGE}`);
      expect(put.size).toBe(LARGE);
    });

    it('sends only the rest after a dropped connection', async () => {
      const calls = stubFetch([
        ids('id-1'),
        session(),
        dropped,
        // Asked what arrived: the first 1000 bytes.
        status(308, '', { Range: 'bytes=0-999' }),
        json(stored('id-1', 'big.enc', LARGE)),
      ]);

      await settle(api.createFile('big.enc', 'parent', 'application/octet-stream', large()));

      const [, , first, ask, rest] = calls;
      expect(first.size).toBe(LARGE);
      expect(ask.method).toBe('PUT');
      expect(ask.size).toBe(0);
      expect(ask.headers.get('Content-Range')).toBe(`bytes */${LARGE}`);
      expect(rest.headers.get('Content-Range')).toBe(`bytes 1000-${LARGE - 1}/${LARGE}`);
      expect(rest.size).toBe(LARGE - 1000);
      // One session for all of it.
      expect(
        calls.filter(
          (c) => c.url.searchParams.get('uploadType') === 'resumable' && c.method === 'POST',
        ).length,
      ).toBe(1);
    });

    it('takes the upload as done when Drive says so on being asked', async () => {
      const calls = stubFetch([
        ids('id-1'),
        session(),
        status(503),
        json(stored('id-1', 'big.enc', LARGE)),
      ]);

      const file = await settle(
        api.createFile('big.enc', 'parent', 'application/octet-stream', large()),
      );

      expect(file.size).toBe(String(LARGE));
      // The content went out once.
      expect(calls.filter((c) => c.size === LARGE).length).toBe(1);
    });

    it('starts over in a new session when Drive no longer knows the first', async () => {
      const calls = stubFetch([
        ids('id-1'),
        session(SESSION),
        status(404),
        session(SESSION_2),
        json(stored('id-1', 'big.enc', LARGE)),
      ]);

      await settle(api.createFile('big.enc', 'parent', 'application/octet-stream', large()));

      const last = calls.at(-1)!;
      expect(last.url.href).toBe(SESSION_2);
      expect(last.headers.get('Content-Range')).toBe(`bytes 0-${LARGE - 1}/${LARGE}`);
      // Still the one id: a first session that did finish cannot leave a twin.
      expect(JSON.parse(calls[3].text!).id).toBe('id-1');
    });

    it('gives up on a session that keeps getting lost', async () => {
      stubFetch([
        ids('id-1'),
        session(),
        status(404),
        session(),
        status(404),
        session(),
        status(404, 'gone'),
      ]);

      const error = await settle(
        api.createFile('big.enc', 'p', 'application/octet-stream', large()),
      ).catch((e) => e);

      expect(error).toBeInstanceOf(DriveApiError);
      expect(error.status).toBe(404);
    });

    it('gives up when the connection keeps dropping without anything arriving', async () => {
      const calls = stubFetch([ids('id-1'), session(), dropped]);

      await expect(
        settle(api.createFile('big.enc', 'p', 'application/octet-stream', large())),
      ).rejects.toThrow('Failed to fetch');
      expect(calls.length).toBeLessThan(12);
    });

    it('uploads in one request when Drive shows no session address', async () => {
      const calls = stubFetch([
        ids('id-1'),
        () => new Response(null, { status: 200 }),
        json(stored('id-1', 'big.enc', LARGE)),
      ]);

      const file = await settle(
        api.createFile('big.enc', 'parent', 'application/octet-stream', large()),
      );

      expect(file.id).toBe('id-1');
      expect(calls[2].url.searchParams.get('uploadType')).toBe('multipart');
      expect(calls[2].size).toBeGreaterThan(LARGE);
    });

    it('replaces the content of an existing file through a session too', async () => {
      const calls = stubFetch([session(), json(stored('f1', 'big.enc', LARGE))]);

      await settle(api.updateFileContent('f1', large()));

      expect(calls[0].method).toBe('PATCH');
      expect(calls[0].url.pathname).toBe('/upload/drive/v3/files/f1');
      expect(calls[0].url.searchParams.get('uploadType')).toBe('resumable');
      expect(calls[1].method).toBe('PUT');
      expect(calls[1].size).toBe(LARGE);
    });

    it('asks for the file when the final answer leaves out what the backup needs', async () => {
      const calls = stubFetch([
        session(),
        json({ id: 'f1' }),
        json(stored('f1', 'big.enc', LARGE)),
      ]);

      const file = await settle(api.updateFileContent('f1', large()));

      expect(file.modifiedTime).toBe('2026-12-30T10:00:00.000Z');
      expect(calls[2].url.pathname).toBe('/drive/v3/files/f1');
    });

    it('keeps a small file to one request', async () => {
      const calls = stubFetch([json(stored('f1', 'a.enc', 100))]);

      await settle(api.updateFileContent('f1', small()));

      expect(calls.length).toBe(1);
      expect(calls[0].url.searchParams.get('uploadType')).toBe('media');
    });
  });

  describe('time limits', () => {
    it('puts a limit on every request, session uploads included', async () => {
      const calls = stubFetch([
        ids('id-1'),
        session(),
        json(stored('id-1', 'big.enc', LARGE)),
        json({ files: [] }),
        () => new Response(new Uint8Array(3)),
      ]);

      await settle(api.createFile('big.enc', 'parent', 'application/octet-stream', large()));
      await settle(api.listFiles(`'x' in parents`));
      await settle(api.downloadFile('f1', 3));

      expect(calls.length).toBe(5);
      for (const call of calls) expect(call.signal).toBeInstanceOf(AbortSignal);
    });

    it('lets a request that ran out of time fail', async () => {
      vi.stubGlobal('fetch', async () => {
        throw new DOMException('The operation timed out.', 'TimeoutError');
      });

      await expect(settle(api.getFileMetadata('f1'))).rejects.toMatchObject({
        name: 'TimeoutError',
      });
    });
  });

  it('moves a file to the trash by marking it, not by deleting it', async () => {
    const calls = stubFetch([json({})]);

    await settle(api.trashFile('f1'));

    expect(calls[0].method).toBe('PATCH');
    expect(JSON.parse(calls[0].text!)).toEqual({ trashed: true });
  });
});

describe('pickTwin', () => {
  const file = (id: string, modifiedTime: string): DriveFile => ({
    id,
    name: 'manifest.enc',
    mimeType: 'application/octet-stream',
    modifiedTime,
  });
  const folder = (id: string, createdTime: string, modifiedTime: string): DriveFile => ({
    id,
    name: 'docs',
    mimeType: DRIVE_FOLDER_MIME,
    createdTime,
    modifiedTime,
  });

  it('takes the file written last, in whatever order Drive lists them', () => {
    const older = file('a', '2026-12-01T00:00:00Z');
    const newer = file('b', '2026-12-02T00:00:00Z');

    expect(pickTwin([older, newer])).toBe(newer);
    expect(pickTwin([newer, older])).toBe(newer);
  });

  it('takes the folder created first, however recently the other was changed', () => {
    const first = folder('b', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
    const second = folder('a', '2026-12-02T00:00:00Z', '2026-12-09T00:00:00Z');

    expect(pickTwin([first, second])).toBe(first);
    expect(pickTwin([second, first])).toBe(first);
  });

  it('breaks a tie by id', () => {
    const a = file('a', '2026-12-01T00:00:00Z');
    const b = file('b', '2026-12-01T00:00:00Z');

    expect(pickTwin([b, a])).toBe(a);
    expect(pickTwin([a, b])).toBe(a);
  });

  it('has nothing to pick from nothing', () => {
    expect(pickTwin([])).toBeUndefined();
  });
});
