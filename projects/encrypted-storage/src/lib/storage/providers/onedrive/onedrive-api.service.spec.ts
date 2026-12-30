import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { requestTimeoutMs } from '../request-timeout';
import {
  ONEDRIVE_FRAGMENT_SIZE,
  ONEDRIVE_SESSION_THRESHOLD,
  OneDriveApiError,
  OneDriveApiService,
} from './onedrive-api.service';

interface Call {
  url: string;
  method: string;
  auth: string | null;
  range: string | null;
  size: number | null;
  json: unknown;
  signal: AbortSignal | null | undefined;
}

type Answer = (call: Call) => Response | Promise<Response>;

/** Records every request and answers from a queue; the last answer repeats. */
function stubFetch(answers: Answer[]): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    const call: Call = {
      url,
      method: init.method ?? 'GET',
      auth: headers.get('Authorization'),
      range: headers.get('Content-Range'),
      size: init.body instanceof Blob ? init.body.size : null,
      json: typeof init.body === 'string' ? JSON.parse(init.body) : null,
      signal: init.signal,
    };
    calls.push(call);
    const next = answers.length > 1 ? answers.shift()! : answers[0];
    return next(call);
  });
  return calls;
}

const ok =
  (body: unknown = {}, code = 200) =>
  () =>
    new Response(JSON.stringify(body), { status: code });
const status =
  (code: number, body = '', headers: Record<string, string> = {}) =>
  () =>
    new Response(body, { status: code, headers });
const dropped: Answer = () => {
  throw new TypeError('Failed to fetch');
};

const GRAPH = 'https://graph.microsoft.com/v1.0';
const ROOT = `${GRAPH}/me/drive/special/approot`;
const SESSION = 'https://upload.example/session-1';
const MB = 1024 * 1024;
const ITEM = { id: 'i1', name: 'f.enc', size: 1, lastModifiedDateTime: '2026-12-30T00:00:00Z' };

const blob = (size: number) => new Blob([new Uint8Array(size)]);
const session = (url = SESSION) =>
  ok({ uploadUrl: url, expirationDateTime: '2027-01-01T00:00:00Z' });
const expects = (from: number) => ok({ nextExpectedRanges: [`${from}-`] }, 202);

describe('OneDriveApiService', () => {
  let api: OneDriveApiService;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    api = new OneDriveApiService();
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

  describe('retries', () => {
    it('waits out a 429 for as long as Retry-After asks, then succeeds', async () => {
      const calls = stubFetch([status(429, 'slow down', { 'Retry-After': '7' }), ok({ id: 'i1' })]);

      const p = api.getItem('v/a');
      await vi.advanceTimersByTimeAsync(6999);
      expect(calls.length).toBe(1);
      await vi.advanceTimersByTimeAsync(1);

      await expect(p).resolves.toMatchObject({ id: 'i1' });
      expect(calls.length).toBe(2);
    });

    it('retries a 5xx, also for an upload', async () => {
      const calls = stubFetch([status(503), status(500), ok(ITEM)]);

      await expect(settle(api.uploadFile('v/f.enc', blob(10)))).resolves.toMatchObject({
        id: 'i1',
      });

      expect(calls.map((c) => c.size)).toEqual([10, 10, 10]);
    });

    it('gives up after five retries with the last status', async () => {
      const calls = stubFetch([status(503, 'down')]);

      const p = settle(api.getItem('v/a'));

      await expect(p).rejects.toBeInstanceOf(OneDriveApiError);
      await expect(p).rejects.toMatchObject({
        status: 503,
        message: 'OneDrive API error 503: down',
      });
      expect(calls.length).toBe(6);
    });

    it('does not retry an answer that will not change', async () => {
      const calls = stubFetch([status(404, 'itemNotFound')]);

      await expect(api.getItem('v/a')).rejects.toMatchObject({ status: 404 });
      expect(calls.length).toBe(1);
    });

    it('refreshes the token once on a 401 and resends with the new one', async () => {
      const calls = stubFetch([status(401), ok({ id: 'i1' })]);
      api.setTokenRefreshCallback(async () => 't2');

      await api.getItem('v/a');

      expect(calls.map((c) => c.auth)).toEqual(['Bearer t1', 'Bearer t2']);
    });
  });

  describe('a request that hangs', () => {
    it('gives every request a time limit sized to what it carries', async () => {
      if (typeof AbortSignal.timeout !== 'function') return;
      const limit = vi.spyOn(AbortSignal, 'timeout');
      const calls = stubFetch([ok(ITEM)]);

      await api.getItem('v/a');
      await api.uploadFile('v/f.enc', blob(4 * MB));
      await api.downloadFile('i1', 64 * MB);

      for (const call of calls) expect(call.signal).toBeInstanceOf(AbortSignal);
      expect(limit.mock.calls.map(([ms]) => ms)).toEqual([
        requestTimeoutMs(),
        requestTimeoutMs(4 * MB),
        requestTimeoutMs(64 * MB),
      ]);
    });

    it('ends in an error', async () => {
      stubFetch([
        () => {
          throw new DOMException('The operation timed out.', 'TimeoutError');
        },
      ]);

      await expect(api.getItem('v/a')).rejects.toMatchObject({ name: 'TimeoutError' });
    });
  });

  describe('uploadFile', () => {
    it('sends a file up to 10 MiB in one request', async () => {
      const calls = stubFetch([ok(ITEM)]);

      await api.uploadFile('v/docs/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD));

      expect(calls.length).toBe(1);
      expect(calls[0]).toMatchObject({ method: 'PUT', url: `${ROOT}:/v/docs/f.enc:/content` });
    });

    it('sends a larger file through an upload session, in fragments Graph accepts', async () => {
      const size = 2 * ONEDRIVE_FRAGMENT_SIZE + 5;
      const calls = stubFetch([
        session(),
        expects(ONEDRIVE_FRAGMENT_SIZE),
        expects(2 * ONEDRIVE_FRAGMENT_SIZE),
        ok(ITEM, 201),
      ]);

      const item = await api.uploadFile('v/docs/f #1.enc', blob(size));

      expect(item).toEqual(ITEM);
      expect(calls[0]).toMatchObject({
        method: 'POST',
        url: `${ROOT}:/v/docs/f%20%231.enc:/createUploadSession`,
        auth: 'Bearer t1',
        // Without it a session refuses to write over the file that is there.
        json: { item: { '@microsoft.graph.conflictBehavior': 'replace' } },
      });
      const fragments = calls.slice(1);
      expect(fragments.map((c) => c.url)).toEqual([SESSION, SESSION, SESSION]);
      expect(fragments.map((c) => c.method)).toEqual(['PUT', 'PUT', 'PUT']);
      expect(fragments.map((c) => c.size)).toEqual([
        ONEDRIVE_FRAGMENT_SIZE,
        ONEDRIVE_FRAGMENT_SIZE,
        5,
      ]);
      expect(fragments.map((c) => c.range)).toEqual([
        `bytes 0-${ONEDRIVE_FRAGMENT_SIZE - 1}/${size}`,
        `bytes ${ONEDRIVE_FRAGMENT_SIZE}-${2 * ONEDRIVE_FRAGMENT_SIZE - 1}/${size}`,
        `bytes ${2 * ONEDRIVE_FRAGMENT_SIZE}-${size - 1}/${size}`,
      ]);
      // Graph: every fragment but the last is a multiple of 320 KiB, and under 60 MiB.
      expect(ONEDRIVE_FRAGMENT_SIZE % (320 * 1024)).toBe(0);
      expect(ONEDRIVE_FRAGMENT_SIZE).toBeLessThan(60 * MB);
      // The session's address is the credential; a token there can be answered with 401.
      expect(fragments.map((c) => c.auth)).toEqual([null, null, null]);
    });

    it('goes on where the session stands after a connection that dropped', async () => {
      const size = 3 * ONEDRIVE_FRAGMENT_SIZE;
      const calls = stubFetch([
        session(),
        expects(ONEDRIVE_FRAGMENT_SIZE),
        dropped,
        // Asked: the second fragment did arrive, only its answer was lost.
        ok({ nextExpectedRanges: [`${2 * ONEDRIVE_FRAGMENT_SIZE}-`] }),
        ok(ITEM, 201),
      ]);

      await expect(settle(api.uploadFile('v/f.enc', blob(size)))).resolves.toEqual(ITEM);

      expect(calls.map((c) => c.method)).toEqual(['POST', 'PUT', 'PUT', 'GET', 'PUT']);
      expect(calls[3]).toMatchObject({ url: SESSION, auth: null });
      expect(calls[4].range).toBe(`bytes ${2 * ONEDRIVE_FRAGMENT_SIZE}-${size - 1}/${size}`);
      // One session, and the first fragment sent once.
      expect(calls.filter((c) => c.range?.startsWith('bytes 0-')).length).toBe(1);
    });

    it('sends a fragment again that the session did not get', async () => {
      const size = 2 * ONEDRIVE_FRAGMENT_SIZE;
      const calls = stubFetch([
        session(),
        expects(ONEDRIVE_FRAGMENT_SIZE),
        status(503, 'busy', { 'Retry-After': '3' }),
        ok({ nextExpectedRanges: [`${ONEDRIVE_FRAGMENT_SIZE}-`] }),
        ok(ITEM, 200),
      ]);

      const p = api.uploadFile('v/f.enc', blob(size));
      await vi.advanceTimersByTimeAsync(2999);
      expect(calls.length).toBe(3);
      await expect(settle(p)).resolves.toEqual(ITEM);

      expect(calls.map((c) => c.method)).toEqual(['POST', 'PUT', 'PUT', 'GET', 'PUT']);
      expect(calls[4].range).toBe(`bytes ${ONEDRIVE_FRAGMENT_SIZE}-${size - 1}/${size}`);
    });

    it('skips a fragment the session says it has already', async () => {
      const size = 3 * ONEDRIVE_FRAGMENT_SIZE;
      const calls = stubFetch([
        session(),
        status(416, 'fragmentOverlap'),
        ok({ nextExpectedRanges: [`${ONEDRIVE_FRAGMENT_SIZE}-`] }),
        expects(2 * ONEDRIVE_FRAGMENT_SIZE),
        ok(ITEM, 201),
      ]);

      await expect(settle(api.uploadFile('v/f.enc', blob(size)))).resolves.toEqual(ITEM);

      expect(calls.map((c) => c.method)).toEqual(['POST', 'PUT', 'GET', 'PUT', 'PUT']);
      expect(calls[3].range).toBe(
        `bytes ${ONEDRIVE_FRAGMENT_SIZE}-${2 * ONEDRIVE_FRAGMENT_SIZE - 1}/${size}`,
      );
    });

    it('starts over in a new session when Graph no longer knows the first', async () => {
      const size = 2 * ONEDRIVE_FRAGMENT_SIZE;
      const second = 'https://upload.example/session-2';
      const calls = stubFetch([
        session(),
        expects(ONEDRIVE_FRAGMENT_SIZE),
        status(404, 'itemNotFound'),
        session(second),
        expects(ONEDRIVE_FRAGMENT_SIZE),
        ok(ITEM, 201),
      ]);

      await expect(settle(api.uploadFile('v/f.enc', blob(size)))).resolves.toEqual(ITEM);

      expect(calls.map((c) => c.method)).toEqual(['POST', 'PUT', 'PUT', 'POST', 'PUT', 'PUT']);
      expect(calls.slice(4).map((c) => c.url)).toEqual([second, second]);
      expect(calls[4].range).toBe(`bytes 0-${ONEDRIVE_FRAGMENT_SIZE - 1}/${size}`);
    });

    it('fails when session after session is lost', async () => {
      const lost = status(404, 'itemNotFound');
      const calls = stubFetch([session(), lost, session(), lost, session(), lost]);

      const p = settle(api.uploadFile('v/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD + 1)));

      await expect(p).rejects.toBeInstanceOf(OneDriveApiError);
      await expect(p).rejects.toMatchObject({ status: 404 });
      // Three sessions, one fragment each.
      expect(calls.map((c) => c.method)).toEqual(['POST', 'PUT', 'POST', 'PUT', 'POST', 'PUT']);
    });

    it('fails when the connection drops again and again without the upload moving on', async () => {
      const calls = stubFetch([session(), dropped]);

      const p = settle(api.uploadFile('v/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD + 1)));

      await expect(p).rejects.toThrow('Failed to fetch');
      // The session request, then six attempts.
      expect(calls.length).toBe(7);
    });

    it('fails when the session keeps answering with a server error', async () => {
      const calls = stubFetch([session(), status(503, 'busy')]);

      const p = settle(api.uploadFile('v/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD + 1)));

      await expect(p).rejects.toMatchObject({ status: 503 });
      // It is the session that is asked again; no second one is opened.
      expect(calls.filter((c) => c.method === 'POST').length).toBe(1);
      expect(calls.length).toBe(7);
    });

    it('does not retry a fragment Graph refuses for good', async () => {
      const calls = stubFetch([session(), status(403, 'accessDenied')]);

      const p = api.uploadFile('v/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD + 1));

      await expect(p).rejects.toMatchObject({ status: 403 });
      expect(calls.length).toBe(2);
    });

    it('asks for the item when the last fragment is answered without it', async () => {
      const calls = stubFetch([session(), expects(ONEDRIVE_FRAGMENT_SIZE), ok({}, 201), ok(ITEM)]);

      const item = await api.uploadFile('v/f.enc', blob(ONEDRIVE_FRAGMENT_SIZE + 1));

      expect(item).toEqual(ITEM);
      expect(calls[3]).toMatchObject({ method: 'GET', url: `${ROOT}:/v/f.enc`, auth: 'Bearer t1' });
    });

    it('fails when Graph opens no session', async () => {
      stubFetch([ok({})]);

      await expect(api.uploadFile('v/f.enc', blob(ONEDRIVE_SESSION_THRESHOLD + 1))).rejects.toThrow(
        'OneDrive opened no upload session',
      );
    });

    it('allows a fragment the time its size needs', async () => {
      if (typeof AbortSignal.timeout !== 'function') return;
      const limit = vi.spyOn(AbortSignal, 'timeout');
      const calls = stubFetch([session(), expects(ONEDRIVE_FRAGMENT_SIZE), ok(ITEM, 201)]);

      await api.uploadFile('v/f.enc', blob(ONEDRIVE_FRAGMENT_SIZE + 9));

      for (const call of calls) expect(call.signal).toBeInstanceOf(AbortSignal);
      expect(limit.mock.calls.slice(1).map(([ms]) => ms)).toEqual([
        requestTimeoutMs(ONEDRIVE_FRAGMENT_SIZE),
        requestTimeoutMs(9),
      ]);
    });
  });

  describe('createFolder', () => {
    const FOLDER = { id: 'd1', name: 'docs', folder: { childCount: 3 } };

    it('returns the folder that is there when a repeated create is refused', async () => {
      // The first attempt made the folder, its answer was lost; the repeat gets 409.
      const calls = stubFetch([status(503), status(409, 'nameAlreadyExists'), ok(FOLDER)]);

      await expect(settle(api.createFolder('docs', 'p1'))).resolves.toEqual(FOLDER);

      expect(calls.map((c) => c.method)).toEqual(['POST', 'POST', 'GET']);
      expect(calls[2].url).toBe(`${GRAPH}/me/drive/items/p1:/docs`);
    });

    it('does the same for a folder in the app root', async () => {
      const calls = stubFetch([status(409, 'nameAlreadyExists'), ok(FOLDER)]);

      await expect(api.createFolderAtRoot('my vault')).resolves.toEqual(FOLDER);

      expect(calls[0].url).toBe(`${ROOT}/children`);
      expect(calls[1].url).toBe(`${ROOT}:/my%20vault`);
    });

    it('still fails when a file of that name is in the way', async () => {
      stubFetch([
        status(409, 'nameAlreadyExists'),
        ok({ id: 'f1', name: 'docs', file: { mimeType: 'x' } }),
      ]);

      await expect(api.createFolder('docs', 'p1')).rejects.toMatchObject({ status: 409 });
    });
  });

  describe('deleteItem', () => {
    it('counts an item that is gone already as deleted', async () => {
      // A repeat after a lost answer: the first attempt did delete it.
      const calls = stubFetch([status(503), status(404, 'itemNotFound')]);

      await expect(settle(api.deleteItem('i1'))).resolves.toBeUndefined();

      expect(calls.map((c) => c.method)).toEqual(['DELETE', 'DELETE']);
    });

    it('reports any other failure', async () => {
      stubFetch([status(403, 'accessDenied')]);

      await expect(api.deleteItem('i1')).rejects.toMatchObject({ status: 403 });
    });
  });
});
