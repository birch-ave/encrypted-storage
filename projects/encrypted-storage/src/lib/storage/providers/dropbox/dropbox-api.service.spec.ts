import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { requestTimeoutMs, UNKNOWN_DOWNLOAD_TIMEOUT_MS } from '../request-timeout';
import { DropboxApiError, DropboxApiService } from './dropbox-api.service';

interface Call {
  url: string;
  auth: string | null;
  apiArg: unknown;
  size: number | null;
  signal: AbortSignal | null | undefined;
}

/** Records every request and answers from a queue; the last answer repeats. */
function stubFetch(responses: (() => Response)[]): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const headers = new Headers(init.headers);
    const arg = headers.get('Dropbox-API-Arg');
    calls.push({
      url,
      auth: headers.get('Authorization'),
      apiArg: arg ? JSON.parse(arg) : null,
      size: init.body instanceof Blob ? init.body.size : null,
      signal: init.signal,
    });
    const next = responses.length > 1 ? responses.shift()! : responses[0];
    return next();
  });
  return calls;
}

const ok = (body: unknown = {}) => () => new Response(JSON.stringify(body), { status: 200 });
const status = (code: number, body = '', headers: Record<string, string> = {}) => () =>
  new Response(body, { status: code, headers });

describe('DropboxApiService', () => {
  let api: DropboxApiService;

  beforeEach(() => {
    vi.useFakeTimers();
    api = new DropboxApiService();
    api.setAccessToken('t1');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function settle<T>(p: Promise<T>): Promise<T> {
    await vi.runAllTimersAsync();
    return p;
  }

  describe('retries', () => {
    it('waits out a 429 for as long as Retry-After asks, then succeeds', async () => {
      const calls = stubFetch([
        status(429, JSON.stringify({ error_summary: 'too_many_write_operations/..' }), {
          'Retry-After': '2',
        }),
        ok({ '.tag': 'file', name: 'a' }),
      ]);
      const p = api.getMetadata('/v/a');
      await vi.advanceTimersByTimeAsync(1999);
      expect(calls.length).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(p).resolves.toMatchObject({ name: 'a' });
      expect(calls.length).toBe(2);
    });

    it('takes the delay from error.retry_after when the header is missing', async () => {
      const calls = stubFetch([
        status(429, JSON.stringify({ error: { retry_after: 3 } })),
        ok(),
      ]);
      const p = api.getMetadata('/v/a');
      await vi.advanceTimersByTimeAsync(2999);
      expect(calls.length).toBe(1);
      await settle(p);
      expect(calls.length).toBe(2);
    });

    it('retries a 5xx', async () => {
      const calls = stubFetch([status(503), status(500), ok()]);
      await settle(api.getMetadata('/v/a'));
      expect(calls.length).toBe(3);
    });

    it('gives up after five retries with the last error', async () => {
      const calls = stubFetch([status(503, 'down')]);
      const p = api.getMetadata('/v/a');
      const assertion = expect(p).rejects.toMatchObject({ status: 503 });
      await vi.runAllTimersAsync();
      await assertion;
      expect(calls.length).toBe(6);
    });

    it('does not retry an endpoint error', async () => {
      const calls = stubFetch([status(409, JSON.stringify({ error_summary: 'path/not_found/..' }))]);
      await expect(api.getMetadata('/v/a')).rejects.toBeInstanceOf(DropboxApiError);
      expect(calls.length).toBe(1);
    });

    it('refreshes the token once on a 401 and resends with the new one', async () => {
      const calls = stubFetch([status(401), ok()]);
      api.setTokenRefreshCallback(async () => 't2');
      await api.getMetadata('/v/a');
      expect(calls.map(c => c.auth)).toEqual(['Bearer t1', 'Bearer t2']);
    });

    it('does not refresh twice when the new token is rejected too', async () => {
      const calls = stubFetch([status(401)]);
      const refresh = vi.fn(async () => 't2');
      api.setTokenRefreshCallback(refresh);
      await expect(api.getMetadata('/v/a')).rejects.toMatchObject({ status: 401 });
      expect(refresh).toHaveBeenCalledTimes(1);
      expect(calls.length).toBe(2);
    });
  });

  describe('a request that hangs', () => {
    const MB = 1024 * 1024;

    it('gives every request a time limit sized to what it carries', async () => {
      if (typeof AbortSignal.timeout !== 'function') return;
      const limit = vi.spyOn(AbortSignal, 'timeout');
      const calls = stubFetch([ok({ name: 'f' })]);

      await api.uploadFile('/v/f', new Blob([new Uint8Array(4 * MB)]));
      await api.downloadFile('/v/f', 64 * MB);
      await api.downloadFile('/v/f');

      for (const call of calls) expect(call.signal).toBeInstanceOf(AbortSignal);
      expect(limit.mock.calls.map(([ms]) => ms)).toEqual([
        requestTimeoutMs(4 * MB),
        requestTimeoutMs(64 * MB),
        UNKNOWN_DOWNLOAD_TIMEOUT_MS,
      ]);
    });

    it('sets a new limit for every attempt', async () => {
      if (typeof AbortSignal.timeout !== 'function') return;
      const calls = stubFetch([status(503), ok()]);

      await settle(api.getMetadata('/v/a'));

      expect(calls[0].signal).toBeInstanceOf(AbortSignal);
      expect(calls[1].signal).toBeInstanceOf(AbortSignal);
      expect(calls[1].signal).not.toBe(calls[0].signal);
    });

    it('ends in an error', async () => {
      vi.stubGlobal('fetch', async () => {
        throw new DOMException('The operation timed out.', 'TimeoutError');
      });

      await expect(api.getMetadata('/v/a')).rejects.toMatchObject({ name: 'TimeoutError' });
    });
  });

  describe('uploadFile', () => {
    const MB = 1024 * 1024;

    it('sends a file up to 150 MB in one request', async () => {
      const calls = stubFetch([ok({ name: 'f' })]);
      await api.uploadFile('/v/f', new Blob([new Uint8Array(150 * MB)]));
      expect(calls.length).toBe(1);
      expect(calls[0].url).toMatch(/\/files\/upload$/);
      expect(calls[0].apiArg).toMatchObject({ path: '/v/f', mode: 'overwrite' });
    });

    it('sends a larger file through an upload session in 32 MB chunks', async () => {
      const calls = stubFetch([ok({ session_id: 's1' }), ok(), ok(), ok(), ok({ name: 'f' })]);
      const size = 150 * MB + 1;
      const entry = await api.uploadFile('/v/f', new Blob([new Uint8Array(size)]));

      expect(entry).toMatchObject({ name: 'f' });
      expect(calls.map(c => c.url.split('.com/2')[1])).toEqual([
        '/files/upload_session/start',
        '/files/upload_session/append_v2',
        '/files/upload_session/append_v2',
        '/files/upload_session/append_v2',
        '/files/upload_session/finish',
      ]);
      expect(calls.map(c => c.size)).toEqual([32 * MB, 32 * MB, 32 * MB, 32 * MB, 22 * MB + 1]);
      expect(calls[2].apiArg).toEqual({ cursor: { session_id: 's1', offset: 64 * MB }, close: false });
      expect(calls[4].apiArg).toEqual({
        cursor: { session_id: 's1', offset: 128 * MB },
        commit: { path: '/v/f', mode: 'overwrite', autorename: false, mute: true },
      });
    });
  });
});
