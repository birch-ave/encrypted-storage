import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  bodySize,
  downloadTimeoutMs,
  isTimeout,
  requestTimeoutMs,
  timeoutSignal,
  UNKNOWN_DOWNLOAD_TIMEOUT_MS,
} from './request-timeout';

describe('request timeouts', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('ends a request whose answer never comes', async () => {
    // A connection that stays open and silent: only the signal ends it.
    vi.stubGlobal(
      'fetch',
      (_url: string, init: RequestInit) =>
        new Promise((_resolve, reject) => {
          init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
        }),
    );

    const hung = fetch('https://example.invalid/', { signal: timeoutSignal(20) });

    const error = await hung.then(
      () => null,
      (e) => e,
    );
    expect(isTimeout(error)).toBe(true);
  });

  it('gives a large body more time than a small one, and never less than the floor', () => {
    const floor = requestTimeoutMs();
    expect(floor).toBeGreaterThanOrEqual(60_000);
    expect(requestTimeoutMs(1)).toBeGreaterThanOrEqual(floor);
    // 100 MiB over a line that carries 32 KiB a second.
    expect(requestTimeoutMs(100 * 1024 * 1024) - floor).toBe(3200 * 1000);
  });

  it('allows a download of unknown size a fixed, generous time', () => {
    expect(downloadTimeoutMs(undefined)).toBe(UNKNOWN_DOWNLOAD_TIMEOUT_MS);
    expect(downloadTimeoutMs(0)).toBe(requestTimeoutMs());
    expect(downloadTimeoutMs(1024 * 1024)).toBe(requestTimeoutMs(1024 * 1024));
  });

  it('measures the bodies this library sends', () => {
    expect(bodySize(new Blob([new Uint8Array(7)]))).toBe(7);
    expect(bodySize('abc')).toBe(3);
    expect(bodySize(null)).toBe(0);
    expect(bodySize(undefined)).toBe(0);
  });

  it('does without a limit where the platform has no AbortSignal.timeout', () => {
    vi.stubGlobal('AbortSignal', {});
    expect(timeoutSignal(10)).toBeUndefined();
  });
});
