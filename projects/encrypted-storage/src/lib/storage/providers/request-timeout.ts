/**
 * How long a request to a cloud provider may take before it counts as hung.
 *
 * `fetch` has no timeout of its own: on a connection that stalls without
 * closing, it waits for ever, and so does the backup run that issued it. The
 * limits are generous on purpose. They are there to end a run that would never
 * finish, not to hurry a slow line.
 */

/** Any request gets this long, whatever its size. */
const FLOOR_MS = 2 * 60_000;
/** A body is given time as if the line carried 32 KiB a second. */
const SLOWEST_BYTES_PER_SECOND = 32 * 1024;
/** For a download whose size is not known when it starts. */
export const UNKNOWN_DOWNLOAD_TIMEOUT_MS = 30 * 60_000;

/** The time allowed for a request that sends or receives `bodyBytes`. */
export function requestTimeoutMs(bodyBytes = 0): number {
  return FLOOR_MS + Math.ceil((bodyBytes / SLOWEST_BYTES_PER_SECOND) * 1000);
}

/** The time allowed for downloading a file of `size` bytes; `undefined` when the size is not known. */
export function downloadTimeoutMs(size: number | undefined): number {
  return size === undefined ? UNKNOWN_DOWNLOAD_TIMEOUT_MS : requestTimeoutMs(size);
}

/** The size of a request body as this library sends them: a string or a Blob. */
export function bodySize(body: BodyInit | null | undefined): number {
  if (typeof body === 'string') return body.length;
  if (body instanceof Blob) return body.size;
  return 0;
}

/**
 * A signal that aborts after `ms`. It stays attached to the response, so it
 * also ends a body that stops arriving halfway. The request then rejects with
 * a `TimeoutError`.
 *
 * `undefined` where the platform has no `AbortSignal.timeout`: such a request
 * runs without a limit, as all of them did before.
 */
export function timeoutSignal(ms: number): AbortSignal | undefined {
  if (typeof AbortSignal === 'undefined' || typeof AbortSignal.timeout !== 'function')
    return undefined;
  return AbortSignal.timeout(ms);
}

/** True for the rejection of a request that {@link timeoutSignal} ended. */
export function isTimeout(e: unknown): boolean {
  return (e as { name?: unknown } | null)?.name === 'TimeoutError';
}
