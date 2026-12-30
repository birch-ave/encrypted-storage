import { Injectable } from '@angular/core';
import { bodySize, downloadTimeoutMs, requestTimeoutMs, timeoutSignal } from '../request-timeout';

const GRAPH = 'https://graph.microsoft.com/v1.0';
const APP_ROOT = '/me/drive/special/approot';

/**
 * Above this a file goes through an upload session, as Graph advises. One
 * request takes 250 MB at most, and when it fails all of it is sent again.
 */
export const ONEDRIVE_SESSION_THRESHOLD = 10 * 1024 * 1024;
/**
 * What one request of a session carries. Graph wants every fragment but the
 * last to be a multiple of 320 KiB, and under 60 MiB: this is 32 times 320 KiB.
 */
export const ONEDRIVE_FRAGMENT_SIZE = 32 * 320 * 1024;
const MAX_RETRIES = 5;
/** A session Graph no longer knows is started again this often before the upload fails. */
const MAX_SESSION_RESTARTS = 2;

export interface OneDriveItem {
  id: string;
  name: string;
  folder?: { childCount: number };
  file?: { mimeType: string };
  parentReference?: { id: string; path: string };
  size?: number;
  /** ISO 8601 timestamp of the last write. */
  lastModifiedDateTime?: string;
}

/** A Graph call that failed with an HTTP status no retry and no token refresh got past. */
export class OneDriveApiError extends Error {
  readonly status: number;

  constructor(status: number, body: string) {
    super(`OneDrive API error ${status}: ${body}`);
    this.name = 'OneDriveApiError';
    this.status = status;
  }
}

/** The upload session is gone: the upload starts over in a new one. */
class UploadSessionLostError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
  ) {
    super(`OneDrive upload session lost (HTTP ${status})`);
  }
}

/** A path as it goes into a Graph URL: `#`, `?` and `%` in a folder name are part of the name. */
function encodePath(relativePath: string): string {
  return relativePath.split('/').map(encodeURIComponent).join('/');
}

/** What Graph means as "try again": throttling and server errors. */
function isTransient(status: number): boolean {
  return status === 429 || status >= 500;
}

function backoff(attempt: number): number {
  return 2 ** attempt * 500 + Math.random() * 250;
}

/** `Retry-After`, in seconds, when Graph sends it, else exponential backoff with jitter. */
function retryDelay(attempt: number, res: Response): number {
  const retryAfter = Number(res.headers.get('Retry-After'));
  if (retryAfter > 0) return retryAfter * 1000;
  return backoff(attempt);
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** Where the next fragment starts, from `nextExpectedRanges` (`["26-"]`, `["26-99"]`); undefined when it does not say. */
function nextExpected(ranges: unknown): number | undefined {
  const first = Array.isArray(ranges) ? ranges[0] : undefined;
  const start = typeof first === 'string' ? /^(\d+)-/.exec(first)?.[1] : undefined;
  return start === undefined ? undefined : Number(start);
}

@Injectable({ providedIn: 'root' })
export class OneDriveApiService {
  #accessToken = '';
  #onTokenExpired?: () => Promise<string>;

  setAccessToken(token: string): void {
    this.#accessToken = token;
  }

  setTokenRefreshCallback(cb: () => Promise<string>): void {
    this.#onTokenExpired = cb;
  }

  /**
   * List children of a folder by path relative to the app root. Empty string = app root itself.
   *
   * Paging matters here: Graph answers with 200 items and hands back an
   * `@odata.nextLink` for the rest. A vault's `docs` folder easily holds more,
   * and a single page would make the backup walk simply not see the remainder —
   * those files would never be backed up.
   */
  async listChildren(relativePath: string): Promise<OneDriveItem[]> {
    const items: OneDriveItem[] = [];
    let url: string | undefined = relativePath
      ? `${GRAPH}${APP_ROOT}:/${encodePath(relativePath)}:/children`
      : `${GRAPH}${APP_ROOT}/children`;

    while (url) {
      const res = await this.#fetch(url);
      const json = await res.json();
      items.push(...(json.value ?? []));
      url = json['@odata.nextLink'];
    }

    return items;
  }

  /** Get item metadata by path relative to app root. */
  async getItem(relativePath: string): Promise<OneDriveItem> {
    const url = `${GRAPH}${APP_ROOT}:/${encodePath(relativePath)}`;
    const res = await this.#fetch(url);
    return res.json();
  }

  /** Get item metadata by ID. */
  async getItemById(itemId: string): Promise<OneDriveItem> {
    const res = await this.#fetch(`${GRAPH}/me/drive/items/${itemId}`);
    return res.json();
  }

  /**
   * Download file content by ID.
   * @param size - the file's size when known, so that a large download gets the time it needs.
   */
  async downloadFile(itemId: string, size?: number): Promise<ArrayBuffer> {
    const res = await this.#fetch(`${GRAPH}/me/drive/items/${itemId}/content`, {}, downloadTimeoutMs(size));
    return res.arrayBuffer();
  }

  /**
   * Uploads or replaces a file. Path is relative to app root.
   *
   * A small file goes in one request. A larger one goes through an upload
   * session in fragments, so that a dropped connection costs one fragment and
   * a file over the 250 MB that one request takes arrives at all.
   */
  async uploadFile(relativePath: string, content: Blob): Promise<OneDriveItem> {
    if (content.size > ONEDRIVE_SESSION_THRESHOLD) return this.#uploadInSession(relativePath, content);
    const url = `${GRAPH}${APP_ROOT}:/${encodePath(relativePath)}:/content`;
    const res = await this.#fetch(url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: content,
    });
    return res.json();
  }

  /** Delete an item by ID. One that is gone already counts as deleted. */
  async deleteItem(itemId: string): Promise<void> {
    try {
      await this.#fetch(`${GRAPH}/me/drive/items/${itemId}`, { method: 'DELETE' });
    } catch (e) {
      // Also what a repeat gets when the first attempt did delete it but its answer was lost.
      if (!(e instanceof OneDriveApiError) || e.status !== 404) throw e;
    }
  }

  /** Create a folder under a parent (by ID). */
  async createFolder(name: string, parentId: string): Promise<OneDriveItem> {
    const parent = `${GRAPH}/me/drive/items/${parentId}`;
    return this.#createFolder(`${parent}/children`, `${parent}:/${encodePath(name)}`, name);
  }

  /** Create a folder under app root by path. */
  async createFolderAtRoot(name: string): Promise<OneDriveItem> {
    return this.#createFolder(`${GRAPH}${APP_ROOT}/children`, `${GRAPH}${APP_ROOT}:/${encodePath(name)}`, name);
  }

  /**
   * Creates the folder `name`, or returns the one that is there.
   *
   * Graph refuses a second folder of the same name with 409. That is also its
   * answer when a create is sent again whose first attempt did arrive, and when
   * another device made the folder a moment earlier. In each case the folder
   * the caller wants exists.
   */
  async #createFolder(childrenUrl: string, folderUrl: string, name: string): Promise<OneDriveItem> {
    try {
      const res = await this.#fetch(childrenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          folder: {},
          '@microsoft.graph.conflictBehavior': 'fail',
        }),
      });
      return await res.json();
    } catch (e) {
      if (!(e instanceof OneDriveApiError) || e.status !== 409) throw e;
      const existing: OneDriveItem = await (await this.#fetch(folderUrl)).json();
      // A file of that name is in the way: the create did fail.
      if (!existing?.folder) throw e;
      return existing;
    }
  }

  /** Ensure the app root folder exists by making a simple request. */
  async ensureAppRoot(): Promise<void> {
    await this.#fetch(`${GRAPH}${APP_ROOT}`);
  }

  async #uploadInSession(relativePath: string, content: Blob): Promise<OneDriveItem> {
    const url = `${GRAPH}${APP_ROOT}:/${encodePath(relativePath)}:/createUploadSession`;
    for (let restart = 0; ; restart++) {
      const res = await this.#fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'replace' } }),
      });
      const uploadUrl: unknown = (await res.json())?.uploadUrl;
      if (typeof uploadUrl !== 'string' || !uploadUrl) throw new Error('OneDrive opened no upload session');
      try {
        return await this.#sendFragments(uploadUrl, relativePath, content);
      } catch (e) {
        if (!(e instanceof UploadSessionLostError)) throw e;
        if (restart >= MAX_SESSION_RESTARTS) throw new OneDriveApiError(e.status, e.body);
        console.warn(`[OneDriveApiService] Upload session lost (HTTP ${e.status}); starting the upload over.`);
      }
    }
  }

  /**
   * Sends `content` to an upload session, one fragment after the other, until
   * the last one is answered with the item.
   *
   * After a fragment that failed, the session is asked what it still expects,
   * and the upload goes on from there. Requests to the session carry no
   * `Authorization` header: its address is the credential, and Graph may answer
   * a token there with 401.
   */
  async #sendFragments(uploadUrl: string, relativePath: string, content: Blob): Promise<OneDriveItem> {
    const total = content.size;
    let offset = 0;
    let failures = 0;
    /** After a failure: ask what the session expects before sending anything again. */
    let ask = false;

    for (;;) {
      const end = Math.min(offset + ONEDRIVE_FRAGMENT_SIZE, total);
      let res: Response;
      try {
        res = ask
          ? await fetch(uploadUrl, { signal: timeoutSignal(requestTimeoutMs()) })
          : await fetch(uploadUrl, {
              method: 'PUT',
              headers: { 'Content-Range': `bytes ${offset}-${end - 1}/${total}` },
              body: content.slice(offset, end),
              signal: timeoutSignal(requestTimeoutMs(end - offset)),
            });
      } catch (e) {
        // The connection dropped, or stalled until the time allowed ran out.
        if (++failures > MAX_RETRIES) throw e;
        await sleep(backoff(failures - 1));
        ask = true;
        continue;
      }

      if (!ask && (res.status === 200 || res.status === 201)) {
        return this.#uploaded(await res.json().catch(() => null), relativePath);
      }

      if (res.status === 202 || (ask && res.status === 200)) {
        const json = await res.json().catch(() => null);
        const next = nextExpected(json?.nextExpectedRanges) ?? (ask ? undefined : end);
        // A session that does not say what it expects, or expects nothing and has made no item.
        if (next === undefined || next >= total) throw new UploadSessionLostError(res.status, '');
        if (next > offset) {
          // An upload that moves on may be interrupted any number of times.
          failures = 0;
        } else if (!ask) {
          if (++failures > MAX_RETRIES) throw new Error('OneDrive upload made no progress');
          await sleep(backoff(failures - 1));
        }
        offset = next;
        ask = false;
        continue;
      }

      const text = await res.text().catch(() => '');
      // 416: the session has this fragment already.
      if (res.status === 416 || isTransient(res.status)) {
        if (++failures > MAX_RETRIES) throw new OneDriveApiError(res.status, text);
        if (res.status !== 416) await sleep(retryDelay(failures - 1, res));
        ask = true;
        continue;
      }
      if (res.status === 404) throw new UploadSessionLostError(res.status, text);
      throw new OneDriveApiError(res.status, text);
    }
  }

  /** The item as Graph reports it once an upload is complete; asked for when the answer leaves it out. */
  async #uploaded(item: OneDriveItem | null, relativePath: string): Promise<OneDriveItem> {
    if (item?.id && item.lastModifiedDateTime && item.size !== undefined) return item;
    return this.getItem(relativePath);
  }

  /**
   * Sends one request, refreshing the token once on a 401 and backing off on
   * what Graph means as "try again": 429, which a first backup pushing a whole
   * vault in a burst runs into, and 5xx. Every body this service sends is a
   * string or a Blob, so resending it is safe.
   *
   * Each attempt may take only so long: a connection that hangs then ends in an
   * error, not in a run that never finishes.
   */
  async #fetch(
    url: string,
    init: RequestInit = {},
    timeoutMs = requestTimeoutMs(bodySize(init.body)),
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    init.headers = headers;

    let refreshed = false;
    for (let attempt = 0; ; attempt++) {
      headers.set('Authorization', `Bearer ${this.#accessToken}`);
      const res = await fetch(url, { ...init, signal: timeoutSignal(timeoutMs) });
      // 204 No Content is success (e.g. delete)
      if (res.ok || res.status === 204) return res;

      if (res.status === 401 && !refreshed && this.#onTokenExpired) {
        refreshed = true;
        this.#accessToken = await this.#onTokenExpired();
        continue;
      }

      const text = await res.text().catch(() => '');
      if (isTransient(res.status) && attempt < MAX_RETRIES) {
        await sleep(retryDelay(attempt, res));
        continue;
      }
      throw new OneDriveApiError(res.status, text);
    }
  }
}
