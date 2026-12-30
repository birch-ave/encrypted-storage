import { Injectable } from '@angular/core';
import { bodySize, downloadTimeoutMs, requestTimeoutMs, timeoutSignal } from '../request-timeout';

const BASE = 'https://www.googleapis.com';
const API = `${BASE}/drive/v3`;
const UPLOAD = `${BASE}/upload/drive/v3`;

/** What every call that returns a file asks Drive for. */
const FILE_FIELDS = 'id,name,mimeType,parents,size,modifiedTime,createdTime,trashed';

/**
 * Above this, content goes through a resumable session, as Drive advises: a
 * dropped connection then costs what was not yet received, not the whole file.
 */
export const DRIVE_RESUMABLE_THRESHOLD = 5 * 1024 * 1024;
/** A session Drive no longer knows is started again this often before the upload fails. */
const MAX_SESSION_RESTARTS = 2;

/** Ids are asked for in batches, and not kept for long: Drive does not say how long one stays valid. */
const ID_BATCH = 20;
const ID_MAX_AGE_MS = 10 * 60_000;

export const DRIVE_FOLDER_MIME = 'application/vnd.google-apps.folder';

export interface DriveFile {
  id: string;
  name: string;
  mimeType: string;
  parents?: string[];
  /** Drive returns size as a string for binary files; absent for folders. */
  size?: string;
  /** RFC 3339 timestamp of the last content modification. */
  modifiedTime?: string;
  /** RFC 3339 timestamp of the creation. Never changes. */
  createdTime?: string;
  /** True when the file is in the trash, itself or with a folder above it. */
  trashed?: boolean;
}

export function isDriveFolder(f: Pick<DriveFile, 'mimeType'>): boolean {
  return f.mimeType === DRIVE_FOLDER_MIME;
}

/**
 * Drive lets several files in one folder carry the same name. Two devices that
 * create `docs` at the same moment make two, and so did a create whose answer
 * got lost, before ids were generated up front. Everything that goes by name
 * has to settle on the same one, on every device and on every run, or a file is
 * written to one twin and read from the other.
 *
 * Of files, the one written last: it holds the newest content, and a write goes
 * to it again, so it stays the one. Of folders, the one created first: that
 * never changes, whereas a folder's modification time may move with what is in
 * it. Ties go to the smaller id.
 */
export function pickTwin(twins: DriveFile[]): DriveFile | undefined {
  const at = (value: string | undefined) => (value ? Date.parse(value) : 0);
  const comesFirst = (a: DriveFile, b: DriveFile): boolean => {
    const order = isDriveFolder(a)
      ? at(a.createdTime) - at(b.createdTime)
      : at(b.modifiedTime) - at(a.modifiedTime);
    return order !== 0 ? order < 0 : a.id < b.id;
  };
  let best: DriveFile | undefined;
  for (const twin of twins) {
    if (!best || comesFirst(twin, best)) best = twin;
  }
  return best;
}

/** `value` as a quoted string in a Drive search query. */
export function driveQueryString(value: string): string {
  return `'${value.replace(/[\\']/g, '\\$&')}'`;
}

export interface DrivePermission {
  id: string;
  emailAddress?: string;
  displayName?: string;
  role: string;
  type: string;
}

/**
 * Thrown when Google Drive returns 403/404 after a token refresh.
 *
 * Access may have been revoked. The folder may just as well have been moved or
 * deleted, or the user signed in to another account: never a reason to delete
 * anything on the device.
 */
export class DriveAccessRevokedError extends Error {
  constructor(status: number, body: string) {
    const reason = driveErrorReason(body);
    super(`Access to Google Drive resource revoked (HTTP ${status}${reason ? `, ${reason}` : ''})`);
    this.name = 'DriveAccessRevokedError';
  }
}

/**
 * Thrown when the folder a handle was opened for is in the Drive trash.
 *
 * Everything in a trashed folder counts as trashed too, so the folder lists as
 * empty, and a backup into it looks like a first one that succeeds. Drive then
 * empties its trash after 30 days and takes the backup with it. A kind of
 * {@link DriveAccessRevokedError}: the folder is as good as gone, and nothing
 * on the device may be deleted because of it.
 */
export class DriveFolderTrashedError extends DriveAccessRevokedError {
  constructor(folderName: string) {
    super(404, '');
    this.message = `The Google Drive folder "${folderName}" is in the trash. Restore it in Google Drive, or connect another folder.`;
    this.name = 'DriveFolderTrashedError';
  }
}

/** A Drive call that failed with an HTTP status no retry and no token refresh got past. */
export class DriveApiError extends Error {
  readonly status: number;

  constructor(status: number, body: string) {
    super(`Google Drive API error ${status}: ${body}`);
    this.name = 'DriveApiError';
    this.status = status;
  }
}

/** The upload session is gone or refused the data: the upload starts over in a new one. */
class UploadSessionLostError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
  ) {
    super(`Google Drive upload session lost (HTTP ${status})`);
  }
}

/**
 * 403s Drive uses for throttling and a full Drive. Neither says anything about
 * access: a first sync pushes a whole vault in a burst and routinely trips the
 * per-user rate limit, which must back off and retry — not end up asking the
 * user to re-authenticate.
 */
const RATE_LIMIT_REASONS = new Set(['rateLimitExceeded', 'userRateLimitExceeded']);
const QUOTA_REASONS = new Set(['storageQuotaExceeded', 'quotaExceeded', 'dailyLimitExceeded']);
const MAX_RETRIES = 5;

function driveErrorReason(body: string): string | undefined {
  try {
    return JSON.parse(body)?.error?.errors?.[0]?.reason;
  } catch {
    return undefined;
  }
}

function isTransient(status: number, reason: string | undefined): boolean {
  return status === 429 || status >= 500 || (status === 403 && RATE_LIMIT_REASONS.has(reason ?? ''));
}

function backoff(attempt: number): number {
  return 2 ** attempt * 500 + Math.random() * 250;
}

/** Retry-After when Drive sends one, else exponential backoff with jitter. */
function retryDelay(attempt: number, res: Response): number {
  const retryAfter = Number(res.headers.get('Retry-After'));
  if (retryAfter > 0) return retryAfter * 1000;
  return backoff(attempt);
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/**
 * How many bytes of an upload Drive holds, from the `Range` header of a 308:
 * `bytes=0-42` means 43. No header means none.
 */
function receivedBytes(range: string | null): number {
  const end = /^bytes=0-(\d+)$/.exec(range?.trim() ?? '')?.[1];
  return end === undefined ? 0 : Number(end) + 1;
}

/** Where an upload goes: a new file, or the content of one that exists. */
interface UploadTarget {
  method: 'POST' | 'PATCH';
  url: string;
  /** The file's id: generated for a new file, the existing one otherwise. */
  id: string;
  metadata?: Record<string, unknown>;
}

interface NewFile {
  id: string;
  name: string;
  parents: string[];
  mimeType: string;
}

@Injectable({ providedIn: 'root' })
export class GDriveApiService {
  #accessToken = '';
  #onTokenExpired?: () => Promise<string>;
  /** Ids Drive generated for files this session has yet to create; see {@link #newId}. */
  #ids: string[] = [];
  #idsFetchedAt = 0;

  setAccessToken(token: string): void {
    this.#accessToken = token;
    // Ids are generated for one account, and this may be another one's token.
    this.#ids = [];
  }

  setTokenRefreshCallback(cb: () => Promise<string>): void {
    this.#onTokenExpired = cb;
  }

  /**
   * Runs a Drive query to completion. Paging matters here: Drive answers with
   * 100 items unless asked otherwise, and a vault folder easily holds more —
   * a single page would make the backup walk simply not see the rest.
   */
  async listFiles(query: string, fields = `files(${FILE_FIELDS})`): Promise<DriveFile[]> {
    const files: DriveFile[] = [];
    let pageToken: string | undefined;

    do {
      const params = new URLSearchParams({
        q: query,
        fields: `nextPageToken,${fields}`,
        spaces: 'drive',
        pageSize: '1000',
      });
      if (pageToken) params.set('pageToken', pageToken);
      const res = await this.#fetch(`${API}/files?${params}`);
      const json = await res.json();
      files.push(...(json.files ?? []));
      pageToken = json.nextPageToken;
    } while (pageToken);

    return files;
  }

  async getFileMetadata(fileId: string): Promise<DriveFile> {
    const res = await this.#fetch(`${API}/files/${fileId}?fields=${FILE_FIELDS}`);
    return res.json();
  }

  /** @param size - the file's size when known, so that a large download gets the time it needs. */
  async downloadFile(fileId: string, size?: number): Promise<ArrayBuffer> {
    const res = await this.#fetch(`${API}/files/${fileId}?alt=media`, {}, downloadTimeoutMs(size));
    return res.arrayBuffer();
  }

  /**
   * Creates a file, or a folder when there is no `content`.
   *
   * Under an id generated up front. Drive can store a file and still answer
   * with an error, or with nothing at all when the connection drops. A create
   * that is then sent again without an id makes a second file of the same
   * name. With one, Drive answers 409 to the repeat, and the file the first
   * attempt made is the result.
   */
  async createFile(name: string, parentId: string, mimeType: string, content?: Blob): Promise<DriveFile> {
    const file: NewFile = { id: await this.#newId(), name, parents: [parentId], mimeType };
    try {
      return await this.#create(file, content);
    } catch (e) {
      if (!(e instanceof DriveApiError) || e.status !== 409) throw e;
      return this.#createdByEarlierAttempt(file, content);
    }
  }

  async #create(file: NewFile, content?: Blob): Promise<DriveFile> {
    if (!content) {
      // Metadata-only create (e.g. folder)
      const res = await this.#fetch(`${API}/files?fields=${FILE_FIELDS}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(file),
      });
      return res.json();
    }

    if (content.size > DRIVE_RESUMABLE_THRESHOLD) {
      const target: UploadTarget = { method: 'POST', url: `${UPLOAD}/files`, id: file.id, metadata: { ...file } };
      const uploaded = await this.#uploadResumable(target, content);
      if (uploaded) return uploaded;
    }

    // Multipart upload
    const boundary = 'vault_boundary_' + crypto.getRandomValues(new Uint8Array(8)).join('');
    const metaPart = JSON.stringify(file);
    const contentBytes = new Uint8Array(await content.arrayBuffer());

    const encoder = new TextEncoder();
    const parts: Uint8Array[] = [
      encoder.encode(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metaPart}\r\n--${boundary}\r\nContent-Type: ${file.mimeType}\r\nContent-Transfer-Encoding: binary\r\n\r\n`),
      contentBytes,
      encoder.encode(`\r\n--${boundary}--`),
    ];

    const body = new Blob(parts as BlobPart[]);
    const res = await this.#fetch(`${UPLOAD}/files?uploadType=multipart&fields=${FILE_FIELDS}`, {
      method: 'POST',
      headers: { 'Content-Type': `multipart/related; boundary=${boundary}` },
      body,
    });
    return res.json();
  }

  /**
   * The file that a create answered with 409 had made on an earlier attempt.
   * Checked, since nothing else says that it is this one. A create is one step
   * for Drive, so a file that is there has all of its content.
   */
  async #createdByEarlierAttempt(file: NewFile, content?: Blob): Promise<DriveFile> {
    const existing = await this.getFileMetadata(file.id);
    if (existing.name !== file.name || (content && Number(existing.size ?? 0) !== content.size)) {
      throw new Error(`Google Drive holds another file under the id generated for "${file.name}"`);
    }
    return existing;
  }

  async updateFileContent(fileId: string, content: Blob): Promise<DriveFile> {
    const url = `${UPLOAD}/files/${fileId}`;
    if (content.size > DRIVE_RESUMABLE_THRESHOLD) {
      const uploaded = await this.#uploadResumable({ method: 'PATCH', url, id: fileId }, content);
      if (uploaded) return uploaded;
    }
    const res = await this.#fetch(`${url}?uploadType=media&fields=${FILE_FIELDS}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: content,
    });
    return res.json();
  }

  /** Moves a file or folder to the user's Drive trash, which keeps it for 30 days. */
  async trashFile(fileId: string): Promise<void> {
    await this.#fetch(`${API}/files/${fileId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ trashed: true }),
    });
  }

  /** Deletes for good, past the trash. */
  async deleteFile(fileId: string): Promise<void> {
    await this.#fetch(`${API}/files/${fileId}`, { method: 'DELETE' });
  }

  async createFolder(name: string, parentId: string): Promise<DriveFile> {
    return this.createFile(name, parentId, DRIVE_FOLDER_MIME);
  }

  /**
   * Grants a user access to a file and hands back the permission Drive created.
   * Returned rather than discarded because `listPermissions` is the only other
   * way to learn it, and that call can fail on its own — the grant has already
   * happened by then, so the caller should not have to re-ask to show it.
   */
  async shareFile(fileId: string, email: string, role: 'reader' | 'writer'): Promise<DrivePermission> {
    const params = new URLSearchParams({
      sendNotificationEmail: 'true',
      fields: 'id,emailAddress,displayName,role,type',
    });
    const res = await this.#fetch(`${API}/files/${fileId}/permissions?${params}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'user', role, emailAddress: email }),
    });
    return res.json();
  }

  async listPermissions(fileId: string): Promise<DrivePermission[]> {
    const fields = 'permissions(id,emailAddress,displayName,role,type)';
    const res = await this.#fetch(`${API}/files/${fileId}/permissions?fields=${fields}`);
    const json = await res.json();
    return json.permissions ?? [];
  }

  async removePermission(fileId: string, permissionId: string): Promise<void> {
    await this.#fetch(`${API}/files/${fileId}/permissions/${permissionId}`, { method: 'DELETE' });
  }

  /** An id for a file about to be created; see {@link createFile}. */
  async #newId(): Promise<string> {
    if (!this.#ids.length || Date.now() - this.#idsFetchedAt > ID_MAX_AGE_MS) {
      const res = await this.#fetch(`${API}/files/generateIds?count=${ID_BATCH}&space=drive&type=files`);
      const ids: unknown = (await res.json())?.ids;
      if (!Array.isArray(ids) || !ids.length || ids.some(id => typeof id !== 'string' || !id)) {
        throw new Error('Google Drive generated no file id');
      }
      this.#ids = ids as string[];
      this.#idsFetchedAt = Date.now();
    }
    return this.#ids.pop()!;
  }

  /**
   * Uploads `content` through a resumable session: Drive keeps what it has
   * received, so after a dropped connection only the rest is sent.
   *
   * Null when Drive hands out no session this client can read. The caller then
   * uploads in one request, as it did before there were sessions.
   */
  async #uploadResumable(target: UploadTarget, content: Blob): Promise<DriveFile | null> {
    for (let restart = 0; ; restart++) {
      const session = await this.#startUploadSession(target, content);
      if (!session) return null;
      try {
        return await this.#sendToSession(session, target.id, content);
      } catch (e) {
        if (!(e instanceof UploadSessionLostError)) throw e;
        if (restart >= MAX_SESSION_RESTARTS) throw new DriveApiError(e.status, e.body);
        console.warn(`[GDriveApiService] Upload session lost (HTTP ${e.status}); starting the upload over.`);
      }
    }
  }

  /** Opens an upload session and returns its address, or null when the answer does not show one. */
  async #startUploadSession(target: UploadTarget, content: Blob): Promise<string | null> {
    const res = await this.#fetch(`${target.url}?uploadType=resumable&fields=${FILE_FIELDS}`, {
      method: target.method,
      headers: {
        'Content-Type': 'application/json; charset=UTF-8',
        'X-Upload-Content-Type': 'application/octet-stream',
        'X-Upload-Content-Length': String(content.size),
      },
      body: JSON.stringify(target.metadata ?? {}),
    });
    const session = res.headers.get('Location');
    if (!session) {
      console.warn('[GDriveApiService] Drive opened an upload session without an address; uploading in one request.');
    }
    return session;
  }

  /**
   * Sends `content` to an open session until Drive has all of it.
   *
   * Everything goes in one request. When that fails halfway, Drive is asked how
   * much it holds, and the rest follows from there.
   */
  async #sendToSession(session: string, id: string, content: Blob): Promise<DriveFile> {
    const total = content.size;
    let offset = 0;
    let failures = 0;
    let refreshed = false;
    /** After a failure: ask what arrived before sending anything again. */
    let ask = false;

    for (;;) {
      let res: Response;
      try {
        res = ask
          ? await this.#putToSession(session, null, `bytes */${total}`)
          : await this.#putToSession(session, content.slice(offset), `bytes ${offset}-${total - 1}/${total}`);
      } catch (e) {
        // The connection dropped, or stalled until the time allowed ran out.
        if (++failures > MAX_RETRIES) throw e;
        await sleep(backoff(failures - 1));
        ask = true;
        continue;
      }

      if (res.status === 200 || res.status === 201) return this.#uploaded(res, id);

      if (res.status === 308) {
        const received = receivedBytes(res.headers.get('Range'));
        const progressed = received > offset;
        // An upload that moves on may be interrupted any number of times.
        if (progressed) failures = 0;
        // Content that left Drive with nothing new is a failed attempt, and so
        // is Drive holding all of it without saying that the file is there.
        if ((!ask && !progressed) || received >= total) {
          if (++failures > MAX_RETRIES) throw new Error('Google Drive upload made no progress');
          await sleep(backoff(failures - 1));
        }
        ask = received >= total;
        if (!ask) offset = received;
        continue;
      }

      const text = await res.text().catch(() => '');
      const reason = driveErrorReason(text);

      if (res.status === 401 && !refreshed && this.#onTokenExpired) {
        refreshed = true;
        this.#accessToken = await this.#onTokenExpired();
        ask = true;
        continue;
      }
      if (isTransient(res.status, reason)) {
        if (++failures > MAX_RETRIES) throw new DriveApiError(res.status, text);
        await sleep(retryDelay(failures - 1, res));
        ask = true;
        continue;
      }
      // 409: the id is taken, which the create sorts out. A full Drive stays full.
      if (res.status === 409 || QUOTA_REASONS.has(reason ?? '')) throw new DriveApiError(res.status, text);
      // 404 is a session that expired. For any other 4xx Drive asks for the same: start over.
      throw new UploadSessionLostError(res.status, text);
    }
  }

  #putToSession(session: string, body: Blob | null, contentRange: string): Promise<Response> {
    return fetch(session, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${this.#accessToken}`, 'Content-Range': contentRange },
      body,
      signal: timeoutSignal(requestTimeoutMs(body?.size ?? 0)),
    });
  }

  /** The file as Drive reports it once an upload is complete; asked for when the answer leaves it out. */
  async #uploaded(res: Response, id: string): Promise<DriveFile> {
    const file: DriveFile | null = await res.json().catch(() => null);
    if (file?.id && file.modifiedTime && file.size !== undefined) return file;
    return this.getFileMetadata(file?.id || id);
  }

  /**
   * Sends one request. Each attempt may take only so long: a connection that
   * hangs then ends in an error, not in a run that never finishes.
   */
  async #fetch(
    url: string,
    init: RequestInit = {},
    timeoutMs = requestTimeoutMs(bodySize(init.body)),
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    init.headers = headers;

    let firstStatus: number | undefined;
    let refreshed = false;
    for (let attempt = 0; ; attempt++) {
      headers.set('Authorization', `Bearer ${this.#accessToken}`);
      const res = await fetch(url, { ...init, signal: timeoutSignal(timeoutMs) });
      if (res.ok) return res;

      firstStatus ??= res.status;
      const text = await res.text().catch(() => '');
      const reason = driveErrorReason(text);
      const transient = isTransient(res.status, reason);

      if (transient && attempt < MAX_RETRIES) {
        await sleep(retryDelay(attempt, res));
        continue;
      }

      if ((res.status === 401 || res.status === 403) && !transient && !refreshed && this.#onTokenExpired) {
        refreshed = true;
        this.#accessToken = await this.#onTokenExpired();
        continue;
      }

      // 403/404 after token refresh means the resource was removed or access was
      // revoked — unless Drive says it is throttling us or the Drive is full.
      if (
        (res.status === 403 || res.status === 404) &&
        firstStatus === res.status &&
        !transient &&
        !QUOTA_REASONS.has(reason ?? '')
      ) {
        throw new DriveAccessRevokedError(res.status, text);
      }
      throw new DriveApiError(res.status, text);
    }
  }
}
