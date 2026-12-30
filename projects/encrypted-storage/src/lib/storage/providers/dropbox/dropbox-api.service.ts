import { Injectable } from '@angular/core';
import { bodySize, downloadTimeoutMs, requestTimeoutMs, timeoutSignal } from '../request-timeout';

const RPC = 'https://api.dropboxapi.com/2';
const CONTENT = 'https://content.dropboxapi.com/2';

/** The most `/files/upload` accepts in one request. */
const SINGLE_UPLOAD_LIMIT = 150 * 1024 * 1024;
/** Upload-session chunk: well under the 150 MB cap, and a multiple of 4 MB as Dropbox advises. */
const UPLOAD_CHUNK_SIZE = 32 * 1024 * 1024;

export interface DropboxEntry {
  '.tag': 'file' | 'folder';
  name: string;
  path_lower: string;
  path_display: string;
  id: string;
  /** Files only. Present on list_folder and get_metadata responses. */
  size?: number;
  /** Files only. ISO 8601 timestamp of the last server-side write. */
  server_modified?: string;
}

/**
 * A failed Dropbox call. Endpoint errors arrive as HTTP 409 with a JSON body
 * whose `error_summary` names the case (`path/not_found/..`), which is the only
 * reliable way to tell "this path does not exist" from every other failure.
 */
export class DropboxApiError extends Error {
  readonly status: number;
  readonly errorSummary: string | undefined;

  constructor(status: number, body: string) {
    super(`Dropbox API error ${status}: ${body}`);
    this.name = 'DropboxApiError';
    this.status = status;
    this.errorSummary = parseErrorSummary(body);
  }
}

function parseErrorSummary(body: string): string | undefined {
  try {
    const summary = JSON.parse(body)?.error_summary;
    return typeof summary === 'string' ? summary : undefined;
  } catch {
    return undefined;
  }
}

/**
 * True only for Dropbox's "nothing at this path": `path/not_found` from
 * get_metadata and download, `path_lookup/not_found` from delete_v2. A 5xx, a
 * 429, an expired token or any other 409 is no proof of absence, and treating
 * it as such is how an existing file got overwritten with an empty one.
 */
export function isDropboxNotFound(e: unknown): boolean {
  if (!e || typeof e !== 'object') return false;
  const { status, errorSummary } = e as { status?: unknown; errorSummary?: unknown };
  return (
    status === 409 &&
    typeof errorSummary === 'string' &&
    /^(path|path_lookup)\/not_found/.test(errorSummary)
  );
}

/**
 * Serialises a `Dropbox-API-Arg` header value. Dropbox requires every character
 * above 0x7E to be sent as a `\uXXXX` escape, and `Headers.set` throws outright
 * on anything above U+00FF, so a plain `JSON.stringify` breaks on "Müller" and
 * on any emoji. Astral characters become their two surrogate escapes, which is
 * what JSON expects.
 */
export function dropboxApiArg(arg: Record<string, unknown>): string {
  return JSON.stringify(arg).replace(
    /[\u007f-￿]/g,
    c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
  );
}

export type DropboxAccessLevel = 'editor' | 'viewer';

export interface DropboxFolderMember {
  kind: 'user' | 'invitee';
  accessLevel: DropboxAccessLevel;
  email?: string;
  displayName?: string;
}

@Injectable({ providedIn: 'root' })
export class DropboxApiService {
  #accessToken = '';
  #onTokenExpired?: () => Promise<string>;

  setAccessToken(token: string): void {
    this.#accessToken = token;
  }

  setTokenRefreshCallback(cb: () => Promise<string>): void {
    this.#onTokenExpired = cb;
  }

  async listFolder(path: string): Promise<DropboxEntry[]> {
    const entries: DropboxEntry[] = [];
    let res = await this.#rpc('/files/list_folder', { path: path || '', include_deleted: false });
    let json = await res.json();
    entries.push(...json.entries);

    while (json.has_more) {
      res = await this.#rpc('/files/list_folder/continue', { cursor: json.cursor });
      json = await res.json();
      entries.push(...json.entries);
    }

    return entries;
  }

  async getMetadata(path: string): Promise<DropboxEntry> {
    const res = await this.#rpc('/files/get_metadata', { path });
    return res.json();
  }

  /** @param size - the file's size when known, so that a large download gets the time it needs. */
  async downloadFile(path: string, size?: number): Promise<ArrayBuffer> {
    const res = await this.#content('/files/download', { path }, undefined, downloadTimeoutMs(size));
    return res.arrayBuffer();
  }

  /**
   * Writes `content` to `path`, replacing what is there. `/files/upload` takes
   * at most 150 MB in one call; anything larger goes through an upload session
   * in chunks, committed in the same overwrite mode.
   */
  async uploadFile(path: string, content: Blob): Promise<DropboxEntry> {
    const commit = { path, mode: 'overwrite', autorename: false, mute: true };
    if (content.size <= SINGLE_UPLOAD_LIMIT) {
      const res = await this.#content('/files/upload', commit, content);
      return res.json();
    }

    const start = await this.#content(
      '/files/upload_session/start',
      { close: false },
      content.slice(0, UPLOAD_CHUNK_SIZE),
    );
    const { session_id } = await start.json();
    let offset = Math.min(UPLOAD_CHUNK_SIZE, content.size);
    while (content.size - offset > UPLOAD_CHUNK_SIZE) {
      await this.#content(
        '/files/upload_session/append_v2',
        { cursor: { session_id, offset }, close: false },
        content.slice(offset, offset + UPLOAD_CHUNK_SIZE),
      );
      offset += UPLOAD_CHUNK_SIZE;
    }
    const finish = await this.#content(
      '/files/upload_session/finish',
      { cursor: { session_id, offset }, commit },
      content.slice(offset),
    );
    return finish.json();
  }

  async deleteFile(path: string): Promise<void> {
    await this.#rpc('/files/delete_v2', { path });
  }

  async createFolder(path: string): Promise<DropboxEntry> {
    const res = await this.#rpc('/files/create_folder_v2', { path, autorename: false });
    const json = await res.json();
    return json.metadata;
  }

  // ---------------------------------------------------------------------------
  // Sharing
  // ---------------------------------------------------------------------------

  /**
   * Upgrades a regular folder to a shared folder. Handles both the synchronous
   * (`complete`) and asynchronous (`async_job_id`) response shapes by polling
   * `check_share_job_status` until the job finishes. Idempotent: if the folder
   * is already shared, Dropbox returns the existing `shared_folder_id`.
   */
  async shareFolder(path: string): Promise<{ sharedFolderId: string }> {
    const res = await this.#rpc('/sharing/share_folder', {
      path,
      acl_update_policy: 'owner',
      shared_link_policy: 'members',
      force_async: false,
    });
    const json = await res.json();
    if (json['.tag'] === 'complete') {
      return { sharedFolderId: json.shared_folder_id };
    }
    if (json['.tag'] === 'async_job_id') {
      return { sharedFolderId: await this.#pollShareJob(json.async_job_id) };
    }
    throw new Error(`Unexpected share_folder response: ${JSON.stringify(json)}`);
  }

  async #pollShareJob(asyncJobId: string): Promise<string> {
    const intervalMs = 500;
    const timeoutMs = 30_000;
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const res = await this.#rpc('/sharing/check_share_job_status', { async_job_id: asyncJobId });
      const json = await res.json();
      if (json['.tag'] === 'complete') return json.shared_folder_id;
      if (json['.tag'] === 'failed') {
        throw new Error(`Dropbox share_folder failed: ${JSON.stringify(json.failed ?? json)}`);
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error('Dropbox share_folder timed out');
  }

  async addFolderMember(
    sharedFolderId: string,
    email: string,
    role: 'reader' | 'writer',
  ): Promise<void> {
    const accessLevel: DropboxAccessLevel = role === 'writer' ? 'editor' : 'viewer';
    await this.#rpc('/sharing/add_folder_member', {
      shared_folder_id: sharedFolderId,
      members: [
        {
          member: { '.tag': 'email', email },
          access_level: { '.tag': accessLevel },
        },
      ],
      quiet: false,
    });
  }

  async listFolderMembers(sharedFolderId: string): Promise<DropboxFolderMember[]> {
    const members: DropboxFolderMember[] = [];
    let res = await this.#rpc('/sharing/list_folder_members', {
      shared_folder_id: sharedFolderId,
      limit: 1000,
    });
    let json = await res.json();
    const collect = (data: any) => {
      for (const u of data.users ?? []) {
        if (u.access_type?.['.tag'] === 'owner') continue;
        members.push({
          kind: 'user',
          accessLevel: u.access_type?.['.tag'] === 'editor' ? 'editor' : 'viewer',
          email: u.user?.email,
          displayName: u.user?.display_name,
        });
      }
      for (const i of data.invitees ?? []) {
        members.push({
          kind: 'invitee',
          accessLevel: i.access_type?.['.tag'] === 'editor' ? 'editor' : 'viewer',
          email: i.invitee?.email,
        });
      }
    };
    collect(json);
    while (json.cursor) {
      res = await this.#rpc('/sharing/list_folder_members/continue', { cursor: json.cursor });
      json = await res.json();
      collect(json);
    }
    return members;
  }

  async removeFolderMember(sharedFolderId: string, email: string): Promise<void> {
    await this.#rpc('/sharing/remove_folder_member', {
      shared_folder_id: sharedFolderId,
      member: { '.tag': 'email', email },
      leave_a_copy: false,
    });
  }

  async #rpc(endpoint: string, body: Record<string, unknown>): Promise<Response> {
    return this.#fetch(`${RPC}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  }

  async #content(
    endpoint: string,
    apiArg: Record<string, unknown>,
    body?: Blob,
    timeoutMs?: number,
  ): Promise<Response> {
    return this.#fetch(
      `${CONTENT}${endpoint}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': body ? 'application/octet-stream' : '',
          'Dropbox-API-Arg': dropboxApiArg(apiArg),
        },
        body: body ?? null,
      },
      timeoutMs,
    );
  }

  /**
   * Sends one request, refreshing the token once on a 401 and backing off on
   * the failures Dropbox means as "try again": 429 (`too_many_requests`, and
   * `too_many_write_operations` — what a first backup pushing a whole vault in
   * a burst runs into on the namespace write lock) and 5xx. Every body this
   * service sends is a string or a Blob, so resending it is safe.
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
      if (res.ok) return res;

      const text = await res.text().catch(() => '');

      if (isTransient(res.status) && attempt < MAX_RETRIES) {
        await new Promise(resolve => setTimeout(resolve, retryDelay(attempt, res, text)));
        continue;
      }

      if (res.status === 401 && !refreshed && this.#onTokenExpired) {
        refreshed = true;
        this.#accessToken = await this.#onTokenExpired();
        continue;
      }

      throw new DropboxApiError(res.status, text);
    }
  }
}

const MAX_RETRIES = 5;

function isTransient(status: number): boolean {
  return status === 429 || status >= 500;
}

/**
 * Dropbox's own hint when it gives one — the `Retry-After` header, or
 * `error.retry_after` in a 429 body — else exponential backoff with jitter.
 */
function retryDelay(attempt: number, res: Response, body: string): number {
  const header = Number(res.headers.get('Retry-After'));
  if (header > 0) return header * 1000;
  try {
    const seconds = Number(JSON.parse(body)?.error?.retry_after);
    if (seconds > 0) return seconds * 1000;
  } catch {
    // Not JSON — fall through to backoff.
  }
  return 2 ** attempt * 500 + Math.random() * 250;
}
