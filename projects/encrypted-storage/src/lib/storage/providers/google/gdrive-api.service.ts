import { Injectable } from '@angular/core';

const BASE = 'https://www.googleapis.com';
const API = `${BASE}/drive/v3`;
const UPLOAD = `${BASE}/upload/drive/v3`;

export interface DriveFile {
  id: string;
  name: string;
  mimeType: string;
  parents?: string[];
  /** Drive returns size as a string for binary files; absent for folders. */
  size?: string;
  /** RFC 3339 timestamp of the last content modification. */
  modifiedTime?: string;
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

/** Retry-After when Drive sends one, else exponential backoff with jitter. */
function retryDelay(attempt: number, res: Response): number {
  const retryAfter = Number(res.headers.get('Retry-After'));
  if (retryAfter > 0) return retryAfter * 1000;
  return 2 ** attempt * 500 + Math.random() * 250;
}

@Injectable({ providedIn: 'root' })
export class GDriveApiService {
  #accessToken = '';
  #onTokenExpired?: () => Promise<string>;

  setAccessToken(token: string): void {
    this.#accessToken = token;
  }

  setTokenRefreshCallback(cb: () => Promise<string>): void {
    this.#onTokenExpired = cb;
  }

  /**
   * Runs a Drive query to completion. Paging matters here: Drive answers with
   * 100 items unless asked otherwise, and a vault folder easily holds more —
   * a single page would make the backup walk simply not see the rest.
   */
  async listFiles(query: string, fields = 'files(id,name,mimeType,parents,size,modifiedTime)'): Promise<DriveFile[]> {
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
    const res = await this.#fetch(`${API}/files/${fileId}?fields=id,name,mimeType,parents,size,modifiedTime`);
    return res.json();
  }

  async downloadFile(fileId: string): Promise<ArrayBuffer> {
    const res = await this.#fetch(`${API}/files/${fileId}?alt=media`);
    return res.arrayBuffer();
  }

  async createFile(name: string, parentId: string, mimeType: string, content?: Blob): Promise<DriveFile> {
    const metadata = { name, parents: [parentId], mimeType };
    const fields = 'id,name,mimeType,parents,size,modifiedTime';

    if (!content) {
      // Metadata-only create (e.g. folder)
      const res = await this.#fetch(`${API}/files?fields=${fields}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(metadata),
      });
      return res.json();
    }

    // Multipart upload
    const boundary = 'vault_boundary_' + crypto.getRandomValues(new Uint8Array(8)).join('');
    const metaPart = JSON.stringify(metadata);
    const contentBytes = new Uint8Array(await content.arrayBuffer());

    const encoder = new TextEncoder();
    const parts: Uint8Array[] = [
      encoder.encode(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metaPart}\r\n--${boundary}\r\nContent-Type: ${mimeType}\r\nContent-Transfer-Encoding: binary\r\n\r\n`),
      contentBytes,
      encoder.encode(`\r\n--${boundary}--`),
    ];

    const body = new Blob(parts as BlobPart[]);
    const res = await this.#fetch(`${UPLOAD}/files?uploadType=multipart&fields=${fields}`, {
      method: 'POST',
      headers: { 'Content-Type': `multipart/related; boundary=${boundary}` },
      body,
    });
    return res.json();
  }

  async updateFileContent(fileId: string, content: Blob): Promise<DriveFile> {
    const fields = 'id,name,mimeType,parents,size,modifiedTime';
    const res = await this.#fetch(`${UPLOAD}/files/${fileId}?uploadType=media&fields=${fields}`, {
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
    return this.createFile(name, parentId, 'application/vnd.google-apps.folder');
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

  async #fetch(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    init.headers = headers;

    let firstStatus: number | undefined;
    let refreshed = false;
    for (let attempt = 0; ; attempt++) {
      headers.set('Authorization', `Bearer ${this.#accessToken}`);
      const res = await fetch(url, init);
      if (res.ok) return res;

      firstStatus ??= res.status;
      const text = await res.text().catch(() => '');
      const reason = driveErrorReason(text);
      const transient = isTransient(res.status, reason);

      if (transient && attempt < MAX_RETRIES) {
        await new Promise(resolve => setTimeout(resolve, retryDelay(attempt, res)));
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
      throw new Error(`Google Drive API error ${res.status}: ${text}`);
    }
  }
}
