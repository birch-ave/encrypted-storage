import { Injectable } from '@angular/core';

const GRAPH = 'https://graph.microsoft.com/v1.0';
const APP_ROOT = '/me/drive/special/approot';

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

/** A path as it goes into a Graph URL: `#`, `?` and `%` in a folder name are part of the name. */
function encodePath(relativePath: string): string {
  return relativePath.split('/').map(encodeURIComponent).join('/');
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

  /** Download file content by ID. */
  async downloadFile(itemId: string): Promise<ArrayBuffer> {
    const res = await this.#fetch(`${GRAPH}/me/drive/items/${itemId}/content`);
    return res.arrayBuffer();
  }

  /** Upload or replace a file (simple upload, <4MB). Path is relative to app root. */
  async uploadFile(relativePath: string, content: Blob): Promise<OneDriveItem> {
    const url = `${GRAPH}${APP_ROOT}:/${encodePath(relativePath)}:/content`;
    const res = await this.#fetch(url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: content,
    });
    return res.json();
  }

  /** Delete an item by ID. */
  async deleteItem(itemId: string): Promise<void> {
    await this.#fetch(`${GRAPH}/me/drive/items/${itemId}`, { method: 'DELETE' });
  }

  /** Create a folder under a parent (by ID). */
  async createFolder(name: string, parentId: string): Promise<OneDriveItem> {
    const res = await this.#fetch(`${GRAPH}/me/drive/items/${parentId}/children`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        folder: {},
        '@microsoft.graph.conflictBehavior': 'fail',
      }),
    });
    return res.json();
  }

  /** Create a folder under app root by path. */
  async createFolderAtRoot(name: string): Promise<OneDriveItem> {
    const res = await this.#fetch(`${GRAPH}${APP_ROOT}/children`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        folder: {},
        '@microsoft.graph.conflictBehavior': 'fail',
      }),
    });
    return res.json();
  }

  /** Ensure the app root folder exists by making a simple request. */
  async ensureAppRoot(): Promise<void> {
    await this.#fetch(`${GRAPH}${APP_ROOT}`);
  }

  async #fetch(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${this.#accessToken}`);
    init.headers = headers;

    let res = await fetch(url, init);

    if (res.status === 401 && this.#onTokenExpired) {
      this.#accessToken = await this.#onTokenExpired();
      headers.set('Authorization', `Bearer ${this.#accessToken}`);
      res = await fetch(url, init);
    }

    // 204 No Content is success (e.g. delete)
    if (!res.ok && res.status !== 204) {
      const text = await res.text().catch(() => '');
      throw new Error(`OneDrive API error ${res.status}: ${text}`);
    }

    return res;
  }
}
