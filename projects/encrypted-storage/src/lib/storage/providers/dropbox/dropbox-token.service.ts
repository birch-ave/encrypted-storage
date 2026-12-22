import { inject, Injectable } from '@angular/core';
import { CryptoService, PersistenceService } from '@birch-ave/encrypted-storage/local-file-vault';
import { DropboxAuthService } from './dropbox-auth.service';

const IDB_KEY = 'dropbox-tokens';

interface StoredToken {
  folderPath: string;
  /** Encrypted refresh token envelope (JSON string). */
  encryptedRefreshToken: string;
}

@Injectable({ providedIn: 'root' })
export class DropboxTokenService {
  #crypto = inject(CryptoService);
  #kv = inject(PersistenceService);
  #auth = inject(DropboxAuthService);

  #accessToken = '';
  #accessTokenExpiry = 0;
  #refreshToken = '';
  /** A refresh in flight, shared by every caller that needs one meanwhile. */
  #refreshing: Promise<string> | null = null;

  get accessToken(): string {
    return this.#accessToken;
  }

  get refreshToken(): string {
    return this.#refreshToken;
  }

  /** Store the refresh token encrypted with the vault master key. */
  async storeRefreshToken(refreshToken: string, masterKey: CryptoKey, folderPath: string): Promise<void> {
    const envelope = await this.#crypto.encryptBytes(
      new TextEncoder().encode(refreshToken),
      masterKey,
    );
    const stored: StoredToken = {
      folderPath,
      encryptedRefreshToken: JSON.stringify(envelope),
    };
    const tokens = (await this.#kv.get<StoredToken[]>(IDB_KEY)) ?? [];
    const idx = tokens.findIndex((t) => t.folderPath === folderPath);
    if (idx !== -1) {
      tokens[idx] = stored;
    } else {
      tokens.push(stored);
    }
    await this.#kv.set(IDB_KEY, tokens);
  }

  /** Load and decrypt the refresh token for a given Dropbox folder. */
  async loadRefreshToken(masterKey: CryptoKey, folderPath: string): Promise<string | null> {
    const tokens = (await this.#kv.get<StoredToken[]>(IDB_KEY)) ?? [];
    const stored = tokens.find((t) => t.folderPath === folderPath);
    if (!stored) return null;

    const envelope = JSON.parse(stored.encryptedRefreshToken);
    const bytes = await this.#crypto.decryptBytes(envelope, masterKey);
    return new TextDecoder().decode(bytes);
  }

  /** Deletes the stored refresh token for one Dropbox folder, if there is one. */
  async deleteRefreshToken(folderPath: string): Promise<void> {
    const tokens = (await this.#kv.get<StoredToken[]>(IDB_KEY)) ?? [];
    const kept = tokens.filter((t) => t.folderPath !== folderPath);
    if (kept.length !== tokens.length) await this.#kv.set(IDB_KEY, kept);
  }

  /** Set tokens after initial OAuth flow. */
  setTokens(accessToken: string, refreshToken: string, expiresIn: number): void {
    this.#refreshing = null;
    this.#accessToken = accessToken;
    this.#refreshToken = refreshToken;
    this.#accessTokenExpiry = Date.now() + expiresIn * 1000 - 60_000; // 1 min buffer
  }

  /** Set refresh token (e.g. after loading from IDB) and immediately get a fresh access token. */
  async activateRefreshToken(refreshToken: string): Promise<string> {
    this.#refreshing = null;
    this.#refreshToken = refreshToken;
    return this.getValidAccessToken({ forceRefresh: true });
  }

  /**
   * Returns a valid access token, refreshing if expired.
   *
   * `forceRefresh` refreshes even when the cached token has not expired by
   * the local clock — for a request the provider just answered with 401, where
   * the cached token is exactly what was rejected.
   */
  async getValidAccessToken(opts: { forceRefresh?: boolean } = {}): Promise<string> {
    if (!opts.forceRefresh && this.#accessToken && Date.now() < this.#accessTokenExpiry) {
      return this.#accessToken;
    }
    if (!this.#refreshToken) {
      throw new Error('No refresh token available — re-authenticate with Dropbox');
    }
    // Requests that fail together refresh together, once.
    if (!this.#refreshing) {
      const refreshing: Promise<string> = this.#refresh().finally(() => {
        if (this.#refreshing === refreshing) this.#refreshing = null;
      });
      this.#refreshing = refreshing;
    }
    return this.#refreshing;
  }

  async #refresh(): Promise<string> {
    const refreshToken = this.#refreshToken;
    const accessToken = await this.#auth.refreshAccessToken(refreshToken);
    // Signed out while the refresh was out: that session is over, and its
    // token must not land in whatever comes next.
    if (this.#refreshToken !== refreshToken) {
      throw new Error('No refresh token available — re-authenticate with Dropbox');
    }
    this.#accessToken = accessToken;
    this.#accessTokenExpiry = Date.now() + 3500 * 1000; // ~58 min
    return accessToken;
  }

  /** Forgets every token held in memory. The stored, encrypted ones stay. */
  clear(): void {
    this.#refreshing = null;
    this.#accessToken = '';
    this.#accessTokenExpiry = 0;
    this.#refreshToken = '';
  }
}
