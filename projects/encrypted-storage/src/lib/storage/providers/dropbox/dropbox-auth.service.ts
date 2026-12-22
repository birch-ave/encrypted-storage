import { inject, Injectable, InjectionToken } from '@angular/core';
import { Capacitor } from '@capacitor/core';
import { getAuthorizationClient } from '../../oauth/authorization-code-client';
import { desktopOAuth } from '../../oauth/desktop-oauth';
import { newOAuthState } from '../../oauth/oauth-state';
import { oauthTokenRequest } from '../../oauth/token-request';

export interface DropboxConfig {
  clientId: string;
  /**
   * Redirect URI to use inside a Capacitor native shell — a custom scheme or
   * https App Link the OS routes back to the app (e.g.
   * `com.birch-ave.lox://oauth`). Required on native; ignored on the web, which
   * always uses the `assets/oauth-callback.html` popup redirect.
   */
  nativeRedirectUri?: string;
}

export const DROPBOX_CONFIG = new InjectionToken<DropboxConfig>('DROPBOX_CONFIG');

export interface DropboxTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

@Injectable({ providedIn: 'root' })
export class DropboxAuthService {
  #config = inject(DROPBOX_CONFIG, { optional: true });
  #codeVerifier = '';

  /** Runs the full OAuth2 authorization-code + PKCE flow via browser popup. */
  async authorize(): Promise<DropboxTokens> {
    if (!this.#config) {
      throw new Error('DROPBOX_CONFIG injection token must be provided to use Dropbox');
    }
    return this.#authorizeBrowser();
  }

  /** Exchanges a refresh token for a new access token. */
  async refreshAccessToken(refreshToken: string): Promise<string> {
    if (!this.#config) {
      throw new Error('DROPBOX_CONFIG injection token must be provided to use Dropbox');
    }
    return this.#refreshBrowser(refreshToken);
  }

  async #authorizeBrowser(): Promise<DropboxTokens> {
    const redirectUri = this.#redirectUri();

    this.#codeVerifier = this.#generateCodeVerifier();
    const codeChallenge = await this.#generateCodeChallenge(this.#codeVerifier);

    const state = newOAuthState('dropbox-oauth-callback');
    const authUrl =
      `https://www.dropbox.com/oauth2/authorize?` +
      `client_id=${encodeURIComponent(this.#config!.clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code` +
      `&token_access_type=offline` +
      `&code_challenge=${encodeURIComponent(codeChallenge)}` +
      `&code_challenge_method=S256` +
      `&state=${state}`;

    const client = await getAuthorizationClient();
    const code = await client.getAuthorizationCode({ authUrl, redirectUri, state });
    return this.#exchangeCode(code, redirectUri);
  }

  /**
   * Desktop uses the Electron loopback server, web the popup callback page, and
   * native the configured deep link. Desktop is tested first because Capacitor
   * reports Electron's renderer as `web` — and on `file://` there is no origin
   * to build a callback URL from anyway.
   */
  #redirectUri(): string {
    if (Capacitor.getPlatform() === 'web') {
      return desktopOAuth()?.redirectUri ?? `${window.location.origin}/assets/oauth-callback.html`;
    }
    if (!this.#config!.nativeRedirectUri) {
      throw new Error('DropboxConfig.nativeRedirectUri must be set to use Dropbox on native');
    }
    return this.#config!.nativeRedirectUri;
  }

  async #exchangeCode(code: string, redirectUri: string): Promise<DropboxTokens> {
    const tokens = await oauthTokenRequest('https://api.dropboxapi.com/oauth2/token', {
      code,
      client_id: this.#config!.clientId,
      code_verifier: this.#codeVerifier,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
    });
    this.#codeVerifier = '';
    if (tokens.error) {
      throw new Error(`Token exchange error: ${tokens.error_description || tokens.error}`);
    }
    return tokens;
  }

  async #refreshBrowser(refreshToken: string): Promise<string> {
    const tokens = await oauthTokenRequest('https://api.dropboxapi.com/oauth2/token', {
      client_id: this.#config!.clientId,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    });
    if (tokens.error) {
      throw new Error(`Token refresh error: ${tokens.error_description || tokens.error}`);
    }
    return tokens.access_token;
  }

  #generateCodeVerifier(): string {
    const array = new Uint8Array(32);
    crypto.getRandomValues(array);
    return this.#base64UrlEncode(array);
  }

  async #generateCodeChallenge(verifier: string): Promise<string> {
    const data = new TextEncoder().encode(verifier);
    const digest = await crypto.subtle.digest('SHA-256', data);
    return this.#base64UrlEncode(new Uint8Array(digest));
  }

  #base64UrlEncode(bytes: Uint8Array): string {
    const binString = Array.from(bytes, (b) => String.fromCodePoint(b)).join('');
    return btoa(binString).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
}
