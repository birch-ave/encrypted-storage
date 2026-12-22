import { inject, Injectable, InjectionToken } from '@angular/core';
import { Capacitor } from '@capacitor/core';
import { getAuthorizationClient } from '../../oauth/authorization-code-client';
import { desktopOAuth } from '../../oauth/desktop-oauth';
import { newOAuthState } from '../../oauth/oauth-state';
import { oauthTokenRequest } from '../../oauth/token-request';

export interface OneDriveConfig {
  clientId: string;
  /**
   * Redirect URI to use inside a Capacitor native shell — a custom scheme or
   * https App Link the OS routes back to the app (e.g.
   * `com.birch-ave.lox://oauth`). Required on native; ignored on the web, which
   * always uses the `assets/oauth-callback.html` popup redirect.
   */
  nativeRedirectUri?: string;
}

export const ONEDRIVE_CONFIG = new InjectionToken<OneDriveConfig>('ONEDRIVE_CONFIG');

export interface OneDriveTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

const AUTH_BASE = 'https://login.microsoftonline.com/consumers/oauth2/v2.0';

@Injectable({ providedIn: 'root' })
export class OneDriveAuthService {
  #config = inject(ONEDRIVE_CONFIG, { optional: true });
  #codeVerifier = '';

  /** Runs the full OAuth2 authorization-code + PKCE flow via browser popup. */
  async authorize(): Promise<OneDriveTokens> {
    if (!this.#config) {
      throw new Error('ONEDRIVE_CONFIG injection token must be provided to use OneDrive');
    }
    return this.#authorizeBrowser();
  }

  /** Exchanges a refresh token for a new access token. */
  async refreshAccessToken(refreshToken: string): Promise<string> {
    if (!this.#config) {
      throw new Error('ONEDRIVE_CONFIG injection token must be provided to use OneDrive');
    }
    return this.#refreshBrowser(refreshToken);
  }

  async #authorizeBrowser(): Promise<OneDriveTokens> {
    const redirectUri = this.#redirectUri();

    this.#codeVerifier = this.#generateCodeVerifier();
    const codeChallenge = await this.#generateCodeChallenge(this.#codeVerifier);

    const scopes = 'Files.ReadWrite.AppFolder offline_access';

    const state = newOAuthState('onedrive-oauth-callback');
    const authUrl =
      `${AUTH_BASE}/authorize?` +
      `client_id=${encodeURIComponent(this.#config!.clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code` +
      `&scope=${encodeURIComponent(scopes)}` +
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
      throw new Error('OneDriveConfig.nativeRedirectUri must be set to use OneDrive on native');
    }
    return this.#config!.nativeRedirectUri;
  }

  async #exchangeCode(code: string, redirectUri: string): Promise<OneDriveTokens> {
    const tokens = await oauthTokenRequest(`${AUTH_BASE}/token`, {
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
    const tokens = await oauthTokenRequest(`${AUTH_BASE}/token`, {
      client_id: this.#config!.clientId,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
      scope: 'Files.ReadWrite.AppFolder offline_access',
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
