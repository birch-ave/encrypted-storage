import { inject, Injectable, InjectionToken } from '@angular/core';
import { Capacitor } from '@capacitor/core';
import { getAuthorizationClient } from '../../oauth/authorization-code-client';
import { desktopOAuth } from '../../oauth/desktop-oauth';
import { newOAuthState } from '../../oauth/oauth-state';
import { oauthTokenRequest } from '../../oauth/token-request';

/**
 * Google OAuth clients, one per platform. No secret is part of this: the config
 * is compiled into a bundle every platform shares, web and Android included.
 */
export interface GDriveConfig {
  /**
   * The Google **Web application** client, used on the web. Confidential: its
   * secret lives only on the server at `webTokenUrl`.
   */
  clientId: string;
  /**
   * Where the web app redeems an authorization code and refreshes: a server
   * that adds the Web client's secret and forwards to Google. The app runs it.
   */
  webTokenUrl?: string;
  /**
   * The Google **Desktop app** client, used in the Electron shell. Its secret
   * (which Google treats as non-confidential) is compiled into the Electron
   * main process only, which adds it to the token requests it forwards.
   */
  desktopClientId?: string;
  scopes: string[];
  /**
   * Google **Android** OAuth client ID, used inside the Capacitor Android shell.
   *
   * Mobile needs a client of its own because Google will not register a custom
   * URI scheme on a Web-type client — the console refuses to accept one, and
   * authorizing anyway fails at the consent screen with `redirect_uri_mismatch`.
   * An Android client is identified by package name + signing SHA-1 instead, has
   * **no secret**, and redirects to its own reversed client ID.
   */
  androidClientId?: string;
  /** Google **iOS** OAuth client ID — same story, keyed by bundle ID. */
  iosClientId?: string;
  /**
   * Overrides the native redirect URI, which is otherwise derived from the
   * native client ID.
   *
   * Only needed for the https App Link arrangement. With an Android/iOS client
   * Google fixes the redirect as that client's reversed ID, so there is nothing
   * to choose and leaving this unset is correct — a value that disagrees with
   * the client ID is just a `redirect_uri_mismatch` waiting to happen.
   */
  nativeRedirectUri?: string;
}

export const GDRIVE_CONFIG = new InjectionToken<GDriveConfig>('GDRIVE_CONFIG');

/** Path Google's native clients redirect to under the reversed-client-ID scheme. */
const REVERSED_CLIENT_ID_PATH = '/oauth2redirect';
const GOOGLE_CLIENT_ID_SUFFIX = '.apps.googleusercontent.com';

/**
 * The redirect URI a Google Android/iOS client must use: its own client ID with
 * the DNS labels reversed, as a custom scheme.
 *
 * `123-abc.apps.googleusercontent.com` → `com.googleusercontent.apps.123-abc:/oauth2redirect`
 *
 * Derived rather than configured because Google does not let you choose it —
 * a native client accepts this and nothing else, so a separately configured
 * value could only ever be the same string or a bug. Note the *single* slash:
 * there is no authority component, and `com.googleusercontent.apps.123-abc://…`
 * would parse `oauth2redirect` as a host instead of a path and not match.
 *
 * The app has to register the scheme half of this in its native projects. Derive
 * it from the same client ID there, so the two agree.
 */
export function reversedClientIdRedirectUri(clientId: string): string {
  const bare = clientId.endsWith(GOOGLE_CLIENT_ID_SUFFIX)
    ? clientId.slice(0, -GOOGLE_CLIENT_ID_SUFFIX.length)
    : clientId;
  return `com.googleusercontent.apps.${bare}:${REVERSED_CLIENT_ID_PATH}`;
}

/** Google's token endpoint. */
export const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';

/** Which OAuth client the app authorizes as, and how, on one platform. */
export interface GDriveClient {
  clientId: string;
  /** Where token requests go: Google itself, or the web app's server. */
  tokenUrl: string;
  /** The redirect the OS routes back; absent on web, where the shell decides. */
  nativeRedirectUri?: string;
}

/**
 * Picks the Google OAuth client for a platform (`desktop` for the Electron
 * shell, otherwise Capacitor's platform). Pure, and exported separately from
 * the service because this — not the HTTP — is the part that was wrong.
 *
 * Google issues a different client per platform and they are not
 * interchangeable:
 *
 * | Platform | Client type | Secret, held by | Token requests to | Redirect |
 * | --- | --- | --- | --- | --- |
 * | web | Web application | the token server | `webTokenUrl` | popup page |
 * | desktop | Desktop app | the Electron main process | Google | loopback |
 * | android | Android (package + signing SHA-1) | none | Google | reversed client ID |
 * | ios | iOS (bundle ID) | none | Google | reversed client ID |
 *
 * The renderer never holds a secret. A missing client ID or token server is a
 * thrown error naming the field, never a fall back to another client: a Web
 * client cannot take a custom-scheme redirect (`redirect_uri_mismatch` at the
 * consent screen), and the fall back fails later and less legibly.
 */
export function gdriveClientForPlatform(config: GDriveConfig, platform: string): GDriveClient {
  if (platform === 'web') {
    if (!config.webTokenUrl) throw missing('webTokenUrl', 'the web');
    return { clientId: config.clientId, tokenUrl: config.webTokenUrl };
  }
  if (platform === 'desktop') {
    if (!config.desktopClientId) throw missing('desktopClientId', 'the desktop app');
    return { clientId: config.desktopClientId, tokenUrl: GOOGLE_TOKEN_URL };
  }

  const clientId = platform === 'ios' ? config.iosClientId : config.androidClientId;
  if (!clientId) {
    // A hard error rather than a fall back to `config.clientId`, because that
    // fall back *is* the broken state this replaces — and it fails later, in
    // the browser, with a message that blames the redirect rather than the
    // client type.
    const field = platform === 'ios' ? 'iosClientId' : 'androidClientId';
    throw new Error(
      `GDriveConfig.${field} must be set to use Google Drive on ${platform}: Google rejects a ` +
        `custom-scheme redirect on the web client, so mobile needs its own OAuth client ` +
        `(which has no secret).`,
    );
  }

  return {
    clientId,
    tokenUrl: GOOGLE_TOKEN_URL,
    // An explicit `nativeRedirectUri` only makes sense for the https App Link
    // arrangement; with a native client Google dictates the redirect.
    nativeRedirectUri: config.nativeRedirectUri ?? reversedClientIdRedirectUri(clientId),
  };
}

function missing(field: string, where: string): Error {
  return new Error(`GDriveConfig.${field} must be set to use Google Drive in ${where}.`);
}

export interface GDriveTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

@Injectable({ providedIn: 'root' })
export class GDriveAuthService {
  #config = inject(GDRIVE_CONFIG, { optional: true });
  #codeVerifier = '';

  /** Runs the full OAuth2 authorization-code + PKCE flow via browser popup. */
  async authorize(): Promise<GDriveTokens> {
    if (!this.#config) {
      throw new Error('GDRIVE_CONFIG injection token must be provided to use Google Drive');
    }
    return this.#authorizeBrowser();
  }

  /** Exchanges a refresh token for a new access token. */
  async refreshAccessToken(refreshToken: string): Promise<string> {
    if (!this.#config) {
      throw new Error('GDRIVE_CONFIG injection token must be provided to use Google Drive');
    }
    return this.#refreshBrowser(refreshToken);
  }

  async #authorizeBrowser(): Promise<GDriveTokens> {
    const client = this.#client();
    const redirectUri = this.#redirectUri(client);

    this.#codeVerifier = this.#generateCodeVerifier();
    const codeChallenge = await this.#generateCodeChallenge(this.#codeVerifier);

    const state = newOAuthState('gdrive-oauth-callback');
    const authUrl =
      `https://accounts.google.com/o/oauth2/v2/auth?` +
      `client_id=${encodeURIComponent(client.clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code` +
      `&scope=${encodeURIComponent(this.#config!.scopes.join(' '))}` +
      `&access_type=offline` +
      `&prompt=consent` +
      `&code_challenge=${encodeURIComponent(codeChallenge)}` +
      `&code_challenge_method=S256` +
      `&state=${state}`;

    const authClient = await getAuthorizationClient();
    const code = await authClient.getAuthorizationCode({ authUrl, redirectUri, state });
    return this.#exchangeCode(client, code, redirectUri);
  }

  /**
   * The OAuth client this platform authorizes as. Desktop is told apart by its
   * bridge, because Capacitor reports Electron's renderer as `web`.
   */
  #client(): GDriveClient {
    return gdriveClientForPlatform(this.#config!, desktopOAuth() ? 'desktop' : Capacitor.getPlatform());
  }

  /**
   * Desktop uses the Electron loopback server, web the popup callback page, and
   * native the redirect the client dictates. Desktop is tested first because
   * Capacitor reports Electron's renderer as `web` — and on `file://` there is
   * no origin to build a callback URL from anyway.
   */
  #redirectUri(client: GDriveClient): string {
    return (
      client.nativeRedirectUri ??
      desktopOAuth()?.redirectUri ??
      `${window.location.origin}/assets/oauth-callback.html`
    );
  }

  async #exchangeCode(
    client: GDriveClient,
    code: string,
    redirectUri: string,
  ): Promise<GDriveTokens> {
    // No secret from here on any platform; see `gdriveClientForPlatform`.
    const tokens = await oauthTokenRequest(client.tokenUrl, {
      code,
      client_id: client.clientId,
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
    const client = this.#client();
    const tokens = await oauthTokenRequest(client.tokenUrl, {
      client_id: client.clientId,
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
