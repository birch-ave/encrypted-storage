import { Capacitor } from '@capacitor/core';
import { DesktopLoopbackAuthorizationClient, desktopOAuth } from './desktop-oauth';

/** A single authorization-code request, shared by web and native flows. */
export interface AuthCodeRequest {
  /** Fully-built provider authorization URL (with PKCE challenge, scopes, state). */
  authUrl: string;
  /** Redirect URI registered with the provider; must match the token exchange. */
  redirectUri: string;
  /** OAuth `state` value; used to match the callback to this request. */
  state: string;
}

/**
 * Obtains an OAuth2 authorization code. The provider auth services depend on
 * this instead of a hard-coded popup so the same PKCE flow works on the web
 * (popup + `postMessage`) and inside a Capacitor WebView (system browser +
 * deep-link redirect).
 */
export interface AuthorizationCodeClient {
  getAuthorizationCode(request: AuthCodeRequest): Promise<string>;
}

/** Channel `assets/oauth-callback.html` also posts its result on. */
export const OAUTH_CALLBACK_CHANNEL = 'lox-oauth';

/** How long the app waits for a result after getting focus back from a "closed" popup. */
const CLOSED_GRACE_MS = 1500;
/** How long a flow may sit on the consent screen before it is abandoned. */
const FLOW_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * Web PWA client: opens the provider in a popup and waits for
 * `assets/oauth-callback.html` to send the code back.
 *
 * The popup cannot be relied on to stay linked to this window. A page that
 * sends Cross-Origin-Opener-Policy — Google's sign-in, which Dropbox and
 * OneDrive hand over to when the user picks "Continue with Google" — moves the
 * popup into its own browsing context group. From then on `popup.closed` reads
 * true although the window is open, and the callback page has no
 * `window.opener` to post to. So the result also arrives on a
 * `BroadcastChannel`, which needs only the same origin, and a "closed" popup
 * counts as cancelled only once this window has the focus back — what actually
 * closing the popup gives it — and still no result has come in.
 */
export class PopupAuthorizationClient implements AuthorizationCodeClient {
  getAuthorizationCode({ authUrl, state }: AuthCodeRequest): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      const popup = window.open(authUrl, `${state}-popup`, 'width=600,height=700');
      if (!popup) {
        reject(new Error('Failed to open OAuth popup — check your popup blocker'));
        return;
      }

      const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel(OAUTH_CALLBACK_CHANNEL) : null;
      let graceTimer: ReturnType<typeof setTimeout> | undefined;

      const finish = (data: { code?: string | null; error?: string | null }) => {
        cleanup();
        if (data.error) {
          reject(new Error(`OAuth error: ${data.error}`));
        } else if (data.code) {
          resolve(data.code);
        } else {
          reject(new Error('OAuth callback missing authorization code'));
        }
      };

      const onMessage = (event: MessageEvent) => {
        if (event.origin !== window.location.origin) return;
        if (event.data?.type !== state) return;
        finish(event.data);
      };

      const onChannelMessage = (event: MessageEvent) => {
        if (event.data?.type !== state) return;
        finish(event.data);
      };

      const abandon = (reason: string) => {
        cleanup();
        reject(new Error(reason));
      };

      // `closed` alone proves nothing (see above); a closed popup *and* focus
      // back here does. The grace period lets a result that is already on its
      // way — the callback page posts, then closes itself — arrive first.
      const onFocus = () => {
        if (!popup.closed || graceTimer) return;
        graceTimer = setTimeout(() => abandon('OAuth popup was closed'), CLOSED_GRACE_MS);
      };

      const timeout = setTimeout(() => abandon('OAuth flow timed out'), FLOW_TIMEOUT_MS);

      const cleanup = () => {
        window.removeEventListener('message', onMessage);
        window.removeEventListener('focus', onFocus);
        channel?.removeEventListener('message', onChannelMessage);
        channel?.close();
        clearTimeout(graceTimer);
        clearTimeout(timeout);
      };

      window.addEventListener('message', onMessage);
      window.addEventListener('focus', onFocus);
      channel?.addEventListener('message', onChannelMessage);
    });
  }
}

let cachedNativeClient: AuthorizationCodeClient | null = null;

/**
 * Returns the authorization-code client for the current platform: the Electron
 * loopback client on desktop, the popup client on the web, or a Capacitor
 * system-browser + deep-link client on native (lazy-loaded so
 * `@capacitor/browser`/`@capacitor/app` never enter the web bundle).
 *
 * Desktop is checked before web because Electron's renderer *is* a web platform
 * as far as Capacitor is concerned — only the injected bridge tells them apart.
 */
export async function getAuthorizationClient(): Promise<AuthorizationCodeClient> {
  const desktop = desktopOAuth();
  if (desktop) {
    return new DesktopLoopbackAuthorizationClient(desktop);
  }
  if (Capacitor.getPlatform() === 'web') {
    return new PopupAuthorizationClient();
  }
  if (!cachedNativeClient) {
    const { createNativeAuthorizationClient } = await import('./native-oauth');
    cachedNativeClient = await createNativeAuthorizationClient();
  }
  return cachedNativeClient;
}
