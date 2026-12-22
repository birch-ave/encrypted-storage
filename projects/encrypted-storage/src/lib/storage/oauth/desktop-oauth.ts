import { AuthCodeRequest, AuthorizationCodeClient } from './authorization-code-client';

/**
 * The bridge the Electron preload exposes on `window.desktopOAuth`.
 *
 * The desktop shell cannot use the web popup flow: its window-open handler
 * sends every http(s) URL to the OS browser, so `window.open` returns null and
 * there is no `window.opener` for the callback page to post back to. Instead
 * the main process runs a loopback HTTP server for the duration of the flow and
 * hands the authorization code back over IPC.
 *
 * The app supplies the main-process side.
 */
export interface DesktopOAuthBridge {
  /** Loopback URI the provider redirects to; must match the token exchange. */
  readonly redirectUri: string;
  /** Opens the consent page in the OS browser, resolves with the code. */
  authorize(request: { authUrl: string; state: string }): Promise<string>;
  /** Abandons the pending flow, rejecting its `authorize` call. */
  cancel(): Promise<void>;
  /**
   * POSTs a form-encoded token request from the main process. The packaged
   * renderer's origin is `null` (it runs on `file://`), which providers' token
   * endpoints reject on CORS grounds; main is not subject to CORS.
   */
  tokenRequest(request: { url: string; params: Record<string, string> }): Promise<any>;
}

declare global {
  interface Window {
    desktopOAuth?: DesktopOAuthBridge;
  }
}

/** The desktop OAuth bridge, or `undefined` when not running under Electron. */
export function desktopOAuth(): DesktopOAuthBridge | undefined {
  return typeof window !== 'undefined' ? window.desktopOAuth : undefined;
}

/**
 * Desktop client: delegates the whole authorization leg to the main process.
 *
 * `redirectUri` is not passed along — main owns the loopback address and the
 * services already read it from the same bridge, so there is nothing here that
 * could disagree with what the provider was sent.
 */
export class DesktopLoopbackAuthorizationClient implements AuthorizationCodeClient {
  #bridge: DesktopOAuthBridge;

  constructor(bridge: DesktopOAuthBridge) {
    this.#bridge = bridge;
  }

  getAuthorizationCode({ authUrl, state }: AuthCodeRequest): Promise<string> {
    return this.#bridge.authorize({ authUrl, state });
  }
}
