import { AuthCodeRequest, AuthorizationCodeClient } from './authorization-code-client';

/** Narrow slice of `@capacitor/browser` the native flow uses. */
export interface BrowserLike {
  open(options: { url: string }): Promise<void>;
  close(): Promise<void>;
  /**
   * Fires when the system browser is dismissed. Optional because it is only
   * used to notice a user-cancelled flow — an implementation without it still
   * works, it just can't distinguish "cancelled" from "still waiting".
   */
  addListener?(
    eventName: 'browserFinished',
    listener: () => void,
  ): Promise<{ remove(): Promise<void> }>;
}

/** Narrow slice of `@capacitor/app` the native flow uses. */
export interface AppLike {
  addListener(
    eventName: 'appUrlOpen',
    listener: (event: { url: string }) => void,
  ): Promise<{ remove(): Promise<void> }>;
}

/**
 * Builds the native authorization-code client from browser/app plugin doubles.
 * Separated from the plugin wiring so it can be unit-tested with fakes.
 *
 * Flow: open the provider auth URL in the system browser (SFSafariViewController
 * / Chrome Custom Tab), then wait for the OS to route the provider's redirect
 * back into the app as an `appUrlOpen` deep link, and parse the code from it.
 *
 * The deep link only reaches the app if the redirect's scheme is registered in
 * the native project (an Android intent filter, `CFBundleURLTypes` on iOS). That
 * is up to the app. Without it nothing here ever fires.
 *
 * `cancelGraceMs` is how long a dismissed browser is given to still produce a
 * deep link before the flow is treated as cancelled (see below).
 */
export function makeNativeAuthorizationClient(
  browser: BrowserLike,
  app: AppLike,
  { cancelGraceMs = 400 }: { cancelGraceMs?: number } = {},
): AuthorizationCodeClient {
  return {
    async getAuthorizationCode(request: AuthCodeRequest): Promise<string> {
      let settled = false;
      let resolveCode!: (code: string) => void;
      let rejectCode!: (err: Error) => void;
      const codePromise = new Promise<string>((resolve, reject) => {
        resolveCode = (code: string) => {
          settled = true;
          resolve(code);
        };
        rejectCode = (err: Error) => {
          settled = true;
          reject(err);
        };
      });

      const handle = await app.addListener('appUrlOpen', (event) => {
        const url = event.url;
        // Ignore deep links that aren't this provider's OAuth redirect.
        if (!url || !url.startsWith(request.redirectUri)) return;
        try {
          const parsed = new URL(url);
          const returnedState = parsed.searchParams.get('state');
          // The redirect must echo this request's state, as every provider does.
          // One without it is not the provider's answer: the redirect scheme is
          // public, so any app or web link can open it — and could otherwise
          // end the flow or hand it a code of its own.
          if (returnedState !== request.state) return;
          const error = parsed.searchParams.get('error');
          const code = parsed.searchParams.get('code');
          if (error) {
            rejectCode(new Error(`OAuth error: ${error}`));
          } else if (code) {
            resolveCode(code);
          } else {
            rejectCode(new Error('OAuth callback missing authorization code'));
          }
        } catch (e) {
          rejectCode(e instanceof Error ? e : new Error(String(e)));
        }
      });

      // Closing the browser must reject, or backing out of the consent screen
      // leaves the caller awaiting a promise nothing can settle — the connect
      // UI spins forever. (The web popup client has the same guard via its
      // `popup.closed` poll.) The successful redirect *also* dismisses the
      // browser, and that dismissal can be reported before the deep link
      // arrives, so a cancel is only declared after a short grace period.
      let cancelTimer: ReturnType<typeof setTimeout> | undefined;
      // The handle is not awaited here — the subscription is made on call, and
      // the handle itself is only needed to unsubscribe in the teardown below.
      const finished = browser.addListener?.('browserFinished', () => {
        cancelTimer = setTimeout(() => {
          if (!settled) rejectCode(new Error('OAuth flow was cancelled'));
        }, cancelGraceMs);
      });

      try {
        await browser.open({ url: request.authUrl });
        return await codePromise;
      } finally {
        clearTimeout(cancelTimer);
        await handle.remove().catch(() => {});
        await finished?.then((h) => h.remove()).catch(() => {});
        await browser.close().catch(() => {});
      }
    },
  };
}

/**
 * Lazy-loads `@capacitor/browser` and `@capacitor/app` and wires them into the
 * native authorization-code client. Only called on native platforms, so these
 * plugins never enter the web bundle.
 */
export async function createNativeAuthorizationClient(): Promise<AuthorizationCodeClient> {
  const [{ Browser }, { App }] = await Promise.all([
    import('@capacitor/browser'),
    import('@capacitor/app'),
  ]);
  return makeNativeAuthorizationClient(Browser as BrowserLike, App as unknown as AppLike);
}
