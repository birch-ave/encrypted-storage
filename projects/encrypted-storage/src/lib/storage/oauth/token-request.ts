import { Capacitor, CapacitorHttp, type HttpOptions } from '@capacitor/core';
import { desktopOAuth } from './desktop-oauth';

/**
 * The native transport, behind an object of its own so specs can replace it.
 * A module mock of `@capacitor/core` does not survive the unit-test builder's
 * bundling reliably: when the module lands in a shared chunk the real one runs,
 * and a test that meant to fake a native POST sends a real one.
 */
export const nativeHttp = {
  isNative: (): boolean => Capacitor.isNativePlatform(),
  post: (options: HttpOptions) => CapacitorHttp.post(options),
};

/**
 * The OAuth token POST, over whichever transport the current shell can use.
 *
 * All three providers exchange and refresh through here, and the reason it is
 * not just `fetch` is the same on both native shells — the request leaves a
 * WebView whose origin the token endpoints will not honour:
 *
 * - **Desktop (Electron):** the packaged renderer runs on `file://`, so its
 *   origin is the literal string `null`, which every provider's token endpoint
 *   rejects on CORS grounds. The main process POSTs instead (`oauth:tokenRequest`).
 * - **Native (Capacitor):** the WebView origin is `https://localhost` on Android
 *   and `capacitor://localhost` on iOS. The former usually passes; the latter is
 *   not an HTTP origin at all, and a preflight from it is not something the
 *   endpoints are obliged to answer. `CapacitorHttp` issues the request from the
 *   native layer, where CORS does not exist, so neither platform depends on a
 *   provider's CORS policy for a request that is not a browser request in any
 *   meaningful sense.
 * - **Web:** a real browser on a real origin — plain `fetch`, unchanged.
 *
 * `CapacitorHttp` is part of `@capacitor/core` (already in the bundle for
 * `Capacitor.getPlatform()`), so this costs no extra plugin and needs no lazy
 * import. Its web implementation is a `fetch` shim, but the platform check
 * means the web build never reaches it.
 *
 * Every branch returns the parsed JSON body, so callers keep reading
 * `error`/`error_description` off it exactly as before.
 */
export async function oauthTokenRequest(
  url: string,
  params: Record<string, string>,
): Promise<any> {
  const bridge = desktopOAuth();
  if (bridge) return bridge.tokenRequest({ url, params });

  if (nativeHttp.isNative()) {
    const res = await nativeHttp.post({
      url,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      // Capacitor form-encodes `data` itself when the Content-Type says so, on
      // both platforms — passing a pre-encoded string would be double-encoded.
      data: params,
    });
    return parseBody(res.data);
  }

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params),
  });
  return res.json();
}

/**
 * `CapacitorHttp` parses JSON responses for us, but only when the provider
 * labels them `application/json` — an error response served as `text/plain`
 * arrives as a string. Parsing it here keeps `tokens.error` working for those
 * too; an unparseable body becomes an `error` the caller can report rather than
 * a `SyntaxError` from somewhere unrelated.
 */
function parseBody(data: unknown): any {
  if (typeof data !== 'string') return data;
  try {
    return JSON.parse(data);
  } catch {
    return { error: 'invalid_response', error_description: data };
  }
}
