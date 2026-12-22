/**
 * A fresh, unguessable OAuth `state` for one authorization request.
 *
 * The value used to be a per-provider constant (`'gdrive-oauth-callback'`),
 * which every consumer of it treats as if it were a nonce: the popup client
 * only accepts a `postMessage` whose `type` matches, and the native client only
 * accepts a deep link whose `state` matches. A constant makes both checks
 * decorative — anything that can reach the app can produce the right value.
 *
 * PKCE already stops the stolen-code attack this mostly guards against, so this
 * is defence in depth rather than a fix for a live hole; the point is that the
 * checks now mean what they look like they mean.
 *
 * The provider prefix is kept because it is load-bearing for readability: it
 * shows up in the popup's window name and in anything logging the auth URL.
 */
export function newOAuthState(prefix: string): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}-${nonce}`;
}
