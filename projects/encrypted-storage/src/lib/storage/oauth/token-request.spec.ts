import { DesktopOAuthBridge } from './desktop-oauth';
import { nativeHttp, oauthTokenRequest } from './token-request';

/**
 * The native transport is replaced through its seam (`nativeHttp`), not with
 * `vi.mock('@capacitor/core')`: under the unit-test builder's bundling that
 * mock did not always apply, and the native-path tests then POSTed to Google's
 * real token endpoint.
 */
const capacitor = {
  isNative: false,
  post: vi.fn(),
};

beforeEach(() => {
  vi.spyOn(nativeHttp, 'isNative').mockImplementation(() => capacitor.isNative);
  vi.spyOn(nativeHttp, 'post').mockImplementation((o) => capacitor.post(o));
  // A unit test must never reach the network. A test that expects a web POST
  // replaces this with its own response.
  vi.spyOn(window, 'fetch').mockRejectedValue(new Error('A unit test tried to reach the network'));
});

/** Fake of the bridge the Electron preload injects on `window.desktopOAuth`. */
class FakeBridge implements DesktopOAuthBridge {
  readonly redirectUri = 'http://127.0.0.1:53682/oauth/callback';
  tokenCalls: { url: string; params: Record<string, string> }[] = [];
  tokenResult: unknown = { access_token: 'at' };

  async authorize(): Promise<string> {
    return 'the-code';
  }
  async cancel(): Promise<void> {}
  async tokenRequest(request: { url: string; params: Record<string, string> }): Promise<any> {
    this.tokenCalls.push(request);
    return this.tokenResult;
  }
}

afterEach(() => {
  delete window.desktopOAuth;
  capacitor.isNative = false;
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

describe('oauthTokenRequest', () => {
  it('routes through the bridge on desktop, so the renderer origin never matters', async () => {
    const bridge = new FakeBridge();
    bridge.tokenResult = { access_token: 'from-main' };
    window.desktopOAuth = bridge;
    const fetchSpy = vi.spyOn(window, 'fetch');

    const tokens = await oauthTokenRequest('https://oauth2.googleapis.com/token', {
      grant_type: 'refresh_token',
    });

    expect(tokens).toEqual({ access_token: 'from-main' });
    expect(bridge.tokenCalls).toEqual([
      { url: 'https://oauth2.googleapis.com/token', params: { grant_type: 'refresh_token' } },
    ]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('form-encodes a plain POST on the web', async () => {
    const fetchSpy = vi
      .spyOn(window, 'fetch')
      .mockResolvedValue(
        new Response(JSON.stringify({ access_token: 'from-web' }), {
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    const tokens = await oauthTokenRequest('https://api.dropboxapi.com/oauth2/token', {
      grant_type: 'refresh_token',
      refresh_token: 'rt',
    });

    expect(tokens).toEqual({ access_token: 'from-web' });
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://api.dropboxapi.com/oauth2/token');
    expect(init.method).toBe('POST');
    expect(String(init.body)).toBe('grant_type=refresh_token&refresh_token=rt');
    expect(capacitor.post).not.toHaveBeenCalled();
  });

  it('POSTs from the native layer on Capacitor, so the WebView origin is not the requester', async () => {
    capacitor.isNative = true;
    capacitor.post.mockResolvedValue({ data: { access_token: 'from-native' } });
    const fetchSpy = vi.spyOn(window, 'fetch');

    const tokens = await oauthTokenRequest('https://oauth2.googleapis.com/token', {
      grant_type: 'authorization_code',
      code: 'c',
    });

    expect(tokens).toEqual({ access_token: 'from-native' });
    expect(capacitor.post).toHaveBeenCalledWith({
      url: 'https://oauth2.googleapis.com/token',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      // The params object, not a pre-encoded string — Capacitor does the
      // form-encoding, and encoding it here too would double-escape it.
      data: { grant_type: 'authorization_code', code: 'c' },
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('parses a native response the provider served as text', async () => {
    capacitor.isNative = true;
    capacitor.post.mockResolvedValue({ data: '{"error":"invalid_grant"}' });

    expect(await oauthTokenRequest('https://oauth2.googleapis.com/token', {})).toEqual({
      error: 'invalid_grant',
    });
  });

  it('reports an unparseable native body as an error rather than throwing', async () => {
    capacitor.isNative = true;
    capacitor.post.mockResolvedValue({ data: '<html>502 Bad Gateway</html>' });

    const tokens = await oauthTokenRequest('https://oauth2.googleapis.com/token', {});

    expect(tokens.error).toBe('invalid_response');
    expect(tokens.error_description).toBe('<html>502 Bad Gateway</html>');
  });

  it('prefers the desktop bridge over CapacitorHttp when both would answer', async () => {
    // Electron's renderer is not a Capacitor native platform today, but pinning
    // the order keeps the bridge authoritative if that ever changes.
    capacitor.isNative = true;
    const bridge = new FakeBridge();
    window.desktopOAuth = bridge;

    await oauthTokenRequest('https://oauth2.googleapis.com/token', {});

    expect(bridge.tokenCalls).toHaveLength(1);
    expect(capacitor.post).not.toHaveBeenCalled();
  });
});
