import { getAuthorizationClient, PopupAuthorizationClient } from './authorization-code-client';
import {
  DesktopLoopbackAuthorizationClient,
  DesktopOAuthBridge,
  desktopOAuth,
} from './desktop-oauth';

/** Fake of the bridge the Electron preload injects on `window.desktopOAuth`. */
class FakeBridge implements DesktopOAuthBridge {
  readonly redirectUri = 'http://127.0.0.1:53682/oauth/callback';
  authorizeCalls: { authUrl: string; state: string }[] = [];
  tokenCalls: { url: string; params: Record<string, string> }[] = [];
  cancelled = 0;
  result: Promise<string> = Promise.resolve('the-code');
  tokenResult: unknown = { access_token: 'at' };

  async authorize(request: { authUrl: string; state: string }): Promise<string> {
    this.authorizeCalls.push(request);
    return this.result;
  }
  async cancel(): Promise<void> {
    this.cancelled++;
  }
  async tokenRequest(request: { url: string; params: Record<string, string> }): Promise<any> {
    this.tokenCalls.push(request);
    return this.tokenResult;
  }
}

afterEach(() => {
  delete window.desktopOAuth;
  vi.restoreAllMocks();
});

describe('DesktopLoopbackAuthorizationClient', () => {
  it('hands the auth URL and state to the bridge and returns its code', async () => {
    const bridge = new FakeBridge();
    const client = new DesktopLoopbackAuthorizationClient(bridge);

    const code = await client.getAuthorizationCode({
      authUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x',
      redirectUri: bridge.redirectUri,
      state: 'gdrive-oauth-callback',
    });

    expect(code).toBe('the-code');
    expect(bridge.authorizeCalls).toEqual([
      {
        authUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x',
        state: 'gdrive-oauth-callback',
      },
    ]);
  });

  it('propagates a rejected flow (provider error, timeout, cancel)', async () => {
    const bridge = new FakeBridge();
    bridge.result = Promise.reject(new Error('OAuth flow was cancelled'));
    const client = new DesktopLoopbackAuthorizationClient(bridge);

    await expect(
      client.getAuthorizationCode({ authUrl: 'https://x', redirectUri: 'y', state: 's' }),
    ).rejects.toThrow(/cancelled/i);
  });
});

describe('getAuthorizationClient', () => {
  it('uses the web popup client when no bridge is injected', async () => {
    expect(desktopOAuth()).toBeUndefined();
    expect(await getAuthorizationClient()).toBeInstanceOf(PopupAuthorizationClient);
  });

  // Electron's renderer reports as Capacitor platform `web`, so the injected
  // bridge is the only thing that distinguishes desktop from a real browser.
  it('uses the loopback client when the bridge is present', async () => {
    window.desktopOAuth = new FakeBridge();
    expect(await getAuthorizationClient()).toBeInstanceOf(DesktopLoopbackAuthorizationClient);
  });
});
