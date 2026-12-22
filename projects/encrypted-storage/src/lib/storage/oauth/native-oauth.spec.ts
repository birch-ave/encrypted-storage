import { AppLike, BrowserLike, makeNativeAuthorizationClient } from './native-oauth';

/** Fake @capacitor/app that lets the test drive the appUrlOpen callback. */
class FakeApp implements AppLike {
  listener: ((event: { url: string }) => void) | null = null;
  removed = 0;
  async addListener(_name: 'appUrlOpen', listener: (event: { url: string }) => void) {
    this.listener = listener;
    return {
      remove: async () => {
        this.removed++;
        this.listener = null;
      },
    };
  }
  /** Simulate the OS routing a redirect deep link back to the app. */
  fire(url: string): void {
    this.listener?.({ url });
  }
}

class FakeBrowser implements BrowserLike {
  opened: string[] = [];
  closed = 0;
  async open(o: { url: string }) {
    this.opened.push(o.url);
  }
  async close() {
    this.closed++;
  }
}

/** Fake browser that also reports dismissal, like `@capacitor/browser` does. */
class FakeClosableBrowser extends FakeBrowser {
  finishedListener: (() => void) | null = null;
  removed = 0;
  async addListener(_name: 'browserFinished', listener: () => void) {
    this.finishedListener = listener;
    return {
      remove: async () => {
        this.removed++;
        this.finishedListener = null;
      },
    };
  }
  /** Simulate the user dismissing the Custom Tab / SFSafariViewController. */
  dismiss(): void {
    this.finishedListener?.();
  }
}

/** Resolves after the given delay, to let the cancel grace period elapse. */
const after = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const REDIRECT = 'com.birch-ave.lox://oauth';
const req = (over: Partial<{ authUrl: string; redirectUri: string; state: string }> = {}) => ({
  authUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x',
  redirectUri: REDIRECT,
  state: 'gdrive-oauth-callback',
  ...over,
});

describe('makeNativeAuthorizationClient', () => {
  it('opens the auth URL in the system browser', async () => {
    const app = new FakeApp();
    const browser = new FakeBrowser();
    const client = makeNativeAuthorizationClient(browser, app);

    const p = client.getAuthorizationCode(req());
    await Promise.resolve(); // let addListener + browser.open settle
    expect(browser.opened).toEqual(['https://accounts.google.com/o/oauth2/v2/auth?client_id=x']);

    app.fire(`${REDIRECT}?code=abc123&state=gdrive-oauth-callback`);
    expect(await p).toBe('abc123');
  });

  it('resolves the code and cleans up the listener + browser', async () => {
    const app = new FakeApp();
    const browser = new FakeBrowser();
    const p = makeNativeAuthorizationClient(browser, app).getAuthorizationCode(req());
    await Promise.resolve();

    app.fire(`${REDIRECT}?code=xyz&state=gdrive-oauth-callback`);
    expect(await p).toBe('xyz');
    expect(app.removed).toBe(1);
    expect(browser.closed).toBe(1);
  });

  it('rejects when the provider returns an error', async () => {
    const app = new FakeApp();
    const p = makeNativeAuthorizationClient(new FakeBrowser(), app).getAuthorizationCode(req());
    await Promise.resolve();

    app.fire(`${REDIRECT}?error=access_denied&state=gdrive-oauth-callback`);
    await expect(p).rejects.toThrow(/access_denied/);
  });

  it('ignores unrelated deep links and mismatched or missing state, then resolves the real one', async () => {
    const app = new FakeApp();
    const p = makeNativeAuthorizationClient(new FakeBrowser(), app).getAuthorizationCode(req());
    await Promise.resolve();

    app.fire('https://example.com/other?code=nope'); // wrong redirect prefix
    app.fire(`${REDIRECT}?code=wrong&state=someone-else`); // wrong state
    app.fire(`${REDIRECT}?code=injected`); // no state at all
    app.fire(`${REDIRECT}?error=access_denied`); // nor may a stateless error end the flow
    app.fire(`${REDIRECT}?code=right&state=gdrive-oauth-callback`);
    expect(await p).toBe('right');
  });

  it('rejects when the user dismisses the browser without a redirect', async () => {
    const app = new FakeApp();
    const browser = new FakeClosableBrowser();
    const p = makeNativeAuthorizationClient(browser, app, { cancelGraceMs: 0 }).getAuthorizationCode(req());
    await Promise.resolve();

    browser.dismiss();
    await expect(p).rejects.toThrow(/cancelled/i);
    expect(app.removed).toBe(1);
    expect(browser.removed).toBe(1);
  });

  it('still resolves when the redirect arrives just after the browser is dismissed', async () => {
    const app = new FakeApp();
    const browser = new FakeClosableBrowser();
    const p = makeNativeAuthorizationClient(browser, app, { cancelGraceMs: 50 }).getAuthorizationCode(req());
    await Promise.resolve();

    // The successful redirect closes the browser too, and the OS may report the
    // dismissal first — that must not be mistaken for a cancel.
    browser.dismiss();
    app.fire(`${REDIRECT}?code=raced&state=gdrive-oauth-callback`);

    expect(await p).toBe('raced');
    await after(60); // the grace timer must not reject after the fact
  });

  it('works with a browser that cannot report dismissal', async () => {
    const app = new FakeApp();
    const browser = new FakeBrowser(); // no addListener
    const p = makeNativeAuthorizationClient(browser, app, { cancelGraceMs: 0 }).getAuthorizationCode(req());
    await Promise.resolve();

    app.fire(`${REDIRECT}?code=plain&state=gdrive-oauth-callback`);
    expect(await p).toBe('plain');
  });
});
