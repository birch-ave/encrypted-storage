import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OAUTH_CALLBACK_CHANNEL, PopupAuthorizationClient } from './authorization-code-client';

const request = { authUrl: 'https://www.dropbox.com/oauth2/authorize', redirectUri: 'x', state: 's1' };

describe('PopupAuthorizationClient', () => {
  let popup: { closed: boolean };

  beforeEach(() => {
    popup = { closed: false };
    vi.spyOn(window, 'open').mockReturnValue(popup as unknown as Window);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  function postOnChannel(data: unknown): void {
    const channel = new BroadcastChannel(OAUTH_CALLBACK_CHANNEL);
    channel.postMessage(data);
    channel.close();
  }

  it('takes the code from the channel after a COOP page made the popup read as closed', async () => {
    const code = new PopupAuthorizationClient().getAuthorizationCode(request);
    // Google's sign-in severed the popup: it reads closed, but nobody closed it
    // and this window never got the focus back.
    popup.closed = true;
    await new Promise(r => setTimeout(r, 600));
    postOnChannel({ type: 's1', code: 'abc' });
    await expect(code).resolves.toBe('abc');
  });

  it('ignores results meant for another flow', async () => {
    const code = new PopupAuthorizationClient().getAuthorizationCode(request);
    postOnChannel({ type: 'other', code: 'nope' });
    postOnChannel({ type: 's1', code: 'mine' });
    await expect(code).resolves.toBe('mine');
  });

  it('reports a provider error', async () => {
    const code = new PopupAuthorizationClient().getAuthorizationCode(request);
    postOnChannel({ type: 's1', error: 'access_denied' });
    await expect(code).rejects.toThrow('OAuth error: access_denied');
  });

  it('gives up once the popup is closed and this window has the focus back', async () => {
    vi.useFakeTimers();
    const code = new PopupAuthorizationClient().getAuthorizationCode(request);
    const assertion = expect(code).rejects.toThrow('OAuth popup was closed');
    popup.closed = true;
    window.dispatchEvent(new Event('focus'));
    await vi.advanceTimersByTimeAsync(1500);
    await assertion;
  });

  it('does not give up on focus while the popup is still open', async () => {
    vi.useFakeTimers();
    const code = new PopupAuthorizationClient().getAuthorizationCode(request);
    let settled = false;
    code.then(() => (settled = true), () => (settled = true));
    window.dispatchEvent(new Event('focus'));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(settled).toBe(false);
    postOnChannel({ type: 's1', code: 'late' });
    vi.useRealTimers();
    await expect(code).resolves.toBe('late');
  });
});
