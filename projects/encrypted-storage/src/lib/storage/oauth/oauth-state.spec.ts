import { newOAuthState } from './oauth-state';

describe('newOAuthState', () => {
  it('keeps the provider prefix, so the value stays readable in a popup name or a log', () => {
    expect(newOAuthState('gdrive-oauth-callback')).toMatch(/^gdrive-oauth-callback-/);
  });

  it('is different every time — the constant it replaced made the callback checks decorative', () => {
    const states = new Set(Array.from({ length: 100 }, () => newOAuthState('p')));
    expect(states.size).toBe(100);
  });

  it('carries 128 bits of entropy as hex', () => {
    expect(newOAuthState('p')).toMatch(/^p-[0-9a-f]{32}$/);
  });

  it('survives a query-string round trip unescaped, since it goes into the auth URL raw', () => {
    const state = newOAuthState('gdrive-oauth-callback');
    expect(new URL(`https://example.com/?state=${state}`).searchParams.get('state')).toBe(state);
  });
});
