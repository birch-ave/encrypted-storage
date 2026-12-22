import {
  GDriveConfig,
  GOOGLE_TOKEN_URL,
  gdriveClientForPlatform,
  reversedClientIdRedirectUri,
} from './gdrive-auth.service';

const WEB_CLIENT = 'web-123.apps.googleusercontent.com';
const ANDROID_CLIENT = 'android-456.apps.googleusercontent.com';
const IOS_CLIENT = 'ios-789.apps.googleusercontent.com';

const DESKTOP_CLIENT = 'desktop-321.apps.googleusercontent.com';
const TOKEN_SERVER = 'https://lox.example/api/google-token';

const CONFIG: GDriveConfig = {
  clientId: WEB_CLIENT,
  webTokenUrl: TOKEN_SERVER,
  desktopClientId: DESKTOP_CLIENT,
  scopes: ['https://www.googleapis.com/auth/drive.file'],
  androidClientId: ANDROID_CLIENT,
  iosClientId: IOS_CLIENT,
};

describe('reversedClientIdRedirectUri', () => {
  it('reverses the client ID into the scheme Google mandates for native clients', () => {
    expect(reversedClientIdRedirectUri('123-abc.apps.googleusercontent.com')).toBe(
      'com.googleusercontent.apps.123-abc:/oauth2redirect',
    );
  });

  it('uses a single slash, so the path stays a path and does not parse as a host', () => {
    const uri = reversedClientIdRedirectUri(ANDROID_CLIENT);
    expect(uri).not.toContain('://');
    // The native client parses the incoming deep link with `new URL` and pulls
    // `code`/`state` off it, so this is the property that has to hold.
    const parsed = new URL(`${uri}?code=x&state=s`);
    expect(parsed.searchParams.get('code')).toBe('x');
    expect(parsed.searchParams.get('state')).toBe('s');
  });

  it('leaves an ID that is already bare alone', () => {
    expect(reversedClientIdRedirectUri('123-abc')).toBe(
      'com.googleusercontent.apps.123-abc:/oauth2redirect',
    );
  });
});

describe('gdriveClientForPlatform', () => {
  it('uses the web client on the web, redeeming through the token server', () => {
    expect(gdriveClientForPlatform(CONFIG, 'web')).toEqual({
      clientId: WEB_CLIENT,
      tokenUrl: TOKEN_SERVER,
    });
  });

  it('uses the Desktop client in the Electron shell, straight to Google', () => {
    expect(gdriveClientForPlatform(CONFIG, 'desktop')).toEqual({
      clientId: DESKTOP_CLIENT,
      tokenUrl: GOOGLE_TOKEN_URL,
    });
  });

  it('uses the Android client and its reversed redirect on Android', () => {
    expect(gdriveClientForPlatform(CONFIG, 'android')).toEqual({
      clientId: ANDROID_CLIENT,
      tokenUrl: GOOGLE_TOKEN_URL,
      nativeRedirectUri: 'com.googleusercontent.apps.android-456:/oauth2redirect',
    });
  });

  it('uses the iOS client on iOS', () => {
    expect(gdriveClientForPlatform(CONFIG, 'ios')).toEqual({
      clientId: IOS_CLIENT,
      tokenUrl: GOOGLE_TOKEN_URL,
      nativeRedirectUri: 'com.googleusercontent.apps.ios-789:/oauth2redirect',
    });
  });

  it('never holds a secret, on any platform', () => {
    expect(Object.keys(CONFIG).some((k) => /secret/i.test(k))).toBe(false);
    for (const platform of ['web', 'desktop', 'android', 'ios']) {
      expect(JSON.stringify(gdriveClientForPlatform(CONFIG, platform))).not.toMatch(/secret/i);
    }
  });

  it('fails loudly without a token server on the web or a Desktop client on desktop', () => {
    expect(() => gdriveClientForPlatform({ ...CONFIG, webTokenUrl: undefined }, 'web')).toThrow(
      /webTokenUrl must be set/,
    );
    expect(() => gdriveClientForPlatform({ ...CONFIG, desktopClientId: undefined }, 'desktop')).toThrow(
      /desktopClientId must be set/,
    );
  });

  it('never hands a native platform the web client ID', () => {
    for (const platform of ['desktop', 'android', 'ios']) {
      expect(gdriveClientForPlatform(CONFIG, platform).clientId).not.toBe(WEB_CLIENT);
    }
  });

  it('fails loudly when the native client ID is missing, instead of falling back to the web one', () => {
    expect(() => gdriveClientForPlatform({ ...CONFIG, androidClientId: undefined }, 'android')).toThrow(
      /androidClientId must be set/,
    );
    expect(() => gdriveClientForPlatform({ ...CONFIG, iosClientId: undefined }, 'ios')).toThrow(
      /iosClientId must be set/,
    );
  });

  it('honours an explicit nativeRedirectUri, for the https App Link arrangement', () => {
    const config = { ...CONFIG, nativeRedirectUri: 'https://lox.birch-ave.com/oauth' };
    expect(gdriveClientForPlatform(config, 'android').nativeRedirectUri).toBe(
      'https://lox.birch-ave.com/oauth',
    );
  });

  it('ignores nativeRedirectUri on the web, which has its own popup redirect', () => {
    const config = { ...CONFIG, nativeRedirectUri: 'com.birch-ave.lox://oauth' };
    expect(gdriveClientForPlatform(config, 'web').nativeRedirectUri).toBeUndefined();
  });
});
