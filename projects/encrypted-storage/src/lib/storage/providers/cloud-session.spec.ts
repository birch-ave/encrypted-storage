import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { CryptoService, PersistenceService } from '@birch-ave/encrypted-storage/local-file-vault';
import { StorageProvider } from '../storage-provider';
import { GDriveApiService } from './google/gdrive-api.service';
import { GDriveAuthService } from './google/gdrive-auth.service';
import { GDriveTokenService } from './google/gdrive-token.service';
import { GoogleStorageProvider } from './google/google-storage.provider';
import { DropboxApiService } from './dropbox/dropbox-api.service';
import { DropboxAuthService } from './dropbox/dropbox-auth.service';
import { DropboxTokenService } from './dropbox/dropbox-token.service';
import { DropboxStorageProvider } from './dropbox/dropbox-storage.provider';
import { OneDriveApiService } from './onedrive/onedrive-api.service';
import { OneDriveAuthService } from './onedrive/onedrive-auth.service';
import { OneDriveTokenService } from './onedrive/onedrive-token.service';
import { OneDriveStorageProvider } from './onedrive/onedrive-storage.provider';

/**
 * A cloud login belongs to the vault that made it: it must not outlive a lock
 * or a removed destination, and a token the provider rejects must be replaced,
 * not resent.
 */

class FakePersistence {
  store = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.store.get(key) as T | undefined;
  }
  async set<T>(key: string, value: T): Promise<void> {
    this.store.set(key, value);
  }
  async del(key: string): Promise<void> {
    this.store.delete(key);
  }
}

/** Identity "encryption": these tests are about which token is kept, not how. */
const fakeCrypto = {
  encryptBytes: async (plaintext: Uint8Array) => ({ data: new TextDecoder().decode(plaintext) }),
  decryptBytes: async (envelope: { data: string }) => new TextEncoder().encode(envelope.data),
};

function fakeAuth() {
  let n = 0;
  return {
    authorize: vi.fn(async () => {
      n++;
      return { access_token: `access-${n}`, refresh_token: `refresh-${n}`, expires_in: 3600 };
    }),
    refreshAccessToken: vi.fn(async () => `refreshed-${++n}`),
  };
}

type Auth = ReturnType<typeof fakeAuth>;
interface TokenService {
  accessToken: string;
  refreshToken: string;
  loadRefreshToken(masterKey: CryptoKey, key: string): Promise<string | null>;
}
interface CloudProvider extends StorageProvider {
  storeRefreshToken(masterKey: CryptoKey, key: string): Promise<void>;
}

const MASTER_KEY = {} as CryptoKey;

const cases = [
  {
    name: 'Google Drive',
    build: (auth: Auth) => {
      TestBed.overrideProvider(GDriveAuthService, { useValue: auth });
      const tokens = TestBed.inject(GDriveTokenService);
      return {
        tokens: tokens as TokenService,
        provider: new GoogleStorageProvider(TestBed.inject(GDriveApiService), auth as any, tokens) as CloudProvider,
      };
    },
  },
  {
    name: 'Dropbox',
    build: (auth: Auth) => {
      TestBed.overrideProvider(DropboxAuthService, { useValue: auth });
      const tokens = TestBed.inject(DropboxTokenService);
      return {
        tokens: tokens as TokenService,
        provider: new DropboxStorageProvider(TestBed.inject(DropboxApiService), auth as any, tokens) as CloudProvider,
      };
    },
  },
  {
    name: 'OneDrive',
    build: (auth: Auth) => {
      TestBed.overrideProvider(OneDriveAuthService, { useValue: auth });
      const tokens = TestBed.inject(OneDriveTokenService);
      return {
        tokens: tokens as TokenService,
        provider: new OneDriveStorageProvider(TestBed.inject(OneDriveApiService), auth as any, tokens) as CloudProvider,
      };
    },
  },
];

describe('cloud provider sessions', () => {
  let fetchMock: ReturnType<typeof vi.fn<(url: string, init?: RequestInit) => Promise<Response>>>;
  /** The Authorization header of every request, as it was when sent. */
  let sent: (string | null)[];

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        { provide: PersistenceService, useValue: new FakePersistence() },
        { provide: CryptoService, useValue: fakeCrypto },
      ],
    });
    fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    sent = [];
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
      sent.push(new Headers(init?.headers).get('Authorization'));
      return fetchMock(url, init);
    });
  });

  afterEach(() => vi.unstubAllGlobals());

  for (const { name, build } of cases) {
    describe(name, () => {
      it('signOut makes the next connect sign in again and leaves no token in memory', async () => {
        const auth = fakeAuth();
        const { provider, tokens } = build(auth);

        await provider.connect({ folderId: 'folder-a', name: 'A', path: 'A' });
        await provider.connect({ folderId: 'folder-a', name: 'A', path: 'A' });
        expect(auth.authorize).toHaveBeenCalledTimes(1);
        expect(tokens.refreshToken).toBe('refresh-1');

        provider.signOut!();

        expect(tokens.accessToken).toBe('');
        expect(tokens.refreshToken).toBe('');
        await provider.connect({ folderId: 'folder-b', name: 'B', path: 'B' });
        expect(auth.authorize).toHaveBeenCalledTimes(2);
        expect(tokens.refreshToken).toBe('refresh-2');
      });

      it('deleteStoredToken forgets one destination and keeps the others', async () => {
        const auth = fakeAuth();
        const { provider, tokens } = build(auth);
        await provider.connect({ folderId: 'folder-a', name: 'A', path: 'A' });
        await provider.storeRefreshToken(MASTER_KEY, 'folder-a');
        await provider.storeRefreshToken(MASTER_KEY, 'folder-b');

        await provider.deleteStoredToken!('folder-a');

        expect(await tokens.loadRefreshToken(MASTER_KEY, 'folder-a')).toBeNull();
        expect(await tokens.loadRefreshToken(MASTER_KEY, 'folder-b')).toBe('refresh-1');
      });
    });
  }

  it('deleting a Google Drive backup moves its folder to the trash', async () => {
    const { provider } = cases[0].build(fakeAuth());
    await provider.connect({ folderId: 'folder-a', name: 'A', path: 'A' });
    fetchMock.mockClear();

    await provider.deleteVaultData({ folderId: 'folder-a', folderName: 'A' });

    const writes = fetchMock.mock.calls.filter(([, init]) => (init?.method ?? 'GET') !== 'GET');
    expect(writes).toHaveLength(1);
    expect(writes[0][0]).toMatch(/\/files\/folder-a$/);
    expect(writes[0][1]).toMatchObject({ method: 'PATCH', body: '{"trashed":true}' });
  });

  describe('a request answered with 401', () => {
    /** Signed in, with an access token the local clock still calls valid. */
    async function signedIn() {
      const auth = fakeAuth();
      const { provider } = cases[0].build(auth);
      await provider.connect({ folderId: 'folder-a', name: 'A' });
      return { auth, provider: provider as unknown as GoogleStorageProvider };
    }

    const authorization = (call: number) => sent[call];

    it('forces one refresh and retries once with the new token', async () => {
      const { auth, provider } = await signedIn();
      fetchMock
        .mockResolvedValueOnce(new Response('', { status: 401 }))
        .mockResolvedValueOnce(new Response('{"files":[]}', { status: 200 }));

      await expect(provider.listVaultFolders()).resolves.toEqual([]);

      expect(auth.refreshAccessToken).toHaveBeenCalledTimes(1);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(authorization(0)).toBe('Bearer access-1');
      expect(authorization(1)).toBe('Bearer refreshed-2');
    });

    it('surfaces a second 401 after the one refresh and retry', async () => {
      const { auth, provider } = await signedIn();
      fetchMock.mockImplementation(async () => new Response('', { status: 401 }));

      await expect(provider.listVaultFolders()).rejects.toThrow('401');

      expect(auth.refreshAccessToken).toHaveBeenCalledTimes(1);
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    for (const c of cases.slice(1)) {
      it(`${c.name} forces the refresh too`, async () => {
        const auth = fakeAuth();
        const { provider } = c.build(auth);
        await provider.connect({ folderId: 'folder-a', name: 'A', path: 'A' });
        fetchMock.mockReset();
        sent = [];
        fetchMock
          .mockResolvedValueOnce(new Response('', { status: 401 }))
          .mockImplementation(
            async () => new Response('{"entries":[],"value":[],"has_more":false}', { status: 200 }),
          );

        await provider.listVaultFolders!();

        expect(auth.refreshAccessToken).toHaveBeenCalledTimes(1);
        expect(authorization(0)).toBe('Bearer access-1');
        expect(authorization(1)).toBe('Bearer refreshed-2');
      });
    }
  });
});
