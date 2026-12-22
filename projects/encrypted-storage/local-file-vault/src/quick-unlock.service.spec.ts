import { TestBed } from '@angular/core/testing';
import { PersistenceService } from './persistence.service';
import {
  NoQuickUnlockError,
  QUICK_UNLOCK_BACKEND,
  QuickUnlockBackend,
  QuickUnlockLockedOutError,
  QuickUnlockResult,
  QuickUnlockService,
  QuickUnlockUnavailableError,
  WeakPinError,
  WrongPinError,
} from './quick-unlock.service';

class FakePersistence {
  store = new Map<string, unknown>();
  async set<T>(key: string, value: T): Promise<void> {
    this.store.set(key, value);
  }
  async get<T>(key: string): Promise<T | undefined> {
    return this.store.get(key) as T | undefined;
  }
  async del(key: string): Promise<void> {
    this.store.delete(key);
  }
}

/** A backend that answers whatever the test tells it to, and records what it was asked. */
class FakeBackend implements QuickUnlockBackend {
  records = new Map<string, { pin: string; secret: string }>();
  next: QuickUnlockResult | null = null;
  async has(id: string) {
    return this.records.has(id);
  }
  async set(id: string, pin: string, secret: string) {
    this.records.set(id, { pin, secret });
  }
  async unlock(id: string, pin: string): Promise<QuickUnlockResult> {
    if (this.next) return this.next;
    const rec = this.records.get(id);
    if (!rec) return { status: 'none' };
    return rec.pin === pin ? { status: 'ok', secret: rec.secret } : { status: 'wrong', remaining: 4 };
  }
  async remove(id: string) {
    this.records.delete(id);
  }
  async remaining() {
    return 3;
  }
}

const VAULT = 'vault-abc';
const SECRET = 'correct horse battery staple';
const PIN = '135790';

function setup(backend: QuickUnlockBackend | null) {
  const persistence = new FakePersistence();
  TestBed.configureTestingModule({
    providers: [
      { provide: PersistenceService, useValue: persistence },
      { provide: QUICK_UNLOCK_BACKEND, useValue: backend },
    ],
  });
  return { service: TestBed.inject(QuickUnlockService), persistence };
}

describe('QuickUnlockService', () => {
  describe('with a secure store', () => {
    let backend: FakeBackend;
    let service: QuickUnlockService;
    let persistence: FakePersistence;

    beforeEach(() => {
      backend = new FakeBackend();
      ({ service, persistence } = setup(backend));
    });

    it('is available', () => {
      expect(service.isAvailable()).toBe(true);
    });

    it('stores the secret in the backend, and nothing in the browser', async () => {
      await service.setPin(VAULT, PIN, SECRET);
      expect(backend.records.get(VAULT)).toEqual({ pin: PIN, secret: SECRET });
      expect(await service.hasPin(VAULT)).toBe(true);
      expect([...persistence.store.keys()]).toEqual([]);
    });

    it('refuses a PIN shorter than the minimum', async () => {
      await expect(service.setPin(VAULT, '123', SECRET)).rejects.toBeInstanceOf(WeakPinError);
      expect(backend.records.size).toBe(0);
    });

    it('returns the secret for the right PIN', async () => {
      await service.setPin(VAULT, PIN, SECRET);
      expect(await service.unlockWithPin(VAULT, PIN)).toBe(SECRET);
    });

    it('maps the backend answers to the errors the UI handles', async () => {
      backend.next = { status: 'wrong', remaining: 2 };
      const wrong = await service.unlockWithPin(VAULT, '000000').catch((e) => e);
      expect(wrong).toBeInstanceOf(WrongPinError);
      expect(wrong.remainingAttempts).toBe(2);

      backend.next = { status: 'locked-out' };
      await expect(service.unlockWithPin(VAULT, '000000')).rejects.toBeInstanceOf(QuickUnlockLockedOutError);

      backend.next = { status: 'none' };
      await expect(service.unlockWithPin(VAULT, PIN)).rejects.toBeInstanceOf(NoQuickUnlockError);
    });

    it('passes remaining attempts through', async () => {
      expect(await service.remainingAttempts(VAULT)).toBe(3);
    });

    it('removes the record', async () => {
      await service.setPin(VAULT, PIN, SECRET);
      await service.disablePin(VAULT);
      expect(await service.hasPin(VAULT)).toBe(false);
    });

    it('deletes an old browser-held record instead of using it', async () => {
      persistence.store.set(`qu-blob-${VAULT}`, { outer: 'x' });
      persistence.store.set(`qu-key-${VAULT}`, {});

      expect(await service.hasPin(VAULT)).toBe(false);
      expect([...persistence.store.keys()]).toEqual([]);
    });
  });

  describe('without a secure store (the web build)', () => {
    let service: QuickUnlockService;
    let persistence: FakePersistence;

    beforeEach(() => {
      ({ service, persistence } = setup(null));
    });

    it('is not available and has no PIN', async () => {
      expect(service.isAvailable()).toBe(false);
      expect(await service.hasPin(VAULT)).toBe(false);
    });

    it('refuses to set a PIN', async () => {
      await expect(service.setPin(VAULT, PIN, SECRET)).rejects.toBeInstanceOf(QuickUnlockUnavailableError);
    });

    it('treats an unlock as no PIN', async () => {
      await expect(service.unlockWithPin(VAULT, PIN)).rejects.toBeInstanceOf(NoQuickUnlockError);
    });

    it('still deletes an old browser-held record', async () => {
      persistence.store.set(`qu-blob-${VAULT}`, { outer: 'x' });
      persistence.store.set(`qu-key-${VAULT}`, {});
      await service.disablePin(VAULT);
      expect(persistence.store.size).toBe(0);
    });
  });
});
