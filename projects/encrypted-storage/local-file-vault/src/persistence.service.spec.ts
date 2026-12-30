import { vi } from 'vitest';
import { database, PersistenceService } from './persistence.service';

describe('PersistenceService', () => {
  afterEach(() => vi.restoreAllMocks());

  /** Just enough of a database for `get`. */
  const opened = (value: unknown) =>
    ({ get: async (_store: string, key: string) => ({ key, value }) }) as never;

  it('opens the database again after a failed attempt', async () => {
    const open = vi
      .spyOn(database, 'open')
      .mockRejectedValueOnce(new Error('QuotaExceededError'))
      .mockResolvedValueOnce(opened('kept'));
    const kv = new PersistenceService();

    await expect(kv.get('vault')).rejects.toThrow('QuotaExceededError');
    // The disk has room again. The first failure must not be the answer for good.
    expect(await kv.get('vault')).toBe('kept');
    expect(open).toHaveBeenCalledTimes(2);
  });

  it('opens it once for calls made together and for the ones after', async () => {
    const open = vi.spyOn(database, 'open').mockResolvedValue(opened(1));
    const kv = new PersistenceService();
    await Promise.all([kv.get('a'), kv.get('b')]);
    await kv.get('c');
    expect(open).toHaveBeenCalledTimes(1);
  });
});
