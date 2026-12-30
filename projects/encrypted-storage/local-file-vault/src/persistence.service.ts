import { Injectable } from '@angular/core';
import { openDB, IDBPDatabase } from 'idb';

interface KV {
  key: string;
  value: any;
}

/** How the database is opened; replaced in tests that make opening fail. */
export const database = { open: openDB };

/**
 * Simple key-value store backed by IndexedDB.
 * Provides typed get/set/delete operations for persisting application state across sessions.
 */
@Injectable({ providedIn: 'root' })
export class PersistenceService {
  #dbPromise: Promise<IDBPDatabase> | null = null;

  /**
   * Opens the database on first use rather than at construction.
   *
   * The service sits high in the DI graph (QuickUnlockService and the vault
   * services all depend on it), so opening eagerly meant merely *constructing*
   * an unrelated service performed I/O — and threw outright anywhere
   * `indexedDB` is missing. Deferring keeps the cost and the failure at the
   * point where persistence is actually wanted.
   *
   * A database that failed to open is tried again by the next call. Kept, the
   * rejected promise would fail every read and write until the app restarts,
   * also once the disk has room again.
   */
  #db(): Promise<IDBPDatabase> {
    if (!this.#dbPromise) {
      const opening = database.open('vault-db', 1, {
        upgrade(db) {
          if (!db.objectStoreNames.contains('kv')) {
            const store = db.createObjectStore('kv', { keyPath: 'key' });
            store.createIndex('key', 'key', { unique: true });
          }
        },
      });
      this.#dbPromise = opening;
      opening.catch(() => {
        if (this.#dbPromise === opening) this.#dbPromise = null;
      });
    }
    return this.#dbPromise;
  }

  /** Stores a value under the given key, overwriting any previous value. */
  async set<T>(key: string, value: T): Promise<void> {
    const db = await this.#db();
    await db.put('kv', { key, value } as KV);
  }
  /** Retrieves the value for a key, or `undefined` if the key does not exist. */
  async get<T>(key: string): Promise<T | undefined> {
    const db = await this.#db();
    const row = (await db.get('kv', key)) as KV | undefined;
    return row?.value as T | undefined;
  }
  /** Deletes the entry for the given key. No-op if the key does not exist. */
  async del(key: string): Promise<void> {
    const db = await this.#db();
    await db.delete('kv', key);
  }
}
