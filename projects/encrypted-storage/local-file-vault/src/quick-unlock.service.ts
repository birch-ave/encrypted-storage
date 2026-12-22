import { Injectable, InjectionToken, inject } from '@angular/core';
import { PersistenceService } from './persistence.service';

/** Thrown when no quick-unlock PIN is configured for the vault on this device. */
export class NoQuickUnlockError extends Error {
  constructor() {
    super('No quick-unlock PIN is set for this vault on this device.');
    this.name = 'NoQuickUnlockError';
  }
}

/** Thrown when the entered PIN is wrong but attempts remain. */
export class WrongPinError extends Error {
  constructor(public readonly remainingAttempts: number) {
    super(`Incorrect PIN. ${remainingAttempts} attempt(s) remaining.`);
    this.name = 'WrongPinError';
  }
}

/**
 * Thrown when the attempt limit is exhausted. The quick-unlock record has been
 * wiped from this device; the user must fall back to the full passphrase.
 */
export class QuickUnlockLockedOutError extends Error {
  constructor() {
    super('Too many incorrect PIN attempts. Unlock with your passphrase instead.');
    this.name = 'QuickUnlockLockedOutError';
  }
}

/** Thrown when the supplied PIN does not meet the minimum policy. */
export class WeakPinError extends Error {
  constructor() {
    super(`PIN must be at least ${QuickUnlockService.MIN_PIN_LENGTH} characters.`);
    this.name = 'WeakPinError';
  }
}

/** Thrown when this platform has no secure store for a PIN (the web build). */
export class QuickUnlockUnavailableError extends Error {
  constructor() {
    super('Quick unlock is not available on this device.');
    this.name = 'QuickUnlockUnavailableError';
  }
}

/** What a backend answers to an unlock attempt. */
export type QuickUnlockResult =
  | { status: 'ok'; secret: string }
  | { status: 'wrong'; remaining: number }
  | { status: 'locked-out' }
  | { status: 'none' };

/**
 * A device store that keeps a PIN-wrapped secret where the page cannot reach
 * it, and checks the PIN itself.
 *
 * The point is that the web page never holds anything it could guess PINs
 * against: a four-to-six-digit PIN has at most a million values, so whoever
 * holds the wrapped secret and can run the check offline gets the secret. The
 * backend therefore:
 *
 *  - wraps the secret under a key the page cannot export or copy off the
 *    device (Android Keystore, Windows DPAPI via Electron `safeStorage`);
 *  - runs the PIN check on its own side, and keeps the attempt counter there,
 *    counting an attempt *before* checking it, so neither script in the page
 *    nor killing the app mid-check can reset it;
 *  - wipes the record after {@link QuickUnlockService.MAX_ATTEMPTS} wrong PINs.
 */
export interface QuickUnlockBackend {
  has(id: string): Promise<boolean>;
  /** Stores `secret` for `id` under `pin`, replacing any record, with the counter at zero. */
  set(id: string, pin: string, secret: string): Promise<void>;
  unlock(id: string, pin: string): Promise<QuickUnlockResult>;
  remove(id: string): Promise<void>;
  /** Attempts left before the record is wiped; `MAX_ATTEMPTS` when there is none. */
  remaining(id: string): Promise<number>;
}

/**
 * The platform's {@link QuickUnlockBackend}, or null where there is none. The
 * app provides it; the default is none, which turns quick unlock off.
 */
export const QUICK_UNLOCK_BACKEND = new InjectionToken<QuickUnlockBackend | null>('QUICK_UNLOCK_BACKEND', {
  providedIn: 'root',
  factory: () => null,
});

/**
 * Device-local "quick unlock" for vaults.
 *
 * The vault's real credential remains the high-entropy passphrase (or invite
 * code), which alone protects the synced ciphertext. A PIN re-opens the vault
 * on *this* device only, by having the platform's secure store hand back that
 * secret. The store, not this service, holds the secret and judges the PIN
 * (see {@link QuickUnlockBackend}); on a platform without one, quick unlock is
 * simply not offered.
 *
 * Records are keyed by a vault id the caller chooses, so multiple vaults on one
 * device stay independent — as long as the caller's ids are unique on the
 * device. `VaultService` uses the vault's own id; the local-file vault its OPFS
 * directory name.
 */
@Injectable({ providedIn: 'root' })
export class QuickUnlockService {
  private readonly backend = inject(QUICK_UNLOCK_BACKEND);
  private readonly persistence = inject(PersistenceService);

  /** Consecutive wrong PINs before the record self-destructs. Backends enforce the same number. */
  static readonly MAX_ATTEMPTS = 5;
  /** Minimum accepted PIN length. UI may enforce a stricter (e.g. 6-digit) policy. */
  static readonly MIN_PIN_LENGTH = 4;

  /** Whether this platform can keep a PIN at all. */
  isAvailable(): boolean {
    return !!this.backend;
  }

  /** True when a quick-unlock PIN is configured for this vault on this device. */
  async hasPin(vaultId: string): Promise<boolean> {
    await this.#dropBrowserRecord(vaultId);
    return this.backend ? this.backend.has(vaultId) : false;
  }

  /**
   * Configure a quick-unlock PIN for `vaultId`, wrapping `secret` so it can be
   * recovered later with the PIN. Overwrites any existing PIN for the vault.
   */
  async setPin(vaultId: string, pin: string, secret: string): Promise<void> {
    if (!pin || pin.length < QuickUnlockService.MIN_PIN_LENGTH) throw new WeakPinError();
    if (!this.backend) throw new QuickUnlockUnavailableError();
    await this.backend.set(vaultId, pin, secret);
  }

  /**
   * Recover the vault's secret using the PIN.
   *
   * @throws NoQuickUnlockError when no PIN is set on this device
   * @throws WrongPinError when the PIN is wrong and attempts remain
   * @throws QuickUnlockLockedOutError when the attempt limit is exhausted (the record is gone)
   */
  async unlockWithPin(vaultId: string, pin: string): Promise<string> {
    if (!this.backend) throw new NoQuickUnlockError();
    const result = await this.backend.unlock(vaultId, pin);
    switch (result.status) {
      case 'ok':
        return result.secret;
      case 'wrong':
        throw new WrongPinError(result.remaining);
      case 'locked-out':
        throw new QuickUnlockLockedOutError();
      case 'none':
        throw new NoQuickUnlockError();
    }
  }

  /** Remove the quick-unlock PIN for this vault on this device. Safe if none exists. */
  async disablePin(vaultId: string): Promise<void> {
    await this.#dropBrowserRecord(vaultId);
    await this.backend?.remove(vaultId);
  }

  /** Remaining attempts before lockout, or `MAX_ATTEMPTS` when no PIN is set. */
  async remainingAttempts(vaultId: string): Promise<number> {
    return this.backend ? this.backend.remaining(vaultId) : QuickUnlockService.MAX_ATTEMPTS;
  }

  /**
   * Deletes a record from before the secure stores: the PIN-wrapped secret and
   * its wrapping key, both in IndexedDB, where script in the page could copy
   * them and try every PIN. Never read, only removed.
   */
  async #dropBrowserRecord(vaultId: string): Promise<void> {
    await this.persistence.del(`qu-blob-${vaultId}`);
    await this.persistence.del(`qu-key-${vaultId}`);
  }
}
