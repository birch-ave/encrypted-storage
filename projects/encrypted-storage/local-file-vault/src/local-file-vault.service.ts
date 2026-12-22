import { computed, inject, Injectable, signal } from '@angular/core';
import { CryptoService } from './crypto.service';
import { entropyToMnemonic, mnemonicToEntropy } from './mnemonic';
import { QuickUnlockService } from './quick-unlock.service';
import {
  IncorrectPassphraseError,
  VaultCorruptError,
  VaultExistsError,
  VaultFormatMismatchError,
  VaultNotFoundError,
  VaultVersionError,
} from './errors';
import { LOCAL_FILE_VAULT_CONFIG } from './vault-config';
import { VAULT_IO } from './vault-io';

const FORMAT_VERSION = 1;
const PBKDF2_ITERATIONS = 600_000;

// Reserved payload key holding the base64 recovery entropy, so the 12-word
// recovery phrase can be shown again from an unlocked vault (e.g. in settings).
// Stored inside the encrypted body, so it is protected by the DEK like any
// other document. Vaults created before this existed simply lack the key.
const RECOVERY_ENTROPY_KEY = '__recoveryEntropyB64';

interface AesGcmEnvelope {
  v: 1;
  algo: 'AES-GCM';
  iv: string;
  data: string;
}

interface VaultHeader {
  v: number;
  kdf: 'PBKDF2';
  iterations: number;
  saltB64: string;
  mnemSaltB64: string;
  dekByPbkdf2: AesGcmEnvelope;
  dekByMnemonic: AesGcmEnvelope;
  dataIvB64: string;
}

type Hook = () => Promise<void>;

/**
 * Single-file local-folder vault for desktop apps.
 *
 * Reuses {@link CryptoService} for AES-GCM/PBKDF2/HKDF and the BIP-39 mnemonic
 * helpers, but stores everything in one user-chosen file on disk via an
 * injected {@link VaultIO}. The user picks both the folder and the filename in
 * a single Save-As dialog, so several vault apps can store their files
 * side-by-side in the same folder under different names.
 *
 * On-disk layout (`<chosen-file>`):
 *
 *   [ 8 bytes ] magic — app-specific, configured via LOCAL_FILE_VAULT_CONFIG
 *   [ 4 bytes ] headerLen (uint32 LE)
 *   [ N bytes ] header JSON (UTF-8) — see VaultHeader
 *   [ rest    ] body ciphertext: AES-GCM(JSON.stringify(payload), DEK, dataIv)
 *
 * The DEK is a random 256-bit AES key wrapped twice in the header — once by
 * the passphrase-derived KEK (PBKDF2) and once by the mnemonic-derived KEK
 * (HKDF over the 128-bit recovery entropy). Either path can recover the DEK,
 * so unlocking with the recovery phrase + a new passphrase rewraps the DEK
 * under the new passphrase without changing the underlying data.
 */
@Injectable({ providedIn: 'root' })
export class LocalFileVault {
  #crypto = inject(CryptoService);
  #api = inject(VAULT_IO);
  #cfg = inject(LOCAL_FILE_VAULT_CONFIG);
  #quickUnlock = inject(QuickUnlockService);

  readonly vaultPath = signal<string | null>(null);
  readonly displayName = signal<string>('');
  readonly masterKey = signal<CryptoKey | null>(null);
  readonly isReady = computed(() => this.masterKey() !== null);

  #header: VaultHeader | null = null;
  #payload: Record<string, unknown> = {};

  /**
   * The passphrase of the currently-unlocked vault, retained in memory so a
   * device-local quick-unlock PIN can be (re)configured without re-prompting.
   * Cleared on logout. Never persisted here — {@link QuickUnlockService} owns
   * the only at-rest, PIN-wrapped copy.
   */
  #passphrase: string | null = null;

  #setupHooks: Hook[] = [];
  #initHooks: Hook[] = [];
  #cleanupHooks: Hook[] = [];

  registerSetup(fn: Hook) { this.#setupHooks.push(fn); }
  registerInit(fn: Hook) { this.#initHooks.push(fn); }
  registerCleanup(fn: Hook) { this.#cleanupHooks.push(fn); }

  // ---------------------------------------------------------------------------
  // File picking helpers
  // ---------------------------------------------------------------------------

  /**
   * Opens a native Save-As dialog so the user picks both folder and filename
   * for a new vault. Returns the chosen full file path, or null on cancel.
   */
  async pickNewVaultLocation(): Promise<string | null> {
    const result = await this.#api.pickNewVaultLocation({
      defaultFilename: this.#cfg.defaultFilename,
      filterName: this.#cfg.fileLabel,
    });
    if ('canceled' in result) return null;
    return result.filePath;
  }

  async pickExistingVaultFile(): Promise<string | null> {
    const result = await this.#api.pickExistingVault({
      filterName: this.#cfg.fileLabel,
    });
    if ('canceled' in result) return null;
    return result.filePath;
  }

  async getLastVaultPath(): Promise<string | null> {
    const path = await this.#api.getLastPath();
    if (!path) return null;
    return (await this.#api.exists(path)) ? path : null;
  }

  // ---------------------------------------------------------------------------
  // Create / open / unlock / lock
  // ---------------------------------------------------------------------------

  /**
   * Creates a brand-new vault at the chosen file path, encrypted with the
   * given passphrase. Returns the 12-word recovery mnemonic that must be
   * shown to the user. The vault is left in the unlocked state.
   */
  async createVault(filePath: string, passphrase: string): Promise<{ mnemonic: string }> {
    if (await this.#api.exists(filePath)) {
      throw new VaultExistsError();
    }

    const salt = crypto.getRandomValues(new Uint8Array(32));
    const mnemSalt = crypto.getRandomValues(new Uint8Array(32));
    const entropy = crypto.getRandomValues(new Uint8Array(16));
    const mnemonic = await entropyToMnemonic(entropy);

    const { rawKey: rawDek, key: dekKey } = await this.#crypto.generateDek();
    const passKek = await this.#crypto.derivePbkdf2Kek(passphrase, this.#crypto.b64enc(salt), PBKDF2_ITERATIONS);
    const mnemKek = await this.#crypto.deriveMasterKeyFromSeed(entropy.buffer.slice(0) as ArrayBuffer, mnemSalt);

    const dekByPbkdf2 = await this.#crypto.encryptBytes(rawDek, passKek);
    const dekByMnemonic = await this.#crypto.encryptBytes(rawDek, mnemKek);

    this.#header = {
      v: FORMAT_VERSION,
      kdf: 'PBKDF2',
      iterations: PBKDF2_ITERATIONS,
      saltB64: this.#crypto.b64enc(salt),
      mnemSaltB64: this.#crypto.b64enc(mnemSalt),
      dekByPbkdf2,
      dekByMnemonic,
      dataIvB64: this.#crypto.b64enc(crypto.getRandomValues(new Uint8Array(12))),
    };
    this.#payload = { [RECOVERY_ENTROPY_KEY]: this.#crypto.b64enc(entropy) };
    this.masterKey.set(dekKey);
    this.#passphrase = passphrase;
    this.vaultPath.set(filePath);
    this.displayName.set(basename(filePath));

    for (const fn of this.#setupHooks) await fn();
    await this.#flush();
    await this.#api.setLastPath(filePath);
    for (const fn of this.#initHooks) await fn();

    return { mnemonic };
  }

  /**
   * Selects an existing vault file. Does not unlock; caller must follow up
   * with `unlockWithPassphrase` or `unlockWithMnemonic`.
   */
  async openExistingVault(filePath: string): Promise<void> {
    if (!(await this.#api.exists(filePath))) {
      throw new VaultNotFoundError();
    }
    const bytes = await this.#api.read(filePath);
    this.#header = this.#parseHeader(bytes);
    this.vaultPath.set(filePath);
    this.displayName.set(basename(filePath));
  }

  async unlockWithPassphrase(passphrase: string): Promise<void> {
    const path = this.vaultPath();
    const header = this.#header;
    if (!path || !header) throw new Error('No vault selected');

    const passKek = await this.#crypto.derivePbkdf2Kek(passphrase, header.saltB64, header.iterations);
    let rawDek: ArrayBuffer;
    try {
      rawDek = await this.#crypto.decryptBytes(header.dekByPbkdf2, passKek);
    } catch {
      throw new IncorrectPassphraseError();
    }
    const dekKey = await this.#crypto.importDek(rawDek);

    const bytes = await this.#api.read(path);
    const body = extractBody(bytes);
    const dataIv = this.#crypto.b64dec(header.dataIvB64);
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: dataIv }, dekKey, new Uint8Array(body));
    this.#payload = JSON.parse(new TextDecoder().decode(plaintext));

    this.masterKey.set(dekKey);
    this.#passphrase = passphrase;
    await this.#api.setLastPath(path);
    for (const fn of this.#initHooks) await fn();
  }

  /**
   * Verifies a passphrase against the currently selected vault header without
   * unlocking, re-reading the payload, or running init hooks. Intended for
   * re-authentication gates (e.g. revealing stored credentials) while the vault
   * is already open. Returns `false` for a wrong passphrase or when no vault is
   * selected, and never mutates vault state.
   */
  async verifyPassphrase(passphrase: string): Promise<boolean> {
    const header = this.#header;
    if (!header) return false;
    try {
      const passKek = await this.#crypto.derivePbkdf2Kek(passphrase, header.saltB64, header.iterations);
      await this.#crypto.decryptBytes(header.dekByPbkdf2, passKek);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Recovery path: validate the mnemonic, unwrap the DEK with the
   * mnemonic-derived KEK, then rewrap with a new passphrase-derived KEK and
   * persist. After this call the vault is unlocked under the new passphrase.
   */
  async unlockWithMnemonic(mnemonic: string, newPassphrase: string): Promise<void> {
    const path = this.vaultPath();
    const header = this.#header;
    if (!path || !header) throw new Error('No vault selected');

    const entropy = await mnemonicToEntropy(mnemonic);
    const mnemSalt = this.#crypto.b64dec(header.mnemSaltB64);
    const mnemKek = await this.#crypto.deriveMasterKeyFromSeed(entropy.buffer.slice(0) as ArrayBuffer, mnemSalt);
    let rawDek: ArrayBuffer;
    try {
      rawDek = await this.#crypto.decryptBytes(header.dekByMnemonic, mnemKek);
    } catch {
      throw new Error('Recovery phrase does not match this vault');
    }
    const dekKey = await this.#crypto.importDek(rawDek);

    const bytes = await this.#api.read(path);
    const body = extractBody(bytes);
    const dataIv = this.#crypto.b64dec(header.dataIvB64);
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: dataIv }, dekKey, new Uint8Array(body));
    this.#payload = JSON.parse(new TextDecoder().decode(plaintext));

    const newSalt = crypto.getRandomValues(new Uint8Array(32));
    const newPassKek = await this.#crypto.derivePbkdf2Kek(newPassphrase, this.#crypto.b64enc(newSalt), PBKDF2_ITERATIONS);
    const dekByPbkdf2 = await this.#crypto.encryptBytes(rawDek, newPassKek);
    this.#header = {
      ...header,
      iterations: PBKDF2_ITERATIONS,
      saltB64: this.#crypto.b64enc(newSalt),
      dekByPbkdf2,
    };
    this.masterKey.set(dekKey);
    this.#passphrase = newPassphrase;
    await this.#flush();
    await this.#api.setLastPath(path);
    for (const fn of this.#initHooks) await fn();
  }

  /**
   * Re-derives the 12-word recovery phrase from the entropy stored in the
   * encrypted payload at creation time. Requires the vault to be unlocked.
   * Returns null for vaults created before the entropy was persisted (older
   * files), where the phrase can no longer be recovered.
   */
  async getRecoveryMnemonic(): Promise<string | null> {
    if (!this.isReady()) throw new Error('Vault is locked');
    const stored = this.#payload[RECOVERY_ENTROPY_KEY];
    if (typeof stored !== 'string') return null;
    const entropy = this.#crypto.b64dec(stored);
    return entropyToMnemonic(entropy);
  }

  // ---------------------------------------------------------------------------
  // Quick unlock (device-local PIN)
  // ---------------------------------------------------------------------------

  /**
   * Per-device quick-unlock key for the current vault. The chosen file path is
   * stable per device and distinguishes vaults stored side-by-side, so it keys
   * the {@link QuickUnlockService} record. Moving/renaming the file drops the
   * PIN (the record is orphaned), which is the desired fail-safe.
   */
  #currentVaultId(): string | null {
    return this.vaultPath();
  }

  /**
   * True when the vault is unlocked and its passphrase is held in memory, so a
   * device-local quick-unlock PIN can be configured. False while locked.
   */
  canEnableQuickUnlock(): boolean {
    return this.#quickUnlock.isAvailable() && this.isReady() && !!this.#passphrase;
  }

  /** True when a quick-unlock PIN is configured for the selected vault on this device. */
  async hasQuickUnlock(): Promise<boolean> {
    const vaultId = this.#currentVaultId();
    return vaultId ? this.#quickUnlock.hasPin(vaultId) : false;
  }

  /**
   * Enable (or replace) a device-local quick-unlock PIN for the current vault,
   * wrapping the in-memory passphrase so the PIN can recover it later. Requires
   * the vault to be unlocked.
   */
  async enableQuickUnlock(pin: string): Promise<void> {
    const vaultId = this.#currentVaultId();
    if (!vaultId) throw new Error('No vault is open');
    if (!this.#passphrase) throw new Error('Vault must be unlocked to set a quick-unlock PIN');
    await this.#quickUnlock.setPin(vaultId, pin, this.#passphrase);
  }

  /** Remove the current vault's device-local quick-unlock PIN. Safe if none is set. */
  async disableQuickUnlock(): Promise<void> {
    const vaultId = this.#currentVaultId();
    if (vaultId) await this.#quickUnlock.disablePin(vaultId);
  }

  /** Remaining PIN attempts before lockout, for UI feedback. */
  async quickUnlockRemainingAttempts(): Promise<number> {
    const vaultId = this.#currentVaultId();
    return vaultId
      ? this.#quickUnlock.remainingAttempts(vaultId)
      : QuickUnlockService.MAX_ATTEMPTS;
  }

  /**
   * Unlock the selected vault with its device-local PIN. Recovers the passphrase
   * internally and runs the normal passphrase unlock — the passphrase never
   * leaves this service. Propagates {@link WrongPinError} /
   * {@link QuickUnlockLockedOutError} / {@link NoQuickUnlockError} from
   * {@link QuickUnlockService} so the UI can react (show remaining attempts,
   * fall back to passphrase entry).
   */
  async unlockWithQuickUnlockPin(pin: string): Promise<void> {
    const vaultId = this.#currentVaultId();
    if (!vaultId) throw new Error('No vault selected');
    if (!this.#header) throw new Error('No vault selected');
    const passphrase = await this.#quickUnlock.unlockWithPin(vaultId, pin);
    await this.unlockWithPassphrase(passphrase);
  }

  /**
   * Locks the vault, then runs the cleanup hooks.
   *
   * Writes already in progress finish first, so a lock that lands right after
   * a change (an auto-lock, say) does not lose it: the flush needs the key and
   * header that the lock is about to clear. A write that fails is not waited
   * on twice; its caller hears about it.
   *
   * The key and passphrase go first: a cleanup hook that throws must not leave
   * the vault unlocked. Every hook still runs; the first failure is rethrown
   * once they have, so the caller still hears about it.
   */
  async logout(): Promise<void> {
    await this.#settleWrites();
    this.masterKey.set(null);
    this.#passphrase = null;
    this.vaultPath.set(null);
    this.displayName.set('');
    this.#header = null;
    this.#payload = {};
    let failure: unknown = null;
    for (const fn of this.#cleanupHooks) {
      try {
        await fn();
      } catch (e) {
        failure ??= e;
      }
    }
    if (failure) throw failure;
  }

  async deleteVault(): Promise<void> {
    await this.logout();
    await this.#api.clearLastPath();
  }

  // ---------------------------------------------------------------------------
  // Document API consumed by per-app services
  // ---------------------------------------------------------------------------

  async fileExists(name: string): Promise<boolean> {
    return Object.prototype.hasOwnProperty.call(this.#payload, name);
  }

  async readEncrypted<T>(name: string): Promise<T> {
    if (!this.isReady()) throw new Error('Vault is locked');
    const value = this.#payload[name];
    if (value === undefined) throw new Error(`No document named ${name} in vault`);
    return value as T;
  }

  async writeEncrypted<T>(name: string, value: T): Promise<void> {
    if (!this.isReady()) throw new Error('Vault is locked');
    this.#payload[name] = value;
    await this.#flush();
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  /** Tail of the flush queue. Never rejects, so one failed flush can't wedge the rest. */
  #flushTail: Promise<void> = Promise.resolve();

  /**
   * Writes the vault file. Flushes run one at a time, in call order, each
   * taking its turn on {@link #flushTail}; the caller still gets its own
   * flush's outcome.
   *
   * Serialising is what keeps header and body consistent: two overlapping
   * flushes would each pick a fresh IV, and whichever header got written could
   * name the other's IV — a file that fails AES-GCM on the next unlock. Every
   * flush also builds its header from a copy, so nothing shared is mutated
   * while an encryption is in flight.
   */
  #flush(): Promise<void> {
    const run = this.#flushTail.then(() => this.#writeFile());
    this.#flushTail = run.catch(() => {});
    return run;
  }

  /**
   * Resolves once the flush queue is empty, including flushes queued while it
   * waited (a save that started just before the lock and chained another).
   */
  async #settleWrites(): Promise<void> {
    let tail: Promise<void>;
    do {
      tail = this.#flushTail;
      await tail;
    } while (tail !== this.#flushTail);
  }

  async #writeFile(): Promise<void> {
    const path = this.vaultPath();
    const current = this.#header;
    const key = this.masterKey();
    if (!path || !current || !key) throw new Error('Cannot flush: vault not initialised');

    const dataIv = crypto.getRandomValues(new Uint8Array(12));
    const header: VaultHeader = { ...current, dataIvB64: this.#crypto.b64enc(dataIv) };

    const plaintext = new TextEncoder().encode(JSON.stringify(this.#payload));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv: dataIv }, key, plaintext),
    );

    const magicBytes = new TextEncoder().encode(this.#cfg.formatMagic);
    if (magicBytes.length !== 8) {
      throw new Error(`formatMagic must be 8 ASCII bytes, got ${magicBytes.length}`);
    }
    const headerBytes = new TextEncoder().encode(JSON.stringify(header));
    const total = new Uint8Array(magicBytes.length + 4 + headerBytes.length + ciphertext.length);
    total.set(magicBytes, 0);
    new DataView(total.buffer).setUint32(magicBytes.length, headerBytes.length, true);
    total.set(headerBytes, magicBytes.length + 4);
    total.set(ciphertext, magicBytes.length + 4 + headerBytes.length);

    await this.#api.write(path, total.buffer);
    // Keep the in-memory header naming the IV that is now on disk, unless the
    // vault was locked or re-keyed meanwhile.
    if (this.#header === current) this.#header = header;
  }

  #parseHeader(bytes: ArrayBuffer): VaultHeader {
    const u8 = new Uint8Array(bytes);
    if (u8.length < 12) throw new VaultCorruptError('Vault file is truncated');
    const magic = new TextDecoder().decode(u8.slice(0, 8));
    if (magic !== this.#cfg.formatMagic) {
      throw new VaultFormatMismatchError(this.#cfg.formatMagic, magic);
    }
    const headerLen = new DataView(u8.buffer, u8.byteOffset + 8, 4).getUint32(0, true);
    if (12 + headerLen > u8.length) throw new VaultCorruptError('Vault header is truncated');
    const headerJson = new TextDecoder().decode(u8.slice(12, 12 + headerLen));
    let parsed: VaultHeader;
    try {
      parsed = JSON.parse(headerJson) as VaultHeader;
    } catch {
      throw new VaultCorruptError('Vault header is not valid JSON');
    }
    if (parsed.v !== FORMAT_VERSION) throw new VaultVersionError(parsed.v);
    return parsed;
  }
}

function extractBody(bytes: ArrayBuffer): ArrayBuffer {
  const u8 = new Uint8Array(bytes);
  const headerLen = new DataView(u8.buffer, u8.byteOffset + 8, 4).getUint32(0, true);
  return u8.slice(12 + headerLen).buffer;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
  return idx === -1 ? p : p.slice(idx + 1);
}
