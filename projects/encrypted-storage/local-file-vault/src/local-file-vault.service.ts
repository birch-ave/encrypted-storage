import { computed, inject, Injectable, signal } from '@angular/core';
import { CryptoService } from './crypto.service';
import { entropyToMnemonic, mnemonicToEntropy } from './mnemonic';
import { QuickUnlockService } from './quick-unlock.service';
import {
  IncorrectPassphraseError,
  VaultChangedOutsideError,
  VaultCorruptError,
  VaultDamagedError,
  VaultExistsError,
  VaultFormatMismatchError,
  VaultNotFoundError,
  VaultSaveFailedError,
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

/** A vault file as read in one go: the header and the body always belong together. */
interface VaultImage {
  bytes: ArrayBuffer;
  header: VaultHeader;
}

/** What unlocking found: the key, the content, and whether the backup had to help. */
interface OpenedVault {
  rawDek: ArrayBuffer;
  /** A header whose key wrap opened; saves go on with it. */
  header: VaultHeader;
  payload: Record<string, unknown>;
  /** True when the vault file was missing or damaged. */
  viaBackup: boolean;
  /** True when the content is the backup's, so what the last save wrote is gone. */
  lostLastSave: boolean;
  /** The vault file as it was read; null when it was missing. */
  fileBytes: ArrayBuffer | null;
}

/** Unwraps the DEK from a header with the secret the user gave, or null when it does not open. */
type Unwrap = (header: VaultHeader) => Promise<ArrayBuffer | null>;

/** What {@link LocalFileVault.fileNotice} tells the user about the vault file. */
export type VaultFileNotice =
  /**
   * The vault file was missing or damaged, and the vault was opened with the
   * help of its backup. `lostLastSave` says whether what was saved last is
   * gone with it. `keptAs` is where the damaged file was kept, null when there
   * was none or it could not be kept yet.
   */
  | { kind: 'file-damaged'; lostLastSave: boolean; keptAs: string | null }
  /**
   * Something else changed the vault file while it was open here. That other
   * version was kept as `keptAs`; the file now holds this session's.
   */
  | { kind: 'changed-outside'; keptAs: string };

/** How often a lock tries to save changes whose write failed, and how long it waits in between. */
const SAVE_ATTEMPTS_BEFORE_LOCK = 3;
const SAVE_RETRY_DELAY_MS = 250;

/**
 * Single-file local-folder vault for desktop apps.
 *
 * Reuses {@link CryptoService} for AES-GCM/PBKDF2/HKDF and the BIP-39 mnemonic
 * helpers, but stores everything in one user-chosen file on disk via an
 * injected {@link VaultIO}. The user picks both the folder and the filename in
 * a single Save-As dialog, so several vault apps can store their files
 * side-by-side in the same folder under different names.
 *
 * Next to the file, the {@link VaultIO} keeps the version each save replaced
 * (`<chosen-file>.bak`). A file that is lost or no longer opens is opened from
 * it, and the damaged file is kept under a name of its own; see
 * {@link fileNotice}.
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

  /**
   * Set when the user should be told something about the vault file: it was
   * damaged and opened from its backup, or something else changed it while it
   * was open. The app shows it and sets it back to null.
   */
  readonly fileNotice = signal<VaultFileNotice | null>(null);

  #header: VaultHeader | null = null;
  #payload: Record<string, unknown> = {};

  /** SHA-256 of the vault file as this session last read or wrote it; null when there was none. */
  #onDisk: string | null = null;
  /**
   * False while the file on disk is not a whole vault (missing or damaged, with
   * the backup standing in for it). The next save then leaves the backup alone.
   */
  #fileIsWhole = true;
  /** A damaged vault file that still has to be kept aside before a save replaces it. */
  #damaged: ArrayBuffer | null = null;
  /** Counts the changes made to the vault, and how many of them the file holds. */
  #changes = 0;
  #saved = 0;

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
    if (await this.#api.exists(path)) return path;
    // A save that was cut short can leave only the backup. That is still the vault.
    return (await this.#readBackup(path)) ? path : null;
  }

  // ---------------------------------------------------------------------------
  // Create / open / unlock / lock
  // ---------------------------------------------------------------------------

  /**
   * Creates a brand-new vault at the chosen file path, encrypted with the
   * given passphrase. Returns the 12-word recovery mnemonic that must be
   * shown to the user. The vault is left in the unlocked state.
   *
   * Throws {@link VaultExistsError} also when only the backup of a vault is
   * there: a save that was cut short leaves that, and the new vault's saves would
   * replace it. Any backup counts, even one that does not look like a vault.
   */
  async createVault(filePath: string, passphrase: string): Promise<{ mnemonic: string }> {
    if ((await this.#api.exists(filePath)) || (await this.#api.readBackup?.(filePath))) {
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
    this.#onDisk = null;
    this.#fileIsWhole = true;
    this.#damaged = null;
    this.#changes++;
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
   *
   * A file that is missing or is not a vault is still selected when its backup
   * is one: unlocking then opens the backup.
   */
  async openExistingVault(filePath: string): Promise<void> {
    const primary = await this.#readPrimary(filePath);
    let header = primary.image?.header;
    if (!header) {
      // A newer app's file is not a damaged one, and its backup may be older still.
      if (primary.error instanceof VaultVersionError) throw primary.error;
      const backup = this.#canStandIn(primary.bytes) ? await this.#readBackup(filePath) : null;
      if (!backup) throw primary.error;
      header = backup.header;
    }
    this.#header = header;
    this.vaultPath.set(filePath);
    this.displayName.set(basename(filePath));
  }

  /**
   * Unlocks the selected vault.
   *
   * Throws {@link IncorrectPassphraseError} only when the passphrase does not
   * open the vault key. A file that the passphrase opens but whose content does
   * not check out is damaged: the backup is opened instead, or
   * {@link VaultDamagedError} is thrown when there is none that opens.
   */
  async unlockWithPassphrase(passphrase: string): Promise<void> {
    const path = this.vaultPath();
    if (!path || !this.#header) throw new Error('No vault selected');

    const opened = await this.#open(
      path,
      async (header) => {
        try {
          const kek = await this.#crypto.derivePbkdf2Kek(passphrase, header.saltB64, header.iterations);
          return await this.#crypto.decryptBytes(header.dekByPbkdf2, kek);
        } catch {
          return null;
        }
      },
      (a, b) => a.saltB64 === b.saltB64 || a.dekByPbkdf2?.data === b.dekByPbkdf2?.data,
      () => new IncorrectPassphraseError(),
    );
    await this.#adopt(path, opened);
    this.#passphrase = passphrase;
    // Put a whole file back in place right away. If that fails, the vault is
    // open all the same, and the next save tries again.
    if (opened.viaBackup) {
      await this.#flush().catch((e) => console.warn('[LocalFileVault] Could not restore the vault file:', e));
    }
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
    const opened = await this.#open(
      path,
      async (h) => {
        try {
          const kek = await this.#crypto.deriveMasterKeyFromSeed(
            entropy.buffer.slice(0) as ArrayBuffer,
            this.#crypto.b64dec(h.mnemSaltB64),
          );
          return await this.#crypto.decryptBytes(h.dekByMnemonic, kek);
        } catch {
          return null;
        }
      },
      (a, b) => a.mnemSaltB64 === b.mnemSaltB64 || a.dekByMnemonic?.data === b.dekByMnemonic?.data,
      () => new Error('Recovery phrase does not match this vault'),
    );
    await this.#adopt(path, opened);

    const newSalt = crypto.getRandomValues(new Uint8Array(32));
    const newPassKek = await this.#crypto.derivePbkdf2Kek(newPassphrase, this.#crypto.b64enc(newSalt), PBKDF2_ITERATIONS);
    const dekByPbkdf2 = await this.#crypto.encryptBytes(opened.rawDek, newPassKek);
    this.#header = {
      ...opened.header,
      iterations: PBKDF2_ITERATIONS,
      saltB64: this.#crypto.b64enc(newSalt),
      dekByPbkdf2,
    };
    this.#changes++;
    this.#passphrase = newPassphrase;
    await this.#flush();
    // Once more, so that the backup is this version too: the one from before
    // still opens with the passphrase that was just replaced.
    await this.#flush().catch((e) =>
      console.warn('[LocalFileVault] The backup still opens with the earlier passphrase:', e),
    );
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
   * header that the lock is about to clear.
   *
   * Changes whose write failed are only in memory, and locking would drop
   * them. They are saved again first. When that fails too, the vault stays
   * open and {@link VaultSaveFailedError} is thrown, so the user can be told
   * and the file gets another chance; `discardUnsaved` locks without them.
   *
   * The key and passphrase go first: a cleanup hook that throws must not leave
   * the vault unlocked. Every hook still runs; the first failure is rethrown
   * once they have, so the caller still hears about it.
   */
  async logout(options: { discardUnsaved?: boolean } = {}): Promise<void> {
    await this.#settleWrites();
    if (!options.discardUnsaved && this.isReady() && this.#saved !== this.#changes) {
      await this.#saveBeforeLock();
    }
    this.masterKey.set(null);
    this.#passphrase = null;
    this.vaultPath.set(null);
    this.displayName.set('');
    this.#header = null;
    this.#payload = {};
    this.#onDisk = null;
    this.#fileIsWhole = true;
    this.#damaged = null;
    this.#changes = this.#saved = 0;
    this.fileNotice.set(null);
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

  /**
   * Locks the vault and forgets its path. The file stays where it is.
   *
   * Like {@link logout}, throws {@link VaultSaveFailedError} and changes nothing
   * while changes cannot be saved, unless the user chose to drop them
   * (`discardUnsaved`).
   */
  async deleteVault(options: { discardUnsaved?: boolean } = {}): Promise<void> {
    await this.logout(options);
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
    this.#changes++;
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

  /** Saves what a failed write left only in memory, trying a few times. */
  async #saveBeforeLock(): Promise<void> {
    let failure: unknown;
    for (let attempt = 0; attempt < SAVE_ATTEMPTS_BEFORE_LOCK; attempt++) {
      if (attempt) await new Promise((r) => setTimeout(r, SAVE_RETRY_DELAY_MS));
      try {
        await this.#flush();
        await this.#settleWrites();
        if (this.#saved === this.#changes) return;
      } catch (e) {
        failure = e;
      }
    }
    throw new VaultSaveFailedError(failure);
  }

  /**
   * Reads the vault file. `image` is null when it is missing (`bytes` null
   * too) or is not a vault; `error` says which. A file that is there but
   * cannot be read right now throws: that is not damage.
   */
  async #readPrimary(
    path: string,
  ): Promise<{ image: VaultImage | null; bytes: ArrayBuffer | null; error: unknown }> {
    if (!(await this.#api.exists(path))) {
      return { image: null, bytes: null, error: new VaultNotFoundError() };
    }
    const bytes = await this.#api.read(path);
    try {
      return { image: { bytes, header: this.#parseHeader(bytes) }, bytes, error: null };
    } catch (error) {
      return { image: null, bytes, error };
    }
  }

  /** The backup of the vault file, or null when there is none that is a vault. */
  async #readBackup(path: string): Promise<VaultImage | null> {
    if (!this.#api.readBackup) return null;
    try {
      const bytes = await this.#api.readBackup(path);
      return bytes ? { bytes, header: this.#parseHeader(bytes) } : null;
    } catch (e) {
      console.warn('[LocalFileVault] The backup of the vault file cannot be used:', e);
      return null;
    }
  }

  /**
   * Whether the backup may stand in for a vault file with these bytes. A file
   * that is there is replaced by the next save, so it must be possible to keep
   * it aside first: a damaged file is never deleted.
   */
  #canStandIn(primaryBytes: ArrayBuffer | null): boolean {
    return !!this.#api.readBackup && (primaryBytes === null || !!this.#api.keepAside);
  }

  /** Decrypts the body of `image`; null when it does not check out under this key. */
  async #decryptBody(image: VaultImage, rawDek: ArrayBuffer): Promise<Record<string, unknown> | null> {
    try {
      const key = await this.#crypto.importDek(rawDek);
      const iv = this.#crypto.b64dec(image.header.dataIvB64);
      const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, bodyOf(image.bytes));
      const payload: unknown = JSON.parse(new TextDecoder().decode(plaintext));
      return payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  }

  /**
   * Opens the vault file with the user's secret, and with the help of the
   * backup when the file is missing or damaged.
   *
   * Header and body always come from one read of a file, so a save or a sync
   * between two reads cannot pair a header with another version's body.
   *
   * The vault key never changes, so a key that either header gives up opens
   * either body. The file's own body is preferred: it is the newer one.
   *
   * @param sameWrap - whether two headers wrap the key under the same secret.
   * When the file refuses the secret and the backup takes it, the file is only
   * damaged if both were made for the same secret. Otherwise the passphrase
   * was replaced since the backup, and the backup must not open with the old one.
   * @param wrongSecret - the error for a secret that opens nothing.
   */
  async #open(
    path: string,
    unwrap: Unwrap,
    sameWrap: (a: VaultHeader, b: VaultHeader) => boolean,
    wrongSecret: () => Error,
  ): Promise<OpenedVault> {
    const primary = await this.#readPrimary(path);
    if (primary.error instanceof VaultVersionError) throw primary.error;
    const file = primary.image;

    const fileDek = file ? await unwrap(file.header) : null;
    if (file && fileDek) {
      const payload = await this.#decryptBody(file, fileDek);
      if (payload) {
        return {
          rawDek: fileDek,
          header: file.header,
          payload,
          viaBackup: false,
          lostLastSave: false,
          fileBytes: file.bytes,
        };
      }
    }

    // The file is missing, is not a vault, refuses the secret, or its content
    // does not check out. What the failure is, if the backup does not help:
    const failure = (): unknown =>
      fileDek ? new VaultDamagedError() : file ? wrongSecret() : primary.error;

    const backup = this.#canStandIn(primary.bytes) ? await this.#readBackup(path) : null;
    if (!backup) throw failure();
    const backupDek = await unwrap(backup.header);
    if (!fileDek && !backupDek) throw wrongSecret();
    if (file && !fileDek && !sameWrap(file.header, backup.header)) throw wrongSecret();

    const rawDek = (fileDek ?? backupDek)!;
    const header = fileDek ? file!.header : backup.header;
    const fromFile = file && !fileDek ? await this.#decryptBody(file, rawDek) : null;
    const payload = fromFile ?? (await this.#decryptBody(backup, rawDek));
    if (!payload) throw new VaultDamagedError();
    return { rawDek, header, payload, viaBackup: true, lostLastSave: !fromFile, fileBytes: primary.bytes };
  }

  /** Makes what {@link #open} returned the open vault. */
  async #adopt(path: string, opened: OpenedVault): Promise<void> {
    this.#header = opened.header;
    this.#payload = opened.payload;
    this.#onDisk = opened.fileBytes ? await sha256Hex(opened.fileBytes) : null;
    this.#fileIsWhole = !opened.viaBackup;
    this.#damaged = opened.viaBackup ? opened.fileBytes : null;
    this.#changes = this.#saved = 0;
    this.masterKey.set(await this.#crypto.importDek(opened.rawDek));
    if (!opened.viaBackup) return;

    // The file holds something else than the open vault now does.
    this.#changes++;
    let keptAs: string | null = null;
    try {
      keptAs = await this.#keepDamagedAside(path);
    } catch (e) {
      // Tried again before the first save, which does not go ahead without it.
      console.warn('[LocalFileVault] Could not keep the damaged vault file aside yet:', e);
    }
    this.fileNotice.set({ kind: 'file-damaged', lostLastSave: opened.lostLastSave, keptAs });
  }

  /** Keeps the damaged vault file under a name of its own. Returns it, or null when there is none. */
  async #keepDamagedAside(path: string): Promise<string | null> {
    const damaged = this.#damaged;
    if (!damaged) return null;
    const keptAs = await this.#api.keepAside!(path, damaged, 'damaged');
    this.#damaged = null;
    const notice = this.fileNotice();
    if (notice?.kind === 'file-damaged' && !notice.keptAs) this.fileNotice.set({ ...notice, keptAs });
    return keptAs;
  }

  /**
   * Before a save replaces the vault file: checks that it is still the one
   * this session read or wrote last. Another program, or this app on another
   * computer through a synced folder, may have written a version of its own.
   * That version is kept under a name of its own, never overwritten unseen.
   *
   * Throws when it cannot look, or cannot keep the other version.
   */
  async #keepOutsideChange(path: string): Promise<void> {
    // Gone: nothing to lose, and this session's version is the only one left.
    if (!(await this.#api.exists(path))) return;
    const bytes = await this.#api.read(path);
    const found = await sha256Hex(bytes);
    if (found === this.#onDisk) return;
    if (!this.#api.keepAside) throw new VaultChangedOutsideError();
    const keptAs = await this.#api.keepAside(path, bytes, 'conflict');
    // Kept now, so a save that fails after this does not keep it a second time.
    this.#onDisk = found;
    this.fileNotice.set({ kind: 'changed-outside', keptAs });
  }

  async #writeFile(): Promise<void> {
    const path = this.vaultPath();
    const current = this.#header;
    const key = this.masterKey();
    if (!path || !current || !key) throw new Error('Cannot flush: vault not initialised');

    await this.#keepDamagedAside(path);
    await this.#keepOutsideChange(path);

    // Taken with the payload, in one step: a change made while this write is
    // under way is not in it.
    const changes = this.#changes;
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

    await this.#api.write(path, total.buffer, { keepBackup: this.#fileIsWhole });
    this.#onDisk = await sha256Hex(total.buffer);
    this.#fileIsWhole = true;
    this.#saved = Math.max(this.#saved, changes);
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

/** The body of a vault file whose header parsed. */
function bodyOf(bytes: ArrayBuffer): Uint8Array<ArrayBuffer> {
  const u8 = new Uint8Array(bytes);
  const headerLen = new DataView(u8.buffer, u8.byteOffset + 8, 4).getUint32(0, true);
  return u8.slice(12 + headerLen);
}

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
  return idx === -1 ? p : p.slice(idx + 1);
}
