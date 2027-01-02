// The File System Access types this file relies on (folder picker, permission queries).
import './filesystem-access';
import { computed, inject, Injectable, Signal, signal, WritableSignal } from '@angular/core';
import {
  CryptoService,
  PersistenceService,
  QuickUnlockService,
  VaultCorruptError,
} from '@birch-ave/encrypted-storage/local-file-vault';
import { DropboxDirectoryHandle } from './storage/providers/dropbox/dropbox-handle';
import { DropboxStorageProvider } from './storage/providers/dropbox/dropbox-storage.provider';
import { DrivePermission } from './storage/providers/google/gdrive-api.service';
import { VaultShare } from './storage/sharing.types';
import { GoogleDriveDirectoryHandle } from './storage/providers/google/gdrive-handle';
import { GoogleStorageProvider } from './storage/providers/google/google-storage.provider';
import { OneDriveDirectoryHandle } from './storage/providers/onedrive/onedrive-handle';
import { OneDriveStorageProvider } from './storage/providers/onedrive/onedrive-storage.provider';
import {
  BackupDestination,
  ConnectOptions,
  StorageLocation,
  StorageProvider,
  StoredTokenUnusableError,
  StoredVaultLookup,
  VaultFolder,
  VaultListing,
} from './storage/storage-provider';
import { StorageService } from './storage/storage.service';
import { deleteVaultFiles } from './storage/vault-deletion';
import { BackupService, SyncOptions } from './backup/backup.service';
import { ManifestMerger } from './backup/manifest-merger';
import { REJECT_ALL, VaultFileVerifier } from './backup/vault-file-verifier';
import { type RunAnswer, type SyncRunOptions } from './backup/backup.types';
import { copyBackupIntoVault } from './backup/restore-copy';
import {
  holdsVaultData,
  readVaultInfoCopy,
  recoverManifest,
  saveIndexCopy,
  saveVaultInfoCopy,
  setAside,
  unlistedDocuments,
  VAULT_COPIES_DIR,
} from './recovery/vault-copies';
import { RunQueue, runKey } from './run-queue';
import { VaultWriteLock } from './vault-write-lock';
import { SyncConflictHealer } from './sync/sync-conflict-healer';
import { isExternalSyncArtifact } from './sync/external-sync';
import { pickableBackupDestinations, resolveBackupFolder } from './backup/backup-destination';
import {
  createPassphraseSlot,
  createRecipientSlot,
  isLiveSlot,
  mergeKeySlots,
  passphraseSlots,
  recipientSlots,
  allRecipientSlots,
  signSlot,
  tombstoneOf,
  unwrapAsRecipient,
  unwrapWithPassphrase,
} from './sharing/key-slots';
import { checkVaultInfo, mergeVaultInfos, signMeta, verifiedSlots, type ForkMerger } from './sharing/vault-trust';
import { type ParsedJoinRequest } from './sharing/invite';
import {
  createRecipientKey,
  isStoredRecipientKey,
  openRecipientKey,
  recipientCheckCode,
  sameRecipientKey,
  type RecipientPublicKey,
  type OpenedRecipientKey,
  type StoredRecipientKey,
} from './sharing/recipient-key';
import { ownerKeyIn, readShareKeyCopies, saveShareKeyCopy, storedKeyOf } from './sharing/share-key-copy';
import { openRetiredKeys, retireKeys } from './sharing/retired-keys';
import {
  canonicalJson,
  generateOwnerKey,
  importSigner,
  isOwnerPublicKey,
  ownerKeyFingerprint,
  publicOf,
  sameOwnerKey,
  type OwnerPrivateKey,
  type OwnerPublicKey,
} from './crypto/owner-signature';
import { KeyDerivationError, VAULT_KDF_PARAMS } from './crypto/passphrase-kdf';
import {
  parseOpenedJson,
  purposeOfFile,
  VaultCipher,
  VaultCipherError,
} from './crypto/vault-cipher';
import {
  assertSupportedVaultFormat,
  IDBVault,
  isSameVault,
  isVaultInfoShape,
  newKeyId,
  OpenFolderResult,
  LivePassphraseKeySlot,
  LiveRecipientKeySlot,
  RecipientKeySlot,
  RestoreResult,
  Vault,
  VaultAccessEndedError,
  VaultBackup,
  VaultCredentials,
  vaultIdOf,
  VaultInbox,
  VaultInfo,
  VaultKeySlot,
  VaultRole,
  VaultKeyMismatchError,
  VaultTamperedError,
  VaultType,
} from './vault.types';

/** IDB key prefix under which this device pins each vault's owner key. */
const OWNER_KEY_PREFIX = 'owner-key:';

/** IDB key of the recipient keys this device made for join requests. */
const RECIPIENT_KEYS_KEY = 'recipient-keys';

/** The folders (`ProviderConfig[]`) that restores are being copied into. */
const RESTORES_KEY = 'restores-in-progress';

/** A recipient slot as the owner's invite list shows it: with the check code of its key. */
export type InviteView = RecipientKeySlot & { checkCode?: string };

/** A join request this device made, for the screen that shows it again. */
export interface JoinKeyView {
  publicKey: RecipientPublicKey;
  checkCode: string;
  createdAt: string;
}

/** Thrown when a write is attempted on a vault opened read-only. */
export class ReadOnlyVaultError extends Error {
  constructor() {
    super('dox.app.sharing.error-read-only');
    this.name = 'ReadOnlyVaultError';
  }
}

/** Thrown when no recipient key on this device has a slot in the vault: the invite is for someone else, or another device. */
export class NoRecipientSlotError extends Error {
  constructor() {
    super('dox.app.login.scan.error-not-for-device');
    this.name = 'NoRecipientSlotError';
  }
}

/** The vault's key is not the one this session unlocked with. Also the message's translation key. */
const KEY_CHANGED = 'dox.app.sharing.error-key-changed';

const WRONG_SHARE_PASSPHRASE = 'Wrong passphrase for the share key on this device';

/** What resolving credentials against a vault produced. */
interface ResolvedVaultKey {
  /** Raw bytes of the vault's data-encryption key. */
  rawDek: ArrayBuffer;
  role: VaultRole;
  /** The slot that opened the vault. */
  slot: VaultKeySlot;
  /** The secret that opened it, kept so a quick-unlock PIN can wrap it. */
  secret: string;
  /** The owner key the vault was checked against. */
  ownerKey: OwnerPublicKey;
  /** `vault.json` with everything unsigned removed. */
  info: VaultInfo;
  /** The recipient's key, when a recipient slot opened the vault. */
  shareKey?: OpenedRecipientKey;
  /** The owner's signing key, when the owner's own slot opened the vault. */
  signingKey?: OwnerPrivateKey;
  /** True when `info` differs from what was on disk and should be written back. */
  repaired: boolean;
}

/** The names of a directory's direct children. */
async function entryNames(dir: FileSystemDirectoryHandle): Promise<string[]> {
  const names: string[] = [];
  for await (const entry of dir as unknown as AsyncIterable<[string, unknown] | { name: string }>) {
    names.push(Array.isArray(entry) ? entry[0] : entry.name);
  }
  return names;
}

/** True for the "no such file" error every handle implementation throws. */
function isNotFoundError(e: unknown): boolean {
  return (e as { name?: unknown } | null)?.name === 'NotFoundError';
}

/** Whether a parsed `vault.json` is no JSON object at all, not just another format. */
function isDamaged(info: unknown): boolean {
  return !info || typeof info !== 'object';
}

/** The document index: the one file that is copied, merged on save and rebuilt when lost. */
const DOCUMENT_INDEX = 'manifest.enc';

/** An index that was only read is copied at most this often. One that was saved always is. */
const INDEX_COPY_INTERVAL_MS = 10 * 60 * 1000;

function sameBytes(a: Uint8Array | null, b: Uint8Array): boolean {
  return !!a && a.byteLength === b.byteLength && a.every((v, i) => v === b[i]);
}

/** Whether two checked versions of `vault.json` say the same, in whatever order their slots are. */
function sameVaultInfo(a: VaultInfo, b: VaultInfo): boolean {
  const normal = (v: VaultInfo) =>
    canonicalJson({ ...v, keys: [...v.keys].sort((x, y) => (x.id < y.id ? -1 : 1)) });
  return normal(a) === normal(b);
}

/**
 * Takes an error that says nothing about the file being read past the code that
 * replaces a damaged one.
 */
class NotTheFilesFault extends Error {
  constructor(override readonly cause: unknown) {
    super('The file could not be decrypted');
  }
}

/**
 * Manages the encrypted vault lifecycle: directory selection, passphrase-based
 * key derivation, vault initialization/unlock, and encrypted read/write
 * operations.
 */
@Injectable({ providedIn: 'root' })
export class VaultService {
  #kv = inject(PersistenceService);
  #crypto = inject(CryptoService);
  #storage = inject(StorageService);
  #backup = inject(BackupService);
  #quickUnlock = inject(QuickUnlockService);
  #kdfParams = inject(VAULT_KDF_PARAMS);
  /**
   * One at a time for whatever reads `manifest.enc` or `vault.json` of the open
   * vault and writes it back with a change: a save, a sync and the healing of
   * conflict copies each merge what they read, and two of them interleaved
   * would have the second write drop what the first one added. Not reentrant:
   * nothing that runs under it may ask for it again.
   */
  #writeLock = inject(VaultWriteLock);

  #vault: VaultInfo | null = null;
  /**
   * The open vault's document key — non-null exactly while a vault is unlocked.
   * Read it for that; encrypt and decrypt through this service, which binds
   * every ciphertext to its place (`VaultCipher`).
   */
  #masterKey = signal<CryptoKey | null>(null);
  masterKey: Signal<CryptoKey | null> = this.#masterKey.asReadonly();
  /** The purpose subkeys of the open vault. */
  #cipher: VaultCipher | null = null;
  /**
   * The owner's signing key, held while the vault is open by its owner: every
   * change to the key slots and the vault's name is signed with it. The JWK is
   * kept too, to wrap into a new owner slot when the passphrase changes.
   */
  #signer: CryptoKey | null = null;
  #signingKey: OwnerPrivateKey | null = null;
  /**
   * The owner key this device trusts for the open vault: derived from the
   * owner's own slot, or pinned when a recipient joined.
   */
  #ownerKey: OwnerPublicKey | null = null;
  /**
   * Raw bytes of the data-encryption key, held while unlocked.
   *
   * Needed to wrap the DEK into a new key slot — issuing an invite, changing
   * the passphrase — which a non-extractable {@link CryptoKey} cannot do.
   */
  #rawDek: ArrayBuffer | null = null;
  /**
   * The vault's earlier DEKs with their key ids, newest first, held while
   * unlocked: a re-key wraps them all again under the new DEK.
   */
  #retiredDeks: { id: string; rawDek: ArrayBuffer; retiredAt: string }[] = [];
  /**
   * The recipient key this session just made for a join request, unwrapped,
   * with the passphrase that wraps it — so joining right after does not ask
   * for the passphrase again. Memory only; gone on reload.
   */
  #freshRecipientKey: (OpenedRecipientKey & { passphrase: string }) | null = null;
  /**
   * The secret that unlocked the current vault — the owner's or the
   * recipient's passphrase — cached in memory only while unlocked so a
   * quick-unlock PIN can be set without re-prompting, and so a key change
   * synced in from another device can be followed without asking. Never persisted here; {@link QuickUnlockService}
   * owns the at-rest, device-local storage. Cleared on logout / verify failure.
   */
  #unlockSecret: string | null = null;
  #pendingVaultName = '';
  #pendingVaultType: VaultType = 'dox';
  /**
   * The refresh tokens restores in this session signed in with, by
   * `providerType` + token key. A restore runs before the first unlock, so
   * there is no token key to seal one with yet; the first unlock that finds no
   * usable stored token for the destination seals this one.
   *
   * A copy, taken at the restore: the provider's own session is ended by every
   * lock and failed unlock, and may by then belong to another sign-in. Kept
   * across a failed unlock so the retry still has it; dropped on logout.
   */
  #restoredTokens = new Map<string, string>();

  #IDB_VAULT_KEY = 'vault';

  vault: WritableSignal<Vault | null> = signal<Vault | null>(null);
  readonly vaultType: Signal<VaultType> = computed(() => this.vault()?.type ?? 'dox');

  /** True when the current vault was connected via QR scan (shared by another user). */
  #isShared = signal(false);
  readonly isShared: Signal<boolean> = this.#isShared.asReadonly();

  /**
   * What the key that opened this vault is allowed to do. `owner` until a vault
   * is unlocked through a recipient slot, and again after logout.
   *
   * Roles are enforced in two places, and it matters which is which. The
   * provider's folder permissions are the boundary: Drive and Dropbox reject a
   * reader's writes, and someone holding the DEK could always wrap it into a
   * slot of their own, so nothing here is a cryptographic guarantee. What this
   * signal buys is an honest client — no write attempts that can only fail, no
   * UI offering actions the server will refuse, and no local edits piling up as
   * drift that will never sync.
   */
  #role = signal<VaultRole>('owner');
  readonly role: Signal<VaultRole> = this.#role.asReadonly();

  /** True when this vault was opened with a reader invite. */
  readonly isReadOnly: Signal<boolean> = computed(() => this.#role() === 'reader');

  /** True when this vault was opened with the owner's own passphrase. */
  readonly isOwner: Signal<boolean> = computed(() => this.#role() === 'owner');

  /** The key slot that opened the vault, or null while none is open. */
  #activeSlotId = signal<string | null>(null);
  /**
   * The key slot that opened the vault, or null while none is open.
   * Identifies the member who made a change, e.g. who added a document.
   */
  readonly activeSlotId: Signal<string | null> = this.#activeSlotId.asReadonly();

  /** Every key slot in the open vault, tombstones included. */
  #keySlots = signal<VaultKeySlot[]>([]);

  /**
   * Share invites issued for this vault, newest last, revoked ones included —
   * the owner's list of who has been let in and who has been shut out.
   */
  readonly invites: Signal<RecipientKeySlot[]> = computed(() =>
    this.#keySlots().filter((s): s is RecipientKeySlot => s.kind === 'recipient'),
  );

  /**
   * Why the vault locked itself, when it did: a key change synced in from
   * another device that this device's secret no longer opens (`access-ended`
   * for a revoked recipient). Cleared by the next unlock.
   */
  #lockReason = signal<'access-ended' | 'key-changed' | null>(null);
  readonly lockReason: Signal<'access-ended' | 'key-changed' | null> = this.#lockReason.asReadonly();

  /**
   * Looks up a key slot of the open vault by id, revoked ones included — to
   * name the member behind a change long after their access was withdrawn.
   * Display text is the caller's: a recipient slot carries the `label` the
   * owner gave the invite, the owner's own slot carries none.
   */
  keySlot(id: string): VaultKeySlot | undefined {
    return this.#keySlots().find((s) => s.id === id);
  }

  /**
   * Whether the vault's store is durable. `null` until a vault is opened. On a
   * native shell this is always `true` — the vault is a directory on disk. On
   * the web build it reflects the browser's persistent-storage grant, and
   * `false` means the browser may evict the vault.
   */
  #storagePersisted = signal<boolean | null>(null);
  readonly storagePersisted: Signal<boolean | null> = this.#storagePersisted.asReadonly();

  /**
   * Guarded vault writes currently in progress.
   *
   * Read by {@link refreshFromStorage} and the reload after a sync. A refresh replaces the in-memory
   * view from disk, and doing that on top of a half-finished write would
   * discard the change being written — so a refresh that arrives mid-write
   * stands down instead. Callers mutate and persist in the same synchronous
   * turn, so a write that is *about* to start is already counted here by the
   * time any event handler could run.
   */
  #writesInFlight = 0;

  /**
   * Set when a sync changed the vault's files during a write, so the reload had
   * to wait for the write to end. Forgotten on logout.
   */
  #reloadPending = false;

  /** Backup runs, each with the reload after it; see {@link runBackup}. */
  #runs = new RunQueue<void>(undefined);
  /**
   * Goes up when a vault is unlocked and when it is locked, not when its key
   * changes. What was asked for in one session must never reach the vault of another.
   */
  #session = 0;

  #setup: (() => Promise<any>)[] = [];
  #init: (() => Promise<any>)[] = [];
  #cleanup: (() => Promise<any>)[] = [];

  /** Registers a callback to run once when a new vault is first created. */
  registerSetup(setupFunction: () => Promise<any>) {
    this.#setup.push(setupFunction);
  }

  /** Registers a callback to run every time the vault is unlocked (both new and existing). */
  registerInit(initFunction: () => Promise<any>) {
    this.#init.push(initFunction);
  }

  /** Registers a callback to run when the user logs out and the vault is locked. */
  registerCleanup(cleanupFunction: () => Promise<any>) {
    this.#cleanup.push(cleanupFunction);
  }

  /** Locks the vault by clearing the master key and vault state, then runs all cleanup callbacks. */
  logout() {
    this.#backup.stop();
    this.vault.set(null);
    this.#clearKeyState();
    this.#freshRecipientKey = null;
    this.#restoredTokens.clear();
    if (this.#cleanup.length) Promise.all(this.#cleanup.map((s) => s()));
  }

  /**
   * Returns every piece of unlock state to "locked": the vault metadata, the
   * key, the secret that produced it, and what that secret was allowed to do.
   * Leaves the selected folder (`vault()`) alone, so a failed unlock can simply
   * be retried, and runs no hooks — see {@link #unlockExistingVault}.
   *
   * Also ends every cloud provider's session. A login is the vault's, not the
   * app's: kept past the lock, the next vault to add a backup on the same
   * provider would skip the OAuth prompt and run on — and store under its own
   * key — the previous vault's account.
   */
  #clearKeyState(): void {
    this.#newSession();
    this.#vault = null;
    this.#masterKey.set(null);
    this.#cipher = null;
    this.#signer = null;
    this.#signingKey = null;
    this.#ownerKey = null;
    this.#rawDek = null;
    this.#retiredDeks = [];
    this.#unlockSecret = null;
    this.#isShared.set(false);
    this.#role.set('owner');
    this.#activeSlotId.set(null);
    this.#keySlots.set([]);
    this.#indexRead = false;
    this.#indexCopiedAt = 0;
    this.#indexCopied = null;
    this.#indexSaved = null;
    this.#copyIsAhead = false;
    this.recoveredIndex.set(null);
    for (const provider of this.#storage.list()) provider.signOut?.();
  }

  /** Lets go of the backup runs that were asked for before, and of what they left to do. */
  #newSession(): void {
    this.#session++;
    this.#reloadPending = false;
    this.#runs.drop();
    // One that is going keeps the old queue busy, and no other vault waits for it.
    this.#runs = new RunQueue(undefined);
  }

  /** The open vault's stable id, which its backup manifests are keyed by. */
  #openVaultId(): string {
    if (!this.#vault) throw new Error('No unlocked vault');
    return vaultIdOf(this.#vault);
  }

  /**
   * Permanently deletes the current vault: removes its files on disk and the
   * IDB registry entry. Calls logout() first to clear in-memory state.
   *
   * Other files in the vault's folder stay, and the folder with them. Rejects
   * when a file of the vault could not be removed; the vault is then still
   * listed, and deleting it can be tried again.
   */
  async deleteVault(): Promise<void> {
    const vault = this.vault();
    const handle = vault?.dir?.handle;
    const providerType = vault?.providerType;

    // Drop any device-local quick-unlock PIN for this vault before we forget it
    // — and before its vault.json, which names the PIN's key, is gone.
    const pinKey = await this.#quickUnlockKey(handle);
    if (pinKey) await this.#quickUnlock.disablePin(pinKey);

    // Clear in-memory state first
    this.logout();

    if (handle) {
      await this.#deleteVaultFolder(
        handle,
        providerType ? this.#storage.get(providerType) : undefined,
      );
    }

    // Remove IDB registry entry
    if (handle && providerType) {
      const { type, config } = this.#serializeCurrentVault(handle);
      const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
      const idx = this.#findIdbVaultIndex(idbVaults, type, config);
      if (idx !== -1) {
        idbVaults.splice(idx, 1);
        await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
      }
    }
  }

  /**
   * Removes the vault from its folder, and the folder itself when nothing else
   * is in it. The folder goes through the owning provider: reaching into the
   * OPFS root directly only ever worked on the web build and left the real
   * directory behind on a native shell. Returns the paths that were kept.
   */
  async #deleteVaultFolder(
    handle: FileSystemDirectoryHandle,
    provider: StorageProvider | undefined,
  ): Promise<string[]> {
    const kept = await deleteVaultFiles(handle);
    if (!kept.length && provider) {
      await provider.deleteVaultData(provider.serialize(handle)).catch((e) => {
        console.warn('[VaultService] The empty vault folder was not removed:', e);
      });
    }
    return kept;
  }

  /**
   * Removes a shared vault this device can no longer open — the owner ended
   * the share — from this device only: the local copy, its registry entry, the
   * owner key pinned for it, and this device's recipient keys that had a slot
   * in it.
   *
   * Never touches the backup: that is the owner's folder, and deleting it from
   * a writer's device would delete the owner's vault.
   */
  async removeSharedVault(handle: FileSystemDirectoryHandle): Promise<void> {
    const info = await this.readVaultInfo(handle).catch(() => null);
    // Before the keys: when this fails, the vault is still there and still needs them.
    await this.deleteVaultByHandle(handle, { deleteBackups: false });
    if (info) {
      const slots = allRecipientSlots(info);
      const keys = await this.#storedRecipientKeys();
      const kept = keys.filter((k) => !slots.some((s) => sameRecipientKey(k.publicKey, s.recipientKey)));
      if (kept.length !== keys.length) await this.#kv.set(RECIPIENT_KEYS_KEY, kept);
      await this.#kv.del(OWNER_KEY_PREFIX + info.id).catch(() => undefined);
    }
    if (this.vault()?.dir?.handle === handle) this.vault.set(null);
    this.#lockReason.set(null);
  }

  /** Returns backups configured for a local vault (by handle), without unlocking it. */
  async listBackupsForHandle(handle: FileSystemDirectoryHandle): Promise<VaultBackup[]> {
    const primary = this.#storage.getPrimaryProvider();
    const config = primary.serialize(handle);
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const idx = this.#findIdbVaultIndex(idbVaults, primary.type, config);
    return idx !== -1 ? (idbVaults[idx].backups ?? []) : [];
  }

  /**
   * Permanently deletes a local vault by its directory handle (without unlocking it).
   * Used from the vault-list screen so the user can remove vaults they can no longer unlock.
   *
   * When `deleteBackups` is true, also wipes each configured backup's data via its
   * storage provider. Backup deletion is best-effort: failures are logged but do not
   * prevent the vault itself from being removed. The backup of a vault someone else
   * shared is their folder: it is never deleted, and reported as a failure.
   *
   * Files in the folder that are not part of the vault stay, and the folder with
   * them: `keptFiles` has their paths, to tell the user. Rejects when a file of the
   * vault could not be removed; the vault is then still listed, and deleting it can
   * be tried again.
   */
  async deleteVaultByHandle(
    handle: FileSystemDirectoryHandle,
    opts: { deleteBackups?: boolean } = {},
  ): Promise<{
    backupFailures: { providerType: string; error: Error }[];
    keptFiles: string[];
  }> {
    const backupFailures: { providerType: string; error: Error }[] = [];

    // Drop any device-local quick-unlock PIN for this vault, while its
    // vault.json still says under which key.
    const pinKey = await this.#quickUnlockKey(handle);
    if (pinKey) await this.#quickUnlock.disablePin(pinKey);

    if (opts.deleteBackups) {
      const backups = await this.listBackupsForHandle(handle);
      const someoneElses = await this.#belongsToSomeoneElse(handle);
      for (const backup of backups) {
        try {
          if (someoneElses) throw new Error('The backup belongs to the owner of the shared vault');
          const provider = this.#storage.get(backup.providerType);
          await provider.deleteVaultData(backup.providerConfig);
        } catch (e) {
          backupFailures.push({ providerType: backup.providerType, error: e as Error });
          console.warn(`[VaultService] Failed to delete backup (${backup.providerType}):`, e);
        }
      }
    }

    const primary = this.#storage.getPrimaryProvider();
    const config = primary.serialize(handle);
    const keptFiles = await this.#deleteVaultFolder(handle, primary);

    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const idx = this.#findIdbVaultIndex(idbVaults, primary.type, config);
    if (idx !== -1) {
      idbVaults.splice(idx, 1);
      await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
    }

    return { backupFailures, keptFiles };
  }

  /** Whether the vault was shared with this user, who is not its owner. */
  async #belongsToSomeoneElse(handle: FileSystemDirectoryHandle): Promise<boolean> {
    // How the open vault was unlocked settles it.
    if (this.isReady() && this.vault()?.dir?.handle === handle) return this.#role() !== 'owner';
    const { type, config } = this.#serializeCurrentVault(handle);
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    if (idbVaults[this.#findIdbVaultIndex(idbVaults, type, config)]?.shared) return true;
    // A vault that came with an invite is marked when it is first opened. One
    // that never opened here is someone else's all the same when a key this
    // device made for a join request has a slot in it.
    const info = await this.readVaultInfo(handle).catch(() => null);
    if (!info) return false;
    const mine = [...(await this.#storedRecipientKeys()), ...(await readShareKeyCopies(handle))];
    return allRecipientSlots(info).some((s) =>
      mine.some((k) => sameRecipientKey(k.publicKey, s.recipientKey)),
    );
  }

  /** Returns `true` when the vault directory is selected, vault metadata is loaded, and the master key is derived. */
  isReady() {
    const vault = this.vault();
    return !!vault && !!vault.dir && !!this.#vault && !!this.#masterKey();
  }

  /** Returns the current in-memory VaultInfo (null when locked). */
  get vaultInfo(): VaultInfo | null {
    return this.#vault;
  }

  // ---------------------------------------------------------------------------
  // Directory / provider management
  // ---------------------------------------------------------------------------

  /** Prompts the user to pick an inbox directory and persists the selection in IndexedDB. */
  async pickInboxDirectory(): Promise<void> {
    const dir = await window.showDirectoryPicker!({ mode: 'readwrite' });
    await dir.requestPermission({ mode: 'readwrite' });

    const vaultInbox: VaultInbox = { handle: dir };

    this.vault.update((v) =>
      v
        ? {
            ...v,
            inbox: vaultInbox,
          }
        : null,
    );
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const vault = this.vault();
    if (vault?.dir?.handle) {
      const { type, config } = this.#serializeCurrentVault(vault.dir.handle);
      const existingIdx = this.#findIdbVaultIndex(idbVaults, type, config);
      if (existingIdx !== -1) {
        idbVaults[existingIdx].inboxHandle = vaultInbox;
        this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
      }
    }
  }

  /** Forgets the inbox directory selection (in-memory and IndexedDB). Does not delete files. */
  async clearInbox(): Promise<void> {
    this.vault.update((v) => (v ? { ...v, inbox: undefined } : null));
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const vault = this.vault();
    if (vault?.dir?.handle) {
      const { type, config } = this.#serializeCurrentVault(vault.dir.handle);
      const existingIdx = this.#findIdbVaultIndex(idbVaults, type, config);
      if (existingIdx !== -1) {
        idbVaults[existingIdx].inboxHandle = undefined;
        await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
      }
    }
  }

  /** Authenticate with a provider without connecting to a vault (e.g. OAuth for cloud providers). */
  async authenticateProvider(type: string): Promise<void> {
    const provider = this.#storage.get(type);
    if (provider instanceof GoogleStorageProvider || provider instanceof DropboxStorageProvider || provider instanceof OneDriveStorageProvider) {
      await provider.authenticate();
    }
  }

  /** List available vaults from a provider (e.g. existing vault folders on cloud storage). */
  async listProviderVaults(type: string): Promise<VaultFolder[]> {
    const provider = this.#storage.get(type);
    return provider.listVaultFolders ? provider.listVaultFolders() : [];
  }

  /** True when the user picks a backup destination from a list this provider serves. */
  supportsBackupDestinations(type: string): boolean {
    return !!this.#storage.get(type).listBackupDestinations;
  }

  /**
   * Folders on a provider that can hold this vault's backup. Requires prior
   * `authenticateProvider()`.
   *
   * The provider drops the folders that are vaults themselves; this drops the
   * ones already holding another vault's backup, reading each nested vault's
   * `vault.json` to tell another vault's folder from this one's. See
   * {@link pickableBackupDestinations}.
   */
  async listBackupDestinations(type: string): Promise<BackupDestination[]> {
    const provider = this.#storage.get(type);
    if (!provider.listBackupDestinations) return [];
    const [destinations, vaultFolders, own] = await Promise.all([
      provider.listBackupDestinations(),
      this.#providerVaultFolders(provider),
      this.readVaultInfo(),
    ]);
    return pickableBackupDestinations(destinations, vaultFolders, own, async folder => {
      try {
        return await this.readVaultInfo(
          await provider.connect({ folderId: folder.id, name: folder.name, path: folder.path }),
        );
      } catch {
        return null;
      }
    });
  }

  /** The provider's vault folders, or none when it cannot list them. */
  async #providerVaultFolders(provider: StorageProvider): Promise<VaultFolder[]> {
    if (!provider.listVaultFolders) return [];
    try {
      return await provider.listVaultFolders();
    } catch (e) {
      // Without the listing there is nothing to subtract, and the provider has
      // already kept the vault folders themselves off the destination list.
      console.warn('[VaultService] Could not list vault folders for backup destinations:', e);
      return [];
    }
  }

  /** Creates a new backup destination folder on a provider. */
  async createBackupDestination(type: string, name: string): Promise<BackupDestination> {
    const provider = this.#storage.get(type);
    if (!provider.createBackupDestination) {
      throw new Error(`Provider '${type}' does not support folder creation`);
    }
    return provider.createBackupDestination(name);
  }

  /** Connects to a storage provider by type and sets the vault directory. */
  async connectProvider(type: string, options?: ConnectOptions): Promise<void> {
    const provider = this.#storage.get(type);
    let dir: FileSystemDirectoryHandle;
    try {
      dir = await provider.connect(options);
    } catch (e) {
      console.error(`[VaultService] Failed to connect provider "${type}":`, e);
      return;
    }

    const initialized = await this.#hasVaultJson(dir);
    const perm = await dir.queryPermission({ mode: 'readwrite' });
    const info = initialized ? await this.readVaultInfo(dir) : null;
    this.vault.set({
      dir: {
        initialized,
        handle: dir,
        permission: perm === 'granted',
      },
      providerType: type,
      type: (info?.type as VaultType) ?? 'dox',
    });
  }

  /** User picks local folder. Must be called from a user gesture (click). */
  async pickVaultDirectory(): Promise<void> {
    return this.connectProvider('local');
  }

  // ---------------------------------------------------------------------------
  // Primary-store vault management
  // ---------------------------------------------------------------------------

  /**
   * Creates a new vault: one folder, named after the vault, inside
   * `parentPath` when the user chose a location or the store's default folder
   * otherwise. On a native shell that folder *is* the vault.
   */
  async createVault(name: string, type: VaultType = 'dox', parentPath?: string): Promise<void> {
    this.#pendingVaultName = name;
    this.#pendingVaultType = type;
    const provider = this.#storage.getPrimaryProvider();
    const dir = await provider.connect({ name, parentPath });

    this.vault.set({
      dir: { initialized: false, handle: dir, permission: true },
      providerType: provider.type,
      type,
    });
  }

  /**
   * Connects a backup destination and links it to the current vault.
   *
   * `destination` names a folder on the provider that *holds* backups — it is
   * a container, not a vault. The vault's files go into a subfolder of it named
   * after the vault, so the same folder can take the backups of several vaults
   * and picking it twice never mixes two vaults' files into one directory.
   * Without a destination the provider falls back to its default folder, which
   * is then treated as the container in exactly the same way.
   */
  async addBackup(type: string, destination?: BackupDestination): Promise<void> {
    const vaultId = this.#openVaultId();
    const provider = this.#storage.get(type);
    const destinationDir = await provider.connect(
      destination ? { folderId: destination.id, name: destination.name, path: destination.path } : undefined,
    );

    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const vault = this.vault();
    if (!vault?.dir?.handle) return;

    const backupDir = await resolveBackupFolder(destinationDir, vault.dir.handle, dir =>
      this.readVaultInfo(dir),
    );
    const backupConfig = {
      ...provider.serialize(backupDir),
      // Kept for display only: which folder the user picked. Nothing addresses
      // the backup through it — the serialized config already names the vault's
      // own subfolder.
      destinationName: destinationDir.name,
    };

    const { type: vType, config: vConfig } = this.#serializeCurrentVault(vault.dir.handle);
    let idx = this.#findIdbVaultIndex(idbVaults, vType, vConfig);
    if (idx === -1) {
      idbVaults.push({ providerType: vType, providerConfig: vConfig, backups: [] });
      idx = idbVaults.length - 1;
    }

    const backups = idbVaults[idx].backups ?? [];
    const existing = backups.findIndex(b => b.providerType === type && provider.isSameVault(b.providerConfig, backupConfig));
    if (existing === -1) {
      backups.push({ providerType: type, providerConfig: backupConfig });
    }
    idbVaults[idx].backups = backups;
    await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);

    // Store the cloud provider's refresh token so activateStoredToken can find it later
    const tokenKey = this.#getBackupTokenKey({ providerType: type, providerConfig: backupConfig });
    if (tokenKey && this.#masterKey()) {
      if (provider instanceof GoogleStorageProvider) {
        await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
      } else if (provider instanceof DropboxStorageProvider) {
        await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
      } else if (provider instanceof OneDriveStorageProvider) {
        await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
      }
    }

    // Register the new engine so the dialog reflects it. The caller kicks off
    // the first sync via runBackup(type); later runs stay on demand. Always
    // from an empty manifest: one stored for this provider describes whatever
    // folder it last synced, and against a different folder it reads every
    // file as deleted there.
    await this.#backup.addEngine(
      vault.dir.handle,
      vaultId,
      { providerType: type, providerConfig: backupConfig },
      { resetManifest: true, sync: this.#syncOptions() },
    );
  }

  /**
   * Removes a backup from the current vault by provider type.
   *
   * Also forgets the login behind it, on this device only: the provider's
   * session and the encrypted refresh token stored for that destination. The
   * grant itself is not revoked at the provider — other vaults may back up to
   * the same account, and revoking there would cut them off too.
   */
  async removeBackup(type: string): Promise<void> {
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const vault = this.vault();
    if (!vault?.dir?.handle) return;

    const { type: vType, config: vConfig } = this.#serializeCurrentVault(vault.dir.handle);
    const idx = this.#findIdbVaultIndex(idbVaults, vType, vConfig);
    if (idx === -1) return;

    const all = idbVaults[idx].backups ?? [];
    const removed = all.filter(b => b.providerType === type);
    idbVaults[idx].backups = all.filter(b => b.providerType !== type);
    await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
    await this.#backup.removeEngine(type);

    const provider = this.#storage.get(type);
    provider.signOut?.();
    for (const backup of removed) {
      const tokenKey = this.#getBackupTokenKey(backup);
      if (tokenKey) await provider.deleteStoredToken?.(tokenKey);
    }
  }

  /** Returns configured backups for the current vault. */
  async getBackups(): Promise<VaultBackup[]> {
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const vault = this.vault();
    if (!vault?.dir?.handle) return [];

    const { type, config } = this.#serializeCurrentVault(vault.dir.handle);
    const idx = this.#findIdbVaultIndex(idbVaults, type, config);
    return idx !== -1 ? (idbVaults[idx].backups ?? []) : [];
  }

  // ---------------------------------------------------------------------------
  // Vault sharing (provider-agnostic — Google Drive, Dropbox)
  // ---------------------------------------------------------------------------

  /**
   * Returns the first configured backup that supports sharing (Google or
   * Dropbox), along with a provider-opaque `folderId` that the caller treats
   * as identifier-only. For Google this is the Drive file ID; for Dropbox it
   * is the folder path used in `restoreFromBackup` and the QR payload.
   */
  async getShareableBackup(): Promise<{ providerType: 'google' | 'dropbox'; folderId: string } | null> {
    const backups = await this.getBackups();
    for (const b of backups) {
      if (b.providerType === 'google') {
        const folderId = b.providerConfig['folderId'] as string | undefined;
        if (folderId) return { providerType: 'google', folderId };
      }
      if (b.providerType === 'dropbox') {
        const folderPath = b.providerConfig['folderPath'] as string | undefined;
        if (folderPath) return { providerType: 'dropbox', folderId: folderPath };
      }
    }
    return null;
  }

  /**
   * Shares the vault's cloud backup folder with the given email, and returns
   * the share that was granted.
   *
   * The return value matters: `listVaultShares` is a second round trip that can
   * fail on its own, and a caller that refreshed its list from scratch would
   * then show nothing at all for a grant that did go through. Null only where
   * the provider cannot name the share it just made.
   */
  async shareVault(email: string, role: 'reader' | 'writer'): Promise<VaultShare | null> {
    const backup = await this.getShareableBackup();
    if (!backup) throw new Error('No shareable cloud backup configured');
    if (backup.providerType === 'google') {
      const provider = this.#storage.get('google') as GoogleStorageProvider;
      return provider.shareVaultFolder(backup.folderId, email, role);
    }
    if (backup.providerType === 'dropbox') {
      const provider = this.#storage.get('dropbox') as DropboxStorageProvider;
      const config = await this.#getBackupConfig('dropbox');
      if (!config) throw new Error('No Dropbox backup configured');
      const updated = await provider.shareVaultFolder(config, email, role);
      await this.#persistBackupConfig('dropbox', updated);
      // Dropbox membership is asynchronous: the invitee only appears once the
      // folder-share job settles, so the listing is the honest source here.
      return null;
    }
    return null;
  }

  /** Lists current shares for the vault's cloud backup folder. */
  async listVaultShares(): Promise<VaultShare[]> {
    const backup = await this.getShareableBackup();
    if (!backup) return [];
    if (backup.providerType === 'google') {
      const provider = this.#storage.get('google') as GoogleStorageProvider;
      return provider.listVaultShares(backup.folderId);
    }
    if (backup.providerType === 'dropbox') {
      const provider = this.#storage.get('dropbox') as DropboxStorageProvider;
      const config = await this.#getBackupConfig('dropbox');
      if (!config) return [];
      return provider.listVaultShares(config);
    }
    return [];
  }

  /** Revokes a share. Provider context comes from the share record. */
  async revokeVaultShare(share: VaultShare): Promise<void> {
    if (share.providerType === 'google') {
      const backup = await this.getShareableBackup();
      if (!backup || backup.providerType !== 'google') {
        throw new Error('No Google Drive backup configured');
      }
      const provider = this.#storage.get('google') as GoogleStorageProvider;
      await provider.revokeVaultShare(backup.folderId, share.id);
      return;
    }
    if (share.providerType === 'dropbox') {
      const provider = this.#storage.get('dropbox') as DropboxStorageProvider;
      const config = await this.#getBackupConfig('dropbox');
      if (!config) throw new Error('No Dropbox backup configured');
      await provider.revokeVaultShare(config, share);
    }
  }

  async #getBackupConfig(providerType: string): Promise<import('./storage/storage-provider').ProviderConfig | null> {
    const backups = await this.getBackups();
    return backups.find((b) => b.providerType === providerType)?.providerConfig ?? null;
  }

  async #persistBackupConfig(
    providerType: string,
    config: import('./storage/storage-provider').ProviderConfig,
  ): Promise<void> {
    const vault = this.vault();
    if (!vault?.dir?.handle) return;
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const { type, config: vConfig } = this.#serializeCurrentVault(vault.dir.handle);
    const idx = this.#findIdbVaultIndex(idbVaults, type, vConfig);
    if (idx === -1) return;
    const backups = idbVaults[idx].backups ?? [];
    const bIdx = backups.findIndex((b) => b.providerType === providerType);
    if (bIdx === -1) return;
    backups[bIdx] = { ...backups[bIdx], providerConfig: config };
    idbVaults[idx].backups = backups;
    await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
  }

  /**
   * True when this vault can issue invites: it has to be open, opened by its
   * owner, and still hold a live owner slot.
   *
   * The owner-slot check is a safety net, not a permission check. Writing a
   * recipient slot into a vault that has no owner slot would leave nothing for
   * the passphrase to unwrap — the owner would be locked out of their own
   * vault. Every vault this build opens has one, so in practice this only
   * guards against a damaged `vault.json`.
   */
  canShareWithRecipient(): boolean {
    return (
      !!this.#vault && this.#role() === 'owner' && !!this.#signer && passphraseSlots(this.#vault).length > 0
    );
  }

  /**
   * The fingerprint of the open vault's owner key, for the invite QR code: the
   * recipient checks the key it finds in `vault.json` against it. Null while no
   * vault is open.
   */
  async ownerKeyFingerprint(): Promise<string | null> {
    return this.#ownerKey ? ownerKeyFingerprint(this.#ownerKey) : null;
  }

  // ---------------------------------------------------------------------------
  // Share invites (key slots)
  // ---------------------------------------------------------------------------

  /**
   * Issues a share invite for a join request: a new key slot holding this
   * vault's DEK wrapped to the public key the recipient's device sent.
   *
   * Nothing secret comes out of this. The invite that names the slot can be
   * sent any way at all: the slot opens only with the private key that never
   * left the recipient's device. A request whose key already has a live slot
   * gets that slot back rather than a second one.
   *
   * Granting their cloud account access to the backup folder is what lets them
   * *reach* the vault; this is what lets them *decrypt* it. Both are needed,
   * and they are separate steps.
   */
  async createInvite(
    request: ParsedJoinRequest,
    opts: { role: 'reader' | 'writer'; label?: string },
  ): Promise<{ slotId: string }> {
    this.#assertOwner();
    const signer = this.#signer;
    const rawDek = this.#rawDek;
    if (!rawDek || !signer || !this.#vault) throw new Error('Vault must be unlocked to issue an invite');
    if (!passphraseSlots(this.#vault).length) {
      throw new Error('This vault has no owner key slot');
    }

    const label = opts.label?.trim() || request.label;
    let slotId = '';
    await this.#updateVaultInfoOnDisk(async (info) => {
      const existing = recipientSlots(info).find((s) => sameRecipientKey(s.recipientKey, request.key));
      if (existing) {
        slotId = existing.id;
        return info;
      }
      const slot = await signSlot(
        signer,
        info,
        await createRecipientSlot(this.#crypto, rawDek, request.key, { role: opts.role, label }),
      );
      slotId = slot.id;
      return { ...info, keys: mergeKeySlots(info.keys, [slot]) };
    });
    return { slotId };
  }

  /**
   * Withdraws an invite, and moves the vault to a new key.
   *
   * What this does: the slot becomes a tombstone, and the vault switches to a
   * new DEK ("new key for new data"). The owner's slot and every remaining
   * recipient slot are wrapped again for the new DEK, so nobody else needs a
   * new invite; the old DEK goes into `retiredKeys`, wrapped under the new one,
   * so current members still read every older file. Nothing is re-encrypted or
   * re-uploaded. Anything written from now on is out of the revoked person's
   * reach, even if they kept the old `vault.json` and still reach the folder.
   *
   * What it cannot do: take back what they already had. Every file written
   * before the switch is still under the old DEK, which their device may hold;
   * so is their synced copy, and any older revision a cloud keeps. Cutting
   * their cloud access (`revokeVaultShare`) stops them receiving anything new.
   */
  async revokeInvite(slotId: string): Promise<void> {
    this.#assertOwner();
    const target = this.#vault?.keys.find((s) => s.id === slotId && s.kind === 'recipient');
    if (!target || target.revokedAt) return;
    await this.#rekey(new Set([slotId]));
  }

  /**
   * Moves the vault to a new DEK, tombstoning the recipient slots in `revoke`
   * on the way. Owner only, and needs the owner's passphrase in memory (every
   * owner unlock has it), since the owner slot is wrapped again under it.
   */
  async #rekey(revoke: ReadonlySet<string>): Promise<void> {
    const signer = this.#signer;
    const signingKey = this.#signingKey;
    const oldDek = this.#rawDek;
    const passphrase = this.#unlockSecret;
    const current = this.#vault;
    if (!signer || !signingKey || !oldDek || !passphrase || !current) {
      throw new Error('Vault must be unlocked by its owner');
    }

    const { rawKey: newDek } = await this.#crypto.generateDek();
    const keyId = newKeyId();
    const now = new Date().toISOString();
    let ownerSlotId = '';

    const next = await this.#updateVaultInfoOnDisk(async (info) => {
      const ctx = { id: info.id, keyId };
      const proven = await this.#resolveWithPassphrase(info, passphrase);
      const owner = await signSlot(
        signer,
        ctx,
        await createPassphraseSlot(this.#crypto, newDek, signingKey, passphrase, this.#kdfParams),
      );
      ownerSlotId = owner.id;
      const others = info.keys.filter((s) => s.id !== proven.slot.id);
      const keys = [owner, ...(await this.#rewrapSlots(signer, ctx, newDek, others, revoke, now))];
      const retiredKeys = await retireKeys(
        this.#crypto,
        newDek,
        { id: info.keyId, rawDek: oldDek },
        this.#retiredDeks,
        now,
      );
      const meta = { ...info, keyId, retiredKeys };
      return { ...meta, keys, metaSig: await signMeta(signer, meta) };
    });

    this.#retiredDeks = [{ id: current.keyId, rawDek: oldDek, retiredAt: now }, ...this.#retiredDeks.filter((k) => k.id !== current.keyId)];
    await this.#useDek(newDek, next.id);
    this.#activeSlotId.set(ownerSlotId);
    await this.#restoreCloudTokens();
    await this.#initializeBackupsIfConfigured();
  }

  /**
   * `slots` for a new DEK: a recipient's wrapped again, unless it is in `revoke`,
   * and a tombstone for everything else, an owner slot included.
   */
  async #rewrapSlots(
    signer: CryptoKey,
    ctx: { id: string; keyId: string },
    newDek: ArrayBuffer,
    slots: VaultKeySlot[],
    revoke: ReadonlySet<string>,
    now: string,
  ): Promise<VaultKeySlot[]> {
    const keys: VaultKeySlot[] = [];
    for (const slot of slots) {
      if (slot.kind === 'recipient' && !slot.revokedAt && !revoke.has(slot.id)) {
        const live = slot as LiveRecipientKeySlot;
        const opts = live.label !== undefined ? { role: live.role, label: live.label } : { role: live.role };
        const wrapped = await createRecipientSlot(this.#crypto, newDek, live.recipientKey, opts, live);
        keys.push(await signSlot(signer, ctx, wrapped));
      } else {
        keys.push(await signSlot(signer, ctx, tombstoneOf(slot, slot.revokedAt ?? now)));
      }
    }
    return keys;
  }

  /**
   * Puts two copies of `vault.json` together that moved to different keys on two
   * devices, neither knowing of the other (`docs/vault.md`, "Two keys at once").
   *
   * Neither key can simply win: whoever was revoked on one device may hold the
   * other device's key. So the vault moves to a third one, under which both are
   * retired. Everything written on either side stays readable, and what either
   * side revoked is revoked.
   *
   * Only while the owner has the vault open. It takes their passphrase to open
   * both copies; when it was changed on one side only, they stay apart.
   */
  readonly #mergeFork: ForkMerger = async (a, b) => {
    const signer = this.#signer;
    const signingKey = this.#signingKey;
    const passphrase = this.#unlockSecret;
    if (this.#role() !== 'owner' || !signer || !signingKey || !passphrase) {
      throw new VaultKeyMismatchError(a.keyId, b.keyId);
    }
    const open = async (info: VaultInfo) => {
      const found = await this.#signedSlotFor(info.keys, passphrase);
      if (!found) throw new VaultKeyMismatchError(a.keyId, b.keyId);
      const { rawDek } = found.opened;
      return { slotId: found.slot.id, rawDek, retired: await openRetiredKeys(this.#crypto, rawDek, info) };
    };
    const [openA, openB] = [await open(a), await open(b)];

    const { rawKey: newDek } = await this.#crypto.generateDek();
    const now = new Date().toISOString();
    const ctx = { id: a.id, keyId: newKeyId() };
    const owner = await createPassphraseSlot(this.#crypto, newDek, signingKey, passphrase, this.#kdfParams);
    const replaced = new Set([openA.slotId, openB.slotId]);
    const others = mergeKeySlots(a.keys, b.keys).filter((s) => !replaced.has(s.id));

    const older = new Map([...openA.retired, ...openB.retired].map((k) => [k.id, k]));
    older.set(b.keyId, { id: b.keyId, rawDek: openB.rawDek, retiredAt: now });
    const newestFirst = [...older.values()].sort((x, y) => y.retiredAt.localeCompare(x.retiredAt));
    const meta: VaultInfo = {
      ...((b.renamedAt ?? '') > (a.renamedAt ?? '') ? b : a),
      keyId: ctx.keyId,
      retiredKeys: await retireKeys(this.#crypto, newDek, { id: a.keyId, rawDek: openA.rawDek }, newestFirst, now),
    };
    return {
      ...meta,
      keys: [
        await signSlot(signer, ctx, owner),
        ...(await this.#rewrapSlots(signer, ctx, newDek, others, new Set(), now)),
      ],
      metaSig: await signMeta(signer, meta),
    };
  };

  /**
   * `info`, read from the open vault's folder, merged with what this session
   * holds. When that took a new key, it is on disk before anything uses it.
   */
  async #mergeWithOpen(open: VaultInfo, info: VaultInfo, ownerKey: OwnerPublicKey): Promise<VaultInfo> {
    const merged = await mergeVaultInfos(open, info, ownerKey, this.#mergeFork);
    const handle = this.vault()?.dir?.handle;
    if (merged.keyId !== open.keyId && merged.keyId !== info.keyId && handle) {
      await this.#writeJsonRaw(await handle.getFileHandle('vault.json', { create: false }), merged);
      await this.#copyVaultInfo(handle, merged);
    }
    return merged;
  }

  /** Makes `rawDek` (with {@link #retiredDeks}) the key the open vault reads and writes with. */
  async #useDek(rawDek: ArrayBuffer, vaultId: string): Promise<void> {
    this.#rawDek = rawDek;
    this.#cipher = await VaultCipher.create(
      rawDek,
      vaultId,
      this.#retiredDeks.map((k) => k.rawDek),
    );
    this.#masterKey.set(this.#cipher.key('doc'));
  }

  // ---------------------------------------------------------------------------
  // Join requests (the recipient's side)
  // ---------------------------------------------------------------------------

  /**
   * Makes the key pair for a join request on this device, the private half
   * wrapped under `passphrase`, and returns what the request shows: the public
   * key and its check code. The recipient sends the request to the owner and
   * keeps `passphrase`: it is what opens the shared vault on this device.
   */
  async createJoinKey(passphrase: string): Promise<JoinKeyView> {
    if (!passphrase) throw new Error('Passphrase must not be empty');
    const made = await createRecipientKey(this.#crypto, passphrase, this.#kdfParams);
    const { stored } = made;
    const keys = await this.#storedRecipientKeys(true);
    await this.#kv.set(RECIPIENT_KEYS_KEY, [...keys, stored]);
    this.#freshRecipientKey = { ...made, passphrase };
    return { publicKey: stored.publicKey, checkCode: await recipientCheckCode(stored.publicKey), createdAt: stored.createdAt };
  }

  /** The join requests this device has made, newest first. */
  async joinKeys(): Promise<JoinKeyView[]> {
    const keys = await this.#storedRecipientKeys();
    const views = await Promise.all(
      keys.map(async (k) => ({ publicKey: k.publicKey, checkCode: await recipientCheckCode(k.publicKey), createdAt: k.createdAt })),
    );
    return views.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  /** Whether the join request just made in this session can be used without asking for its passphrase. */
  hasFreshJoinKey(): boolean {
    return !!this.#freshRecipientKey;
  }

  /**
   * The recipient keys in this device's storage. Storage that cannot be read
   * gives none, which is right for an unlock: the copies in the vault's folder
   * stand in. `strict` is for a caller that writes the list back. Taken for
   * empty, a list that could not be read would be replaced by the one key
   * being added, and the keys to every other shared vault would be gone.
   */
  async #storedRecipientKeys(strict = false): Promise<StoredRecipientKey[]> {
    const read = this.#kv.get<unknown>(RECIPIENT_KEYS_KEY);
    const raw = await (strict ? read : read.catch(() => null));
    return Array.isArray(raw) ? raw.filter(isStoredRecipientKey) : [];
  }

  /**
   * Keeps the recipient key that opened the vault in both of its places: the
   * app's storage, which may have been cleared, and the vault folder. The vault
   * is open either way, so a failure is not one of the unlock.
   */
  async #keepShareKey(
    dir: FileSystemDirectoryHandle,
    { stored, kek }: OpenedRecipientKey,
    vaultId: string,
    ownerKey: OwnerPublicKey,
  ): Promise<void> {
    try {
      const keys = await this.#storedRecipientKeys(true);
      const others = keys.filter((k) => !sameRecipientKey(k.publicKey, stored.publicKey));
      const isKept = keys.some((k) => k.wrappedPrivateKey.data === stored.wrappedPrivateKey.data);
      if (!isKept) await this.#kv.set(RECIPIENT_KEYS_KEY, [...others, storedKeyOf(stored)]);
    } catch (e) {
      console.warn('[VaultService] Could not store the share key:', e);
    }
    try {
      await saveShareKeyCopy(this.#crypto, dir, stored, kek, vaultId, ownerKey);
    } catch (e) {
      console.warn('[VaultService] Could not keep a copy of the share key:', e);
    }
  }

  /**
   * True when the owner can replace the passphrase: the vault is open by its
   * owner and has a passphrase slot to replace. Same precondition as issuing an
   * invite.
   */
  canChangePassphrase(): boolean {
    return this.canShareWithRecipient();
  }

  /**
   * Replaces the owner's passphrase without touching a single encrypted file.
   *
   * The new passphrase wraps the same DEK in a new slot and the old slot is
   * tombstoned: its wrapped DEK and salt are deleted, so the old passphrase
   * unwraps nothing in any `vault.json` written from now on (a copy taken
   * before the change still opens with it — the DEK itself is unchanged).
   * Every recipient invite keeps working, which is the point of the
   * indirection — under the old format this operation would have meant
   * re-encrypting the whole vault and re-issuing every share.
   *
   * The device PIN wrapped the old passphrase, so it is dropped and has to be
   * set again.
   */
  async changePassphrase(current: string, next: string): Promise<void> {
    this.#assertOwner();
    const signer = this.#signer;
    if (!this.#rawDek || !this.#vault || !signer || !this.#signingKey) throw new Error('Vault must be unlocked');
    if (!next) throw new Error('New passphrase must not be empty');

    // Prove the current passphrase before letting it be replaced. Throws on a
    // mismatch, which is the whole point.
    const proven = await this.#resolveWithPassphrase(this.#vault, current);
    const replaced = proven.slot;

    const slot = await signSlot(
      signer,
      this.#vault,
      await createPassphraseSlot(this.#crypto, this.#rawDek, this.#signingKey, next, this.#kdfParams),
    );
    const tomb = await signSlot(signer, this.#vault, tombstoneOf(replaced, new Date().toISOString()));
    await this.#updateVaultInfoOnDisk((info) => ({
      ...info,
      keys: mergeKeySlots(info.keys, [slot, tomb]),
    }));

    this.#unlockSecret = next;
    this.#activeSlotId.set(slot.id);
    // The PIN wraps a secret that no longer opens anything. The passphrase is
    // changed by now, on disk and in this session: failing here would report
    // the change as failed, and the user would go on with the old one. A PIN
    // that stays unlocks nothing and is refused like a wrong one.
    await this.disableQuickUnlock().catch((e) =>
      console.warn('[VaultService] Could not remove the PIN of the replaced passphrase:', e),
    );
  }

  /**
   * Read-modify-write of `vault.json`.
   *
   * Reads from disk rather than from memory because a sync may have merged in
   * slots this session never saw, and folds this session's own view back in on
   * top: two devices editing the slot list must not erase each other. Both go
   * through the owner-key check (`mergeVaultInfos`), so whatever unsigned a
   * sync left on disk is dropped rather than written back. The write bypasses
   * the read-only guard: only the owner changes `vault.json`, but a repair of
   * the local copy must not depend on the role.
   *
   * The copy on disk goes through the format check first: a sync may have
   * brought in a `vault.json` written by a newer LOX, and rewriting that in
   * this build's format would downgrade it for every device.
   *
   * Refused when the vault moved to another key since this session unlocked. What
   * the callers wrap and sign is for the key they hold: a new passphrase would
   * not open the vault, and a re-key would undo the other one.
   */
  #updateVaultInfoOnDisk(
    mutate: (info: VaultInfo) => VaultInfo | Promise<VaultInfo>,
  ): Promise<VaultInfo> {
    // Read, change and write as one step: a sync that merges `vault.json` in
    // between would have its slots overwritten by this write, or this change
    // by its own.
    return this.#counted(() => this.#writeLock.run(async () => {
      const handle = this.vault()?.dir?.handle;
      const ownerKey = this.#ownerKey;
      if (!handle || !ownerKey) throw new Error('No active vault');

      const fh = await handle.getFileHandle('vault.json', { create: false });
      const onDisk: unknown = JSON.parse(await (await fh.getFile()).text());
      assertSupportedVaultFormat(onDisk);
      const open = this.#vault ?? onDisk;
      const base = await mergeVaultInfos(open, onDisk, ownerKey).catch((e) => {
        throw e instanceof VaultKeyMismatchError ? new Error(KEY_CHANGED, { cause: e }) : e;
      });
      if (base.keyId !== open.keyId) throw new Error(KEY_CHANGED);

      const next = await mutate(base);
      await this.#writeJsonRaw(fh, next);
      this.#adoptVaultInfo(next);
      await this.#copyVaultInfo(handle, next);
      await this.#removeTempsOlderThan(handle, 'vault.json');
      return next;
    }));
  }

  /**
   * Set for a session that found the copy of `vault.json` ahead of the file and
   * could not take it over (see {@link #adoptLaterCopy}): the copy is then left
   * as it is, since it holds what nothing else does.
   */
  #copyIsAhead = false;

  /** Keeps the second copy of `vault.json` equal to `info`. A vault without it still works. */
  async #copyVaultInfo(dir: FileSystemDirectoryHandle, info: VaultInfo): Promise<void> {
    if (this.#copyIsAhead) return;
    try {
      await saveVaultInfoCopy(dir, info);
    } catch (e) {
      console.warn('[VaultService] Could not keep a copy of vault.json:', e);
    }
  }

  /**
   * Takes over what the copy of `vault.json` has and the file itself lacks,
   * before the copy is made equal to the file.
   *
   * The copy follows every change of `vault.json`, so it is only ahead when
   * `vault.json` was put back to an earlier state: by a sync client, by a
   * backup of the folder, or by hand. Making the copy equal to that would lose
   * what was changed since. After a re-key it is the only wrapped copy of the
   * key every document written since is encrypted with.
   *
   * Only what the owner signed counts and a merge never brings a revoked slot
   * back, so an old or an altered copy changes nothing here.
   *
   * When the copy cannot be taken over, both files are left as they are for
   * this session: its key is one these credentials do not open, it revokes the
   * slot that just opened the vault, or the two hold keys that do not know
   * each other. The vault is open either way, with what did open it.
   */
  async #adoptLaterCopy(
    handle: FileSystemDirectoryHandle,
    credentials: VaultCredentials,
  ): Promise<void> {
    const open = this.#vault;
    const ownerKey = this.#ownerKey;
    if (!open || !ownerKey) return;
    const copy = await readVaultInfoCopy(handle);
    if (!copy || copy.id !== open.id) return;
    // A copy the owner did not sign is nothing to keep.
    if (!(await checkVaultInfo(copy, ownerKey).catch(() => null))) return;
    try {
      const merged = await mergeVaultInfos(open, copy, ownerKey);
      if (sameVaultInfo(merged, open)) return;
      const primary = await handle.getFileHandle('vault.json', { create: false });
      if (merged.keyId !== open.keyId) {
        // A later key. In memory first: if the write fails, this session still
        // reads and writes with it, and the copy that holds it stays.
        const resolved = await this.#resolveVaultKey(merged, credentials);
        this.#adoptVaultInfo(resolved.info);
        await this.#adoptResolvedKey(resolved);
        await this.#writeLock.run(() => this.#writeJsonRaw(primary, copy));
      } else {
        const active = this.#activeSlotId();
        if (!merged.keys.some((s) => s.id === active && isLiveSlot(s))) {
          throw new Error('The copy revokes the slot that opened the vault');
        }
        // Only the owner's unlock can sign an owner slot again whose signature
        // is damaged. Anyone else writes nothing that would be without one.
        if (this.#role() !== 'owner' && !passphraseSlots(merged).length) {
          throw new Error('The merged vault.json would have no owner slot');
        }
        await this.#writeLock.run(() => this.#writeJsonRaw(primary, merged));
        this.#adoptVaultInfo(merged);
      }
      console.warn('[VaultService] vault.json was behind its copy and took over what the copy has.');
    } catch (e) {
      this.#copyIsAhead = true;
      console.warn(
        '[VaultService] vault.json is behind its copy, which could not be taken over. Both are kept:',
        e,
      );
    }
  }

  /**
   * What the copy of `vault.json` and `info` say together, when that is more
   * than `info`, which did not open with the credentials given. Null otherwise.
   * See {@link #adoptLaterCopy}: the passphrase may be the one of the later copy.
   */
  async #copyAheadOf(dir: FileSystemDirectoryHandle, info: VaultInfo): Promise<VaultInfo | null> {
    try {
      const copy = await readVaultInfoCopy(dir);
      if (!copy || copy.id !== info.id) return null;
      const ownerKey = (await this.#pinnedOwnerKey(info.id)) ?? publicOf(info.ownerKey);
      const [checked, merged] = await Promise.all([
        checkVaultInfo(info, ownerKey),
        mergeVaultInfos(info, copy, ownerKey),
      ]);
      return sameVaultInfo(merged, checked) ? null : merged;
    } catch {
      return null;
    }
  }

  /** Makes `info` (already checked) the open vault's state. */
  #adoptVaultInfo(info: VaultInfo): void {
    this.#vault = info;
    this.#keySlots.set(info.keys);
  }

  /**
   * Adopts a `vault.json` a sync brought in. When it is a later key generation
   * (the owner revoked someone on another device), this device's DEK is
   * retired: the secret that unlocked the session is tried against the new
   * slots, so a member who still has access carries on without noticing. One
   * who does not — the revoked recipient, or an owner whose passphrase changed
   * elsewhere — is locked out, with {@link lockReason} saying why.
   */
  async #adoptSynced(merged: VaultInfo): Promise<void> {
    const before = this.#vault;
    if (!before || merged.keyId === before.keyId) {
      this.#adoptVaultInfo(merged);
      return;
    }
    const secret = this.#unlockSecret;
    try {
      if (!secret) throw new Error('No secret to follow the key change with');
      const credentials: VaultCredentials =
        this.#role() === 'owner' ? { type: 'passphrase', passphrase: secret } : { type: 'recipient', passphrase: secret };
      const resolved = await this.#resolveVaultKey(merged, credentials);
      this.#adoptVaultInfo(resolved.info);
      await this.#adoptResolvedKey(resolved);
      await this.#handleCloudTokenActivation(this.vault()!.dir.handle).catch(() => undefined);
      await this.#initializeBackupsIfConfigured();
    } catch (e) {
      // No key was derived, so nothing is known about the new slots. The
      // session goes on with the key it has, and the next refresh tries again.
      if (e instanceof KeyDerivationError) throw e;
      console.warn('[VaultService] The vault moved to a key this session cannot open; locking:', e);
      const reason = e instanceof VaultAccessEndedError ? 'access-ended' : 'key-changed';
      this.logout();
      this.#lockReason.set(reason);
      throw e;
    }
  }

  /** Takes over the key state of a resolved unlock: DEK, retired keys, signer, role. */
  async #adoptResolvedKey(resolved: ResolvedVaultKey): Promise<void> {
    this.#ownerKey = resolved.ownerKey;
    this.#retiredDeks = await openRetiredKeys(this.#crypto, resolved.rawDek, resolved.info);
    await this.#useDek(resolved.rawDek, resolved.info.id);
    if (resolved.signingKey) {
      this.#signingKey = resolved.signingKey;
      this.#signer = await importSigner(resolved.signingKey);
    }
    this.#unlockSecret = resolved.secret;
    this.#role.set(resolved.role);
    this.#activeSlotId.set(resolved.slot.id);
    if (resolved.role !== 'owner') this.#isShared.set(true);
  }

  /**
   * Gives the open vault a new name.
   *
   * Only the label in `vault.json` changes. The vault's folder, its backup
   * subfolders and its id stay as they are — they are where and which vault
   * this is, not what it is called — so quick unlock, backups and shares carry
   * on untouched. `renamedAt` lets the next sync carry the new name to every
   * other copy of the vault.
   */
  async renameVault(name: string): Promise<void> {
    this.#assertOwner();
    const trimmed = name.trim();
    if (!trimmed) throw new Error('dox.app.settings.rename.error-empty');
    if (trimmed === this.#vault?.name) return;
    const signer = this.#signer;
    if (!signer) throw new Error('Vault must be unlocked by its owner');
    const renamedAt = new Date().toISOString();
    await this.#updateVaultInfoOnDisk(async (info) => {
      const renamed = { ...info, name: trimmed, renamedAt };
      return { ...renamed, metaSig: await signMeta(signer, renamed) };
    });
  }

  /** Throws unless the vault was opened by its owner. */
  #assertOwner(): void {
    if (this.#role() !== 'owner') throw new Error('dox.app.sharing.error-not-owner');
  }

  /** Throws when the vault was opened read-only. */
  #assertWritable(): void {
    if (this.#role() === 'reader') throw new ReadOnlyVaultError();
  }

  /**
   * How the backup engines should treat this vault: pull-only for a reader, and
   * always with a merger and a verifier, since only this service holds the key
   * and the trusted owner key they need. Without both, nothing is let in.
   */
  #syncOptions(): SyncOptions {
    const cipher = this.#cipher;
    const ownerKey = this.#ownerKey;
    return {
      readOnly: this.#role() === 'reader',
      merger: cipher ? new ManifestMerger(cipher, ownerKey, this.#mergeFork) : undefined,
      verifier: cipher && ownerKey ? new VaultFileVerifier(cipher, ownerKey) : REJECT_ALL,
    };
  }


  /**
   * Restores a vault from a backup into the primary store (new-device scenarios).
   *
   * Returns `kind: 'duplicate'` (without copying) when a local vault with the
   * same fingerprint already exists, so the caller can confirm and open the
   * existing copy instead of creating a second one.
   *
   * Throws if the picked source isn't a valid vault directory, or when the copy
   * fails. Nothing of it stays on the device then, and it can be tried again.
   */
  async restoreFromBackup(
    type: string,
    options?: ConnectOptions,
    restore?: { shared?: boolean },
  ): Promise<RestoreResult> {
    const backupProvider = this.#storage.get(type);
    const backupDir = await backupProvider.connect(options);
    return this.restoreFromHandle(type, backupDir, restore);
  }

  /**
   * Folds the key slots of a backup's `vault.json` into the copy already on
   * this device, before anything unlocks it.
   *
   * The case this exists for: a recipient whose vault came down before the
   * owner's invite reached the cloud. Their local copy has no slot for them,
   * and nothing syncs until something unlocks — so a second try with the
   * invite would keep failing against the stale copy.
   *
   * The backup is not trusted for being picked: only what the owner signed is
   * taken (`mergeVaultInfos`), judged by the owner key this device pinned or,
   * before the first unlock, the one the local copy names. Otherwise whoever
   * can write to the backup could tombstone the local copy's slots, or swap the
   * whole file for a made-up later generation, and lock its members out.
   */
  async #takeNewerSlots(localDir: FileSystemDirectoryHandle, backupInfo: VaultInfo): Promise<void> {
    try {
      const local = await this.#readVaultJsonStrict(localDir);
      if (!local || local.id !== backupInfo.id) return;
      assertSupportedVaultFormat(backupInfo);
      const ownerKey = (await this.#pinnedOwnerKey(local.id)) ?? publicOf(local.ownerKey);
      const next = await mergeVaultInfos(local, backupInfo, ownerKey);
      if (canonicalJson(next) === canonicalJson(local)) return;
      const fh = await localDir.getFileHandle('vault.json', { create: false });
      await this.#writeJsonRaw(fh, next);
    } catch (e) {
      // The unlock that follows reports anything that matters.
      console.warn('[VaultService] Could not take the newer slots from the backup:', e);
    }
  }

  /**
   * Like `restoreFromBackup`, but uses an already-resolved directory handle
   * instead of prompting the user. Used by the new-vault folder picker when
   * the user accidentally picks an existing vault folder, so they don't see
   * a second picker.
   *
   * `shared` says the backup is someone else's vault, such as one an invite
   * names. It is listed as shared from the start then, not only once it has
   * been opened: until then, deleting it from the list of vaults would
   * otherwise offer to delete the backup too, which is the owner's vault.
   *
   * Refuses a target folder that already holds a vault's data. The copy would
   * replace its `vault.json`, and with it the only key to what is there.
   */
  async restoreFromHandle(
    type: string,
    backupDir: FileSystemDirectoryHandle,
    restore?: { shared?: boolean },
  ): Promise<RestoreResult> {
    const backupProvider = this.#storage.get(type);

    const backupInfo = await this.readVaultInfo(backupDir);
    if (!backupInfo) {
      throw new Error('dox.app.login.connect.error-not-a-vault');
    }

    await this.#clearInterruptedRestores();

    const existing = await this.#findVaultByFingerprint(backupInfo);
    if (existing) {
      await this.#takeNewerSlots(existing.handle, backupInfo);
      return { kind: 'duplicate', handle: existing.handle, name: existing.name };
    }

    const primary = this.#storage.getPrimaryProvider();
    const localDir = await primary.connect({ name: backupInfo.name });
    // Before anything is noted or written: a folder of that name may have been
    // there already, and whatever cleans up after a failed or an interrupted
    // restore must never find another vault in it.
    const before = await this.#assertNoVaultData(localDir, 'restore a vault');
    const wasEmpty = [...before].every(isExternalSyncArtifact);
    const localConfig = primary.serialize(localDir);
    const backup: VaultBackup = { providerType: type, providerConfig: backupProvider.serialize(backupDir) };
    // Noted down first, so that what is left when the app is closed can be
    // found. Not for a folder that held something: what is noted is removed
    // as a whole.
    if (wasEmpty) await this.#noteRestore(primary, localConfig, true);
    try {
      // Raw writes: copying a vault in is how a *new* vault arrives on this
      // device, so it must not be judged against the role of whatever is open now.
      const copied = await copyBackupIntoVault(backupDir, localDir, (handle, data) =>
        this.#writeBinaryRaw(handle, [data]),
      );
      // Both sides are identical right now; say so, or the vault opens as "never
      // backed up" and the first run re-downloads all of it to learn otherwise.
      await this.#backup.seedManifest(vaultIdOf(backupInfo), type, copied);

      const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
      idbVaults.push({
        providerType: primary.type,
        providerConfig: localConfig,
        backups: [backup],
        ...(restore?.shared ? { shared: true } : {}),
      });
      await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
    } catch (e) {
      // The backup still has everything. What cannot be removed now stays noted.
      try {
        if (wasEmpty) {
          await this.#deleteVaultFolder(localDir, primary);
          await this.#noteRestore(primary, localConfig, false);
        } else {
          await this.#removeRestored(localDir, before);
        }
      } catch (cleanup) {
        console.warn('[VaultService] Could not remove an unfinished restore:', cleanup);
      }
      throw e;
    }
    if (wasEmpty) {
      await this.#noteRestore(primary, localConfig, false).catch((e) => {
        console.warn('[VaultService] Could not note the restore as finished:', e);
      });
    }

    const initialized = await this.#hasVaultJson(localDir);
    const info = initialized ? await this.readVaultInfo(localDir) : null;
    this.vault.set({
      dir: { initialized, handle: localDir, permission: true },
      providerType: primary.type,
      type: (info?.type as VaultType) ?? 'dox',
    });

    const tokenKey = this.#getBackupTokenKey(backup);
    const sessionToken = this.#tokenProvider(type)?.sessionRefreshToken;
    if (tokenKey && sessionToken) this.#restoredTokens.set(`${type}:${tokenKey}`, sessionToken);
    return { kind: 'restored', name: backupInfo.name };
  }

  /**
   * Removes what a restore that failed put into `dir`, a folder that was not
   * empty when it started: everything that was not there `before`, and the
   * documents in a `docs` folder that was, since that held none.
   */
  async #removeRestored(dir: FileSystemDirectoryHandle, before: ReadonlySet<string>): Promise<void> {
    for (const name of await entryNames(dir)) {
      if (!before.has(name)) await dir.removeEntry(name, { recursive: true });
    }
    if (!before.has('docs')) return;
    const docs = await dir.getDirectoryHandle('docs', { create: false });
    for (const name of await entryNames(docs)) {
      if (!isExternalSyncArtifact(name)) await docs.removeEntry(name, { recursive: true });
    }
  }

  /** Notes that a restore into the folder `config` names has started, or ended. */
  async #noteRestore(
    provider: StorageProvider,
    config: Record<string, unknown>,
    started: boolean,
  ): Promise<void> {
    const noted = (await this.#kv.get<Record<string, unknown>[]>(RESTORES_KEY)) ?? [];
    const others = noted.filter((c) => !provider.isSameVault(c, config));
    await this.#kv.set(RESTORES_KEY, started ? [...others, config] : others);
  }

  /**
   * Removes what restores left behind when the app was closed in the middle of
   * one. The backup they came from still has everything.
   *
   * Only a folder that never became a vault: `vault.json` is copied last, and
   * opening a vault makes `.lox-copies`. Either of them means the restore did
   * finish, and that a `vault.json` missing now was lost since. Best effort: a
   * folder that cannot be looked at stays noted for the next time.
   */
  async #clearInterruptedRestores(): Promise<void> {
    const provider = this.#storage.getPrimaryProvider();
    const noted = (await this.#kv.get<Record<string, unknown>[]>(RESTORES_KEY)) ?? [];
    for (const config of noted) {
      try {
        const found = await this.#lookupFolder(provider, config);
        if (found.status === 'unreachable') continue;
        if (found.status === 'found' && !(await this.#becameVault(found.handle))) {
          await this.#deleteVaultFolder(found.handle, provider);
        }
        await this.#noteRestore(provider, config, false);
      } catch (e) {
        console.warn('[VaultService] Could not remove an unfinished restore:', e);
      }
    }
  }

  async #lookupFolder(
    provider: StorageProvider,
    config: Record<string, unknown>,
  ): Promise<StoredVaultLookup> {
    if (provider.lookup) return provider.lookup(config);
    try {
      return { status: 'found', handle: await provider.restore(config) };
    } catch (e) {
      if (isNotFoundError(e)) return { status: 'gone' };
      throw e;
    }
  }

  /**
   * Whether a restore into `dir` got as far as `vault.json`. Creating the file
   * leaves an empty one for a moment, which does not count; one with anything in
   * it does, readable or not. Throws when it cannot be looked at.
   */
  async #becameVault(dir: FileSystemDirectoryHandle): Promise<boolean> {
    const names = await entryNames(dir);
    if (names.includes(VAULT_COPIES_DIR)) return true;
    if (!names.includes('vault.json')) return false;
    return (await (await dir.getFileHandle('vault.json', { create: false })).getFile()).size > 0;
  }

  /** Finds an existing local vault that is the given backup's vault (by id; see `vaultIdOf`). */
  async #findVaultByFingerprint(
    backupInfo: VaultInfo,
  ): Promise<{ handle: FileSystemDirectoryHandle; name: string } | null> {
    const vaults = await this.listVaults();
    for (const v of vaults) {
      const info = await this.readVaultInfo(v.handle);
      if (info && isSameVault(info, backupInfo)) {
        return { handle: v.handle, name: info.name || v.name };
      }
    }
    return null;
  }

  /** Migrate legacy IDBVault entries (without providerType) to the provider pattern. */
  #migrateIDBVault(iv: IDBVault): { type: string; config: Record<string, unknown> } {
    if (iv.providerType && iv.providerConfig) {
      return { type: iv.providerType, config: iv.providerConfig };
    }
    return {
      type: 'local',
      config: { vaultHandle: iv.vaultHandle },
    };
  }

  /** Find the index of a vault in the IDB array using the provider's comparison. */
  #findIdbVaultIndex(
    idbVaults: IDBVault[],
    providerType: string,
    config: Record<string, unknown>,
  ): number {
    const provider = this.#storage.get(providerType);
    return idbVaults.findIndex((v) => {
      const { type, config: existingConfig } = this.#migrateIDBVault(v);
      return type === providerType && provider.isSameVault(existingConfig, config);
    });
  }

  /**
   * A config in the provider's canonical form, when it has one. Providers where
   * a vault can only be addressed one way return their config untouched.
   */
  async #canonicalConfig(
    provider: StorageProvider,
    config: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return provider.canonicalizeConfig ? await provider.canonicalizeConfig(config) : config;
  }

  /**
   * Derive provider type and config from a handle by asking each registered
   * provider to serialize it and taking the first that doesn't throw. The
   * primary is tried first: several providers accept structurally similar
   * handles, and mislabelling the vault's own store would orphan its registry
   * entry.
   */
  #serializeCurrentVault(handle: FileSystemDirectoryHandle): { type: string; config: Record<string, unknown> } {
    const primary = this.#storage.getPrimaryProvider();
    const ordered = [primary, ...this.#storage.list().filter((p) => p !== primary)];
    for (const provider of ordered) {
      try {
        const config = provider.serialize(handle);
        return { type: provider.type, config };
      } catch {
        // not this provider
      }
    }
    return { type: 'local', config: this.#storage.get('local').serialize(handle) };
  }

  /**
   * Lists every vault on this device: the ones found by scanning the store's
   * default folder, plus any the registry knows about elsewhere.
   *
   * The second half is what makes user-chosen locations work. A vault the user
   * put on another drive is not under the scanned root, so without the registry
   * it would vanish from this list after a restart. Registry entries whose
   * folder no longer resolves are skipped rather than shown as broken — the
   * user may have moved or deleted the folder themselves.
   *
   * Listing never writes to the disk: the registry's folders are looked up, not
   * restored, because restoring recreates a deleted folder as an empty one. An
   * entry the provider reports `gone` (deleted from a place that is always
   * reachable) is dropped from the registry, so it is not looked for again.
   */
  async listVaults(): Promise<VaultListing[]> {
    const provider = this.#storage.getPrimaryProvider();
    const scanned = (await provider.listVaults?.()) ?? [];

    // The vaults in the store's own folder are listed without the registry.
    // When the app's storage cannot be read, they must still be there to open.
    const idbVaults =
      (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY).catch((e) => {
        console.warn('[VaultService] Could not read the list of vaults in other folders:', e);
        return null;
      })) || [];
    const extra: VaultListing[] = [];
    const gone: Record<string, unknown>[] = [];
    for (const entry of idbVaults) {
      const { type, config: stored } = this.#migrateIDBVault(entry);
      if (type !== provider.type) continue;
      const config = await this.#canonicalConfig(provider, stored);
      // Already covered by the directory scan. Both sides are canonicalized:
      // an entry written when the same folder was addressed by absolute path
      // would otherwise list the vault a second time.
      if (await this.#findListedVault(provider, scanned, config)) continue;
      try {
        let handle: FileSystemDirectoryHandle;
        if (provider.lookup) {
          const found = await provider.lookup(config);
          if (found.status === 'gone') gone.push(stored);
          if (found.status !== 'found') continue;
          handle = found.handle;
        } else {
          handle = await provider.restore(config);
        }
        const info = await this.readVaultInfo(handle);
        if (!info) continue;
        extra.push({
          id: handle.name,
          name: info.name || handle.name,
          type: (info.type as VaultType) ?? 'dox',
          handle,
        });
      } catch {
        // Folder gone, drive unplugged, permission not granted on this run.
      }
    }
    if (gone.length) await this.#forgetIdbVaults(provider, gone);
    return [...scanned, ...extra];
  }

  /**
   * Drops registry entries whose folder was deleted. The registry is read again
   * rather than written back from the copy `listVaults` worked on, so an entry
   * added while it was looking is kept.
   */
  async #forgetIdbVaults(
    provider: StorageProvider,
    configs: Record<string, unknown>[],
  ): Promise<void> {
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const kept = idbVaults.filter((entry) => {
      const { type, config } = this.#migrateIDBVault(entry);
      return type !== provider.type || !configs.some((c) => provider.isSameVault(config, c));
    });
    if (kept.length !== idbVaults.length) {
      await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, kept);
    }
  }

  // ---------------------------------------------------------------------------
  // Choosing where a vault lives
  // ---------------------------------------------------------------------------

  /** True when the platform can offer the user a choice of vault folder. */
  canPickVaultLocation(): boolean {
    const provider = this.#storage.getPrimaryProvider();
    return provider.canPickLocation?.() ?? false;
  }

  /**
   * Asks the user for a folder to keep a vault in, returning its absolute path
   * or `null` if they cancelled. Must be called from a user gesture. Picking is
   * also what grants the app access to that folder.
   */
  async pickVaultLocation(defaultPath?: string): Promise<string | null> {
    const provider = this.#storage.getPrimaryProvider();
    if (!provider.pickLocation) throw new Error('This platform cannot pick folders');
    return provider.pickLocation(defaultPath);
  }

  /** Where new vaults go when the user doesn't choose a location. */
  async getDefaultVaultLocation(): Promise<StorageLocation | null> {
    const provider = this.#storage.getPrimaryProvider();
    if (!provider.describeRoot) return null;
    try {
      return await provider.describeRoot();
    } catch (e) {
      console.warn('[VaultService] Could not describe the default vault location:', e);
      return null;
    }
  }

  /**
   * Adopts an existing vault folder at an absolute path the user just granted:
   * verifies it holds a vault, registers it, and opens it.
   *
   * A folder that is already in this device's vault list is reported back as
   * `duplicate` without being registered or opened — the same vault must never
   * end up on the list twice, whether the user picked it from the default root
   * (where the folder scan already found it) or re-picked one they had adopted
   * before. The listing's own handle comes back with it so the caller can open
   * the entry that exists instead.
   */
  async openVaultFolder(absolutePath: string): Promise<OpenFolderResult> {
    const provider = this.#storage.getPrimaryProvider();
    if (!provider.openAt) throw new Error('This platform cannot open folders by path');

    const handle = await provider.openAt(absolutePath);
    const info = await this.readVaultInfo(handle);
    if (!info) return { kind: 'not-a-vault' };

    const config = await this.#canonicalConfig(provider, provider.serialize(handle));
    const existing = await this.#findListedVault(provider, await this.listVaults(), config);
    if (existing) {
      return { kind: 'duplicate', handle: existing.handle, name: existing.name, info };
    }

    // The listing above covers every vault that resolves right now. The
    // registry can still hold an entry that didn't — a folder that was
    // unreadable on this run — so check it too rather than writing a twin.
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    let registered = false;
    for (const entry of idbVaults) {
      const { type, config: stored } = this.#migrateIDBVault(entry);
      if (type !== provider.type) continue;
      if (provider.isSameVault(await this.#canonicalConfig(provider, stored), config)) {
        registered = true;
        break;
      }
    }
    if (!registered) {
      idbVaults.push({ providerType: provider.type, providerConfig: config, backups: [] });
      await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
    }

    await this.openVault(handle);
    return { kind: 'opened', info };
  }

  /**
   * The entry in `listing` that `config` names, if any. Both sides are
   * canonicalized: the same folder can be addressed more than one way, and a
   * config stored before that was normalized still carries the older form.
   */
  async #findListedVault(
    provider: StorageProvider,
    listing: VaultListing[],
    config: Record<string, unknown>,
  ): Promise<VaultListing | null> {
    for (const v of listing) {
      try {
        const theirs = await this.#canonicalConfig(provider, provider.serialize(v.handle));
        if (provider.isSameVault(theirs, config)) return v;
      } catch {
        // A handle this provider can't describe can't be the folder in hand.
      }
    }
    return null;
  }

  /** Opens an existing local vault by its directory handle. */
  async openVault(handle: FileSystemDirectoryHandle): Promise<void> {
    const initialized = await this.#hasVaultJson(handle);
    const info = initialized ? await this.readVaultInfo(handle) : null;
    const provider = this.#storage.getPrimaryProvider();
    this.vault.set({
      dir: { initialized, handle, permission: true },
      providerType: provider.type,
      type: (info?.type as VaultType) ?? 'dox',
    });
    // Browser storage needs its persistence grant re-asserted on every open (a
    // vault created before the PWA earned it would otherwise stay evictable).
    // A real filesystem has nothing to assert, so it reports durable outright.
    this.#storagePersisted.set(provider.ensurePersisted ? await provider.ensurePersisted() : true);
  }

  // ---------------------------------------------------------------------------
  // Vault info peek (before unlock)
  // ---------------------------------------------------------------------------

  /**
   * Reads vault.json without unlocking. Returns null if the vault doesn't exist yet.
   * Used by the UI to decide which unlock flow to show.
   *
   * Lenient: an unreadable or damaged vault.json — or one in the retired
   * single-key format — also reads as null, which is right for listings and
   * peeks but must never be taken as "safe to create". {@link initializeVault}
   * re-checks strictly and refuses to create over one. A vault.json from a
   * newer LOX is returned, so the UI can list it; unlocking it is refused.
   */
  async readVaultInfo(dir?: FileSystemDirectoryHandle): Promise<VaultInfo | null> {
    const handle = dir ?? this.vault()?.dir?.handle;
    if (!handle) return null;
    try {
      const fh = await handle.getFileHandle('vault.json', { create: false });
      const info: unknown = JSON.parse(await (await fh.getFile()).text());
      if (isVaultInfoShape(info)) return info;
      if (!isDamaged(info)) return null;
    } catch (e) {
      if (!(e instanceof SyntaxError) && !isNotFoundError(e)) return null;
      if (isNotFoundError(e) && !(await holdsVaultData(handle).catch(() => false))) return null;
    }
    // Damaged or lost next to the vault's data: unlocking puts the copy back.
    return readVaultInfoCopy(handle);
  }

  // ---------------------------------------------------------------------------
  // Vault initialization / unlock
  // ---------------------------------------------------------------------------

  /**
   * Initializes or unlocks the vault. Creating one generates a random DEK and
   * wraps it into an owner slot under the passphrase; unlocking one unwraps the
   * DEK from whichever slot the credentials fit.
   *
   * Throws `VaultVersionError` for a vault.json written by a newer LOX ("update
   * the app") and `VaultFormatUnsupportedError` for one in the retired
   * single-key format — in both cases before anything is written.
   */
  async initializeVault(credentials: VaultCredentials): Promise<void> {
    const vaultDir = this.vault()?.dir;
    if (!vaultDir) throw new Error('Vault directory not set');

    // Before anything reads vault.json. A conflict copy of it holds key slots
    // this side has not seen — possibly the very slot the caller is presenting
    // — so healing has to happen ahead of the unlock, not after it. No key is
    // needed: vault.json is plaintext, and the owner key it is checked against
    // is the one this device pinned (or the local copy's own).
    const peek = await this.readVaultInfo(vaultDir.handle);
    await this.#healSyncConflicts(vaultDir.handle, null, peek ? await this.#pinnedOwnerKey(peek.id) : null);

    // Strict: only a vault.json that is genuinely absent means "create". One
    // that exists but cannot be read or parsed — a write cut short, a sync
    // client's half-transferred copy — or is in a format this build does not
    // open throws here. Treating it as absent
    // would write a fresh vault.json with a *new* DEK over the only copy of the
    // old one, and every document in the folder would be lost.
    const info = await this.#readVaultJsonStrict(vaultDir.handle);

    if (info) {
      try {
        return await this.#unlockExistingVault(vaultDir.handle, info, credentials);
      } catch (e) {
        // No key came out of the passphrase at all. Neither file is at fault.
        if (e instanceof KeyDerivationError) throw e;
        // Damage inside a key slot looks like a wrong passphrase. The copy is
        // only tried when the signatures say the file is damaged, or when it
        // holds what the file lacks: an intact one that refuses the passphrase
        // is right about it, unless it was put back to an earlier state.
        const copy =
          (await this.#copyForDamaged(vaultDir.handle, info)) ??
          (await this.#copyAheadOf(vaultDir.handle, info));
        if (!copy) throw e;
        await this.#unlockExistingVault(vaultDir.handle, copy, credentials).catch(() => {
          throw e;
        });
        await this.#replaceDamagedVaultJson(vaultDir.handle);
      }
    } else {
      return this.#createNewVault(vaultDir.handle, credentials);
    }
  }

  /** The intact copy of `vault.json` to use instead of `info`, or null when `info` is not damaged. */
  async #copyForDamaged(dir: FileSystemDirectoryHandle, info: VaultInfo): Promise<VaultInfo | null> {
    const isIntact = async (v: VaultInfo) => {
      const checked = await checkVaultInfo(v, publicOf(v.ownerKey)).catch(() => null);
      return checked?.keys.length === v.keys.length;
    };
    if (await isIntact(info)) return null;
    const copy = await readVaultInfoCopy(dir);
    return copy && (await isIntact(copy)) ? copy : null;
  }

  /** Sets a `vault.json` that did not open aside and writes the open vault's in its place. */
  async #replaceDamagedVaultJson(dir: FileSystemDirectoryHandle): Promise<void> {
    try {
      const fh = await dir.getFileHandle('vault.json', { create: true });
      await setAside(dir, 'vault.json', new Uint8Array(await (await fh.getFile()).arrayBuffer()));
      await this.#writeJsonRaw(fh, this.#vault);
    } catch (e) {
      console.warn('[VaultService] Could not replace the damaged vault.json:', e);
    }
  }

  /**
   * Unlocks the vault with `credentials`. All or nothing: until the init hooks
   * have run, a throw anywhere — a wrong passphrase, a refused invite, a
   * `vault.json` that does not check out, a failed write — puts every piece of
   * key state back to locked before it propagates, so a failed attempt never
   * leaves a key in memory or `isReady()` true.
   *
   * The rollback deliberately does not go through {@link logout}: that also
   * deselects the folder (the user wants to retry, not start over) and runs the
   * cleanup hooks, which have nothing to undo when the init hooks never ran.
   * Once the init hooks *have* started, services may hold decrypted state, so a
   * failure from that point on also runs the cleanup hooks.
   */
  async #unlockExistingVault(
    handle: FileSystemDirectoryHandle,
    info: VaultInfo,
    credentials: VaultCredentials,
  ): Promise<void> {
    let initStarted = false;
    try {
      this.vault.update((v) => (v ? { ...v, type: (info.type as VaultType) ?? 'dox' } : v));

      const resolved = await this.#resolveVaultKey(info, credentials);
      this.#adoptVaultInfo(resolved.info);
      await this.#adoptResolvedKey(resolved);
      this.#lockReason.set(null);
      this.#newSession();
      // The vault is open. What follows in the app's own storage is
      // bookkeeping, and storage that is full or was evicted must not turn a
      // right passphrase into a failed unlock. Without the pin, a recipient's
      // next unlock takes the owner key from the share key's copy in the
      // folder, or is refused: it never trusts more than with it.
      await this.#pinOwnerKey(resolved.info.id, resolved.ownerKey).catch((e) =>
        console.warn('[VaultService] Could not pin the owner key on this device:', e),
      );

      // The owner's device repairs a vault.json that did not check out (a
      // replaced owner key, forged or stripped entries): it holds the signing
      // key, so it can write the checked copy back with a fresh signature.
      if (resolved.repaired && resolved.role === 'owner') {
        await this.#updateVaultInfoOnDisk((current) => current).catch((e) =>
          console.warn('[VaultService] Could not write the repaired vault.json:', e),
        );
      }

      await this.#adoptLaterCopy(handle, credentials);
      if (this.#vault) await this.#copyVaultInfo(handle, this.#vault);
      if (resolved.shareKey) {
        await this.#keepShareKey(handle, resolved.shareKey, resolved.info.id, resolved.ownerKey);
      }
      await this.#removeTempsOlderThan(handle, 'vault.json');

      await this.#handleCloudTokenActivation(handle);
      await this.#ensureIdbEntry().catch((e) =>
        console.warn('[VaultService] Could not add the vault to the list on this device:', e),
      );

      // Now that the key is available, the encrypted indexes can be healed too —
      // and it has to happen before the init callbacks, which are what read them.
      if (!this.isReadOnly()) {
        await this.#healOpenVault(handle);
      }

      initStarted = true;
      if (this.#init.length) await Promise.all(this.#init.map((s) => s()));
    } catch (e) {
      this.#clearKeyState();
      if (initStarted && this.#cleanup.length) {
        await Promise.allSettled(this.#cleanup.map((s) => s()));
      }
      throw e;
    }
    try {
      await this.#initializeBackupsIfConfigured();
    } catch (e) {
      console.warn('[VaultService] Backup initialization failed (non-fatal):', e);
    }
  }

  // ---------------------------------------------------------------------------
  // Key resolution
  // ---------------------------------------------------------------------------

  /**
   * Works out which key opens this vault, what its holder may do, and which
   * owner key the vault is checked against.
   *
   * Every path ends in the same place — the raw DEK, wrapped once per slot —
   * and the right secret unwraps exactly one of them. A wrong one fails the
   * AES-GCM authentication of every slot it is tried against.
   */
  async #resolveVaultKey(info: VaultInfo, credentials: VaultCredentials): Promise<ResolvedVaultKey> {
    switch (credentials.type) {
      case 'passphrase':
        return this.#resolveWithPassphrase(info, credentials.passphrase);
      case 'recipient':
        return this.#resolveAsRecipient(
          info,
          credentials.passphrase,
          credentials.slotId,
          credentials.ownerKeyFingerprint,
        );
      case 'secret': {
        // A passphrase of unknown provenance — what a quick-unlock PIN unwraps.
        // A device whose recipient key appears in the vault is a recipient's;
        // any other is the owner's.
        // If the recipient reading fails, the owner reading still gets its
        // turn (a device can hold both); its error is only reported when that
        // fails too, so "access ended" is not hidden behind "wrong passphrase".
        if (await this.#hasRecipientKeyFor(info)) {
          try {
            return await this.#resolveAsRecipient(info, credentials.secret);
          } catch (asRecipient) {
            return this.#resolveWithPassphrase(info, credentials.secret).catch(() => {
              throw asRecipient;
            });
          }
        }
        // A vault never opened on this device (no owner key pinned for it), on a
        // device that made a join request: the local copy predates the invite.
        // Say that, not "wrong passphrase". Every owner device has the pin.
        return this.#resolveWithPassphrase(info, credentials.secret).catch(async (e) => {
          if (e instanceof KeyDerivationError) throw e;
          if ((await this.#storedRecipientKeys()).length === 0) throw e;
          if (await this.#pinnedOwnerKey(info.id)) throw e;
          throw new NoRecipientSlotError();
        });
      }
    }
  }

  /** The copies of recipient keys in the folder of the selected vault. */
  async #shareKeyCopies() {
    const handle = this.vault()?.dir?.handle;
    return handle ? readShareKeyCopies(handle) : [];
  }

  /** Whether one of this device's recipient keys appears in a slot of `info`, live or revoked. */
  async #hasRecipientKeyFor(info: VaultInfo): Promise<boolean> {
    const mine = [...(await this.#storedRecipientKeys()), ...(await this.#shareKeyCopies())];
    return allRecipientSlots(info).some((s) => mine.some((k) => sameRecipientKey(k.publicKey, s.recipientKey)));
  }

  /**
   * A recipient's way in: this device's recipient key, opened with the
   * recipient's passphrase, opens the slot wrapped to it.
   *
   * Only slots signed by the owner count. The owner key comes from this
   * device's pin when it has joined before; on first join from `vault.json`,
   * which must match the fingerprint in the invite. When the app's storage was
   * cleared since, both the recipient key and the owner key come from the copy
   * in the vault folder.
   *
   * A device key whose slot was revoked gets {@link VaultAccessEndedError}, so
   * the screen can say the share ended rather than "wrong passphrase"; one that
   * appears in no slot at all gets {@link NoRecipientSlotError}.
   */
  async #resolveAsRecipient(
    info: VaultInfo,
    passphrase: string,
    slotId?: string,
    fingerprint?: string,
  ): Promise<ResolvedVaultKey> {
    const copies = await this.#shareKeyCopies();
    const kept = await this.#storedRecipientKeys();
    const isKept = (c: StoredRecipientKey) =>
      kept.some((k) => k.wrappedPrivateKey.data === c.wrappedPrivateKey.data);
    const stored: StoredRecipientKey[] = [...kept, ...copies.filter((c) => !isKept(c))];

    // Argon2 runs once per key, however often it is asked for.
    const opening = new Map<string, Promise<OpenedRecipientKey | null>>();
    const fresh = this.#freshRecipientKey;
    const open = (key: StoredRecipientKey): Promise<OpenedRecipientKey | null> => {
      const id = key.wrappedPrivateKey.data;
      if (fresh?.passphrase === passphrase && fresh.stored.wrappedPrivateKey.data === id) return Promise.resolve(fresh);
      if (!opening.has(id)) opening.set(id, openRecipientKey(this.#crypto, key, passphrase));
      return opening.get(id)!;
    };

    let ownerKey = await this.#pinnedOwnerKey(info.id);
    if (!ownerKey && fingerprint) {
      if ((await ownerKeyFingerprint(info.ownerKey)) !== fingerprint) {
        throw new VaultTamperedError('The vault was not created by the person who sent this invite');
      }
      ownerKey = publicOf(info.ownerKey);
    }
    if (!ownerKey) {
      const mine = copies.filter((c) => allRecipientSlots(info).some((s) => sameRecipientKey(s.recipientKey, c.publicKey)));
      let anyOpened = false;
      for (const copy of mine) {
        const opened = await open(copy);
        if (!opened) continue;
        anyOpened = true;
        ownerKey = await ownerKeyIn(this.#crypto, copy, opened.kek, info.id);
        if (ownerKey) break;
      }
      if (mine.length && !anyOpened) throw new Error(WRONG_SHARE_PASSPHRASE);
    }
    if (!ownerKey) throw new VaultTamperedError('No owner key to check this vault against');
    const checked = await checkVaultInfo(info, ownerKey);

    const live = recipientSlots(checked).filter((s) => !slotId || s.id === slotId);
    let matchedKey = false;
    for (const slot of live) {
      for (const key of stored.filter((k) => sameRecipientKey(k.publicKey, slot.recipientKey))) {
        matchedKey = true;
        const shareKey = await open(key);
        const rawDek = shareKey && (await unwrapAsRecipient(this.#crypto, slot, shareKey.privateKey));
        if (!rawDek) continue;
        return { rawDek, role: slot.role, slot, secret: passphrase, ownerKey, info: checked, shareKey, repaired: false };
      }
    }

    if (matchedKey) throw new Error(WRONG_SHARE_PASSPHRASE);
    const revoked = allRecipientSlots(checked).some(
      (s) => s.revokedAt && stored.some((k) => sameRecipientKey(k.publicKey, s.recipientKey)),
    );
    if (revoked) throw new VaultAccessEndedError();
    throw new NoRecipientSlotError();
  }

  /**
   * The owner's way in.
   *
   * Every live owner slot is tried, signed or not: a slot the passphrase opens
   * is genuine by that fact alone, since nobody else could have wrapped
   * anything under it. Unwrapping yields the owner's signing key, and the owner
   * key derived from it — not the one `vault.json` names — is what the vault is
   * then checked against. So a cloud-side writer who replaced `ownerKey` and
   * re-signed everything with a key of their own changes nothing: the owner's
   * device drops their entries and writes the vault back with its own key.
   *
   * What is written back always holds an owner slot this passphrase opens: a
   * slot whose signature was broken is signed again rather than dropped, or the
   * repair would lock the owner out of their own vault.
   */
  async #resolveWithPassphrase(info: VaultInfo, passphrase: string): Promise<ResolvedVaultKey> {
    // A vault whose owner slots were all revoked or replaced ends here too: the
    // loop has nothing to try.
    for (const slot of passphraseSlots(info)) {
      let opened = await unwrapWithPassphrase(this.#crypto, slot, passphrase);
      if (!opened) continue;
      const ownerKey = publicOf(opened.signingKey);
      const signer = await importSigner(opened.signingKey);
      const checked = await checkVaultInfo(info, ownerKey).catch(() => null);
      const signed = checked?.keys ?? (await verifiedSlots(info, ownerKey));

      let ownSlot = slot;
      let keys = signed;
      if (!signed.includes(slot)) {
        // The owner revoked this slot: its passphrase was replaced, and an old
        // copy of the slot put back into the file does not bring it back.
        if (signed.some((s) => s.id === slot.id && s.revokedAt)) continue;
        // A signed slot goes first, key and all: an unsigned one the passphrase
        // opens can be the owner's from an earlier generation, holding a DEK
        // that revoked recipients still have.
        const intact = await this.#signedSlotFor(signed, passphrase);
        if (intact) {
          ownSlot = intact.slot;
          opened = intact.opened;
        } else {
          const retired = info.retiredKeys ?? [];
          if (retired.length && !(await openRetiredKeys(this.#crypto, opened.rawDek, info)).length) {
            throw new VaultTamperedError('The owner slot in vault.json holds an earlier key of the vault');
          }
          ownSlot = await signSlot(signer, info, slot);
          keys = mergeKeySlots(signed, [ownSlot]);
        }
      }

      let repaired: VaultInfo;
      if (checked) {
        repaired = { ...checked, keys };
      } else {
        // A slot's signature covers the vault id. When none is left, the id
        // needs another witness before it is signed and written back: under a
        // wrong one, no file of the vault opens any more.
        if (!signed.length && !(await this.#isVaultIdProven(info, opened.rawDek, ownerKey))) {
          throw new VaultTamperedError('vault.json was altered, and nothing in the folder confirms its vault id');
        }
        // Re-signed under the owner's own key. The name is taken as written:
        // there is no other copy of it to prefer.
        const base: VaultInfo = { ...info, ownerKey, keys };
        repaired = { ...base, metaSig: await signMeta(signer, base) };
      }
      return {
        rawDek: opened.rawDek,
        role: 'owner',
        slot: ownSlot,
        secret: passphrase,
        ownerKey,
        info: repaired,
        signingKey: opened.signingKey,
        repaired: !checked || keys !== signed || signed.length !== info.keys.length,
      };
    }
    throw new Error('Wrong passphrase or vault metadata has been tampered with');
  }

  /** The live owner slot among `signed` that the passphrase opens, with what it holds, if any. */
  async #signedSlotFor(
    signed: VaultKeySlot[],
    passphrase: string,
  ): Promise<{ slot: LivePassphraseKeySlot; opened: { rawDek: ArrayBuffer; signingKey: OwnerPrivateKey } } | null> {
    for (const slot of signed) {
      if (!isLiveSlot(slot) || slot.kind !== 'passphrase') continue;
      const opened = await unwrapWithPassphrase(this.#crypto, slot, passphrase);
      if (opened) return { slot, opened };
    }
    return null;
  }

  /**
   * Whether something other than `vault.json` itself confirms its vault id:
   * this device pinned the owner's key under it, or the vault's index, whose
   * encryption is bound to the id, opens with it.
   */
  async #isVaultIdProven(info: VaultInfo, rawDek: ArrayBuffer, ownerKey: OwnerPublicKey): Promise<boolean> {
    if (sameOwnerKey(await this.#pinnedOwnerKey(info.id), ownerKey)) return true;
    const handle = this.vault()?.dir?.handle;
    if (!handle) return false;
    try {
      const retired = await openRetiredKeys(this.#crypto, rawDek, info);
      const cipher = await VaultCipher.create(rawDek, info.id, retired.map((k) => k.rawDek));
      const fh = await handle.getFileHandle('manifest.enc', { create: false });
      await cipher.open('manifest', 'manifest.enc', await (await fh.getFile()).arrayBuffer());
      return true;
    } catch {
      return false;
    }
  }

  /** The owner key this device pinned for a vault, or null when it has none. */
  async #pinnedOwnerKey(vaultId: string): Promise<OwnerPublicKey | null> {
    const key = await this.#kv.get<unknown>(OWNER_KEY_PREFIX + vaultId).catch(() => null);
    return isOwnerPublicKey(key) ? publicOf(key) : null;
  }

  /** Pins a vault's owner key on this device, replacing a different one only for the owner's own. */
  async #pinOwnerKey(vaultId: string, ownerKey: OwnerPublicKey): Promise<void> {
    const pinned = await this.#pinnedOwnerKey(vaultId);
    if (sameOwnerKey(pinned, ownerKey)) return;
    await this.#kv.set(OWNER_KEY_PREFIX + vaultId, publicOf(ownerKey));
  }

  /**
   * Creates a vault: a random DEK encrypts the files, the passphrase only ever
   * wraps it, and a fresh owner key signs the key slots.
   *
   * That indirection is the whole point of the format — it makes the passphrase
   * changeable, and an invite issuable, without re-encrypting a single
   * document.
   */
  async #createNewVault(handle: FileSystemDirectoryHandle, credentials: VaultCredentials): Promise<void> {
    if (credentials.type !== 'passphrase') {
      throw new Error('A new vault can only be created with a passphrase');
    }

    // Never create over an existing vault, whatever the caller concluded. The
    // snapshot of what is already there is also what bounds the rollback below.
    const preexisting = await this.#assertNoVaultData(handle);

    const { rawKey } = await this.#crypto.generateDek();
    const signingKey = await generateOwnerKey();
    const signer = await importSigner(signingKey);
    const ownerKey = publicOf(signingKey);
    const id = crypto.randomUUID();
    const keyId = newKeyId();
    const ownerSlot = await signSlot(
      signer,
      { id, keyId },
      await createPassphraseSlot(this.#crypto, rawKey, signingKey, credentials.passphrase, this.#kdfParams),
    );
    const meta = {
      version: 4 as const,
      id,
      keyId,
      name: this.#pendingVaultName,
      type: this.#pendingVaultType,
      ownerKey,
    };
    const created: VaultInfo = { ...meta, metaSig: await signMeta(signer, meta), keys: [ownerSlot] };

    this.#newSession();
    this.#rawDek = rawKey;
    this.#cipher = await VaultCipher.create(rawKey, id);
    this.#masterKey.set(this.#cipher.key('doc'));
    this.#signingKey = signingKey;
    this.#signer = signer;
    this.#ownerKey = ownerKey;
    this.#adoptVaultInfo(created);
    this.#unlockSecret = credentials.passphrase;
    this.#role.set('owner');
    this.#activeSlotId.set(ownerSlot.id);

    // Write vault.json
    const vHandle = await handle.getFileHandle('vault.json', { create: true });
    try {
      await this.#writeJsonRaw(vHandle, created);
      await this.#pinOwnerKey(id, ownerKey).catch((e) =>
        console.warn('[VaultService] Could not pin the owner key on this device:', e),
      );
      // Create docs directory
      await handle.getDirectoryHandle('docs', { create: true });
      if (this.#setup.length) await Promise.all(this.#setup.map((s) => s()));
      await this.#handleCloudTokenStore(handle);
      await this.#ensureIdbEntry();
      if (this.#init.length) await Promise.all(this.#init.map((s) => s()));
      await this.#initializeBackupsIfConfigured();
      await this.#copyVaultInfo(handle, created);
      this.#pendingVaultName = '';
      this.#pendingVaultType = 'dox';
    } catch (e) {
      // Clean up the partially created vault so the next attempt starts fresh.
      // Only what this call (and the setup/init hooks it ran) added is removed:
      // anything that was in the folder before — an empty `docs/` the user
      // made, a sync client's markers — stays. vault.json, manifest.enc and a
      // non-empty docs/ cannot be among those: #assertNoVaultData refused them.
      this.#clearKeyState();
      this.#pendingVaultName = '';
      this.#pendingVaultType = 'dox';
      try {
        const added = (await entryNames(handle)).filter(
          (name) => !preexisting.has(name) && !isExternalSyncArtifact(name),
        );
        for (const name of added) {
          await handle.removeEntry(name, { recursive: true }).catch(() => {});
        }
      } catch { /* best effort */ }
      throw e;
    }
  }

  /**
   * Throws unless `handle` is free of vault data: no `vault.json` (readable or
   * not), no `manifest.enc`, and no `docs/` with anything in it. Returns the
   * names already in the folder, so a failed creation can tell what it added.
   *
   * The last line of defence against re-keying a vault: creating writes a new
   * DEK, so creating over existing documents makes all of them undecryptable.
   */
  async #assertNoVaultData(
    handle: FileSystemDirectoryHandle,
    action = 'create a vault',
  ): Promise<Set<string>> {
    const names = new Set(await entryNames(handle));
    const refuse = (what: string) =>
      new VaultCorruptError(`Refusing to ${action}: the folder already holds ${what}`);
    if (names.has('vault.json')) throw refuse('a vault.json');
    if (names.has('manifest.enc')) throw refuse('a manifest.enc');
    if (names.has('docs')) {
      const docs = await handle.getDirectoryHandle('docs');
      if ((await entryNames(docs)).some((name) => !isExternalSyncArtifact(name))) {
        throw refuse('documents');
      }
    }
    return names;
  }

  // ---------------------------------------------------------------------------
  // Quick unlock (device-local PIN)
  // ---------------------------------------------------------------------------

  /** Folder names whose pre-id PIN records this session has already dropped. */
  #droppedLegacyPins = new Set<string>();

  /**
   * The name this device files a vault's PIN under: the vault's id.
   *
   * PINs used to be filed under the vault's folder name, which is only unique in
   * OPFS — on desktop two vaults can both live in a folder called "Papers", and
   * then setting a PIN on one overwrote the other's. Those records are dropped,
   * not carried over: where two vaults shared one, nothing tells whose it is.
   * The user sets the PIN again after one passphrase unlock.
   *
   * Reads `vault.json` from disk when the vault is not open yet — the login
   * screen asks before anything is unlocked. Null for a folder holding no vault.
   */
  async #quickUnlockKey(handle = this.vault()?.dir?.handle): Promise<string | null> {
    if (!handle) return null;
    if (!this.#droppedLegacyPins.has(handle.name)) {
      this.#droppedLegacyPins.add(handle.name);
      await this.#quickUnlock.disablePin(handle.name).catch(() => {});
    }
    const info =
      this.#vault && handle === this.vault()?.dir?.handle ? this.#vault : await this.readVaultInfo(handle);
    // The colon keeps it apart from every legacy key: no folder name a user can
    // pick on Windows or Android contains one, and OPFS names are generated.
    return info ? `vault:${vaultIdOf(info)}` : null;
  }

  /**
   * Whether this platform can keep a PIN at all. False on the web build, which
   * has no store the page itself cannot read (see `QuickUnlockBackend`).
   */
  quickUnlockAvailable(): boolean {
    return this.#quickUnlock.isAvailable();
  }

  /** True when the current vault is unlocked and can carry a device-local PIN. */
  canEnableQuickUnlock(): boolean {
    return this.quickUnlockAvailable() && !!this.#masterKey() && !!this.#unlockSecret;
  }

  /** True when a quick-unlock PIN is configured for the selected vault on this device. */
  async hasQuickUnlock(): Promise<boolean> {
    const key = await this.#quickUnlockKey();
    return key ? this.#quickUnlock.hasPin(key) : false;
  }

  /**
   * Enable (or replace) a device-local quick-unlock PIN for the current vault.
   *
   * The PIN wraps whichever passphrase opened the vault, so a recipient gets
   * the same one-handed unlock as the owner.
   */
  async enableQuickUnlock(pin: string): Promise<void> {
    const key = await this.#quickUnlockKey();
    if (!key) throw new Error('No vault is open');
    if (!this.#masterKey()) throw new Error('Vault must be unlocked to set a quick-unlock PIN');
    if (!this.#unlockSecret) {
      throw new Error('Quick unlock requires a vault unlocked with a passphrase');
    }
    await this.#quickUnlock.setPin(key, pin, this.#unlockSecret);
  }

  /** Remove the current vault's device-local quick-unlock PIN. Safe if none is set. */
  async disableQuickUnlock(): Promise<void> {
    const key = await this.#quickUnlockKey();
    if (key) await this.#quickUnlock.disablePin(key);
  }

  /** Remaining PIN attempts before lockout, for UI feedback. */
  async quickUnlockRemainingAttempts(): Promise<number> {
    const key = await this.#quickUnlockKey();
    return key
      ? this.#quickUnlock.remainingAttempts(key)
      : QuickUnlockService.MAX_ATTEMPTS;
  }

  /**
   * Unlock the selected vault with its device-local PIN. Recovers the stored
   * secret internally and runs the normal unlock — it never leaves this
   * service. Propagates {@link WrongPinError} / {@link QuickUnlockLockedOutError}
   * / {@link NoQuickUnlockError} from {@link QuickUnlockService} so the UI can
   * react (show remaining attempts, fall back to passphrase entry).
   *
   * The recovered secret is passed as `secret` rather than `passphrase`: the PIN
   * store cannot tell the owner's passphrase from a recipient's, so the unlock
   * resolves it against both kinds of slot.
   */
  async unlockWithQuickUnlockPin(pin: string): Promise<void> {
    if (!this.vault()?.dir?.handle) throw new Error('No vault selected');
    const key = await this.#quickUnlockKey();
    if (!key) throw new Error('Vault is not initialized');

    const secret = await this.#quickUnlock.unlockWithPin(key, pin);
    await this.initializeVault({ type: 'secret', secret });
  }

  // ---------------------------------------------------------------------------
  // IDB vault registry
  // ---------------------------------------------------------------------------

  /** Ensures the current vault has an entry in the IDB vault list. */
  async #ensureIdbEntry(): Promise<void> {
    const vault = this.vault();
    if (!vault?.dir?.handle) return;

    const { type, config } = this.#serializeCurrentVault(vault.dir.handle);
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const idx = this.#findIdbVaultIndex(idbVaults, type, config);
    if (idx !== -1) {
      this.#isShared.set(!!idbVaults[idx].shared);
      const storedInbox = idbVaults[idx].inboxHandle;
      if (storedInbox?.handle) {
        const perm = await storedInbox.handle.queryPermission({ mode: 'readwrite' });
        if (perm === 'granted') {
          this.vault.update((v) => (v ? { ...v, inbox: storedInbox } : null));
        }
      }
      return; // already registered
    }

    idbVaults.push({
      providerType: type,
      providerConfig: config,
      backups: [],
    });
    await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
  }

  /** Marks the current vault as shared (connected via QR scan). */
  async markShared(): Promise<void> {
    const vault = this.vault();
    if (!vault?.dir?.handle) return;

    const { type, config } = this.#serializeCurrentVault(vault.dir.handle);
    const idbVaults = (await this.#kv.get<IDBVault[]>(this.#IDB_VAULT_KEY)) || [];
    const idx = this.#findIdbVaultIndex(idbVaults, type, config);
    if (idx !== -1) {
      idbVaults[idx].shared = true;
      await this.#kv.set<IDBVault[]>(this.#IDB_VAULT_KEY, idbVaults);
    }
    this.#isShared.set(true);
  }

  // ---------------------------------------------------------------------------
  // Backup helpers
  // ---------------------------------------------------------------------------

  /** Registers backup engines for all configured providers so the UI can display their state. */
  async #initializeBackupsIfConfigured(): Promise<void> {
    const vault = this.vault();
    if (!vault?.dir?.handle || !this.#masterKey()) return;

    const backups = await this.getBackups();
    if (!backups.length) return;

    // Activate cloud provider tokens — skip backups that fail auth
    const activeBackups: VaultBackup[] = [];
    const authFailedProviders: string[] = [];
    for (const backup of backups) {
      const tokenKey = this.#getBackupTokenKey(backup);
      if (tokenKey) {
        try {
          await this.#activateRestoredOrStoredToken(backup.providerType, tokenKey);
          activeBackups.push(backup);
        } catch (e) {
          console.warn(`[VaultService] Failed to activate ${backup.providerType} token:`, e);
          authFailedProviders.push(backup.providerType);
        }
      } else {
        activeBackups.push(backup);
      }
    }

    // Providers whose token failed to activate go in as auth-required entries,
    // so the UI offers the reauth button rather than a dead "Inactive" badge.
    await this.#backup.initialize(
      vault.dir.handle,
      this.#openVaultId(),
      activeBackups,
      this.#syncOptions(),
      authFailedProviders,
    );
  }

  /**
   * Runs a backup. Without `providerType` every configured provider runs; with
   * one, only that provider does.
   *
   * Re-reads the vault afterwards. A sync is not push-only: it also pulls, and
   * what it pulls is the same `vault.json` and the same encrypted files this
   * session already holds decrypted in memory — an invite the owner issued on
   * another device, a revocation, or a document manifest listing files that
   * were not there a moment ago. Nothing watches the folder, so without this
   * the run leaves those files on disk and invisible until the next unlock.
   *
   * A full reload only when the run actually pulled something; otherwise the
   * cheap slot-only read, which is all a pure push can have changed.
   *
   * When the run brought in another key, it runs once more: files written with
   * that key could not be checked the first time and were left out.
   *
   * `opts.massDeletion` and `opts.outgoingDeletion` answer a mass deletion an
   * earlier run held back (see `BackupService.syncReports`); pass them with the
   * destination's `providerType`.
   *
   * One at a time, reload included. A call made while another is going waits and
   * then does its own work, so what the caller changed before the call is in the
   * backup when it resolves. One that still waits when the vault is locked resolves
   * without running.
   */
  runBackup(providerType?: string, opts: SyncRunOptions = {}): Promise<void> {
    const session = this.#session;
    // Now, not when its turn comes: an answer is about what the user has seen.
    const answer = this.#backup.currentQuestion();
    return this.#runs.run(runKey(providerType, opts, answer), async () => {
      const keyId = this.#vault?.keyId;
      await this.#runBackupOnce(session, providerType, opts, answer);
      if (session !== this.#session) return;
      if (keyId && this.#vault && this.#vault.keyId !== keyId) {
        await this.#runBackupOnce(session, providerType, opts, answer);
      }
    });
  }

  async #runBackupOnce(
    session: number,
    providerType: string | undefined,
    opts: SyncRunOptions,
    answer: RunAnswer,
  ): Promise<void> {
    const pulled = await this.#backup.runBackup(providerType, opts, answer);
    // A run that finishes after logout must not rebuild the vault it was cleared
    // of, nor read into the one that is open now.
    if (session !== this.#session) return;

    const handle = this.vault()?.dir?.handle;
    if (pulled && handle && this.#masterKey()) {
      // A write in flight must not be read over the top of. The reload follows it.
      if (this.#writesInFlight > 0) {
        this.#reloadPending = true;
      } else {
        try {
          await this.#reloadFromDisk(handle);
          return;
        } catch (e) {
          // The backup itself succeeded, so this must not surface as a failed
          // run. Fall through to the slot read; the next unlock or foreground
          // refresh picks the pulled files up.
          console.warn('[VaultService] Could not reload the vault after a sync:', e);
        }
      }
    }
    await this.#refreshKeySlots();
  }

  /** The reload a write held up, once no write is left. Another write holds it up again. */
  async #reloadIfPending(): Promise<void> {
    const handle = this.vault()?.dir?.handle;
    if (!this.#reloadPending || this.#writesInFlight > 0 || !handle || !this.#masterKey()) return;
    try {
      await this.#reloadFromDisk(handle);
    } catch (e) {
      console.warn('[VaultService] Could not reload the vault after a sync:', e);
    }
  }

  /** Reloads the key slots from disk. Silent on failure — this is display state. */
  async #refreshKeySlots(): Promise<void> {
    // Only while a vault is open: a run that finishes after logout must not
    // rebuild the in-memory vault it was just cleared of.
    if (!this.#vault) return;
    try {
      const info = await this.readVaultInfo();
      if (!info || !this.#ownerKey) return;
      await this.#adoptSynced(await this.#mergeWithOpen(this.#vault, info, this.#ownerKey));
    } catch (e) {
      console.warn('[VaultService] Could not refresh key slots:', e);
    }
  }

  /** Returns the token key (folderId or folderPath) for a cloud backup, or null for non-cloud providers. */
  #getBackupTokenKey(backup: VaultBackup): string | null {
    if (backup.providerType === 'google' && backup.providerConfig['folderId']) {
      return backup.providerConfig['folderId'] as string;
    }
    if (backup.providerType === 'dropbox' && backup.providerConfig['folderPath']) {
      return backup.providerConfig['folderPath'] as string;
    }
    if (backup.providerType === 'onedrive' && backup.providerConfig['folderId']) {
      return backup.providerConfig['folderId'] as string;
    }
    return null;
  }

  /** The cloud provider of `providerType`, when it keeps a refresh token. */
  #tokenProvider(
    providerType: string,
  ): GoogleStorageProvider | DropboxStorageProvider | OneDriveStorageProvider | null {
    const provider = this.#storage.get(providerType);
    return provider instanceof GoogleStorageProvider ||
      provider instanceof DropboxStorageProvider ||
      provider instanceof OneDriveStorageProvider
      ? provider
      : null;
  }

  /**
   * Activates the stored refresh token for a cloud provider.
   *
   * The token file is sealed with the token subkey of the DEK that was current
   * when it was stored. After a re-key that is a retired one, so the retired
   * keys are tried too, and a token found under one is stored again under the
   * current key.
   *
   * Throws {@link StoredTokenUnusableError} only when no key opened a stored
   * token. When one did and activating it failed (offline, a refused refresh),
   * that failure is what is thrown: there is a token here, and it may be good.
   */
  async #activateCloudToken(providerType: string, tokenKey: string): Promise<void> {
    const provider = this.#tokenProvider(providerType);
    if (!provider || !this.#cipher) return;
    const keys = this.#cipher.keysFor('token');
    let lastError: unknown;
    for (const [i, key] of keys.entries()) {
      try {
        await provider.activateStoredToken(key, tokenKey);
        if (i > 0) {
          await provider.storeRefreshToken(keys[0], tokenKey).catch((e) =>
            console.warn('[VaultService] Could not store the token under the current key:', e),
          );
        }
        return;
      } catch (e) {
        // Keep the first failure that came after a key opened the token.
        if (lastError === undefined || lastError instanceof StoredTokenUnusableError) lastError = e;
      }
    }
    throw lastError;
  }

  /**
   * Activates the stored refresh token for a backup destination; for one a
   * restore in this session signed in to, first stores the token that restore
   * used when no usable one is stored.
   *
   * The stored token is tried first, and replaced only when there is none or
   * this vault's keys cannot open it: a vault that was deleted here and
   * restored again may still have a good one, and a failure to activate it
   * (offline, say) is no reason to overwrite it.
   */
  async #activateRestoredOrStoredToken(providerType: string, tokenKey: string): Promise<void> {
    try {
      await this.#activateCloudToken(providerType, tokenKey);
      return;
    } catch (e) {
      if (!(e instanceof StoredTokenUnusableError)) throw e;
      const restored = `${providerType}:${tokenKey}`;
      const refreshToken = this.#restoredTokens.get(restored);
      const provider = this.#tokenProvider(providerType);
      if (!refreshToken || !provider || !this.#cipher) throw e;
      await provider.storeRefreshToken(this.#cipher.key('token'), tokenKey, refreshToken);
      this.#restoredTokens.delete(restored);
      await this.#activateCloudToken(providerType, tokenKey);
    }
  }

  /**
   * Stores every refresh token this session holds again, under the current
   * DEK's token key. Run after a re-key on this device; best effort, since an
   * unreadable token only means signing in to that provider again.
   */
  async #restoreCloudTokens(): Promise<void> {
    const handle = this.vault()?.dir?.handle;
    const targets: [string, string][] = [];
    if (handle) {
      const own = this.#handleTokenTarget(handle);
      if (own) targets.push(own);
    }
    for (const backup of await this.getBackups().catch(() => [] as VaultBackup[])) {
      const tokenKey = this.#getBackupTokenKey(backup);
      if (tokenKey) targets.push([backup.providerType, tokenKey]);
    }
    for (const [providerType, tokenKey] of targets) {
      await this.#tokenProvider(providerType)
        ?.storeRefreshToken(this.#cipher!.key('token'), tokenKey)
        .catch((e) => console.warn(`[VaultService] Could not store the ${providerType} token again:`, e));
    }
  }

  /** The provider and token key of a cloud folder handle, or null for a local one. */
  #handleTokenTarget(handle: FileSystemDirectoryHandle): [string, string] | null {
    if (handle instanceof GoogleDriveDirectoryHandle) return ['google', handle._folderId];
    if (handle instanceof DropboxDirectoryHandle) return ['dropbox', handle._folderPath];
    if (handle instanceof OneDriveDirectoryHandle) return ['onedrive', handle._folderId];
    return null;
  }

  // ---------------------------------------------------------------------------
  // Cloud provider helpers
  // ---------------------------------------------------------------------------

  /** If this is a cloud-backed vault, store the refresh token encrypted with master key. */
  async #handleCloudTokenStore(handle: FileSystemDirectoryHandle): Promise<void> {
    const target = this.#handleTokenTarget(handle);
    if (!target) return;
    await this.#tokenProvider(target[0])?.storeRefreshToken(this.#cipher!.key('token'), target[1]);
  }

  /** If this is a cloud-backed vault, load and activate the stored refresh token. */
  async #handleCloudTokenActivation(handle: FileSystemDirectoryHandle): Promise<void> {
    const target = this.#handleTokenTarget(handle);
    if (target) await this.#activateCloudToken(target[0], target[1]);
  }

  /**
   * Re-authenticates with a cloud provider and puts its backup engines back in
   * service. Must be called from a user gesture.
   *
   * The rebuild at the end is the point of the whole method. A provider whose
   * token could not be activated at unlock has no engine at all — it was left
   * out of `activeBackups` and carries a bare `auth-required` placeholder — so
   * a fresh token on its own changes nothing the user can see, and the
   * Re-authenticate button stays exactly where it was until the next unlock.
   * Registering the engine is what clears that status, the same step
   * {@link addBackup} performs when a destination is connected for the first
   * time.
   */
  async reauthenticate(providerType: string): Promise<void> {
    const provider = this.#storage.get(providerType);
    if (provider instanceof GoogleStorageProvider || provider instanceof DropboxStorageProvider || provider instanceof OneDriveStorageProvider) {
      await provider.authenticate();
    } else {
      throw new Error(`Provider "${providerType}" does not support re-authentication`);
    }

    const handle = this.vault()?.dir?.handle;
    if (!handle || !this.#masterKey()) throw new Error('No unlocked vault to re-authenticate for');

    // Store new refresh token for each backup of this type, then bring its
    // engine up with it.
    const backups = await this.getBackups();
    const sync = this.#syncOptions();
    const vaultId = this.#openVaultId();
    let registered = 0;
    let attempted = 0;
    for (const backup of backups) {
      if (backup.providerType !== providerType) continue;
      attempted++;
      const tokenKey = this.#getBackupTokenKey(backup);
      if (tokenKey) {
        if (provider instanceof GoogleStorageProvider) {
          await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
        } else if (provider instanceof DropboxStorageProvider) {
          await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
        } else if (provider instanceof OneDriveStorageProvider) {
          await provider.storeRefreshToken(this.#cipher!.key('token'), tokenKey);
        }
      }
      if (await this.#backup.addEngine(handle, vaultId, backup, { sync })) registered++;
    }

    // The OAuth flow completing is not proof the destination is reachable — the
    // folder may have been deleted, or the grant may not cover it. Saying so
    // beats leaving the user pressing a button that already did all it could.
    if (attempted && !registered) {
      throw new Error('dox.app.settings.backup.error-reauth');
    }
  }

  /** @deprecated Use `reauthenticate('google')` instead. */
  async reauthenticateGoogle(): Promise<void> {
    return this.reauthenticate('google');
  }

  // ---------------------------------------------------------------------------
  // File helpers
  // ---------------------------------------------------------------------------

  /** See {@link hasVaultJson}. */
  async #hasVaultJson(dir: FileSystemDirectoryHandle): Promise<boolean> {
    return this.hasVaultJson(dir);
  }

  /**
   * True when the directory holds a readable vault.json — "is there a vault
   * here I can show". For display only: false covers both "no vault" and "a
   * vault.json that is damaged", which must never be told apart by guessing.
   * True for a vault made by a newer LOX, so it can be listed with an "update
   * the app" hint. The unlock/create path uses {@link #readVaultJsonStrict}.
   */
  async hasVaultJson(dir: FileSystemDirectoryHandle): Promise<boolean> {
    try {
      return isVaultInfoShape(await this.#readVaultJsonRaw(dir));
    } catch {
      return false;
    }
  }

  /**
   * Reads vault.json, distinguishing the three cases that matter:
   * absent (`null` — only for a NotFound), valid (the info), and present but
   * unusable (throws). A file that cannot be parsed throws
   * {@link VaultCorruptError}; one in a format this build does not open throws
   * what `assertSupportedVaultFormat` throws; any other read failure is
   * rethrown as is — it says nothing about whether a vault is there.
   */
  async #readVaultJsonStrict(dir: FileSystemDirectoryHandle): Promise<VaultInfo | null> {
    const info = await this.#readVaultJsonRaw(dir);
    if (info === null) return null;
    assertSupportedVaultFormat(info);
    return info;
  }

  /**
   * vault.json parsed, with no format check: null only when it is absent and
   * no temp file can stand in for it. Throws {@link VaultCorruptError} when it
   * is not JSON (or is JSON `null`), and rethrows any other read failure.
   */
  async #readVaultJsonRaw(dir: FileSystemDirectoryHandle): Promise<unknown> {
    let text: string;
    try {
      const fh = await dir.getFileHandle('vault.json', { create: false });
      text = await (await fh.getFile()).text();
    } catch (e) {
      if (!isNotFoundError(e)) throw e;
      return this.#recoverLostVaultJson(dir);
    }
    let info: unknown;
    try {
      info = JSON.parse(text);
    } catch {
      // Handled below, like JSON that is not a vault.json.
    }
    if (!isDamaged(info)) return info;
    const copy = await this.#restoreVaultJsonCopy(dir, new TextEncoder().encode(text));
    if (copy) return copy;
    throw new VaultCorruptError(
      info === undefined ? 'vault.json is not valid JSON' : 'vault.json is not an object',
    );
  }

  /**
   * Puts the copy of `vault.json` back in its place, keeping the damaged file,
   * if any, under a conflict name. Null when there is no copy.
   */
  async #restoreVaultJsonCopy(
    dir: FileSystemDirectoryHandle,
    damaged: Uint8Array<ArrayBuffer> | null,
  ): Promise<VaultInfo | null> {
    const copy = await readVaultInfoCopy(dir);
    if (!copy) return null;
    console.warn('[VaultService] vault.json was lost or damaged; restored it from the copy.');
    if (damaged?.byteLength) await setAside(dir, 'vault.json', damaged);
    await this.#writeJsonRaw(await dir.getFileHandle('vault.json', { create: true }), copy);
    return copy;
  }

  /**
   * Puts a missing `vault.json` together from what is left of it: the
   * temporaries of writes that were cut short, and the copy. Null when there is
   * neither.
   *
   * Native writes go to `vault.json.tmp-<a>-<b>` first and are then renamed over
   * the target. The Capacitor plugin deletes the target before it renames, so a
   * kill at exactly that moment leaves no `vault.json`, only the complete temp
   * file. A temp file that is itself incomplete fails to parse and is ignored.
   *
   * None of them is taken alone when there are several. A temporary can be
   * older than the copy, left by a write that was cut short before a later one
   * went through, and would bring back a passphrase replaced since. So they are
   * merged like the versions of two devices: every slot the owner signed in
   * any of them, a revoked one staying revoked, and of two key generations
   * the later. Where two cannot be merged, the newest temporary goes before
   * an older one and the copy comes last.
   *
   * The copy only counts next to data. An emptied folder is no vault, whatever
   * the copies say: only data that nothing else opens brings the old
   * `vault.json` back.
   *
   * A temp file is a candidate when it is `isVaultInfoShape`, in whatever format
   * it was written, and the strict read that follows applies the format check
   * to the result — so a too-new format is still refused, with the right error
   * rather than as "no vault here".
   */
  async #recoverLostVaultJson(dir: FileSystemDirectoryHandle): Promise<VaultInfo | null> {
    const temps: { info: VaultInfo; modified: number }[] = [];
    for (const name of await this.#tempsOf(dir, 'vault.json')) {
      try {
        const file = await (await dir.getFileHandle(name, { create: false })).getFile();
        const info: unknown = JSON.parse(await file.text());
        if (isVaultInfoShape(info)) temps.push({ info, modified: file.lastModified });
      } catch {
        // An incomplete or unreadable temp file is not a candidate.
      }
    }
    temps.sort((a, b) => b.modified - a.modified);
    const copy = (await holdsVaultData(dir)) ? await readVaultInfoCopy(dir) : null;
    const candidates = [...temps.map((t) => t.info), ...(copy ? [copy] : [])];
    if (!candidates.length) return null;

    let recovered = candidates[0];
    for (const other of candidates.slice(1)) {
      recovered = await this.#joinVaultInfos(recovered, other);
    }
    console.warn('[VaultService] vault.json was lost; restored it from what was left of it.');
    if (!this.isReadOnly()) {
      const fh = await dir.getFileHandle('vault.json', { create: true });
      await this.#writeJsonRaw(fh, recovered);
    }
    return recovered;
  }

  /**
   * Of two versions of one `vault.json`: the one that already says what both
   * say together, as it is, or else the merge of both. `first`, the one to
   * prefer, when they cannot be merged.
   */
  async #joinVaultInfos(first: VaultInfo, second: VaultInfo): Promise<VaultInfo> {
    try {
      assertSupportedVaultFormat(first);
      assertSupportedVaultFormat(second);
      if (first.id !== second.id) return first;
      const ownerKey = (await this.#pinnedOwnerKey(first.id)) ?? publicOf(first.ownerKey);
      const merged = await mergeVaultInfos(first, second, ownerKey);
      for (const one of [first, second]) {
        // As it is, with what its signatures do not cover: an owner slot whose
        // signature is damaged is signed again by the owner's unlock.
        const checked = await checkVaultInfo(one, ownerKey).catch(() => null);
        if (checked && sameVaultInfo(merged, checked)) return one;
      }
      // A merge keeps what is signed. Not where that leaves the owner no way in.
      if (!passphraseSlots(merged).length && passphraseSlots(first).length) return first;
      return merged;
    } catch {
      return first;
    }
  }

  /**
   * Returns true when the picked directory holds nothing of ours.
   *
   * A sync client's own bookkeeping does not count: a folder Syncthing has
   * already marked with `.stfolder`, or one macOS dropped a `.DS_Store` in, is
   * still an empty folder as far as the user who just picked it is concerned,
   * and refusing to create a vault there would be inexplicable.
   */
  async isDirectoryEmpty(dir: FileSystemDirectoryHandle): Promise<boolean> {
    for await (const entry of dir as any) {
      const name: string = Array.isArray(entry) ? entry[0] : entry.name;
      if (isExternalSyncArtifact(name)) continue;
      return false;
    }
    return true;
  }

  /**
   * Encrypts a document (`doc`, identified by its id) or a thumbnail (`thumb`).
   * The result only decrypts as that same item of this vault.
   */
  async encryptBinary(data: BufferSource, purpose: 'doc' | 'thumb', id: string): Promise<ArrayBuffer> {
    return this.#requireCipher().seal(purpose, id, data);
  }

  /** Decrypts what {@link encryptBinary} made for the same purpose and id. Throws for anything else. */
  async decryptBinary(data: ArrayBuffer, purpose: 'doc' | 'thumb', id: string): Promise<ArrayBuffer> {
    return this.#requireCipher().open(purpose, id, data);
  }

  #requireCipher(): VaultCipher {
    if (!this.#cipher) throw new Error('No unlocked vault');
    return this.#cipher;
  }

  /**
   * Checks whether a file exists in the vault directory.
   *
   * False means it is certainly not there. Any other failure to look, such as a
   * locked file or a missing permission, throws: a caller that took it for a
   * missing file would write a new one over it. An encrypted index file whose
   * write was cut short is put back first (see {@link #recoverFromTemp}).
   */
  async fileExists(file: string): Promise<boolean> {
    try {
      await this.vault()!.dir!.handle.getFileHandle(file, { create: false });
      return true;
    } catch (e) {
      if (!isNotFoundError(e)) throw e;
      if (await this.#recoverFromTemp(file)) return true;
      return (await this.#recoverIndex(file, null)) !== null;
    }
  }

  /**
   * Reads a JSON file from the vault, decrypts and decompresses it, and returns the parsed object.
   * Throws a `NotFoundError` when there is no such file. A `manifest.enc` that is
   * missing or damaged is recovered when the vault is opened (see {@link recoveredIndex}).
   * @param file - File name relative to the vault root.
   */
  async readEncrypted<T>(file: string): Promise<T> {
    let data: ArrayBuffer;
    try {
      const encHandle = await this.vault()!.dir!.handle.getFileHandle(file, { create: false });
      data = await (await encHandle.getFile()).arrayBuffer();
    } catch (e) {
      const recovered = isNotFoundError(e) ? await this.#recoverFromTemp(file) : null;
      if (!recovered) {
        const rebuilt = isNotFoundError(e) ? await this.#recoverIndex(file, null) : null;
        if (rebuilt) return rebuilt as T;
        throw e;
      }
      data = recovered;
    }
    const cipher = this.#requireCipher();
    let value: T;
    try {
      // Only a file that is itself at fault is replaced: one that does not
      // authenticate, or holds something else than an index. A decryption that
      // failed for another reason, such as no memory for it, says nothing
      // about the file. It stays, and the caller gets the error as it is.
      const opened = await cipher.open(purposeOfFile(file), file, data).catch((e) => {
        throw e instanceof VaultCipherError ? e : new NotTheFilesFault(e);
      });
      value = await parseOpenedJson<T>(opened);
    } catch (e) {
      if (e instanceof NotTheFilesFault) throw e.cause;
      const rebuilt = await this.#recoverIndex(file, new Uint8Array(data));
      if (rebuilt) return rebuilt as T;
      throw e;
    }
    if (file === DOCUMENT_INDEX) {
      const isFirstRead = !this.#indexRead;
      this.#indexRead = true;
      // Not every time: what a sync client left there may be older than the copy.
      if (!this.isReadOnly() && Date.now() - this.#indexCopiedAt >= INDEX_COPY_INTERVAL_MS) {
        await this.#copyIndex(this.vault()!.dir!.handle, new Uint8Array(data));
      }
      if (isFirstRead) value = await this.#withUnlistedDocuments(value);
    }
    return value;
  }

  /**
   * `index`, the document index as just read, with an entry for every document
   * in `docs/` that it lists neither as there nor as deleted.
   *
   * Such a document is complete and opens with the vault's key, but nothing
   * shows it: its entry was lost with a save that was cut short after the file
   * was written, or with an index another device or an older copy replaced. It
   * gets a made-up name, like a document a rebuilt index did not know, and the
   * index is saved with it. A reader gets the entries without the save.
   *
   * Once per session, with the first read. Later a document without an entry
   * is one the app is adding right now.
   */
  async #withUnlistedDocuments<T>(index: T): Promise<T> {
    const dir = this.vault()?.dir?.handle;
    const cipher = this.#cipher;
    const items = (index as { items?: unknown } | null)?.items;
    if (!dir || !cipher || !Array.isArray(items)) return index;
    let added: { id: string }[];
    try {
      const listed = new Set<string>(items.map((i: { id?: string } | null) => i?.id ?? ''));
      added = await unlistedDocuments(dir, cipher, listed);
    } catch (e) {
      // The index itself is fine; the documents are looked for again next time.
      console.warn('[VaultService] Could not look for documents manifest.enc does not list:', e);
      return index;
    }
    if (!added.length) return index;
    console.warn(`[VaultService] manifest.enc did not list ${added.length} document(s). Added.`);
    const withThem = { ...index, items: [...items, ...added] } as T;
    if (!this.isReadOnly()) {
      // What is on disk is merged in by the save, so an entry that has arrived
      // in the meantime wins over the made-up one.
      await this.writeEncrypted(DOCUMENT_INDEX, withThem).catch((e) =>
        console.warn('[VaultService] Could not save the entries of the unlisted documents:', e),
      );
    }
    this.recoveredIndex.set({ fromCopy: true, addedDocuments: added.length, indexIntact: true });
    return withThem;
  }

  /** Whether this session has read the document index: from then on the app holds it. */
  #indexRead = false;
  /** When this session last copied the document index. */
  #indexCopiedAt = 0;
  /** The copy as this session last wrote it. */
  #indexCopied: Uint8Array<ArrayBuffer> | null = null;
  /** The index to copy next, and the end of the queue that does it. */
  #indexToCopy: { dir: FileSystemDirectoryHandle; data: Uint8Array<ArrayBuffer> } | null = null;
  #indexCopying: Promise<void> = Promise.resolve();
  /** The document index as this session last saved it, while it is all the app's own. */
  #indexSaved: Uint8Array<ArrayBuffer> | null = null;

  /**
   * Set when the document index was lost or damaged and had to be put together
   * again while opening the vault: whether an earlier copy of it was there, and
   * how many documents were found that it did not list. Those have made-up names.
   *
   * Also set, with `indexIntact`, when the index was sound and only lacked
   * entries for documents in `docs/`: nothing was lost but their names, folders
   * and tags, and `fromCopy` is true as there was an index to add them to.
   */
  readonly recoveredIndex = signal<{
    fromCopy: boolean;
    addedDocuments: number;
    indexIntact?: true;
  } | null>(null);

  /**
   * Replaces a missing (`damaged` null) or damaged `manifest.enc` with the
   * newest copy and the documents it does not list, and returns it. Null when
   * nothing can be recovered.
   *
   * Only before the first read of a session. After that the app has the index in
   * memory, which is newer than any copy, and its next save puts it back.
   */
  async #recoverIndex(file: string, damaged: Uint8Array<ArrayBuffer> | null): Promise<unknown> {
    const dir = this.vault()?.dir?.handle;
    const cipher = this.#cipher;
    if (file !== DOCUMENT_INDEX || this.#indexRead || !dir || !cipher) return null;
    const recovered = await recoverManifest(dir, cipher);
    if (!recovered) return null;
    const { manifest, fromCopy, addedDocuments } = recovered;
    console.warn('[VaultService] manifest.enc was lost or damaged and has been recovered:', {
      fromCopy,
      addedDocuments,
    });
    if (!this.isReadOnly()) {
      await this.#writeLock.run(async () => {
        if (damaged?.byteLength) await setAside(dir, file, damaged);
        const sealed = await cipher.sealJson(purposeOfFile(file), file, manifest);
        const target = await dir.getFileHandle(file, { create: true });
        await this.#writeBytesRaw(target, new Uint8Array(sealed));
      });
    }
    this.#indexRead = true;
    this.recoveredIndex.set({ fromCopy, addedDocuments });
    return manifest;
  }

  /**
   * Keeps `data`, a sound document index, as today's copy. Best effort.
   *
   * One at a time and always the newest, so that when saves overlap an older
   * index never ends up in the copy.
   */
  #copyIndex(dir: FileSystemDirectoryHandle, data: Uint8Array<ArrayBuffer>): Promise<void> {
    this.#indexToCopy = { dir, data };
    this.#indexCopying = this.#indexCopying.then(async () => {
      const next = this.#indexToCopy;
      this.#indexToCopy = null;
      if (!next || sameBytes(this.#indexCopied, next.data)) return;
      try {
        await saveIndexCopy(next.dir, DOCUMENT_INDEX, next.data);
        this.#indexCopied = next.data;
        this.#indexCopiedAt = Date.now();
      } catch (e) {
        console.warn('[VaultService] Could not keep a copy of manifest.enc:', e);
      }
    });
    return this.#indexCopying;
  }

  /**
   * What to write for a save of the document index: `mine`, plus the entries the
   * file on disk has and `mine` lacks. A sync, or another program that syncs the
   * folder, may have brought them since the app last read it.
   */
  async #withEntriesOnDisk(
    dir: FileSystemDirectoryHandle,
    cipher: VaultCipher,
    mine: ArrayBuffer,
  ): Promise<ArrayBuffer> {
    let onDisk: Uint8Array<ArrayBuffer>;
    try {
      const fh = await dir.getFileHandle(DOCUMENT_INDEX, { create: false });
      onDisk = new Uint8Array(await (await fh.getFile()).arrayBuffer());
    } catch (e) {
      if (isNotFoundError(e)) return mine;
      throw e;
    }
    if (sameBytes(this.#indexSaved, onDisk)) return mine;
    let merged: ArrayBuffer;
    try {
      merged = await new ManifestMerger(cipher, this.#ownerKey).mergeSave(DOCUMENT_INDEX, mine, onDisk.buffer);
    } catch (e) {
      console.warn('[VaultService] manifest.enc on disk does not open; set aside and replaced:', e);
      if (onDisk.byteLength) await setAside(dir, DOCUMENT_INDEX, onDisk);
      return mine;
    }
    // Someone else's version: until the merged one is written, this is the only place it is.
    await this.#copyIndex(dir, onDisk);
    return merged;
  }

  /** The temporaries native writes of `file` left in `dir`; see `capacitor-fs.ts`. */
  async #tempsOf(dir: FileSystemDirectoryHandle, file: string): Promise<string[]> {
    const names = await entryNames(dir);
    return names.filter((n) => n.startsWith(`${file}.tmp-`) && /^\d+-\d+$/.test(n.slice(file.length + 5)));
  }

  /**
   * Restores a missing encrypted JSON file from a write that was cut short
   * between deleting the old file and renaming the new one, as
   * {@link #recoverLostVaultJson} does for `vault.json`.
   *
   * The newest temporary that decrypts as this very file is complete and ours;
   * any other is ignored. Returns its bytes, or null when there is none. A
   * reader gets the bytes too, but nothing is written.
   */
  async #recoverFromTemp(file: string): Promise<ArrayBuffer | null> {
    const dir = this.vault()?.dir?.handle;
    const cipher = this.#cipher;
    if (!dir || !cipher) return null;
    let best: { data: ArrayBuffer; modified: number; name: string } | null = null;
    for (const name of await this.#tempsOf(dir, file)) {
      try {
        const temp = await (await dir.getFileHandle(name, { create: false })).getFile();
        const data = await temp.arrayBuffer();
        await cipher.openJson(purposeOfFile(file), file, data);
        if (
          !best ||
          temp.lastModified > best.modified ||
          (temp.lastModified === best.modified &&
            name.localeCompare(best.name, 'en', { numeric: true }) > 0)
        ) {
          best = { data, modified: temp.lastModified, name };
        }
      } catch {
        // An incomplete or unreadable temporary is not a candidate.
      }
    }
    if (!best) return null;
    if (!this.isReadOnly()) {
      const target = await dir.getFileHandle(file, { create: true });
      await this.#writeBytesRaw(target, new Uint8Array(best.data));
    }
    return best.data;
  }

  /**
   * Deletes temporaries of `file` that are older than the file itself, so that
   * {@link #recoverFromTemp} never brings back an outdated version. Best effort.
   */
  async #removeStaleTemps(file: string): Promise<void> {
    // Another write may be about to rename its own temporary.
    if (this.#writesInFlight > 1) return;
    await this.#removeTempsOlderThan(this.vault()!.dir!.handle, file);
  }

  /**
   * Deletes the temporaries of `file` in `dir` that are older than the file.
   * Best effort, and nothing is removed while the file itself is missing.
   *
   * For `vault.json` this is more than tidiness. A temporary holds the key
   * slots as they were when its write was cut short. Should `vault.json` go
   * missing later, an old one would be taken for it, and a passphrase replaced
   * since would open the vault again.
   */
  async #removeTempsOlderThan(dir: FileSystemDirectoryHandle, file: string): Promise<void> {
    try {
      const temps = await this.#tempsOf(dir, file);
      if (!temps.length) return;
      const { lastModified } = await (await dir.getFileHandle(file, { create: false })).getFile();
      for (const name of temps) {
        const temp = await (await dir.getFileHandle(name, { create: false })).getFile();
        if (temp.lastModified < lastModified) await dir.removeEntry(name);
      }
    } catch (e) {
      console.warn(`[VaultService] Could not clean up after an interrupted write of ${file}:`, e);
    }
  }

  /**
   * Compresses, encrypts and writes a JSON-serializable object to a file in the vault.
   *
   * A `manifest.enc` on disk that holds entries `data` lacks is merged, not
   * replaced: an entry is removed by marking it as deleted, never by leaving it out.
   * @param file - File name relative to the vault root.
   * @param data - The object to serialize, encrypt, and persist.
   */
  async writeEncrypted<T>(file: string, data: T): Promise<void> {
    this.#assertWritable();
    return this.#counted(async () => {
      const cipher = this.#requireCipher();
      const dir = this.vault()!.dir!.handle;
      const mine = await cipher.sealJson(purposeOfFile(file), file, data);
      const isIndex = file === DOCUMENT_INDEX;
      const write = async () => {
        const enc = isIndex ? await this.#withEntriesOnDisk(dir, cipher, mine) : mine;
        const encHandle = await dir.getFileHandle(file, { create: true });
        const bytes = new Uint8Array(enc);
        await this.#writeBytesRaw(encHandle, bytes);
        if (isIndex) {
          this.#indexRead = true;
          this.#indexSaved = enc === mine ? bytes : null;
          // Only now that the file itself is complete: one of the two always is.
          await this.#copyIndex(dir, bytes);
        }
      };
      // The index is read, merged and written back. A sync that merges it at
      // the same time must not get in between, or one of the two writes would
      // be without what the other added.
      await (isIndex ? this.#writeLock.run(write) : write());
      await this.#removeStaleTemps(file);
    });
  }

  /** Runs a write that no reload may read over the top of. */
  async #counted<T>(write: () => Promise<T>): Promise<T> {
    this.#writesInFlight++;
    try {
      return await write();
    } finally {
      this.#writesInFlight--;
      // In a task of its own. The init hooks a reload runs may wait for the writes
      // of the app, which would then wait for the reload.
      if (this.#reloadPending && !this.#writesInFlight) setTimeout(() => void this.#reloadIfPending());
    }
  }

  /** Writes raw binary parts to a file handle. Truncates leftover bytes for Android compatibility. */
  async writeBinary(handle: FileSystemFileHandle, parts: BlobPart[]) {
    this.#assertWritable();
    return this.#counted(() => this.#writeBinaryRaw(handle, parts));
  }

  /** Serializes an object to JSON and writes it to a file handle. Truncates leftover bytes for Android compatibility. */
  async writeJson(handle: FileSystemFileHandle, obj: any) {
    this.#assertWritable();
    return this.#counted(() => this.#writeJsonRaw(handle, obj));
  }

  /**
   * The write itself, without the read-only guard.
   *
   * Reserved for the vault's own bookkeeping, such as creating or repairing
   * `vault.json`. That has to work even for a reader, whose restriction is about
   * the vault's *contents*, not its key list. Every caller carrying user
   * data goes through the guarded methods above.
   */
  async #writeBinaryRaw(handle: FileSystemFileHandle, parts: BlobPart[]) {
    const blob = new Blob(parts);
    const writable = await handle.createWritable();
    await writable.write(blob);
    await writable.truncate(blob.size);
    await writable.close();
    this.notifyVaultMutated();
  }

  async #writeJsonRaw(handle: FileSystemFileHandle, obj: any) {
    await this.#writeBytesRaw(handle, new TextEncoder().encode(JSON.stringify(obj)));
  }

  async #writeBytesRaw(handle: FileSystemFileHandle, data: Uint8Array<ArrayBuffer>) {
    const writable = await handle.createWritable();
    await writable.write(data);
    await writable.truncate(data.byteLength);
    await writable.close();
    this.notifyVaultMutated();
  }

  /**
   * Tells the backup layer the vault changed, so the "not backed up yet" count
   * in the UI stays live between backups.
   *
   * Only *schedules* a debounced rescan — the scan against the backup manifest
   * remains the source of truth, so a write path that forgets to call this
   * self-corrects on the next check instead of reporting "up to date" forever.
   *
   * VaultService pushes rather than BackupService pulling: VaultService already
   * depends on BackupService, and the reverse would close the DI cycle.
   */
  notifyVaultMutated(): void {
    this.#backup.scheduleFreshnessCheck();
  }

  // ---------------------------------------------------------------------------
  // External sync (Syncthing / Dropbox desktop / Drive for Desktop)
  // ---------------------------------------------------------------------------

  /**
   * Folds any conflict copies in the vault folder back into the files they came
   * from. See {@link SyncConflictHealer} for what a conflict copy costs when it
   * is left lying there.
   *
   * `cipher` null restricts healing to `vault.json`, which is plaintext and
   * so can be repaired before the vault is open.
   *
   * Never fatal. A vault that cannot be healed is still a vault that opens, and
   * the conflict copies stay on disk for the next attempt — refusing to unlock
   * would turn a recoverable state into a lockout.
   */
  async #healSyncConflicts(
    handle: FileSystemDirectoryHandle,
    cipher: VaultCipher | null,
    ownerKey: OwnerPublicKey | null,
  ): Promise<void> {
    try {
      const healer = new SyncConflictHealer(new ManifestMerger(cipher, ownerKey, this.#mergeFork));
      // It reads the indexes and `vault.json`, merges and writes them back.
      const { healed, unreconciled } = await this.#writeLock.run(() => healer.heal(handle));
      if (healed.length) {
        console.info('[VaultService] Reconciled external-sync conflict copies:', healed);
      }
      if (unreconciled.length) {
        console.warn('[VaultService] Conflict copies left in place:', unreconciled);
      }
    } catch (e) {
      console.warn('[VaultService] Conflict healing failed (non-fatal):', e);
    }
  }

  /**
   * Heals the open vault's folder. A conflict copy of `vault.json` can bring in
   * another key, and the copies of the indexes next to it are written with that
   * one: then this session takes the key over and goes through them again.
   */
  async #healOpenVault(handle: FileSystemDirectoryHandle): Promise<void> {
    await this.#healSyncConflicts(handle, this.#cipher, this.#ownerKey);
    const keyId = this.#vault?.keyId;
    await this.#refreshKeySlots();
    if (this.#vault && this.#vault.keyId !== keyId) {
      await this.#healSyncConflicts(handle, this.#cipher, this.#ownerKey);
    }
  }

  /**
   * Re-reads the open vault from disk, healing conflicts first.
   *
   * There is no filesystem watcher, so a vault whose folder is synced from
   * outside can change underneath a session that is sitting open — the desktop
   * case, where the app stays running all day while a peer pushes edits. Until
   * something re-reads, those edits are invisible, and the next write from here
   * overwrites the in-memory copy over the top of them.
   *
   * Safe to call at any time: every mutation writes through immediately, so
   * there is never unsaved state to lose, and the init callbacks are the same
   * ones unlock runs.
   *
   * Returns false when there is nothing to refresh, when a write is in flight,
   * or when the vault is read-only — a reader's copy is pull-only, so its owner's device is where a
   * conflict gets healed, and the result arrives here as an ordinary sync.
   */
  async refreshFromStorage(): Promise<boolean> {
    const handle = this.vault()?.dir?.handle;
    if (!handle || !this.#masterKey()) return false;
    if (this.isReadOnly()) return false;
    // A refresh is opportunistic; a write in progress is not. Re-reading over
    // the top of one would drop the change it is persisting.
    if (this.#writesInFlight > 0) return false;

    await this.#healOpenVault(handle);
    // The vault moved to a key this session cannot open, and was locked.
    if (!this.#masterKey()) return true;
    await this.#reloadFromDisk(handle);
    return true;
  }

  /**
   * Re-reads the vault from disk and replays the init hooks, so every service
   * holding a decrypted copy of a vault file — the document manifest above all
   * — picks up what landed there.
   *
   * Deliberately free of the guards `refreshFromStorage` applies: those decide
   * *whether* an opportunistic refresh is worth doing, and a caller that has
   * already established the files changed underneath it has answered that.
   * A read-only vault in particular must still reload — pulling is the only way
   * a reader ever receives anything.
   */
  async #reloadFromDisk(handle: FileSystemDirectoryHandle): Promise<void> {
    this.#reloadPending = false;
    const refreshed = await this.readVaultInfo(handle);
    if (refreshed && this.#vault && this.#ownerKey) {
      try {
        await this.#adoptSynced(await this.#mergeWithOpen(this.#vault, refreshed, this.#ownerKey));
      } catch (e) {
        console.warn('[VaultService] vault.json on disk did not check out; keeping the open copy:', e);
      }
    }
    // A key change this session could not follow locked the vault.
    if (!this.#masterKey()) return;
    if (this.#init.length) await Promise.all(this.#init.map((fn) => fn()));
  }

  // ---------------------------------------------------------------------------
  // Where the files are
  // ---------------------------------------------------------------------------

  /**
   * The on-disk location of the current vault, or `null` when the store has no
   * path to show (OPFS on the web build). Surfaced in Settings so the user can
   * see — and open — the folder their documents are actually in.
   */
  async getStorageLocation(): Promise<StorageLocation | null> {
    const vault = this.vault();
    const handle = vault?.dir?.handle;
    if (!handle) return null;
    const provider = this.#storage.getPrimaryProvider();
    if (!provider.describeLocation) return null;
    try {
      return await provider.describeLocation(provider.serialize(handle));
    } catch (e) {
      console.warn('[VaultService] Could not describe the storage location:', e);
      return null;
    }
  }

  /**
   * Opens the vault's folder in the OS file manager. Only call when the
   * location reports `canReveal`; throws otherwise.
   */
  async revealStorageLocation(): Promise<void> {
    const handle = this.vault()?.dir?.handle;
    if (!handle) throw new Error('No active vault');
    const provider = this.#storage.getPrimaryProvider();
    if (!provider.reveal) throw new Error('This platform cannot open folders');
    await provider.reveal(provider.serialize(handle));
  }
}
