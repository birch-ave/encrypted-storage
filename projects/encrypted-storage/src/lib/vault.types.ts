import { ProviderConfig } from './storage/storage-provider';
import { VaultCorruptError, VaultVersionError } from '@birch-ave/encrypted-storage/local-file-vault';
import type { AesGcmEnvelope } from '@birch-ave/encrypted-storage/local-file-vault';
import { isOwnerPublicKey, type OwnerPublicKey } from './crypto/owner-signature';
import type { RecipientPublicKey } from './sharing/recipient-key';

/** Discriminator for vault UX mode. Defaults to 'dox' when absent. */
export type VaultType = 'dox' | 'pix';

export interface IDBVault {
  providerType?: string; // 'opfs' | 'local' | 'google' | 'dropbox' | 'onedrive' | ... (undefined = legacy local)
  providerConfig?: ProviderConfig;
  backups?: VaultBackup[];
  inboxHandle?: VaultInbox;
  /** True when the vault was connected via QR scan (shared by another user). */
  shared?: boolean;

  // Legacy fields — kept for migration of existing IDB entries
  vaultHandle?: FileSystemDirectoryHandle;
}

export interface VaultBackup {
  providerType: string; // 'local' | 'google' | 'dropbox' | 'onedrive'
  providerConfig: ProviderConfig;
  lastSyncedAt?: string;
}
export interface Vault {
  dir: VaultDirectory;
  inbox?: VaultInbox;
  providerType?: string;
  type: VaultType;
}
export interface VaultDirectory {
  // whether or not the directory has been set up as a vault
  initialized: boolean;
  // the directory handle
  handle: FileSystemDirectoryHandle;
  // whether or not user has read and write permission to the folder
  permission: boolean;
}
export interface VaultInbox {
  // the directory handle of the inbox folder
  handle: FileSystemDirectoryHandle;
  deleteAfterImport?: boolean;
}

/**
 * `vault.json`, format 4 — the only one this build opens (`docs/vault.md`).
 *
 * Plaintext: it has to be read before anything is unlocked. Nothing in it is
 * taken on trust. The owner signs the descriptive fields ({@link VaultInfo.metaSig})
 * and every key slot (`sig`) with the owner key ({@link VaultInfo.ownerKey}),
 * and a device drops every entry whose signature does not check out against the
 * owner key it trusts for this vault (`sharing/vault-trust.ts`).
 */
export interface VaultInfo {
  version: 4;
  /** Stable identity of the vault, fixed at creation and identical in every copy. Part of every ciphertext's AAD. */
  id: string;
  /**
   * Names the DEK that every live slot wraps. It changes when the owner
   * revokes a recipient: the vault moves to a new DEK and the old one goes
   * into {@link VaultInfo.retiredKeys}. Of two copies with different key ids,
   * the one that retired the other's key wins; two unrelated ones are refused
   * ({@link VaultKeyMismatchError}).
   */
  keyId: string;
  /**
   * Earlier DEKs, each wrapped under a key derived from the current one, so
   * every holder of the current DEK still reads files written before the
   * switch. Newest first. Signed by the owner with the descriptive fields.
   */
  retiredKeys?: RetiredKey[];
  /** User-facing vault name. A label only: nothing identifies the vault by it. */
  name: string;
  /** When {@link VaultInfo.name} was last changed; the later one wins in a merge. */
  renamedAt?: string;
  /** Vault UX mode. Absent means 'dox'. */
  type?: VaultType;
  /**
   * The owner's public signing key. Written here for recipients, but never
   * trusted for being here: an owner device takes the key from its own slot,
   * a recipient checks it against the invite and pins it.
   */
  ownerKey: OwnerPublicKey;
  /** Owner signature over id, key id, name, rename time, type and owner key. */
  metaSig: string;
  /**
   * The key slots. A random DEK encrypts every file, and every live slot holds
   * that DEK wrapped by a key of its own — from the owner's passphrase, or to
   * a recipient's public key. Withdrawn slots stay as signed tombstones.
   */
  keys: VaultKeySlot[];
}

/** An earlier DEK of the vault, wrapped under the current one ({@link VaultInfo.retiredKeys}). */
export interface RetiredKey {
  /** The key id the vault had while this DEK was current. */
  id: string;
  wrappedDek: AesGcmEnvelope;
  retiredAt: string;
}

/** The `vault.json` format this build writes, and the only one it opens. */
export const VAULT_FORMAT_VERSION = 4;

/** AES-GCM envelope; defined next to CryptoService, re-exported for existing importers. */
export type { AesGcmEnvelope };

/**
 * Thrown for a `vault.json` in a format this build no longer opens: anything
 * before format 4 ("made by an older LOX").
 */
export class VaultFormatUnsupportedError extends Error {
  readonly code = 'VAULT_FORMAT_UNSUPPORTED';
  constructor(readonly version: unknown) {
    super(`vault.json format ${String(version)} is an older format that is no longer supported`);
    this.name = 'VaultFormatUnsupportedError';
  }
}

/**
 * Thrown when two copies of `vault.json` name different DEKs (different
 * {@link VaultInfo.keyId}s). Merging them would mix slots that unwrap
 * different keys, so they are left as they are and the path is reported. The
 * owner's open vault puts them together under a new key, if its passphrase opens
 * both (`ForkMerger`).
 */
export class VaultKeyMismatchError extends Error {
  readonly code = 'VAULT_KEY_MISMATCH';
  constructor(
    readonly localKeyId: string,
    readonly remoteKeyId: string,
  ) {
    super(`vault.json copies hold different keys (${localKeyId} vs ${remoteKeyId}); refusing to merge`);
    this.name = 'VaultKeyMismatchError';
  }
}

/**
 * Thrown when `vault.json` does not check out against the owner key this
 * device trusts: its descriptive fields carry no valid owner signature, or it
 * names a different owner key than the one pinned for the vault.
 */
export class VaultTamperedError extends Error {
  readonly code = 'VAULT_TAMPERED';
  constructor(message: string) {
    super(message);
    this.name = 'VaultTamperedError';
  }
}

/**
 * Whether `x` looks like a `vault.json` of format 4 or newer — for listings and
 * other display-only checks. A newer one is listed so the UI can say "update
 * the app"; unlocking it still goes through {@link assertSupportedVaultFormat}.
 */
export function isVaultInfoShape(x: unknown): x is VaultInfo {
  if (!x || typeof x !== 'object') return false;
  const info = x as { version?: unknown; keys?: unknown; id?: unknown };
  return (
    typeof info.version === 'number' &&
    info.version >= VAULT_FORMAT_VERSION &&
    Array.isArray(info.keys) &&
    typeof info.id === 'string'
  );
}

/**
 * The format check every path runs before it unlocks, creates over, merges or
 * rewrites a `vault.json`.
 *
 * - newer than {@link VAULT_FORMAT_VERSION} → `VaultVersionError`: made by a
 *   newer LOX, which this build must neither open nor rewrite. Update the app.
 * - older → {@link VaultFormatUnsupportedError}.
 * - not an object with a numeric version, or without its id, key id, owner key
 *   or slots → `VaultCorruptError`.
 */
export function assertSupportedVaultFormat(x: unknown): asserts x is VaultInfo {
  if (!x || typeof x !== 'object') throw new VaultCorruptError('vault.json is not an object');
  const info = x as Partial<VaultInfo> & { version?: unknown };
  if (typeof info.version !== 'number' || !Number.isFinite(info.version)) {
    throw new VaultCorruptError('vault.json is missing its format version');
  }
  if (info.version > VAULT_FORMAT_VERSION) throw new VaultVersionError(info.version);
  if (info.version < VAULT_FORMAT_VERSION) throw new VaultFormatUnsupportedError(info.version);
  if (
    typeof info.id !== 'string' ||
    typeof info.keyId !== 'string' ||
    !Array.isArray(info.keys) ||
    !isOwnerPublicKey(info.ownerKey)
  ) {
    throw new VaultCorruptError('vault.json is missing its id, key id, owner key or key slots');
  }
}

/** A fresh key id for a newly generated DEK: `k-` and 16 random bytes in hex. */
export function newKeyId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return 'k-' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The vault's stable id. Kept as a function so callers do not depend on the field. */
export function vaultIdOf(info: VaultInfo): string {
  return info.id;
}

/** Whether two `vault.json`s belong to the same vault — by id, never by name. */
export function isSameVault(a: VaultInfo | null | undefined, b: VaultInfo | null | undefined): boolean {
  return !!a && !!b && vaultIdOf(a) === vaultIdOf(b);
}

/** Outcome of a restoreFromBackup call. */
export type RestoreResult =
  | { kind: 'restored'; name: string }
  | { kind: 'duplicate'; handle: FileSystemDirectoryHandle; name: string };

/**
 * Outcome of adopting a vault folder the user pointed at. `duplicate` means the
 * folder holds a vault this device already lists, so nothing was registered and
 * nothing opened — the caller decides whether to open the entry that exists.
 */
export type OpenFolderResult =
  | { kind: 'not-a-vault' }
  | { kind: 'opened'; info: VaultInfo }
  | { kind: 'duplicate'; handle: FileSystemDirectoryHandle; name: string; info: VaultInfo };

/**
 * Credentials for unlocking or creating a vault.
 *
 * `passphrase` is the owner's own way in. `recipient` is a recipient's: the
 * passphrase that opens the key this device made for its join request, which
 * opens the recipient slot wrapped to that key. `slotId` and the owner-key
 * fingerprint come from the invite on first join. `secret` is for a caller
 * holding a passphrase it cannot classify (the quick-unlock PIN store wraps
 * whichever last opened the vault) and is resolved by trying both.
 */
export type VaultCredentials =
  | { type: 'passphrase'; passphrase: string }
  | { type: 'recipient'; passphrase: string; slotId?: string; ownerKeyFingerprint?: string }
  | { type: 'secret'; secret: string };

/**
 * Thrown when this device's recipient key once had a slot in the vault and the
 * owner has since revoked it: the share ended, and only a new invite helps.
 */
export class VaultAccessEndedError extends Error {
  readonly code = 'VAULT_ACCESS_ENDED';
  constructor() {
    super('dox.app.login.unlock.error-access-ended');
    this.name = 'VaultAccessEndedError';
  }
}

/** What the holder of a key slot may do with the vault. */
export type VaultRole = 'owner' | 'writer' | 'reader';

interface VaultKeySlotBase {
  /** Stable id. Names the slot in an invite and in revocation; kept across a re-key. */
  id: string;
  role: VaultRole;
  createdAt: string;
  /** Owner signature over the slot (everything but this field); see `sharing/vault-trust.ts`. */
  sig: string;
}

/**
 * The owner's own slot. Holds the DEK and the owner's private signing key,
 * both wrapped by a key-encryption key stretched from the passphrase with
 * Argon2id. The signing key is deliberately wrapped by the passphrase and not
 * by anything derived from the DEK: recipients hold the DEK, and must not get
 * the signing key with it.
 */
export interface LivePassphraseKeySlot extends VaultKeySlotBase {
  kind: 'passphrase';
  role: 'owner';
  kdf: 'ARGON2ID';
  memoryKiB: number;
  passes: number;
  parallelism: number;
  saltB64: string;
  /** The vault's DEK, wrapped by this slot's key-encryption key. */
  wrappedDek: AesGcmEnvelope;
  /** The owner's private signing key (JWK, JSON), wrapped by the same key. */
  wrappedSigningKey: AesGcmEnvelope;
  revokedAt?: undefined;
}

/**
 * A slot issued to someone else: the DEK wrapped to the public key their
 * device sent in a join request (`sharing/recipient-key.ts`). An ephemeral
 * ECDH key agreement with that key gives the key-encryption key, so only the
 * device holding the private half opens the slot, and nothing the owner hands
 * back in the invite is secret.
 */
export interface LiveRecipientKeySlot extends VaultKeySlotBase {
  kind: 'recipient';
  role: 'writer' | 'reader';
  kdf: 'ECDH-P256';
  /** The recipient's public key, from their join request. */
  recipientKey: RecipientPublicKey;
  /** The owner's one-time ECDH public key for this wrap. */
  ephemeralKey: RecipientPublicKey;
  saltB64: string;
  /** Who the invite was issued to. For the owner's list only. */
  label?: string;
  /** The vault's DEK, wrapped by this slot's key-encryption key. */
  wrappedDek: AesGcmEnvelope;
  revokedAt?: undefined;
}

/**
 * A withdrawn owner slot: identity and metadata only, signed by the owner like
 * a live one.
 *
 * Kept rather than removed, because `vault.json` is merged by union: a slot
 * deleted on one device would be resurrected by the first peer to push an older
 * copy, while a tombstone can only ever spread. It carries nothing that unwraps
 * the DEK, and the signature stops anyone but the owner from writing one — an
 * unsigned tombstone over the owner's slot would otherwise lock the owner out.
 */
export interface PassphraseKeySlotTombstone extends VaultKeySlotBase {
  kind: 'passphrase';
  role: 'owner';
  revokedAt: string;
}

/** A withdrawn invite; see {@link PassphraseKeySlotTombstone}. */
export interface RecipientKeySlotTombstone extends VaultKeySlotBase {
  kind: 'recipient';
  role: 'writer' | 'reader';
  label?: string;
  /** Kept (it is public) so the recipient's device can say the share ended rather than "wrong passphrase". */
  recipientKey?: RecipientPublicKey;
  revokedAt: string;
}

/** A slot that can still unwrap the DEK. */
export type LiveKeySlot = LivePassphraseKeySlot | LiveRecipientKeySlot;

/** The owner's slot: live, or a tombstone once the passphrase was replaced. */
export type PassphraseKeySlot = LivePassphraseKeySlot | PassphraseKeySlotTombstone;

/** A recipient's slot: live, or a tombstone once the invite was withdrawn. */
export type RecipientKeySlot = LiveRecipientKeySlot | RecipientKeySlotTombstone;

export type VaultKeySlot = PassphraseKeySlot | RecipientKeySlot;
