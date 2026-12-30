import { CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { signValue, type OwnerPrivateKey, isOwnerPublicKey } from '../crypto/owner-signature';
import {
  deriveArgon2Kek,
  isAcceptableArgon2,
  KeyDerivationError,
  type Argon2Params,
} from '../crypto/passphrase-kdf';
import {
  LiveKeySlot,
  LivePassphraseKeySlot,
  LiveRecipientKeySlot,
  PassphraseKeySlotTombstone,
  RecipientKeySlot,
  RecipientKeySlotTombstone,
  VaultInfo,
  VaultKeySlot,
} from '../vault.types';
import {
  isRecipientPublicKey,
  recipientPublicOf,
  unwrapDekAsRecipient,
  wrapDekForRecipient,
  type RecipientPublicKey,
} from './recipient-key';

/** What a slot's signature binds it to: this vault and this DEK. */
export interface SlotContext {
  id: string;
  keyId: string;
}

/** A slot before the owner has signed it. */
export type UnsignedSlot<T extends VaultKeySlot = VaultKeySlot> = Omit<T, 'sig'>;

/** A fresh 32-byte salt, Base64-encoded. */
function newSaltB64(crypto: CryptoService): string {
  return crypto.b64enc(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

/** True for a slot that can still unwrap the DEK. */
export function isLiveSlot(slot: VaultKeySlot): slot is LiveKeySlot {
  return !slot.revokedAt && 'wrappedDek' in slot && !!slot.wrappedDek && !!slot.saltB64;
}

/** Slots that can still open the vault — everything not tombstoned. */
export function activeSlots(info: VaultInfo | null | undefined): LiveKeySlot[] {
  return (info?.keys ?? []).filter(isLiveSlot);
}

/** Active owner slots, newest first: a rewrapped passphrase should be tried before an older one. */
export function passphraseSlots(info: VaultInfo | null | undefined): LivePassphraseKeySlot[] {
  return activeSlots(info)
    .filter((s): s is LivePassphraseKeySlot => s.kind === 'passphrase')
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

/** Active recipient slots. */
export function recipientSlots(info: VaultInfo | null | undefined): LiveRecipientKeySlot[] {
  return activeSlots(info).filter((s): s is LiveRecipientKeySlot => s.kind === 'recipient');
}

/** Every recipient slot including tombstones — the owner's audit list. */
export function allRecipientSlots(info: VaultInfo | null | undefined): RecipientKeySlot[] {
  return (info?.keys ?? []).filter((s): s is RecipientKeySlot => s.kind === 'recipient');
}

/** The value a slot's signature covers. */
export function slotSignable(ctx: SlotContext, slot: UnsignedSlot | VaultKeySlot): unknown {
  const { sig: _sig, ...fields } = slot as VaultKeySlot;
  return { t: 'lox/4/slot', vault: ctx.id, keyId: ctx.keyId, slot: fields };
}

/** Signs a slot with the owner key. */
export async function signSlot<T extends VaultKeySlot>(
  signer: CryptoKey,
  ctx: SlotContext,
  slot: UnsignedSlot<T>,
): Promise<T> {
  return { ...slot, sig: await signValue(signer, slotSignable(ctx, slot)) } as T;
}

/**
 * The tombstone of a slot: who and when, nothing that unwraps the DEK. Built
 * from an allow-list, so a secret field a later format adds is dropped by
 * default. Unsigned; the owner signs it ({@link signSlot}).
 */
export function tombstoneOf(slot: VaultKeySlot, revokedAt: string): UnsignedSlot {
  if (slot.kind === 'recipient') {
    const tomb: UnsignedSlot<RecipientKeySlotTombstone> = {
      id: slot.id,
      kind: 'recipient',
      role: slot.role,
      createdAt: slot.createdAt,
      revokedAt: slot.revokedAt ?? revokedAt,
    };
    if (slot.label !== undefined) tomb.label = slot.label;
    if (slot.recipientKey && isRecipientPublicKey(slot.recipientKey)) {
      tomb.recipientKey = recipientPublicOf(slot.recipientKey);
    }
    return tomb;
  }
  const tomb: UnsignedSlot<PassphraseKeySlotTombstone> = {
    id: slot.id,
    kind: 'passphrase',
    role: 'owner',
    createdAt: slot.createdAt,
    revokedAt: slot.revokedAt ?? revokedAt,
  };
  return tomb;
}

/**
 * An owner slot: the DEK and the owner's private signing key, both wrapped by
 * a key-encryption key stretched from the passphrase with Argon2id. Unsigned.
 */
export async function createPassphraseSlot(
  crypto: CryptoService,
  rawDek: BufferSource,
  signingKey: OwnerPrivateKey,
  passphrase: string,
  params: Argon2Params,
): Promise<UnsignedSlot<LivePassphraseKeySlot>> {
  const saltB64 = newSaltB64(crypto);
  const kek = await deriveArgon2Kek(passphrase, crypto.b64dec(saltB64), params);
  return {
    id: globalThis.crypto.randomUUID(),
    kind: 'passphrase',
    role: 'owner',
    kdf: 'ARGON2ID',
    memoryKiB: params.memoryKiB,
    passes: params.passes,
    parallelism: params.parallelism,
    saltB64,
    wrappedDek: await crypto.encryptBytes(rawDek, kek),
    wrappedSigningKey: await crypto.encryptBytes(new TextEncoder().encode(JSON.stringify(signingKey)), kek),
    createdAt: new Date().toISOString(),
  };
}

/**
 * A recipient slot: the DEK wrapped to the public key from a join request.
 * Unsigned. `keep` carries an existing slot's identity through a re-key: same
 * id, role, label and creation time, a fresh wrap of the new DEK.
 */
export async function createRecipientSlot(
  crypto: CryptoService,
  rawDek: BufferSource,
  recipientKey: RecipientPublicKey,
  opts: { role: 'reader' | 'writer'; label?: string },
  keep?: { id: string; createdAt: string },
): Promise<UnsignedSlot<LiveRecipientKeySlot>> {
  const wrap = await wrapDekForRecipient(crypto, rawDek, recipientKey);
  const slot: UnsignedSlot<LiveRecipientKeySlot> = {
    id: keep?.id ?? globalThis.crypto.randomUUID(),
    kind: 'recipient',
    role: opts.role,
    kdf: 'ECDH-P256',
    recipientKey: recipientPublicOf(recipientKey),
    ephemeralKey: wrap.ephemeralKey,
    saltB64: wrap.saltB64,
    wrappedDek: wrap.wrappedDek,
    createdAt: keep?.createdAt ?? new Date().toISOString(),
  };
  if (opts.label !== undefined) slot.label = opts.label;
  return slot;
}

/**
 * Unwraps the DEK and the owner's signing key from an owner slot, or `null`
 * when the passphrase is wrong — or the slot's stored cost is out of bounds,
 * which only a tampered slot has.
 *
 * "Wrong" is what AES-GCM's authentication tag says: a bad KEK cannot forge
 * one, so a failed decrypt is a definitive answer, not an error worth
 * propagating — the caller is walking a list of slots. A slot whose salt or
 * envelopes cannot be read is damaged and opens with no passphrase, so it is
 * `null` as well.
 *
 * A key that could not be derived at all is not an answer about the
 * passphrase: `KeyDerivationError` goes to the caller, who must not report it
 * as a wrong passphrase.
 */
export async function unwrapWithPassphrase(
  crypto: CryptoService,
  slot: LivePassphraseKeySlot,
  passphrase: string,
): Promise<{ rawDek: ArrayBuffer; signingKey: OwnerPrivateKey } | null> {
  if (slot.kdf !== 'ARGON2ID' || !isAcceptableArgon2(slot)) return null;
  try {
    const kek = await deriveArgon2Kek(passphrase, crypto.b64dec(slot.saltB64), slot);
    const rawDek = await crypto.decryptBytes(slot.wrappedDek, kek);
    const signingKey = JSON.parse(new TextDecoder().decode(await crypto.decryptBytes(slot.wrappedSigningKey, kek)));
    if (!isOwnerPublicKey(signingKey) || typeof (signingKey as OwnerPrivateKey).d !== 'string') return null;
    return { rawDek, signingKey: signingKey as OwnerPrivateKey };
  } catch (e) {
    if (e instanceof KeyDerivationError) throw e;
    return null;
  }
}

/** Unwraps the DEK from a recipient slot with the recipient's private key, or `null` when it is not theirs. */
export async function unwrapAsRecipient(
  crypto: CryptoService,
  slot: LiveRecipientKeySlot,
  privateKey: CryptoKey,
): Promise<ArrayBuffer | null> {
  if (slot.kdf !== 'ECDH-P256' || !isRecipientPublicKey(slot.ephemeralKey)) return null;
  return unwrapDekAsRecipient(crypto, privateKey, slot);
}

/**
 * Merges two views of the same vault's key slots. Both lists must already be
 * verified (`vault-trust.ts`): this only decides between valid entries.
 *
 * A union, so issuing an invite on one device and changing the passphrase on
 * another both survive. A tombstone beats a live slot of the same id, and of
 * two tombstones the earlier revocation wins, so the merge is monotonic and
 * every device converges whichever side syncs first. A live slot's contents
 * never change for its lifetime (rewrapping mints a new slot), so two live
 * copies are the same slot.
 */
export function mergeKeySlots(mine: VaultKeySlot[], theirs: VaultKeySlot[]): VaultKeySlot[] {
  const merged = new Map<string, VaultKeySlot>();
  for (const slot of [...mine, ...theirs]) {
    const existing = merged.get(slot.id);
    merged.set(slot.id, existing ? preferTombstone(existing, slot) : slot);
  }
  return [...merged.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

function preferTombstone(a: VaultKeySlot, b: VaultKeySlot): VaultKeySlot {
  if (a.revokedAt && b.revokedAt) return a.revokedAt <= b.revokedAt ? a : b;
  if (b.revokedAt) return b;
  return a;
}
