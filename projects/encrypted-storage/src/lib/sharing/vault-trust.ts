import {
  publicOf,
  sameOwnerKey,
  signValue,
  verifyValue,
  type OwnerPublicKey,
} from '../crypto/owner-signature';
import {
  VaultInfo,
  VaultKeyMismatchError,
  VaultKeySlot,
  VaultTamperedError,
} from '../vault.types';
import { mergeKeySlots, slotSignable } from './key-slots';
import { hasRetired } from './retired-keys';

/**
 * Checking a `vault.json` against the owner key this device trusts
 * (`docs/vault.md`, "Integrity").
 *
 * Where that key comes from is the caller's business (`VaultService`): an
 * owner device derives it from its own slot, a recipient pins it at join time.
 * What happens here is the same either way:
 *
 *  - the file must name that owner key, and its descriptive fields must carry a
 *    valid signature under it, or it is refused ({@link VaultTamperedError});
 *  - every key slot without a valid signature is dropped — a forged slot (a
 *    recipient promoting itself) and a forged tombstone (a cloud-side writer
 *    revoking the owner) both.
 */

/**
 * Puts two checked copies of a vault with unrelated keys together under a new
 * key. Throws {@link VaultKeyMismatchError} when it cannot open both.
 */
export type ForkMerger = (a: VaultInfo, b: VaultInfo) => Promise<VaultInfo>;

/** The value the descriptive fields' signature covers. */
export function metaSignable(
  info: Pick<VaultInfo, 'id' | 'keyId' | 'name' | 'renamedAt' | 'type' | 'ownerKey' | 'retiredKeys'>,
): unknown {
  return {
    t: 'lox/4/meta',
    vault: info.id,
    keyId: info.keyId,
    name: info.name,
    renamedAt: info.renamedAt ?? null,
    type: info.type ?? 'dox',
    ownerKey: publicOf(info.ownerKey),
    retiredKeys: info.retiredKeys ?? [],
  };
}

/** Signs the descriptive fields. */
export function signMeta(signer: CryptoKey, info: Parameters<typeof metaSignable>[0]): Promise<string> {
  return signValue(signer, metaSignable(info));
}

/** The slots of `info` that carry a valid signature under `ownerKey`. */
export async function verifiedSlots(info: VaultInfo, ownerKey: OwnerPublicKey): Promise<VaultKeySlot[]> {
  const ok = await Promise.all(info.keys.map((slot) => verifyValue(ownerKey, slotSignable(info, slot), slot.sig)));
  return info.keys.filter((_, i) => ok[i]);
}

/**
 * `info` with everything unsigned removed. Throws {@link VaultTamperedError}
 * when it names another owner key or its descriptive fields are not signed.
 */
export async function checkVaultInfo(info: VaultInfo, ownerKey: OwnerPublicKey): Promise<VaultInfo> {
  if (!sameOwnerKey(info.ownerKey, ownerKey)) {
    throw new VaultTamperedError('vault.json names a different owner key than this device trusts');
  }
  if (!(await verifyValue(ownerKey, metaSignable(info), info.metaSig))) {
    throw new VaultTamperedError('vault.json is not signed by its owner');
  }
  const keys = await verifiedSlots(info, ownerKey);
  const checked: VaultInfo = { ...info, ownerKey: publicOf(ownerKey), keys };
  // A field early builds wrote. Nothing reads it, and no signature covers it.
  delete (checked as { claims?: unknown }).claims;
  return checked;
}

/**
 * Merges two copies of one vault's `vault.json`, each checked against
 * `ownerKey` first.
 *
 * A copy that fails the check contributes nothing, so a stripped or forged
 * copy can neither remove a slot nor add one. When both fail, the merge
 * refuses ({@link VaultTamperedError}). Slots are a union in which revocation
 * wins, and the name with the later `renamedAt` wins — with its signature,
 * which covers it.
 *
 * Copies with different key ids are two generations: the one whose
 * `retiredKeys` names the other's key id is the later one and wins whole,
 * since every slot it holds wraps the newer DEK and the older copy's slots
 * wrap one that is retired.
 *
 * Two copies that do not know each other's key come from two devices that each
 * changed it while apart. Only the owner can put them together, since it takes
 * a new key that both old ones are retired under: that is `mergeFork`, which
 * gets both copies checked. Without it, or when one of them does not check out,
 * they are refused ({@link VaultKeyMismatchError}): each may be the only one
 * that opens the files written with its key.
 */
export async function mergeVaultInfos(
  local: VaultInfo,
  remote: VaultInfo,
  ownerKey: OwnerPublicKey,
  mergeFork?: ForkMerger,
): Promise<VaultInfo> {
  if (local.keyId !== remote.keyId) {
    const [newer, older] = hasRetired(local, remote.keyId)
      ? [local, remote]
      : hasRetired(remote, local.keyId)
        ? [remote, local]
        : [null, null];
    if (!newer || !older) {
      const mismatch = new VaultKeyMismatchError(local.keyId, remote.keyId);
      if (!mergeFork || local.id !== remote.id) throw mismatch;
      const both = await Promise.all([checkVaultInfo(local, ownerKey), checkVaultInfo(remote, ownerKey)]).catch(() => {
        throw mismatch;
      });
      return mergeFork(...both);
    }
    const checkedNewer = await checkVaultInfo(newer, ownerKey).catch(() => null);
    if (checkedNewer) return checkedNewer;
    // A "newer" copy without the owner's signature is not a re-key at all.
    const checkedOlder = await checkVaultInfo(older, ownerKey).catch(() => null);
    if (checkedOlder) return checkedOlder;
    throw new VaultTamperedError('Neither copy of vault.json is signed by the vault owner');
  }
  const [a, b] = await Promise.all([
    checkVaultInfo(local, ownerKey).catch(() => null),
    checkVaultInfo(remote, ownerKey).catch(() => null),
  ]);
  if (!a && !b) throw new VaultTamperedError('Neither copy of vault.json is signed by the vault owner');
  if (!a || !b) return (a ?? b)!;

  const named = (b.renamedAt ?? '') > (a.renamedAt ?? '') ? b : a;
  // Every descriptive field comes from the same copy: `metaSig` covers them all.
  return { ...named, keys: mergeKeySlots(a.keys, b.keys) };
}
