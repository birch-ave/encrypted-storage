import { canonicalJson, type OwnerPublicKey } from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher } from '../crypto/vault-cipher';
import { mergeVaultInfos } from '../sharing/vault-trust';
import { assertSupportedVaultFormat } from '../vault.types';

/** Files this merger knows how to reconcile. */
const MERGEABLE = new Set(['manifest.enc', 'assets.enc', 'vault.json']);

/**
 * `value` with every list of id-keyed records sorted by id, recursively, so two
 * copies holding the same records in another order compare equal.
 */
function normalizeRecords(value: unknown): unknown {
  if (Array.isArray(value)) {
    const items = value.map(normalizeRecords);
    const keyed = items.every(
      (v) => !!v && typeof v === 'object' && typeof (v as { id?: unknown }).id === 'string',
    );
    return keyed
      ? [...items].sort((a, b) => ((a as { id: string }).id < (b as { id: string }).id ? -1 : 1))
      : items;
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, normalizeRecords(v)]),
    );
  }
  return value;
}

/**
 * Reconciles the vault's structured files when two devices changed the same one.
 *
 * Everything else in a vault is an opaque, write-once blob, so "last writer
 * wins" costs nothing. These three files are the exception: they are indexes
 * that every device appends to, and overwriting one drops whatever the other
 * side added. In a single-user, two-device vault that is an occasional lost
 * edit; in a shared vault it is routine, because two people add documents
 * without ever seeing each other's manifest.
 *
 * The merge is a union keyed by id with monotonic resolution — a deletion or a
 * revocation always wins, and never un-happens. That makes the outcome
 * independent of which side syncs first, so every device converges on the same
 * result. It is also what makes an old copy harmless: put back in place, it
 * can neither remove an entry nor undo a deletion.
 */
export class ManifestMerger {
  /**
   * `cipher` may be null, which restricts the merger to `vault.json`.
   *
   * That file is plaintext — it is what *holds* the wrapped keys — so it can be
   * reconciled before anything has been unlocked. Conflict healing needs
   * exactly that: a `vault.json` that lost a key slot has to be repaired
   * *before* the unlock that would otherwise be refused for want of the slot.
   *
   * `ownerKey` is the owner key this device trusts for the vault. Without one
   * (a vault this device has never opened), the local copy's own owner key is
   * taken: what this device already holds is the reference.
   */
  constructor(
    private cipher: VaultCipher | null,
    private ownerKey: OwnerPublicKey | null = null,
  ) {}

  canMerge(path: string): boolean {
    if (!MERGEABLE.has(path)) return false;
    return path === 'vault.json' || !!this.cipher;
  }

  /**
   * Merges two versions of one file.
   * - `manifest.enc` → union items and collections by `id`, latest `updatedAt` wins
   * - `assets.enc` → union insurances/banks/assets by `id`
   * - `vault.json` → union of the owner-signed key slots (see `mergeVaultInfos`)
   *
   * Throws for anything else, and for an encrypted path when this merger has
   * no key: reaching this method for a path `canMerge` rejects means the caller
   * ignored it, and silently returning one side would hide that. Also throws for
   * two copies it must not combine — an encrypted file that fails
   * authentication, or a `vault.json` pair `mergeVaultInfos` refuses. The
   * backup engine and the conflict healer both report a throw against the path
   * and leave both copies as they are.
   */
  async merge(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    if (path === 'vault.json') {
      return this.#mergeVaultInfo(primaryData, backupData);
    }
    if (!this.cipher) {
      throw new Error(`ManifestMerger has no key to merge "${path}"`);
    }
    if (path === 'manifest.enc') {
      return this.#mergeDocumentManifest(path, primaryData, backupData);
    }
    if (path === 'assets.enc') {
      return this.#mergeAssets(path, primaryData, backupData);
    }
    throw new Error(`ManifestMerger cannot merge "${path}"`);
  }

  /**
   * Union of both document manifests.
   *
   * Per id the later `updatedAt` wins, except that a tombstone always survives:
   * a document deleted on one device must not be resurrected by a peer that
   * still lists it, because the blob it points at is already gone and the entry
   * would show up as a broken item.
   */
  async #mergeDocumentManifest(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    const primary = await this.#decryptJson(path, primaryData);
    const backup = await this.#decryptJson(path, backupData);

    const merged = {
      version: Math.max(primary.version ?? 1, backup.version ?? 1),
      ...this.#mergeLists(primary, backup, ['items', 'collections']),
    };

    return this.#unchangedOr(merged, [primary, primaryData], [backup, backupData], () =>
      this.#encryptJson(path, merged),
    );
  }

  async #mergeAssets(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    const primary = await this.#decryptJson(path, primaryData);
    const backup = await this.#decryptJson(path, backupData);

    const merged = {
      version: Math.max(primary.version ?? 1, backup.version ?? 1),
      ...this.#mergeLists(primary, backup, ['insurances', 'banks', 'assets']),
    };

    return this.#unchangedOr(merged, [primary, primaryData], [backup, backupData], () =>
      this.#encryptJson(path, merged),
    );
  }

  /**
   * Union of both copies of `vault.json`, each checked against the trusted
   * owner key first (see `mergeVaultInfos`): unsigned slots are dropped, and a
   * copy that names another owner key contributes nothing.
   *
   * Refuses, by throwing, to merge a copy in a format this build does not open
   * (newer, so an old build never rewrites a newer format, or older), two
   * copies naming different DEKs, and two copies neither of which checks out.
   *
   * This file is not encrypted — it is what *holds* the wrapped keys — so it is
   * merged as plaintext JSON.
   */
  async #mergeVaultInfo(primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    const primary: unknown = this.#parseJson(primaryData);
    const backup: unknown = this.#parseJson(backupData);
    assertSupportedVaultFormat(primary);
    assertSupportedVaultFormat(backup);
    const merged = await mergeVaultInfos(primary, backup, this.ownerKey ?? primary.ownerKey);
    return this.#unchangedOr(merged, [primary, primaryData], [backup, backupData], async () =>
      new TextEncoder().encode(JSON.stringify(merged)).buffer as ArrayBuffer,
    );
  }

  /**
   * The bytes of whichever input already says what `merged` says, or `encode()`
   * when neither does. Lists of id-keyed records compare as sets, so a union
   * that only reordered entries counts as unchanged.
   *
   * This is what lets the backup engine leave a side alone that already holds
   * the union. Re-encrypting it would give new bytes for the same content, and
   * every other device would read those as a change, merge, and upload again.
   */
  async #unchangedOr(
    merged: unknown,
    [primary, primaryData]: [unknown, ArrayBuffer],
    [backup, backupData]: [unknown, ArrayBuffer],
    encode: () => Promise<ArrayBuffer>,
  ): Promise<ArrayBuffer> {
    const target = canonicalJson(normalizeRecords(merged));
    if (canonicalJson(normalizeRecords(backup)) === target) return backupData;
    if (canonicalJson(normalizeRecords(primary)) === target) return primaryData;
    return encode();
  }

  /**
   * The union of each named list, for the lists at least one side has. A list
   * neither side has stays absent, so the result can compare equal to an input
   * (see `#unchangedOr`).
   */
  #mergeLists(primary: any, backup: any, keys: string[]): Record<string, unknown[]> {
    const out: Record<string, unknown[]> = {};
    for (const key of keys) {
      if (primary[key] === undefined && backup[key] === undefined) continue;
      out[key] = this.#mergeById(primary[key] ?? [], backup[key] ?? []);
    }
    return out;
  }

  /**
   * Unions two lists of id-keyed records.
   *
   * A record carrying `deletedAt` wins over one that doesn't, so deletions
   * propagate instead of being undone. Otherwise the later `updatedAt` wins;
   * records without one fall back to the primary's copy.
   */
  #mergeById<T extends { id: string; updatedAt?: string; deletedAt?: string }>(
    primary: T[],
    backup: T[],
  ): T[] {
    const map = new Map<string, T>();
    for (const item of [...primary, ...backup]) {
      const existing = map.get(item.id);
      map.set(item.id, existing ? this.#pickNewer(existing, item) : item);
    }
    return [...map.values()];
  }

  #pickNewer<T extends { updatedAt?: string; deletedAt?: string }>(a: T, b: T): T {
    if (a.deletedAt && !b.deletedAt) return a;
    if (b.deletedAt && !a.deletedAt) return b;
    if (!a.updatedAt) return b.updatedAt ? b : a;
    if (!b.updatedAt) return a;
    return b.updatedAt > a.updatedAt ? b : a;
  }

  #parseJson(data: ArrayBuffer): any {
    return JSON.parse(new TextDecoder().decode(data));
  }

  async #decryptJson(path: string, data: ArrayBuffer): Promise<any> {
    return this.cipher!.openJson(purposeOfFile(path), path, data);
  }

  async #encryptJson(path: string, obj: any): Promise<ArrayBuffer> {
    return this.cipher!.sealJson(purposeOfFile(path), path, obj);
  }
}
