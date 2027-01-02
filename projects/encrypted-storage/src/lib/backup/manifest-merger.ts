import { canonicalJson, type OwnerPublicKey } from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher } from '../crypto/vault-cipher';
import { mergeVaultInfos, type ForkMerger } from '../sharing/vault-trust';
import { assertSupportedVaultFormat, VaultTamperedError, type VaultInfo } from '../vault.types';

/** Files this merger knows how to reconcile. */
const MERGEABLE = new Set(['manifest.enc', 'assets.enc', 'vault.json']);

/** The lists each index is known to hold, all of records with an `id`. */
const MANIFEST_LISTS = ['items', 'collections', 'docTypes'];
const ASSETS_LISTS = ['insurances', 'banks', 'assets'];

/** Whether `value` is a list whose entries all have an `id`, so two of them can be unioned. */
function isRecordList(value: unknown): boolean {
  return (
    Array.isArray(value) &&
    value.every((v) => !!v && typeof v === 'object' && typeof (v as { id?: unknown }).id === 'string')
  );
}

/**
 * `value` with every list of id-keyed records sorted by id, recursively, so two
 * copies holding the same records in another order compare equal.
 */
function normalizeRecords(value: unknown): unknown {
  if (Array.isArray(value)) {
    const items = value.map(normalizeRecords);
    return isRecordList(items)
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

/** What a merge reads of a record in an index. Everything else in it is the app's. */
interface MergedRecord {
  id: string;
  updatedAt?: string;
  deletedAt?: string;
  /** Set when a deleted record was brought back; see `ManifestMerger.mergeReviving`. */
  restoredAt?: string;
}

/**
 * Whether `live` was brought back after `deleted` was deleted. Not when
 * `deleted` carries the same `restoredAt` or a later one: then the record was
 * deleted after it came back, whatever the clocks of the two devices say.
 */
function restoredAfter(live: MergedRecord, deleted: MergedRecord): boolean {
  if (!live.restoredAt || !deleted.deletedAt) return false;
  if (deleted.restoredAt && deleted.restoredAt >= live.restoredAt) return false;
  return live.restoredAt > deleted.deletedAt;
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
   *
   * `mergeFork` puts two copies of `vault.json` with unrelated keys together. Only
   * an open vault's owner can; without it they are refused.
   */
  constructor(
    private cipher: VaultCipher | null,
    private ownerKey: OwnerPublicKey | null = null,
    private mergeFork?: ForkMerger,
  ) {}

  canMerge(path: string): boolean {
    if (!MERGEABLE.has(path)) return false;
    return path === 'vault.json' || !!this.cipher;
  }

  /**
   * Merges two versions of one file.
   * - `manifest.enc` → union items, collections and document types by `id`, latest `updatedAt` wins
   * - `assets.enc` → union insurances/banks/assets by `id`
   * - both → whatever else the app keeps in them is carried over (see `#mergeIndex`)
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

  /** The ids of the documents `manifest.enc` says were deleted, for the backup engine. */
  async deletedDocuments(manifestData: ArrayBuffer): Promise<Set<string>> {
    return new Set((await this.deletionTimes(manifestData)).keys());
  }

  /** `deletedAt` of every document `manifest.enc` says was deleted, by id. */
  async deletionTimes(manifestData: ArrayBuffer): Promise<Map<string, string>> {
    const { items } = await this.#decryptJson('manifest.enc', manifestData);
    const deleted = (Array.isArray(items) ? items : []).filter((i) => i?.deletedAt);
    return new Map(deleted.map((i) => [i.id, i.deletedAt]));
  }

  /**
   * Merges two copies of `manifest.enc` and brings back the documents
   * `documentIds` names that either copy marks as deleted.
   *
   * For a mass deletion the user decided against: the files are back in the
   * backup, and without this their entries would stay deleted on every device,
   * since a deletion otherwise always wins. Each such entry loses `deletedAt`
   * and gets a `restoredAt` later than every `deletedAt` and `restoredAt` either
   * copy has for it. That is the one thing a merge lets win over a deletion (see
   * `#pickNewer`), so the entry comes back on every device.
   */
  async mergeReviving(
    path: string,
    primaryData: ArrayBuffer,
    backupData: ArrayBuffer,
    documentIds: ReadonlySet<string>,
  ): Promise<ArrayBuffer> {
    if (path !== 'manifest.enc' || !this.cipher) {
      throw new Error(`ManifestMerger cannot bring documents back in "${path}"`);
    }
    const primary = await this.#decryptJson(path, primaryData);
    const backup = await this.#decryptJson(path, backupData);
    const items = (index: any): any[] => (Array.isArray(index?.items) ? index.items : []);

    const now = Date.now();
    const mineById = new Map<string, any>(items(primary).map((item) => [item?.id, item]));
    const theirsById = new Map<string, any>(items(backup).map((item) => [item?.id, item]));
    const revived = new Map<string, any>();
    for (const id of documentIds) {
      const copies = [mineById.get(id), theirsById.get(id)].filter((entry) => !!entry);
      if (!copies.some((entry) => !Number.isNaN(Date.parse(entry.deletedAt ?? '')))) continue;
      // Later than the deletion, and than an earlier return, even when the clock
      // that set it was ahead of this one.
      const earlier = copies
        .flatMap((entry) => [entry.deletedAt, entry.restoredAt])
        .map((time) => Date.parse(time ?? ''))
        .filter((time) => !Number.isNaN(time));
      const restoredAt = new Date(Math.max(now, Math.max(...earlier) + 1)).toISOString();
      // The copy that is not deleted has what the user last saw; else either.
      const { deletedAt: _deletedAt, ...rest } = copies.find((entry) => !entry.deletedAt) ?? copies[0];
      revived.set(id, { ...rest, restoredAt, updatedAt: restoredAt });
    }
    const mine = {
      ...primary,
      items: [
        ...items(primary).map((item) => revived.get(item?.id) ?? item),
        ...[...revived].filter(([id]) => !mineById.has(id)).map(([, item]) => item),
      ],
    };

    const merged = this.#mergeIndex(mine, backup, MANIFEST_LISTS);
    return this.#unchangedOr(merged, [primary, primaryData], [backup, backupData], () =>
      this.#encryptJson(path, merged),
    );
  }

  /**
   * Whether `theirs` lists a record that `ours` does not. A record is never
   * removed from an index, only marked as deleted, so `ours` lost it, or
   * `theirs` was changed by another device. Always false for `vault.json`,
   * whose entries are signed and checked instead.
   */
  async lacksEntries(path: string, ours: ArrayBuffer, theirs: ArrayBuffer): Promise<boolean> {
    if (path === 'vault.json') return false;
    const [a, b] = await Promise.all([this.#decryptJson(path, ours), this.#decryptJson(path, theirs)]);
    const lists = path === 'manifest.enc' ? MANIFEST_LISTS : ASSETS_LISTS;
    return lists.some((list) => {
      const have = new Set((a[list] ?? []).map((r: { id: string }) => r.id));
      return (b[list] ?? []).some((r: { id: string }) => !have.has(r.id));
    });
  }

  /**
   * The index this device is about to save, with whatever the copy on disk has
   * that it lacks. Unlike {@link merge}, a value that is not a list of records is
   * taken from `ours`: here it is known which side the user just changed.
   */
  async mergeSave(path: string, ours: ArrayBuffer, onDisk: ArrayBuffer): Promise<ArrayBuffer> {
    const [mine, disk] = await Promise.all([this.#decryptJson(path, ours), this.#decryptJson(path, onDisk)]);
    if (!disk || typeof disk !== 'object') throw new Error(`"${path}" holds no index`);
    const lists = path === 'manifest.enc' ? MANIFEST_LISTS : ASSETS_LISTS;
    const merged = this.#mergeIndex(mine, disk, lists, true);
    return this.#unchangedOr(merged, [disk, onDisk], [mine, ours], () => this.#encryptJson(path, merged));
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

    const merged = this.#mergeIndex(primary, backup, MANIFEST_LISTS);

    return this.#unchangedOr(merged, [primary, primaryData], [backup, backupData], () =>
      this.#encryptJson(path, merged),
    );
  }

  async #mergeAssets(path: string, primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    const primary = await this.#decryptJson(path, primaryData);
    const backup = await this.#decryptJson(path, backupData);

    const merged = this.#mergeIndex(primary, backup, ASSETS_LISTS);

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
   * copies with unrelated DEKs that `mergeFork` cannot put together, and two copies neither of which checks out.
   *
   * This file is not encrypted — it is what *holds* the wrapped keys — so it is
   * merged as plaintext JSON.
   */
  async #mergeVaultInfo(primaryData: ArrayBuffer, backupData: ArrayBuffer): Promise<ArrayBuffer> {
    const primary: unknown = this.#parseJson(primaryData);
    const backup: unknown = this.#parseJson(backupData);
    assertSupportedVaultFormat(primary);
    assertSupportedVaultFormat(backup);
    const merged = await mergeVaultInfos(primary, backup, this.ownerKey ?? primary.ownerKey, this.mergeFork);
    // Slots whose signature is damaged are dropped. When that would leave no way
    // in for the owner, the damaged ones are still the best there is: the owner's
    // unlock can sign them again.
    const hasOwnerSlot = (v: VaultInfo) => v.keys.some((s) => s.kind === 'passphrase' && !s.revokedAt);
    if (!hasOwnerSlot(merged) && (hasOwnerSlot(primary) || hasOwnerSlot(backup))) {
      throw new VaultTamperedError('Merging the copies of vault.json would leave no owner slot');
    }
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
   * Both copies of an index, key by key, for every key at least one side has.
   *
   * What an index holds is up to the app, and a newer app may keep something
   * this build has never heard of. A key left out here would be deleted on
   * every device, so none is:
   * - `version`: the higher one.
   * - `lists`, and any other list of id-keyed records: the union by id.
   * - a key only one side has: as it is.
   * - any other value that differs: the one whose canonical JSON sorts last.
   *   Nothing says which is newer, and taking "the primary's" would have two
   *   devices overwrite each other for ever. An app that wants the latest
   *   change to win keeps such values as records with an `updatedAt`. With
   *   `preferPrimary`, the primary's.
   *
   * A key neither side has stays absent, so the result can compare equal to an
   * input (see `#unchangedOr`). A key removed on one side comes back from the
   * other: the merge can't tell that from one not arrived yet.
   */
  #mergeIndex(
    primary: any,
    backup: any,
    lists: string[],
    preferPrimary = false,
  ): Record<string, unknown> {
    const merged = new Map<string, unknown>([
      ['version', Math.max(primary.version ?? 1, backup.version ?? 1)],
    ]);
    for (const key of new Set([...lists, ...Object.keys(primary), ...Object.keys(backup)])) {
      const [a, b] = [primary[key], backup[key]];
      if (key === 'version' || (a === undefined && b === undefined)) continue;
      if (lists.includes(key) || (isRecordList(a) && isRecordList(b))) {
        merged.set(key, this.#mergeById(a ?? [], b ?? []));
      } else if (a === undefined || b === undefined) {
        merged.set(key, a === undefined ? b : a);
      } else {
        merged.set(key, !preferPrimary && canonicalJson(b) > canonicalJson(a) ? b : a);
      }
    }
    return Object.fromEntries(merged);
  }

  /**
   * Unions two lists of id-keyed records.
   *
   * A record carrying `deletedAt` wins over one that doesn't, so deletions
   * propagate instead of being undone. Otherwise the later `updatedAt` wins;
   * records without one fall back to the primary's copy.
   *
   * One thing wins over a deletion: a record without `deletedAt` whose
   * `restoredAt` is later than it. The user brought that record back on
   * purpose (see `mergeReviving`), which an old copy that merely still lists
   * it never claims.
   */
  #mergeById<T extends MergedRecord>(primary: T[], backup: T[]): T[] {
    const map = new Map<string, T>();
    for (const item of [...primary, ...backup]) {
      const existing = map.get(item.id);
      map.set(item.id, existing ? this.#pickNewer(existing, item) : item);
    }
    return [...map.values()];
  }

  #pickNewer<T extends MergedRecord>(a: T, b: T): T {
    if (a.deletedAt && !b.deletedAt) return restoredAfter(b, a) ? b : a;
    if (b.deletedAt && !a.deletedAt) return restoredAfter(a, b) ? a : b;
    const newer = !a.updatedAt ? (b.updatedAt ? b : a) : !b.updatedAt ? a : b.updatedAt > a.updatedAt ? b : a;
    // An edit made on a device that never saw the record deleted must not drop
    // `restoredAt`: without it, the next old copy would delete the record again.
    // A deleted record keeps it too, as the sign that it was deleted after that.
    const older = newer === a ? b : a;
    if (older.restoredAt && !(newer.restoredAt && newer.restoredAt >= older.restoredAt)) {
      return { ...newer, restoredAt: older.restoredAt };
    }
    return newer;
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
