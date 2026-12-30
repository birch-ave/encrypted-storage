import { VaultCipher } from '../crypto/vault-cipher';
import { sha256Hex } from '../backup/hash';
import { isExternalSyncArtifact } from '../sync/external-sync';
import { assertSupportedVaultFormat, type VaultInfo } from '../vault.types';

/**
 * Second copies of the two files a vault cannot do without: `vault.json`, which
 * holds the only wrapped copy of the key, and `manifest.enc`, which holds every
 * document's name and folder.
 *
 *     .lox-copies/
 *       vault.json                   the current one
 *       manifest.enc.<YYYY-MM-DD>    earlier versions, one per day
 *       share-key-<check code>.json  shared vaults only; see `share-key-copy.ts`
 *
 * The dot keeps the folder out of backups and listings, like `.lox-trash`.
 *
 * There is only ever one copy of `vault.json`, and it follows every change: an
 * older one would still open with a passphrase the user has replaced.
 */
export const VAULT_COPIES_DIR = '.lox-copies';

/** How many days with a copy of an index are kept. */
export const INDEX_COPIES_KEPT = 7;

/** After this long, what a sync client or a write that was cut short left with the copies goes. */
const LEFTOVER_KEPT_MS = 7 * 24 * 60 * 60 * 1000;

/** The `updatedAt` of an entry made up for a document: any real entry wins a merge against it. */
const NEVER = new Date(0).toISOString();

const VAULT_JSON = 'vault.json';

export const isNotFound = (e: unknown): boolean =>
  (e as { name?: unknown } | null)?.name === 'NotFoundError';

export async function readBytes(
  dir: FileSystemDirectoryHandle,
  name: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const file = await (await dir.getFileHandle(name, { create: false })).getFile();
  return new Uint8Array(await file.arrayBuffer());
}

export async function writeBytes(
  dir: FileSystemDirectoryHandle,
  name: string,
  data: Uint8Array<ArrayBuffer>,
): Promise<void> {
  const writable = await (await dir.getFileHandle(name, { create: true })).createWritable();
  await writable.write(data);
  await writable.truncate(data.byteLength);
  await writable.close();
}

export async function namesIn(dir: FileSystemDirectoryHandle): Promise<string[]> {
  const names: string[] = [];
  for await (const entry of dir as unknown as AsyncIterable<[string, unknown]>) names.push(entry[0]);
  return names;
}

/** The copies folder, or null when the vault has none. */
export async function copiesDir(dir: FileSystemDirectoryHandle): Promise<FileSystemDirectoryHandle | null> {
  try {
    return await dir.getDirectoryHandle(VAULT_COPIES_DIR, { create: false });
  } catch (e) {
    if (isNotFound(e)) return null;
    throw e;
  }
}

/**
 * Makes `info` the copy of `vault.json`. A copy that cannot be replaced is
 * removed instead, since it may open with a passphrase that no longer should.
 */
export async function saveVaultInfoCopy(
  dir: FileSystemDirectoryHandle,
  info: VaultInfo,
): Promise<void> {
  const text = JSON.stringify(info);
  const copies = await dir.getDirectoryHandle(VAULT_COPIES_DIR, { create: true });
  try {
    const current = await readBytes(copies, VAULT_JSON).catch(() => null);
    if (current && new TextDecoder().decode(current) === text) return;
    await writeBytes(copies, VAULT_JSON, new TextEncoder().encode(text));
  } catch (e) {
    await copies.removeEntry(VAULT_JSON).catch(() => {});
    throw e;
  }
}

/** The copy of `vault.json`, or null when there is none this build can open. */
export async function readVaultInfoCopy(dir: FileSystemDirectoryHandle): Promise<VaultInfo | null> {
  try {
    const copies = await copiesDir(dir);
    if (!copies) return null;
    const info: unknown = JSON.parse(new TextDecoder().decode(await readBytes(copies, VAULT_JSON)));
    assertSupportedVaultFormat(info);
    return info;
  } catch {
    return null;
  }
}

/** True when the folder holds an index or a document: something a lost `vault.json` would lock away. */
export async function holdsVaultData(dir: FileSystemDirectoryHandle): Promise<boolean> {
  const names = await namesIn(dir);
  if (names.includes('manifest.enc')) return true;
  if (!names.includes('docs')) return false;
  const docs = await namesIn(await dir.getDirectoryHandle('docs', { create: false }));
  return docs.some((n) => !isExternalSyncArtifact(n));
}

/** The copies of the index `file`, newest first. */
async function indexCopies(copies: FileSystemDirectoryHandle, file: string): Promise<string[]> {
  const names = await namesIn(copies);
  return names
    .filter((n) => n.startsWith(`${file}.`) && /^\d{4}-\d{2}-\d{2}$/.test(n.slice(file.length + 1)))
    .sort()
    .reverse();
}

/** Keeps `data`, a version of the index `file` that opened, as today's copy. */
export async function saveIndexCopy(
  dir: FileSystemDirectoryHandle,
  file: string,
  data: Uint8Array<ArrayBuffer>,
): Promise<void> {
  const copies = await dir.getDirectoryHandle(VAULT_COPIES_DIR, { create: true });
  const today = `${file}.${new Date().toISOString().slice(0, 10)}`;
  const isFirstToday = !(await indexCopies(copies, file)).includes(today);
  await writeBytes(copies, today, data);
  for (const old of (await indexCopies(copies, file)).slice(INDEX_COPIES_KEPT)) {
    await copies.removeEntry(old);
  }
  if (isFirstToday) await removeLeftovers(copies, file);
}

/**
 * Removes old conflict copies and temporaries of the copies. Nothing ever reads
 * them, and as their names are no copy's, nothing else would remove them. Only
 * names made from those of this version: a later one may keep more here.
 */
async function removeLeftovers(copies: FileSystemDirectoryHandle, file: string): Promise<void> {
  const isOurs = (n: string) => n === VAULT_JSON || /^share-key-\w+\.json$/.test(n);
  const ours = new Set(await indexCopies(copies, file));
  for (const name of await namesIn(copies)) {
    if (ours.has(name) || isOurs(name) || !/^(manifest|vault|share-key)\b/.test(name)) continue;
    try {
      const { lastModified } = await (await copies.getFileHandle(name, { create: false })).getFile();
      if (Date.now() - lastModified > LEFTOVER_KEPT_MS) await copies.removeEntry(name);
    } catch (e) {
      console.warn(`[VaultService] Could not remove "${VAULT_COPIES_DIR}/${name}":`, e);
    }
  }
}

/**
 * Renames the damaged `file` out of the way, as a sync conflict copy of it.
 *
 * That is what it may be: bytes that do not open can also be a version from
 * another device whose new key has not arrived yet. `SyncConflictHealer` merges
 * it back as soon as it opens, and leaves it alone until then.
 */
export async function setAside(
  dir: FileSystemDirectoryHandle,
  file: string,
  data: Uint8Array<ArrayBuffer>,
): Promise<void> {
  const [, stem, ext] = /^(.*?)(\.[^.]*)?$/.exec(file)!;
  const names = new Set(await namesIn(dir));
  for (let at = Date.now(); ; at += 1000) {
    const stamp = new Date(at).toISOString().replace(/[-:]/g, '');
    const name = `${stem}.sync-conflict-${stamp.slice(0, 8)}-${stamp.slice(9, 15)}-LOX${ext ?? ''}`;
    if (names.has(name)) continue;
    await writeBytes(dir, name, data);
    return;
  }
}

/** What {@link recoverManifest} put together. */
export interface RecoveredManifest {
  manifest: { items: { id: string }[] } & Record<string, unknown>;
  /** False when there was no usable copy and the list was made from the documents alone. */
  fromCopy: boolean;
  /** Documents the copy did not list, added with a made-up name. */
  addedDocuments: number;
}

/**
 * Puts a lost `manifest.enc` together again: the newest copy that opens, plus an
 * entry for every document in `docs/` it does not list. Those keep everything
 * but their name, folder and tags. Null when there is neither a copy nor a
 * document that opens, so there is nothing to put in its place.
 */
export async function recoverManifest(
  dir: FileSystemDirectoryHandle,
  cipher: VaultCipher,
): Promise<RecoveredManifest | null> {
  const base = await newestManifestCopy(dir, cipher);
  const manifest = base ?? { version: 2, items: [], collections: [] };
  const listed = new Set(manifest.items.map((i) => i.id));

  const added: { id: string }[] = [];
  for (const [id, handle] of await documentsIn(dir)) {
    if (listed.has(id)) continue;
    try {
      const file = await handle.getFile();
      const plain = new Uint8Array(await cipher.open('doc', id, await file.arrayBuffer()));
      const { mime, ext } = sniffType(plain);
      const createdAt = new Date(file.lastModified).toISOString();
      const name = `recovered-${createdAt.slice(0, 10)}-${id.slice(0, 8)}.${ext}`;
      added.push({
        id,
        fileName: name,
        mime,
        size: plain.byteLength,
        createdAt,
        updatedAt: NEVER,
        sha256: await sha256Hex(plain.buffer),
      } as { id: string });
    } catch (e) {
      console.warn(`[VaultService] "docs/${id}.enc" does not open and was not listed:`, e);
    }
  }
  if (!base && !added.length) return null;
  return {
    manifest: { ...manifest, items: [...manifest.items, ...added] },
    fromCopy: !!base,
    addedDocuments: added.length,
  };
}

async function newestManifestCopy(
  dir: FileSystemDirectoryHandle,
  cipher: VaultCipher,
): Promise<RecoveredManifest['manifest'] | null> {
  const copies = await copiesDir(dir);
  if (!copies) return null;
  for (const name of await indexCopies(copies, 'manifest.enc')) {
    try {
      const data = await readBytes(copies, name);
      const manifest = await cipher.openJson('manifest', 'manifest.enc', data);
      if (Array.isArray(manifest?.items)) return manifest;
    } catch {
      // An older one may still open.
    }
  }
  return null;
}

async function documentsIn(
  dir: FileSystemDirectoryHandle,
): Promise<[id: string, handle: FileSystemFileHandle][]> {
  let docs: FileSystemDirectoryHandle;
  try {
    docs = await dir.getDirectoryHandle('docs', { create: false });
  } catch (e) {
    if (isNotFound(e)) return [];
    throw e;
  }
  const names = (await namesIn(docs)).filter((n) => n.endsWith('.enc') && !isExternalSyncArtifact(n));
  return Promise.all(
    names.map(
      async (n): Promise<[string, FileSystemFileHandle]> => [
        n.slice(0, -'.enc'.length),
        await docs.getFileHandle(n, { create: false }),
      ],
    ),
  );
}

/** The type of a document, from its first bytes: the entry that named it is lost. */
export function sniffType(bytes: Uint8Array): { mime: string; ext: string } {
  const ascii = (from: number, to: number) => String.fromCharCode(...bytes.subarray(from, to));
  if (ascii(0, 5) === '%PDF-') return { mime: 'application/pdf', ext: 'pdf' };
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return { mime: 'image/jpeg', ext: 'jpg' };
  if (ascii(1, 4) === 'PNG') return { mime: 'image/png', ext: 'png' };
  if (ascii(0, 4) === 'GIF8') return { mime: 'image/gif', ext: 'gif' };
  if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP') return { mime: 'image/webp', ext: 'webp' };
  if (ascii(4, 8) === 'ftyp' && /^(hei|hev|mif1)/.test(ascii(8, 12))) {
    return { mime: 'image/heic', ext: 'heic' };
  }
  if (ascii(0, 2) === 'PK') {
    // Office files are ZIPs; the names of their parts are not compressed.
    const text = new TextDecoder('latin1').decode(bytes);
    const office = 'application/vnd.openxmlformats-officedocument.';
    if (text.includes('word/document')) {
      return { mime: `${office}wordprocessingml.document`, ext: 'docx' };
    }
    if (text.includes('xl/workbook')) return { mime: `${office}spreadsheetml.sheet`, ext: 'xlsx' };
    return { mime: 'application/zip', ext: 'zip' };
  }
  return { mime: 'application/octet-stream', ext: 'bin' };
}
