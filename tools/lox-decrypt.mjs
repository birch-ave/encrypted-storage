#!/usr/bin/env node
/*
 * lox-decrypt.mjs: an independent reader for LOX vaults (folder vault, format 4).
 *
 * It opens a vault folder, or a backup of one, using only what
 * https://lox.birch-ave.com/encryption.html describes. It does not share code with
 * the LOX app. It uses Node's built-in WebCrypto and, for Argon2id, Node's own
 * (24.7 and later) or the library hash-wasm. Read it before you run it: it is
 * meant to be read.
 *
 *   node lox-decrypt.mjs <vault-or-backup-folder>                 check and list
 *   node lox-decrypt.mjs <vault-or-backup-folder> <empty-folder>  also decrypt every document
 *
 * Needs Node 20 or later, and before Node 24.7 also `npm install hash-wasm@4` in
 * the folder of this script. It asks for the passphrase without echoing it. For
 * scripts, LOX_PASSPHRASE or one line on stdin works too. It reads the vault
 * and nothing else, sends nothing anywhere, and writes only into the output
 * folder, which must not be inside the vault. It never overwrites a file.
 *
 * What it writes:
 *   index.json           the index as LOX keeps it: names, folders, tags, notes
 *   <folder>/<name>      every document, in its folders
 *   Not in the index/    documents no index lists, named by their id
 *   Deleted/             documents deleted in LOX whose file is still there
 *   Trash/<run>/         what a sync removed or replaced (.lox-trash)
 *   Conflict copies/     versions a sync client set aside
 *   Unfinished saves/    complete files of saves that were cut short
 *   Other vault files/   other encrypted files of the app, as JSON
 * Every file of the vault it did not read is listed with the reason ("skip").
 *
 * A damaged vault: when vault.json or manifest.enc is missing or damaged, it uses
 * the copies LOX keeps in .lox-copies, or a complete file an interrupted save left.
 *
 * A vault someone shared with you: use the passphrase you chose when you joined.
 * It works on the vault folder of the device you joined with, which keeps your
 * share key in .lox-copies, and not on a backup.
 *
 * It refuses to go on, and decrypts nothing, when any signature in vault.json is
 * invalid and there is no intact copy, or when the owner's key cannot be checked.
 * With --damaged it goes on all the same: for your own vault, when nothing else is
 * left. The exit code is 0 only when every document was decrypted and checked.
 */

import nodeCrypto from 'node:crypto';
import { mkdir, readdir, readFile, realpath, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import readline from 'node:readline';

if (Number(process.versions.node.split('.')[0]) < 20) {
  console.error(`error: this script needs Node 20 or later. This is Node ${process.versions.node}.`);
  process.exit(2);
}

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const text = (bytes) => new TextDecoder().decode(bytes);
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const hex = (buf) => Buffer.from(buf).toString('hex');
/** Text from the vault, safe to print: no control characters, so no terminal escape sequences. */
const shown = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

// ---------------------------------------------------------------------------
// Primitives, as listed under "Primitives" on the page
// ---------------------------------------------------------------------------

/**
 * Argon2 cost a slot may ask for. Anything outside is refused, never run. LOX
 * writes 64 MiB; 256 MiB is the most a hostile vault can make this script use.
 */
const ARGON2_BOUNDS = { memoryKiB: [1024, 262144], passes: [1, 10], parallelism: [1, 4] };

function argon2CostAcceptable(slot) {
  return Object.entries(ARGON2_BOUNDS).every(
    ([k, [min, max]]) => Number.isInteger(slot[k]) && slot[k] >= min && slot[k] <= max,
  );
}

/**
 * Argon2id: `(password, salt, cost) => 32 bytes`. Node has it from 24.7 on. Before
 * that it is the one thing this script needs a package for. LOX_ARGON2=hash-wasm
 * uses the package where Node has its own, to check one against the other.
 */
async function loadArgon2id() {
  if (typeof nodeCrypto.argon2Sync === 'function' && process.env.LOX_ARGON2 !== 'hash-wasm') {
    return (password, salt, p) =>
      nodeCrypto.argon2Sync('argon2id', {
        message: Buffer.from(password, 'utf8'),
        nonce: salt,
        memory: p.memoryKiB,
        passes: p.passes,
        parallelism: p.parallelism,
        tagLength: 32,
      });
  }
  let hashWasm;
  try {
    hashWasm = await import('hash-wasm');
  } catch {
    throw new Error(
      'Argon2id is needed, and the package hash-wasm that brings it is not installed. Run "npm install hash-wasm@4" ' +
        `in the folder of this script, then start it again. From Node 24.7 on it works without; this is Node ${process.versions.node}.`,
    );
  }
  return (password, salt, p) =>
    hashWasm.argon2id({
      password,
      salt,
      memorySize: p.memoryKiB,
      iterations: p.passes,
      parallelism: p.parallelism,
      hashLength: 32,
      outputType: 'binary',
    });
}

let argon2id;

/** KEK = Argon2id(NFC(passphrase), salt, cost, 32 bytes), used as an AES-256-GCM key. */
async function argon2Kek(passphrase, p) {
  const raw = await argon2id(passphrase.normalize('NFC'), b64(p.saltB64), p);
  return subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, ['decrypt']);
}

/** HKDF-SHA256 to an AES-256-GCM key. */
async function hkdfAesKey(ikm, salt, info) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}

/** The JSON envelope that wraps keys in vault.json: {v:1, algo:"AES-GCM", iv, data}. No AAD. */
async function openEnvelope(env, key) {
  if (env?.v !== 1 || env.algo !== 'AES-GCM') throw new Error('unknown envelope');
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64(env.iv) }, key, b64(env.data)));
}

/** Canonical JSON: keys sorted by UTF-16 code unit at every level, no whitespace, undefined left out. */
function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const entries = Object.entries(v).filter(([, x]) => x !== undefined);
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, x]) => `${JSON.stringify(k)}:${canonical(x)}`).join(',')}}`;
}

/** ECDSA P-256 / SHA-256 over the canonical JSON; the signature is raw r ‖ s, Base64. */
async function verifySig(ownerKey, value, sigB64) {
  if (typeof sigB64 !== 'string') return false;
  const { kty, crv, x, y } = ownerKey;
  try {
    const pub = await subtle.importKey('jwk', { kty, crv, x, y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'verify',
    ]);
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, b64(sigB64), utf8.encode(canonical(value)));
  } catch {
    return false; // not a P-256 key
  }
}

async function fingerprint(key) {
  const { kty, crv, x, y } = key;
  return hex(await subtle.digest('SHA-256', utf8.encode(canonical({ kty, crv, x, y })))).slice(0, 32);
}

const sha256 = async (bytes) => hex(await subtle.digest('SHA-256', bytes));

// ---------------------------------------------------------------------------
// Encrypted files: "LOX" 0x04 | purpose | IV (12) | ciphertext ‖ tag (16)
// ---------------------------------------------------------------------------

const PURPOSE_BYTE = { doc: 1, manifest: 2, assets: 3, token: 4, thumb: 5, file: 6 };

/** One AES-256-GCM subkey per purpose: HKDF-SHA256(DEK, 32 zero bytes, "lox/4/<purpose>"). */
const subkey = (dek, purpose) => hkdfAesKey(dek, new Uint8Array(32), `lox/4/${purpose}`);

/**
 * Decrypts one file. AAD = the 5 header bytes ‖ UTF-8(vaultId ‖ 0x00 ‖ identity).
 * Tries the current DEK first, then each retired one, newest first.
 */
async function openFile(deks, vaultId, purpose, identity, bytes) {
  const header = bytes.subarray(0, 5);
  const expected = [0x4c, 0x4f, 0x58, 0x04, PURPOSE_BYTE[purpose]];
  if (bytes.length < 33 || expected.some((b, i) => header[i] !== b)) {
    throw new Error(`not a format-4 "${purpose}" file`);
  }
  const tail = utf8.encode(`${vaultId}\u0000${identity}`);
  const aad = new Uint8Array(5 + tail.length);
  aad.set(header);
  aad.set(tail, 5);
  const iv = bytes.subarray(5, 17);
  for (const dek of deks) {
    try {
      const key = await subkey(dek, purpose);
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, bytes.subarray(17)));
    } catch {
      // next key
    }
  }
  throw new Error(`"${identity}" failed authentication: altered, moved, or not from this vault`);
}

async function gunzipIfNeeded(bytes) {
  if (bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes; // older builds wrote plain JSON
  const stream = new Response(bytes).body.pipeThrough(new DecompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// ---------------------------------------------------------------------------
// Validation: what the vault says about itself, checked before it is used
// ---------------------------------------------------------------------------

/** The only form LOX gives an id (crypto.randomUUID). It cannot name a path outside docs/. */
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const isUuid = (v) => typeof v === 'string' && UUID.test(v);
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const optional = (v, test) => v === undefined || v === null || test(v);
const isString = (v) => typeof v === 'string';

function checkVaultShape(v) {
  if (!isObject(v)) throw new Error('vault.json is not a JSON object');
  if (v.version !== 4) throw new Error(`format ${shown(v.version)}: this reader knows format 4 only`);
  const ok =
    isUuid(v.id) &&
    isString(v.keyId) &&
    isObject(v.ownerKey) &&
    Array.isArray(v.keys) &&
    v.keys.every((s) => isObject(s) && isUuid(s.id) && isString(s.createdAt)) &&
    optional(v.retiredKeys, (r) => Array.isArray(r) && r.every((k) => isObject(k) && isString(k.id)));
  if (!ok) throw new Error('vault.json is damaged: a field is missing or malformed');
}

/** Where LOX keeps second copies: vault.json, and manifest.enc.<YYYY-MM-DD>, one per day. */
const COPIES = '.lox-copies';
/** Where a sync keeps what it removed from the vault or replaced: .lox-trash/<run>/<path>. */
const TRASH = '.lox-trash';
/** A save goes to `<name>.tmp-<a>-<b>` first. Cut short, it leaves that file behind. */
const WRITE_TEMP = /\.tmp-\d+-\d+$/;
/** A sync client's conflict copy: `<stem>.sync-conflict-<date>-<time>-<device><.ext>`. */
const SYNC_CONFLICT = /^(.*)\.sync-conflict-\d{8}-\d{6}-[A-Za-z0-9]+(\.[^.]*)?$/;

/**
 * The conflict copies of the cloud drives' own programs: `<stem><suffix><.ext>`,
 * where the suffix is ` (…)` (Dropbox, Google Drive), `[…]`, `-<COMPUTER>` in
 * capitals (OneDrive), ` <number>` (iCloud Drive), or says "conflict". Only the
 * vault's own files are recognised by such names, which are ordinary otherwise.
 */
const CLIENT_CONFLICT =
  /^(?:(vault)(.+)(\.json)|(manifest|assets|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(.+)(\.enc))$/;
const CLIENT_SUFFIX = /^(?: ?\(.+\)|(?: ?\[[^\]]+\])+|-(?=[A-Z0-9_-]*[A-Z])[A-Z0-9_-]+| \d+)$/;
const SAYS_CONFLICT = /^[ _-].*conflict/i;

function clientConflictOriginal(name) {
  const m = CLIENT_CONFLICT.exec(name);
  if (!m) return null;
  const [stem, suffix, ext] = m[1] ? m.slice(1, 4) : m.slice(4, 7);
  return CLIENT_SUFFIX.test(suffix) || SAYS_CONFLICT.test(suffix) ? `${stem}${ext}` : null;
}

/** The name a conflict copy is a copy of (a copy of a copy too), or null. */
function conflictOriginal(name) {
  const client = clientConflictOriginal(name);
  if (client) return client;
  let current = name;
  for (let m, i = 0; i < 10 && (m = SYNC_CONFLICT.exec(current)); i++) current = `${m[1]}${m[2] ?? ''}`;
  return current === name ? null : current;
}

/** The files of the vault that were read, or reported: `unread` lists the rest. */
const touched = new Set();

/** Reads a vault file. Only a regular file: a device or a pipe could be read forever. */
async function readVaultFile(vaultDir, ...path) {
  touched.add(path.join('/'));
  const file = join(vaultDir, ...path);
  if (!(await stat(file)).isFile()) throw new Error(`${file} is not a regular file`);
  return readFile(file);
}

const isFile = (...path) => stat(join(...path)).then((s) => s.isFile(), () => false);

/** The names in a folder of the vault. None when the folder is not there; any other failure is one. */
const list = (...path) =>
  readdir(join(...path)).catch((e) => {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return [];
    throw e;
  });

/** The files an interrupted save of `name` left in the vault folder, newest first. */
async function tempsOf(vaultDir, name) {
  const temps = (await list(vaultDir)).filter((n) => n.startsWith(`${name}.tmp-`) && WRITE_TEMP.test(n));
  const dated = await Promise.all(temps.map(async (n) => [n, (await stat(join(vaultDir, n))).mtimeMs]));
  return dated.sort((a, b) => b[1] - a[1]).map(([n]) => n);
}

/** A copy of vault.json, parsed and checked: its signatures too, so `invalid` counts the bad ones. */
async function readVaultInfo(...path) {
  const vault = JSON.parse(text(await readVaultFile(...path)));
  checkVaultShape(vault);
  const metaOk = await verifySig(vault.ownerKey, metaSignable(vault), vault.metaSig);
  const slotsOk = await Promise.all(vault.keys.map((s) => verifySig(vault.ownerKey, slotSignable(vault, s), s.sig)));
  return { vault, metaOk, slotsOk, invalid: [metaOk, ...slotsOk].filter((ok) => !ok).length };
}

/**
 * vault.json. When it is missing or damaged: the intact copy of it, which follows
 * every change, or else a complete file that an interrupted save left.
 */
async function findVaultInfo(vaultDir) {
  let found = null;
  let problem = null;
  try {
    found = await readVaultInfo(vaultDir, 'vault.json');
    if (!found.invalid) return found;
    problem = `${found.invalid} invalid signature(s)`;
  } catch (e) {
    problem = e.message;
  }
  console.log(`vault.json cannot be used: ${shown(problem)}.`);
  const others = [[COPIES, 'vault.json'], ...(await tempsOf(vaultDir, 'vault.json')).map((n) => [n])];
  for (const path of others) {
    const other = await readVaultInfo(vaultDir, ...path).catch(() => null);
    if (other && !other.invalid) {
      console.log(path.length > 1 ? `Using the copy in ${COPIES}.` : `Using ${shown(path[0])}, which an interrupted save left.`);
      return other;
    }
    if (await isFile(vaultDir, ...path)) console.log(`  ${shown(path.join('/'))} cannot be used either.`);
  }
  if (!found) throw new Error(problem);
  return found;
}

/**
 * The document index: manifest.enc; or a complete file an interrupted save of it
 * left; or the newest copy that opens; or an empty one when there is none of these
 * but documents are. Throws when there is nothing to go by.
 */
async function findManifest(vaultDir, deks, vaultId) {
  const open = async (...path) => {
    const plain = await openFile(deks, vaultId, 'manifest', 'manifest.enc', await readVaultFile(vaultDir, ...path));
    const manifest = JSON.parse(text(await gunzipIfNeeded(plain)));
    manifestLists(manifest);
    return manifest;
  };
  let problem;
  try {
    return { manifest: await open('manifest.enc'), found: true };
  } catch (e) {
    problem = e;
  }
  const copies = (await list(vaultDir, COPIES)).filter((n) => /^manifest\.enc\.\d{4}-\d{2}-\d{2}$/.test(n));
  const others = [
    ...(await tempsOf(vaultDir, 'manifest.enc')).map((n) => [n]),
    ...copies
      .sort()
      .reverse()
      .map((n) => [COPIES, n]),
  ];
  for (const path of others) {
    const manifest = await open(...path).catch(() => null);
    const name = path.at(-1);
    if (!manifest) {
      console.log(`  ${shown(path.join('/'))} does not open.`);
      continue;
    }
    console.log(`manifest.enc cannot be used: ${shown(problem.message)}. Using the copy ${shown(name)}.`);
    return { manifest, found: true };
  }
  if (!(await list(vaultDir, 'docs')).some((n) => n.endsWith('.enc'))) throw problem;
  console.log(`manifest.enc cannot be used: ${shown(problem.message)}, and there is no copy of it.`);
  console.log('Every document that is there will be written without its name.');
  return { manifest: { items: [], collections: [] }, found: false };
}

/**
 * A file extension for a document whose index entry is lost, from its first bytes.
 * An Office file is a ZIP that names its parts at its start and in the directory at
 * its end, so only those are looked at: a ZIP can be larger than a string may be.
 */
function extensionOf(bytes) {
  const ascii = (from, to) => Buffer.from(bytes.subarray(from, to)).toString('latin1');
  if (ascii(0, 5) === '%PDF-') return 'pdf';
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return 'jpg';
  if (ascii(1, 4) === 'PNG') return 'png';
  if (ascii(0, 4) === 'GIF8') return 'gif';
  if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP') return 'webp';
  if (ascii(4, 8) === 'ftyp' && /^(hei|hev|mif1)/.test(ascii(8, 12))) return 'heic';
  if (ascii(0, 2) === 'PK') {
    const MiB = 1024 * 1024;
    const names = ascii(0, MiB) + ascii(Math.max(MiB, bytes.length - MiB), bytes.length);
    return names.includes('word/document') ? 'docx' : names.includes('xl/workbook') ? 'xlsx' : 'zip';
  }
  return 'bin';
}

/** The lists of the index. Their entries are checked one by one, so a bad one does not cost the rest. */
function manifestLists(m) {
  const lists = isObject(m) ? [m.items ?? [], m.collections ?? []] : [];
  if (!lists.length || !lists.every(Array.isArray)) throw new Error('manifest.enc does not hold a document index');
  return lists;
}

/** Why an index entry cannot be used, or null. Runs before its file is touched. */
function itemProblem(item, seen) {
  if (!isObject(item)) return 'the index entry is not an object';
  if (!isUuid(item.id)) return 'the id is not a UUID';
  if (seen.has(item.id)) return 'the id is listed twice';
  if (!isString(item.fileName)) return 'the file name is not text';
  if (!optional(item.collectionId, isString)) return 'the folder id is not text';
  if (!optional(item.sha256, (s) => isString(s) && /^[0-9a-f]{64}$/.test(s))) return 'the SHA-256 is malformed';
  return null;
}

// ---------------------------------------------------------------------------
// The vault
// ---------------------------------------------------------------------------

const isLive = (slot) => !slot.revokedAt && slot.wrappedDek && slot.saltB64;

function metaSignable(v) {
  const { kty, crv, x, y } = v.ownerKey;
  return {
    t: 'lox/4/meta',
    vault: v.id,
    keyId: v.keyId,
    name: v.name,
    renamedAt: v.renamedAt ?? null,
    type: v.type ?? 'dox',
    ownerKey: { kty, crv, x, y },
    retiredKeys: v.retiredKeys ?? [],
  };
}

function slotSignable(v, slot) {
  const { sig, ...fields } = slot;
  return { t: 'lox/4/slot', vault: v.id, keyId: v.keyId, slot: fields };
}

/**
 * Tries the passphrase on every live owner slot, newest first. A slot opens when
 * AES-GCM accepts the KEK for the data key; a wrong passphrase fails that everywhere.
 *
 * The slot also holds the owner's signing key, which the owner key in vault.json is
 * checked against. A slot whose data key opens while its signing key does not is
 * damaged, not locked: it comes back with `signingKey: null`, and only when no
 * other slot opens whole.
 */
async function unlockOwnerSlot(vault, passphrase) {
  const slots = vault.keys
    .filter((s) => s.kind === 'passphrase' && isLive(s))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  let damaged = null;
  for (const slot of slots) {
    if (slot.kdf !== 'ARGON2ID' || !argon2CostAcceptable(slot)) {
      console.log(`  skipped slot ${slot.id}: unknown KDF, or Argon2 cost out of bounds`);
      continue;
    }
    const kek = await argon2Kek(passphrase, slot);
    let dek;
    try {
      dek = await openEnvelope(slot.wrappedDek, kek);
    } catch {
      continue; // wrong passphrase for this slot
    }
    try {
      const signingKey = JSON.parse(text(await openEnvelope(slot.wrappedSigningKey, kek)));
      return { slot, dek, signingKey };
    } catch {
      damaged ??= { slot, dek, signingKey: null };
    }
  }
  return damaged;
}

/**
 * For a vault someone shared with you: the passphrase opens the share key LOX keeps
 * next to the vault (.lox-copies/share-key-*.json), and that key a recipient slot.
 *   KEK = HKDF-SHA256(ECDH(share key, slot.ephemeralKey), slot salt, "lox/4/recipient-ecdh")
 */
async function unlockRecipientSlot(vaultDir, vault, passphrase) {
  const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
  const files = (await list(vaultDir, COPIES)).filter((n) => /^share-key-[0-9a-f]{12}\.json$/.test(n));
  for (const name of files) {
    try {
      const key = JSON.parse(text(await readVaultFile(vaultDir, COPIES, name)));
      const slot = vault.keys.find(
        (s) => s.kind === 'recipient' && isLive(s) && s.recipientKey?.x === key.publicKey.x && s.recipientKey.y === key.publicKey.y,
      );
      if (!slot || key.kdf !== 'ARGON2ID' || !argon2CostAcceptable(key)) continue;
      const kek = await argon2Kek(passphrase, key);
      const jwk = JSON.parse(text(await openEnvelope(key.wrappedPrivateKey, kek)));
      const sealed = JSON.parse(text(await openEnvelope(key.ownerKeyEnvelope, kek)));
      const priv = await subtle.importKey('jwk', jwk, ECDH, false, ['deriveBits']);
      const { kty, crv, x, y } = slot.ephemeralKey;
      const ephemeral = await subtle.importKey('jwk', { kty, crv, x, y }, ECDH, false, []);
      const shared = await subtle.deriveBits({ name: 'ECDH', public: ephemeral }, priv, 256);
      const dek = await openEnvelope(slot.wrappedDek, await hkdfAesKey(shared, b64(slot.saltB64), 'lox/4/recipient-ecdh'));
      return { slot, dek, ownerKey: sealed.vault === vault.id ? sealed.ownerKey : null };
    } catch {
      // wrong passphrase, or a damaged file
    }
  }
  return null;
}

/** True when the private key from the owner slot is the private half of `ownerKey`. */
async function signingKeyMatches(signingKey, ownerKey) {
  if (signingKey.x !== ownerKey.x || signingKey.y !== ownerKey.y) return false;
  const priv = await subtle.importKey('jwk', signingKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  // Sign with the private key, verify with the public one: they belong together.
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, utf8.encode(canonical('probe')));
  return verifySig(ownerKey, 'probe', Buffer.from(sig).toString('base64'));
}

/**
 * Retired DEKs, each wrapped under HKDF(current DEK, 32 zero bytes, "lox/4/retired-key/<id>").
 * One that does not open is left out, as LOX does: everything under the other keys still opens.
 */
async function openRetiredKeys(vault, dek) {
  const out = [];
  for (const r of vault.retiredKeys ?? []) {
    try {
      const kek = await hkdfAesKey(dek, new Uint8Array(32), `lox/4/retired-key/${r.id}`);
      out.push(await openEnvelope(r.wrappedDek, kek));
    } catch {
      console.log(`  Retired key ${shown(r.id)} does not open with the data key and is left out.`);
      console.log('  Files written while it was the current key will fail below.');
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Output: file names made safe for every common filesystem, and never used twice
// ---------------------------------------------------------------------------

function safeName(name) {
  let s = String(name ?? '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/\s+/g, ' ')
    .replace(/[. ]+$/, '')
    .trim();
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(s)) s = `_${s}`;
  return s || 'unnamed';
}

/** A name of this script's own in the output folder. No document or folder of the vault gets one. */
const OWN_NAMES = [
  'index.json',
  'Not in the index',
  'Deleted',
  'Trash',
  'Conflict copies',
  'Unfinished saves',
  'Other vault files',
  'Unusual names',
];

/** Two paths with the same key are one file on some filesystem: macOS and Windows ignore case, macOS also the Unicode form. */
const pathKey = (path) => path.normalize('NFC').toLowerCase();

const splitName = (name) => {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
};

/** `name` in `dir`, or `name (2)`, `name (3)`…: a path that no file or folder has yet. */
function uniquePath(taken, dir, name) {
  const [stem, ext] = splitName(name);
  for (let n = 1; ; n++) {
    const candidate = join(dir, n === 1 ? name : `${stem} (${n})${ext}`);
    if (!taken.has(pathKey(candidate))) {
      taken.add(pathKey(candidate));
      return candidate;
    }
  }
}

/**
 * The output folder for the LOX folder `id`, below `base`. Each LOX folder gets a
 * path of its own, so one is never mixed up with a document or another folder
 * of the same name.
 */
function folderDir(out, collections, base, id, walked = new Set()) {
  const c = collections.get(id);
  if (!c || walked.has(id)) return base;
  const key = `${base}\u0000${id}`;
  if (!out.dirs.has(key)) {
    walked.add(id);
    const parent = folderDir(out, collections, base, c.parentId, walked);
    out.dirs.set(key, uniquePath(out.taken, parent, safeName(c.name)));
  }
  return out.dirs.get(key);
}

/**
 * Writes one file to `path`, never over another, and returns where it went. A
 * name the filesystem refuses, such as one that is too long, is cut short and
 * gets the id. When the folder is refused too, the file goes to "Unusual names".
 * Without an output folder nothing is written.
 */
async function writeOut(out, path, id, bytes) {
  if (!out.root) return path;
  const [stem, ext] = splitName(basename(path));
  const short = `${stem.slice(0, 60)} ${id}${ext.slice(0, 16)}`;
  const places = [
    () => path,
    () => uniquePath(out.taken, dirname(path), short),
    () => uniquePath(out.taken, join(out.root, 'Unusual names'), `${id}${ext.slice(0, 16)}`),
  ];
  let problem;
  for (const place of places) {
    const target = place();
    try {
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, bytes, { flag: 'wx' });
      return target;
    } catch (e) {
      problem = e;
    }
  }
  throw problem;
}

/** Every file of the vault that nothing read, and why. A folder that is no part of a vault is named, not opened. */
async function unread(vaultDir) {
  const ours = (rel) => rel === 'docs' || rel === COPIES || rel === TRASH || rel.startsWith(`${TRASH}/`);
  const reason = (rel) => {
    const name = rel.split('/').at(-1);
    if (rel.startsWith(`${COPIES}/`)) {
      return /^(vault\.json|manifest\.enc\.\d{4}-\d{2}-\d{2}|share-key-[0-9a-f]{12}\.json)$/.test(name)
        ? 'a second copy; not needed'
        : 'not a copy LOX keeps';
    }
    if (WRITE_TEMP.test(name)) return 'left by a save that was cut short; not needed';
    if (conflictOriginal(name) === 'vault.json') return 'a conflict copy of vault.json; vault.json itself was used';
    if (rel.startsWith(`${TRASH}/`)) return 'in the trash, but not a document';
    return 'not a file of the vault';
  };
  const found = [];
  const visit = async (parts) => {
    for (const entry of await readdir(join(vaultDir, ...parts), { withFileTypes: true })) {
      const rel = [...parts, entry.name].join('/');
      if (!entry.isDirectory()) {
        if (!touched.has(rel)) found.push([rel, reason(rel)]);
      } else if (ours(rel)) {
        await visit([...parts, entry.name]);
      } else {
        found.push([`${rel}/`, 'a folder that is no part of a vault; not looked into']);
      }
    }
  };
  await visit([]);
  return found.sort(([a], [b]) => (a < b ? -1 : 1));
}

/** True when `child` is `parent` or lies inside it. */
async function isInside(child, parent) {
  const rel = relative(await realPathOf(parent), await realPathOf(child));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** `path` without links. The part that does not exist yet is added to the real path of what does. */
async function realPathOf(path) {
  const missing = [];
  for (let at = resolve(path); ; at = dirname(at)) {
    try {
      return join(await realpath(at), ...missing);
    } catch {
      if (dirname(at) === at) return resolve(path);
      missing.unshift(basename(at));
    }
  }
}

// ---------------------------------------------------------------------------

function askPassphrase() {
  if (process.env.LOX_PASSPHRASE) return Promise.resolve(process.env.LOX_PASSPHRASE);
  return new Promise((resolve) => {
    const tty = !!process.stdin.isTTY;
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: tty });
    let muted = false;
    rl._writeToOutput = (s) => {
      if (!muted) process.stdout.write(s);
    };
    rl.question('Passphrase: ', (answer) => {
      rl.close();
      if (tty) process.stdout.write('\n');
      resolve(answer);
    });
    muted = true;
  });
}

async function main() {
  const args = process.argv.slice(2);
  const goOn = args.includes('--damaged');
  const [vaultDir, outDir] = args.filter((a) => a !== '--damaged');
  if (!vaultDir) {
    console.log('usage: node lox-decrypt.mjs [--damaged] <vault-or-backup-folder> [empty-output-folder]');
    process.exit(2);
  }
  // Decrypted files inside the vault folder would be synced and backed up with it.
  if (outDir && (await isInside(outDir, vaultDir))) {
    throw new Error('The output folder is inside the vault folder. Choose one outside: this script never writes into a vault.');
  }
  argon2id = await loadArgon2id();

  // 1. vault.json is plaintext. Nothing in it is trusted until checked.
  const { vault, metaOk, slotsOk, invalid } = await findVaultInfo(vaultDir);
  const live = vault.keys.filter(isLive);
  console.log(`Vault "${shown(vault.name)}"  id ${vault.id}  format 4`);
  console.log(
    `Key slots: ${live.filter((s) => s.kind === 'passphrase').length} owner passphrase, ` +
      `${live.filter((s) => s.kind === 'recipient').length} recipient, ` +
      `${vault.keys.length - live.length} revoked`,
  );
  console.log('  Only a live slot can unwrap the data key. There is nothing else in the file that could.');

  // 2. Every signature must verify, or nothing goes further: no passphrase is
  //    asked for, and no slot's Argon2 is run. That the key they verify under is
  //    really the owner's is only known in step 4.
  console.log(`Signatures under owner key ${await fingerprint(vault.ownerKey)}:`);
  console.log(`  name, key id, owner key, retired keys: ${metaOk ? 'valid' : 'INVALID'}`);
  for (const [i, slot] of vault.keys.entries()) {
    const ok = slotsOk[i];
    const what = slot.revokedAt ? 'revoked' : slot.kind === 'passphrase' ? 'owner' : `recipient, ${shown(slot.role)}`;
    console.log(`  slot ${slot.id} (${what}${slot.label ? `, "${shown(slot.label)}"` : ''}): ${ok ? 'valid' : 'INVALID'}`);
  }
  if (invalid && !goOn) {
    throw new Error(
      `${invalid} invalid signature(s): vault.json was altered or damaged. Nothing was decrypted. ` +
        'Try another copy of the vault, such as an older backup. If there is none, --damaged goes on anyway.',
    );
  }
  if (invalid) console.log('Going on with a damaged vault.json, as asked. What opens is still your data: AES-GCM checks it.');

  // 3. Open an owner slot with the passphrase, or a recipient slot with the share key it opens.
  const passphrase = await askPassphrase();
  const asOwner = await unlockOwnerSlot(vault, passphrase);
  const opened = asOwner ?? (await unlockRecipientSlot(vaultDir, vault, passphrase));
  if (!opened) {
    console.log('No slot opens with this passphrase.');
    process.exit(1);
  }
  console.log(
    asOwner
      ? `Opened owner slot ${opened.slot.id} (Argon2id ${opened.slot.memoryKiB / 1024} MiB, ${opened.slot.passes} passes)`
      : `Opened recipient slot ${opened.slot.id} (${shown(opened.slot.role)}) with your share key`,
  );

  // 4. The owner key comes from what the passphrase opened, not from the file. Check the file against it.
  const source = asOwner ? 'inside your slot' : 'kept with your share key';
  if (asOwner && !asOwner.signingKey) {
    // The passphrase is right, since it unwrapped the data key. What is damaged is the key next to it.
    if (!goOn) {
      throw new Error(
        'The passphrase is right, but the signing key in your slot is damaged, so the owner key in vault.json ' +
          'cannot be checked. Nothing was decrypted. Try another copy of the vault, such as an older backup. ' +
          'If there is none, --damaged goes on without that check.',
      );
    }
    console.log('The signing key in your slot does not open: the owner key in vault.json could NOT be checked.');
  } else {
    const ownerKeyOk = asOwner
      ? await signingKeyMatches(opened.signingKey, vault.ownerKey).catch(() => false)
      : opened.ownerKey?.x === vault.ownerKey.x && opened.ownerKey.y === vault.ownerKey.y;
    if (ownerKeyOk) {
      console.log(`Owner key ${await fingerprint(vault.ownerKey)}: matches the ${asOwner ? 'private key' : 'one'} ${source}`);
    } else if (goOn) {
      console.log(`The owner key in vault.json is not the one ${source}.`);
    } else {
      throw new Error(`vault.json names an owner key that is not the one ${source}: it was replaced`);
    }
  }

  // 5. The data key, and the keys it replaced.
  const retired = await openRetiredKeys(vault, opened.dek);
  const deks = [opened.dek, ...retired];
  const lost = (vault.retiredKeys ?? []).length - retired.length;
  console.log(`Data key ${shown(vault.keyId)}, ${retired.length} retired key(s)${lost ? `, ${lost} more that did not open` : ''}`);

  // 6. The document index. It also goes into the output as it is: it alone holds
  //    the tags, the notes and whatever else was typed in about a document.
  const { manifest, found: hasIndex } = await findManifest(vaultDir, deks, vault.id);
  const [allItems, allCollections] = manifestLists(manifest);
  const items = allItems.filter((i) => !i?.deletedAt);
  const everyCollection = new Map(allCollections.filter(isObject).map((c) => [c.id, c]));
  const collections = new Map([...everyCollection].filter(([, c]) => !c.deletedAt));
  console.log(`manifest.enc: ${items.length} documents, ${collections.size} folders`);

  if (outDir) {
    await mkdir(outDir, { recursive: true });
    if ((await readdir(outDir)).length) throw new Error(`${outDir} is not empty`);
  }
  const root = outDir ?? '';
  const out = { root: outDir, taken: new Set(OWN_NAMES.map((n) => pathKey(join(root, n)))), dirs: new Map() };
  const count = { failed: 0, besides: 0, skipped: 0 };
  /** For a file that is not a current document: written if it opens, listed if not. Never counts as a failure. */
  const besides = async (rel, task) => {
    try {
      console.log(`  ok    ${shown(await task())}`);
      count.besides++;
    } catch (e) {
      skip(rel, e.message);
    }
  };
  const skip = (rel, why) => {
    touched.add(rel);
    count.skipped++;
    console.log(`  skip  ${shown(rel)}: ${shown(why)}`);
  };
  if (hasIndex) {
    await writeOut(out, join(root, 'index.json'), 'index', utf8.encode(JSON.stringify(manifest, null, 2)));
    console.log(`  ok    ${join(root, 'index.json')}  the index: names, folders, tags, notes`);
  }
  // Folders first, so that a folder keeps its name and a document of the same name gets "(2)".
  for (const id of collections.keys()) folderDir(out, collections, root, id);

  // 7. Every document: check its index entry, decrypt, check its SHA-256 where the index has one, write it out.
  const seen = new Set();
  const hashes = new Map();
  for (const item of items) {
    try {
      const problem = itemProblem(item, seen);
      if (problem) throw new Error(problem);
      seen.add(item.id);
      const plain = await openFile(deks, vault.id, 'doc', item.id, await readVaultFile(vaultDir, 'docs', `${item.id}.enc`));
      const sha = await sha256(plain);
      if (item.sha256 && item.sha256 !== sha) throw new Error('SHA-256 differs from the index');
      hashes.set(item.id, sha);
      const dir = folderDir(out, collections, root, item.collectionId);
      const path = await writeOut(out, uniquePath(out.taken, dir, safeName(item.fileName)), item.id, plain);
      console.log(`  ok    ${shown(path)}  ${plain.length} bytes`);
    } catch (e) {
      count.failed++;
      console.log(`  FAIL  ${shown(item?.fileName)} (${shown(item?.id)}): ${shown(e.message)}`);
    }
  }

  // 8. Documents no index entry stands for, not even one that says "deleted".
  const inDocs = (await list(vaultDir, 'docs')).sort();
  const isThere = new Set(inDocs);
  const isDocument = (n) => n.endsWith('.enc') && isUuid(n.slice(0, -4));
  const listed = new Set(allItems.filter(isObject).map((i) => String(i.id).toLowerCase()));
  for (const id of inDocs.filter(isDocument).map((n) => n.slice(0, -4))) {
    if (listed.has(id)) continue;
    try {
      const plain = await openFile(deks, vault.id, 'doc', id, await readVaultFile(vaultDir, 'docs', `${id}.enc`));
      hashes.set(id, await sha256(plain));
      const path = await writeOut(out, join(root, 'Not in the index', `${id}.${extensionOf(plain)}`), id, plain);
      console.log(`  ok    ${path}  ${plain.length} bytes, not in the index`);
    } catch (e) {
      count.failed++;
      console.log(`  FAIL  docs/${id}.enc, not in the index: ${shown(e.message)}`);
    }
  }

  // 9. What is not a current document, but still in the folder. All of it is
  //    written where it opens and listed where it does not.
  const named = new Map(allItems.filter((i) => isObject(i) && isUuid(i.id) && isString(i.fileName)).map((i) => [i.id, i]));
  const nameOf = (id, plain) => (named.has(id) ? safeName(named.get(id).fileName) : `${id}.${extensionOf(plain)}`);
  const json = async (purpose, identity, ...path) =>
    gunzipIfNeeded(await openFile(deks, vault.id, purpose, identity, await readVaultFile(vaultDir, ...path)));

  // Deleted in LOX, which removes the file too. One that is still there was never removed.
  for (const item of allItems.filter((i) => isObject(i) && i.deletedAt && isThere.has(`${i.id}.enc`))) {
    await besides(`docs/${item.id}.enc`, async () => {
      const problem = itemProblem(item, seen);
      if (problem) throw new Error(problem);
      seen.add(item.id);
      const plain = await openFile(deks, vault.id, 'doc', item.id, await readVaultFile(vaultDir, 'docs', `${item.id}.enc`));
      if (item.sha256 && item.sha256 !== (await sha256(plain))) throw new Error('SHA-256 differs from the index');
      const dir = folderDir(out, everyCollection, join(root, 'Deleted'), item.collectionId);
      const path = await writeOut(out, uniquePath(out.taken, dir, safeName(item.fileName)), item.id, plain);
      return `${path}  ${plain.length} bytes, deleted in LOX, but its file is still there`;
    });
  }

  // Other versions of a document: a sync client's conflict copy, or the file of a
  // save that was cut short. Both are encrypted as the document they belong to.
  for (const name of inDocs.filter((n) => !isDocument(n))) {
    const isTemp = WRITE_TEMP.test(name);
    const whole = name.replace(WRITE_TEMP, '');
    const original = conflictOriginal(whole) ?? whole;
    const id = original.endsWith('.enc') ? original.slice(0, -4) : null;
    if (!isUuid(id) || original === name) {
      skip(`docs/${name}`, 'not a document');
      continue;
    }
    await besides(`docs/${name}`, async () => {
      const plain = await openFile(deks, vault.id, 'doc', id, await readVaultFile(vaultDir, 'docs', name));
      if (hashes.get(id) === (await sha256(plain))) return `docs/${name}  the same as the document; not written again`;
      const dir = join(root, isTemp && whole === original ? 'Unfinished saves' : 'Conflict copies');
      const path = await writeOut(out, uniquePath(out.taken, dir, nameOf(id, plain)), id, plain);
      return `${path}  ${plain.length} bytes, from docs/${name}`;
    });
  }

  // The trash of the sync: what a run removed from the vault, or replaced in it.
  for (const run of (await list(vaultDir, TRASH)).sort()) {
    const dir = join(root, 'Trash', safeName(run));
    for (const name of (await list(vaultDir, TRASH, run, 'docs')).filter(isDocument).sort()) {
      const id = name.slice(0, -4);
      await besides(`${TRASH}/${run}/docs/${name}`, async () => {
        const plain = await openFile(deks, vault.id, 'doc', id, await readVaultFile(vaultDir, TRASH, run, 'docs', name));
        const path = await writeOut(out, uniquePath(out.taken, dir, nameOf(id, plain)), id, plain);
        return `${path}  ${plain.length} bytes, from the trash`;
      });
    }
    if ((await list(vaultDir, TRASH, run)).includes('manifest.enc')) {
      await besides(`${TRASH}/${run}/manifest.enc`, async () => {
        const plain = await json('manifest', 'manifest.enc', TRASH, run, 'manifest.enc');
        const path = await writeOut(out, uniquePath(out.taken, dir, 'index.json'), 'index', plain);
        return `${path}  an index from the trash`;
      });
    }
  }

  // Other encrypted files in the vault folder: the app's own, and conflict copies of the index.
  for (const name of (await list(vaultDir)).sort()) {
    const original = conflictOriginal(name) ?? name;
    if (!original.endsWith('.enc') || touched.has(name) || WRITE_TEMP.test(name)) continue;
    if (!(await isFile(vaultDir, name))) continue;
    const purpose = original === 'manifest.enc' ? 'manifest' : original === 'assets.enc' ? 'assets' : 'file';
    await besides(name, async () => {
      // An app may have named a file of its own like a cloud drive's conflict copy.
      let own = original === name;
      const plain = await json(purpose, original, name).catch((e) => {
        if (!clientConflictOriginal(name)) throw e;
        return json('file', name, name).then((p) => ((own = true), p), () => { throw e; });
      });
      const dir = join(root, own ? 'Other vault files' : 'Conflict copies');
      const path = await writeOut(out, uniquePath(out.taken, dir, `${name.slice(0, -4)}.json`), 'file', plain);
      return `${path}  ${plain.length} bytes, from ${name}`;
    });
  }

  // 10. Whatever is left in the folder was not read. Say so, file by file.
  for (const [rel, why] of await unread(vaultDir)) skip(rel, why);

  console.log(count.failed ? `${count.failed} document(s) could not be read.` : 'Every document decrypted and checked.');
  if (count.besides) console.log(`${count.besides} more file(s) were found besides the documents; see above.`);
  if (count.skipped) console.log(`${count.skipped} file(s) in the vault folder were not needed or not read; each is listed above as "skip".`);
  process.exit(count.failed ? 1 : 0);
}

main().catch((e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
