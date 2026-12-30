#!/usr/bin/env node
/*
 * lox-decrypt.mjs: an independent reader for LOX vaults (folder vault, format 4).
 *
 * It opens a vault folder, or a backup of one, using only what
 * https://lox.birch-ave.com/encryption.html describes. It does not share code with
 * the LOX app. It uses Node's built-in WebCrypto and one library, hash-wasm, for
 * Argon2id. Read it before you run it: it is short, and it is meant to be read.
 *
 *   npm install hash-wasm@4
 *   node lox-decrypt.mjs <vault-or-backup-folder>                 check and list
 *   node lox-decrypt.mjs <vault-or-backup-folder> <empty-folder>  also decrypt every document
 *
 * Needs Node 20 or later. It asks for the passphrase without echoing it. For
 * scripts, LOX_PASSPHRASE or one line on stdin works too. It reads the vault
 * and nothing else, sends nothing anywhere, and writes only into the output folder.
 *
 * A damaged vault: when vault.json or manifest.enc is missing or damaged, it uses
 * the copies LOX keeps in .lox-copies. A document no index lists is written to
 * "Not in the index", named by its id.
 *
 * A vault someone shared with you: use the passphrase you chose when you joined.
 * It works on the vault folder of the device you joined with, which keeps your
 * share key in .lox-copies, and not on a backup.
 *
 * It refuses to go on, and decrypts nothing, when any signature in vault.json is
 * invalid and there is no intact copy. With --damaged it goes on all the same:
 * for your own vault, when nothing else is left. The exit code is 0 only when every
 * document was decrypted and checked.
 */

import { argon2id } from 'hash-wasm';
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import readline from 'node:readline';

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

/** KEK = Argon2id(NFC(passphrase), salt, cost, 32 bytes), used as an AES-256-GCM key. */
async function argon2Kek(passphrase, p) {
  const raw = await argon2id({
    password: passphrase.normalize('NFC'),
    salt: b64(p.saltB64),
    memorySize: p.memoryKiB,
    iterations: p.passes,
    parallelism: p.parallelism,
    hashLength: 32,
    outputType: 'binary',
  });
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

/** A copy of vault.json, parsed and checked: its signatures too, so `invalid` counts the bad ones. */
async function readVaultInfo(...path) {
  const vault = JSON.parse(text(await readVaultFile(...path)));
  checkVaultShape(vault);
  const metaOk = await verifySig(vault.ownerKey, metaSignable(vault), vault.metaSig);
  const slotsOk = await Promise.all(vault.keys.map((s) => verifySig(vault.ownerKey, slotSignable(vault, s), s.sig)));
  return { vault, metaOk, slotsOk, invalid: [metaOk, ...slotsOk].filter((ok) => !ok).length };
}

/** vault.json, or the intact copy of it when it is missing or damaged. */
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
  const copy = await readVaultInfo(vaultDir, COPIES, 'vault.json').catch(() => null);
  if (copy && !copy.invalid) {
    console.log(`vault.json cannot be used: ${shown(problem)}. Using the copy in ${COPIES}.`);
    return copy;
  }
  if (!found) throw new Error(problem);
  return found;
}

const list = (...path) => readdir(join(...path)).catch(() => []);

/**
 * The document index: manifest.enc, or the newest copy that opens, or an empty one
 * when there is neither but documents are. Throws when there is nothing to go by.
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
    return await open('manifest.enc');
  } catch (e) {
    problem = e;
  }
  const copies = (await list(vaultDir, COPIES)).filter((n) => /^manifest\.enc\.\d{4}-\d{2}-\d{2}$/.test(n));
  for (const name of copies.sort().reverse()) {
    const manifest = await open(COPIES, name).catch(() => null);
    if (!manifest) continue;
    console.log(`manifest.enc cannot be used: ${shown(problem.message)}. Using the copy ${name}.`);
    return manifest;
  }
  if (!(await list(vaultDir, 'docs')).some((n) => n.endsWith('.enc'))) throw problem;
  console.log(`manifest.enc cannot be used: ${shown(problem.message)}, and there is no copy of it.`);
  console.log('Every document that is there will be written without its name.');
  return { items: [], collections: [] };
}

/** A file extension for a document whose index entry is lost, from its first bytes. */
function extensionOf(bytes) {
  const ascii = (from, to) => Buffer.from(bytes.subarray(from, to)).toString('latin1');
  if (ascii(0, 5) === '%PDF-') return 'pdf';
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return 'jpg';
  if (ascii(1, 4) === 'PNG') return 'png';
  if (ascii(0, 4) === 'GIF8') return 'gif';
  if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP') return 'webp';
  if (ascii(4, 8) === 'ftyp' && /^(hei|hev|mif1)/.test(ascii(8, 12))) return 'heic';
  if (ascii(0, 2) === 'PK') {
    const all = Buffer.from(bytes).toString('latin1');
    return all.includes('word/document') ? 'docx' : all.includes('xl/workbook') ? 'xlsx' : 'zip';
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

/** Reads a vault file. Only a regular file: a device or a pipe could be read forever. */
async function readVaultFile(...path) {
  const file = join(...path);
  if (!(await stat(file)).isFile()) throw new Error(`${file} is not a regular file`);
  return readFile(file);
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
 * AES-GCM accepts the KEK; a wrong passphrase fails authentication everywhere.
 */
async function unlockOwnerSlot(vault, passphrase) {
  const slots = vault.keys
    .filter((s) => s.kind === 'passphrase' && isLive(s))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  for (const slot of slots) {
    if (slot.kdf !== 'ARGON2ID' || !argon2CostAcceptable(slot)) {
      console.log(`  skipped slot ${slot.id}: unknown KDF, or Argon2 cost out of bounds`);
      continue;
    }
    const kek = await argon2Kek(passphrase, slot);
    try {
      const dek = await openEnvelope(slot.wrappedDek, kek);
      const signingKey = JSON.parse(text(await openEnvelope(slot.wrappedSigningKey, kek)));
      return { slot, dek, signingKey };
    } catch {
      // wrong passphrase for this slot
    }
  }
  return null;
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

/** Retired DEKs, each wrapped under HKDF(current DEK, 32 zero bytes, "lox/4/retired-key/<id>"). */
async function openRetiredKeys(vault, dek) {
  const out = [];
  for (const r of vault.retiredKeys ?? []) {
    const kek = await hkdfAesKey(dek, new Uint8Array(32), `lox/4/retired-key/${r.id}`);
    out.push(await openEnvelope(r.wrappedDek, kek));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Output: file names made safe for every common filesystem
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

function folderPath(collections, id) {
  const parts = [];
  const seen = new Set();
  for (let c = collections.get(id); c && !seen.has(c.id); c = collections.get(c.parentId)) {
    seen.add(c.id);
    parts.unshift(safeName(c.name));
  }
  return parts;
}

function uniquePath(taken, dir, name) {
  const dot = name.lastIndexOf('.');
  const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  for (let n = 1; ; n++) {
    const candidate = join(dir, n === 1 ? name : `${stem} (${n})${ext}`);
    if (!taken.has(candidate.toLowerCase())) {
      taken.add(candidate.toLowerCase());
      return candidate;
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

  // 5. The data key, and the keys it replaced.
  const deks = [opened.dek, ...(await openRetiredKeys(vault, opened.dek))];
  console.log(`Data key ${shown(vault.keyId)}, ${deks.length - 1} retired key(s)`);

  // 6. The document index.
  const manifest = await findManifest(vaultDir, deks, vault.id);
  const [allItems, allCollections] = manifestLists(manifest);
  const items = allItems.filter((i) => !i?.deletedAt);
  const collections = new Map(allCollections.filter((c) => isObject(c) && !c.deletedAt).map((c) => [c.id, c]));
  console.log(`manifest.enc: ${items.length} documents, ${collections.size} folders`);

  // 7. Every document: check its index entry, decrypt, check its SHA-256 where the index has one, write it out.
  if (outDir) {
    await mkdir(outDir, { recursive: true });
    if ((await readdir(outDir)).length) throw new Error(`${outDir} is not empty`);
  }
  const taken = new Set();
  const seen = new Set();
  let failed = 0;
  for (const item of items) {
    try {
      const problem = itemProblem(item, seen);
      if (problem) throw new Error(problem);
      seen.add(item.id);
      const plain = await openFile(deks, vault.id, 'doc', item.id, await readVaultFile(vaultDir, 'docs', `${item.id}.enc`));
      const sha = hex(await subtle.digest('SHA-256', plain));
      if (item.sha256 && item.sha256 !== sha) throw new Error('SHA-256 differs from the index');
      const dir = join(outDir ?? '', ...folderPath(collections, item.collectionId));
      const path = uniquePath(taken, dir, safeName(item.fileName));
      if (outDir) {
        await mkdir(dir, { recursive: true });
        await writeFile(path, plain);
      }
      console.log(`  ok    ${shown(path)}  ${plain.length} bytes`);
    } catch (e) {
      failed++;
      console.log(`  FAIL  ${shown(item?.fileName)} (${shown(item?.id)}): ${shown(e.message)}`);
    }
  }

  // 8. Documents no index entry stands for, not even one that says "deleted".
  const listed = new Set(allItems.filter(isObject).map((i) => String(i.id).toLowerCase()));
  const files = (await list(vaultDir, 'docs')).filter((n) => n.endsWith('.enc')).map((n) => n.slice(0, -4));
  for (const id of files.filter((n) => isUuid(n) && !listed.has(n))) {
    try {
      const plain = await openFile(deks, vault.id, 'doc', id, await readVaultFile(vaultDir, 'docs', `${id}.enc`));
      const dir = join(outDir ?? '', 'Not in the index');
      const path = join(dir, `${id}.${extensionOf(plain)}`);
      if (outDir) {
        await mkdir(dir, { recursive: true });
        await writeFile(path, plain);
      }
      console.log(`  ok    ${path}  ${plain.length} bytes, not in the index`);
    } catch (e) {
      failed++;
      console.log(`  FAIL  docs/${id}.enc, not in the index: ${shown(e.message)}`);
    }
  }
  console.log(failed ? `${failed} document(s) could not be read.` : 'Every document decrypted and checked.');
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
