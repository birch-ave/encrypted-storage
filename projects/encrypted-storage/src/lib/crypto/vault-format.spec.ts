import { TestBed } from '@angular/core/testing';
import {
  CryptoService,
  LOCAL_FILE_VAULT_CONFIG,
  LocalFileVault,
  VAULT_IO,
  type VaultIO,
} from '@birch-ave/encrypted-storage/local-file-vault';
import { argon2id } from 'hash-wasm';
import { createPassphraseSlot, createRecipientSlot, signSlot } from '../sharing/key-slots';
import { createRecipientKey, recipientCheckCode } from '../sharing/recipient-key';
import { retireKeys } from '../sharing/retired-keys';
import { signMeta } from '../sharing/vault-trust';
import type { VaultInfo } from '../vault.types';
import { generateOwnerKey, importSigner, ownerKeyFingerprint, publicOf } from './owner-signature';
import { VaultCipher } from './vault-cipher';

/**
 * Checks `docs/vault.md` against the code.
 *
 * The library writes a vault; everything below the `--- reader ---` line then
 * opens it again using only what the document describes, with plain WebCrypto
 * and hash-wasm and none of the library's own helpers. When this fails, the
 * format changed: update the document and this reader together.
 */

const KDF = { memoryKiB: 1024, passes: 1, parallelism: 1 };
// "é" as e + combining accent: the document says passphrases are NFC-normalised first.
const OWNER_PASSPHRASE = 'café au lait';
const RECIPIENT_PASSPHRASE = 'recipient passphrase';

describe('docs/vault.md: folder vault, format 4', () => {
  let info: VaultInfo;
  let storedRecipientKey: Awaited<ReturnType<typeof createRecipientKey>>['stored'];
  let rawDek: Uint8Array<ArrayBuffer>;
  let oldDek: Uint8Array<ArrayBuffer>;
  let docFile: ArrayBuffer;
  let oldManifest: ArrayBuffer;
  let manifest: ArrayBuffer;

  beforeAll(async () => {
    const crypto = new CryptoService();
    rawDek = globalThis.crypto.getRandomValues(new Uint8Array(32));
    oldDek = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const signingKey = await generateOwnerKey();
    const signer = await importSigner(signingKey);
    const ctx = { id: '6f1c2a7e-0b39-4c4e-9a51-3d2f0c8e9b17', keyId: 'k-new' };

    const owner = await signSlot(
      signer,
      ctx,
      await createPassphraseSlot(crypto, rawDek, signingKey, OWNER_PASSPHRASE, KDF),
    );
    const made = await createRecipientKey(crypto, RECIPIENT_PASSPHRASE, KDF);
    storedRecipientKey = made.stored;
    const recipient = await signSlot(
      signer,
      ctx,
      await createRecipientSlot(crypto, rawDek, made.stored.publicKey, { role: 'reader', label: 'Ann' }),
    );
    const retiredKeys = await retireKeys(crypto, rawDek, { id: 'k-old', rawDek: oldDek }, []);
    const meta = {
      version: 4 as const,
      ...ctx,
      retiredKeys,
      name: 'Tax Papers',
      type: 'dox' as const,
      ownerKey: publicOf(signingKey),
    };
    const written: VaultInfo = { ...meta, metaSig: await signMeta(signer, meta), keys: [owner, recipient] };
    // What lands on disk.
    info = JSON.parse(JSON.stringify(written));

    const cipher = await VaultCipher.create(rawDek, ctx.id);
    docFile = await cipher.seal('doc', 'doc-1', new TextEncoder().encode('document bytes'));
    const oldCipher = await VaultCipher.create(oldDek, ctx.id);
    oldManifest = await oldCipher.seal('manifest', 'manifest.enc', new TextEncoder().encode('{"items":[]}'));
    manifest = await cipher.sealJson('manifest', 'manifest.enc', { version: 1, items: [{ id: 'doc-1' }] });
  });

  it('verifies metaSig and every slot signature under ownerKey', async () => {
    expect(await verify(info.ownerKey, metaSignable(info), info.metaSig)).toBe(true);
    for (const slot of info.keys) {
      const { sig, ...fields } = slot;
      const signable = { t: 'lox/4/slot', vault: info.id, keyId: info.keyId, slot: fields };
      expect(await verify(info.ownerKey, signable, sig)).toBe(true);
    }
  });

  it('opens the owner slot: DEK and the private signing key matching ownerKey', async () => {
    const slot = info.keys.find((s) => s.kind === 'passphrase') as any;
    const kek = await argon2Kek(OWNER_PASSPHRASE, slot);
    expect(new Uint8Array(await openEnvelope(slot.wrappedDek, kek))).toEqual(rawDek);
    const jwk = JSON.parse(utf8(await openEnvelope(slot.wrappedSigningKey, kek)));
    expect([jwk.kty, jwk.crv, jwk.x, jwk.y]).toEqual(['EC', 'P-256', info.ownerKey.x, info.ownerKey.y]);
    expect(typeof jwk.d).toBe('string');
  });

  it('opens the recipient slot with the device key', async () => {
    const slot = info.keys.find((s) => s.kind === 'recipient') as any;
    const kek = await argon2Kek(RECIPIENT_PASSPHRASE, storedRecipientKey);
    const jwk = JSON.parse(utf8(await openEnvelope(storedRecipientKey.wrappedPrivateKey, kek)));
    const privateKey = await subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, [
      'deriveBits',
    ]);
    const ephemeral = await subtle.importKey(
      'jwk',
      slot.ephemeralKey,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const shared = await subtle.deriveBits({ name: 'ECDH', public: ephemeral }, privateKey, 256);
    const slotKek = await hkdfAesKey(shared, b64(slot.saltB64), 'lox/4/recipient-ecdh');
    expect(new Uint8Array(await openEnvelope(slot.wrappedDek, slotKek))).toEqual(rawDek);
  });

  it('opens a retired key with the current DEK', async () => {
    const [retired] = info.retiredKeys!;
    const kek = await hkdfAesKey(rawDek, new Uint8Array(32), 'lox/4/retired-key/' + retired.id);
    expect(new Uint8Array(await openEnvelope(retired.wrappedDek, kek))).toEqual(oldDek);
  });

  it('decrypts a document: header, purpose byte, IV, AAD', async () => {
    expect(utf8(await openFile(rawDek, info.id, 'doc', 'doc-1', docFile))).toBe('document bytes');
  });

  it('decrypts manifest.enc to gzip-compressed UTF-8 JSON', async () => {
    const plaintext = new Uint8Array(await openFile(rawDek, info.id, 'manifest', 'manifest.enc', manifest));
    expect([...plaintext.subarray(0, 2)]).toEqual([0x1f, 0x8b]);
    expect(JSON.parse(utf8(await gunzip(plaintext)))).toEqual({ version: 1, items: [{ id: 'doc-1' }] });
  });

  it('decrypts a file written under a retired key with that key', async () => {
    await expect(openFile(rawDek, info.id, 'manifest', 'manifest.enc', oldManifest)).rejects.toBeTruthy();
    expect(utf8(await openFile(oldDek, info.id, 'manifest', 'manifest.enc', oldManifest))).toBe('{"items":[]}');
  });

  it('computes the owner fingerprint and the recipient check code', async () => {
    const fp = hex(await sha256(canonical({ kty: 'EC', crv: 'P-256', x: info.ownerKey.x, y: info.ownerKey.y })));
    expect(await ownerKeyFingerprint(info.ownerKey)).toBe(fp.slice(0, 32));
    const k = storedRecipientKey.publicKey;
    const code = hex(await sha256(canonical({ kty: 'EC', crv: 'P-256', x: k.x, y: k.y })))
      .slice(0, 12)
      .toUpperCase();
    expect(await recipientCheckCode(k)).toBe(`${code.slice(0, 4)} ${code.slice(4, 8)} ${code.slice(8)}`);
  });
});

describe('docs/vault.md: single-file vault', () => {
  const MAGIC = 'DOCTEST1';
  const PATH = '/vault/doc.vault';
  const files = new Map<string, ArrayBuffer>();
  const io: VaultIO = {
    pickNewVaultLocation: async () => ({ filePath: PATH }),
    pickExistingVault: async () => ({ filePath: PATH }),
    read: async (p) => files.get(p)!,
    write: async (p, b) => void files.set(p, b),
    exists: async (p) => files.has(p),
    getLastPath: async () => null,
    setLastPath: async () => undefined,
    clearLastPath: async () => undefined,
  };

  it('opens with the passphrase and with the recovery entropy', async () => {
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: { formatMagic: MAGIC, defaultFilename: 'x', fileLabel: 'x' } },
      ],
    });
    const vault = TestBed.inject(LocalFileVault);
    await vault.createVault(PATH, 'file passphrase');
    await vault.writeEncrypted('note', { text: 'hello' });

    // --- reader ---
    const bytes = new Uint8Array(files.get(PATH)!);
    expect(new TextDecoder().decode(bytes.subarray(0, 8))).toBe(MAGIC);
    const n = new DataView(bytes.buffer).getUint32(8, true);
    const header = JSON.parse(utf8(bytes.slice(12, 12 + n)));
    expect(header).toEqual(expect.objectContaining({ v: 1, kdf: 'PBKDF2', iterations: 600_000 }));

    const material = await subtle.importKey('raw', new TextEncoder().encode('file passphrase'), 'PBKDF2', false, [
      'deriveKey',
    ]);
    const passKek = await subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: b64(header.saltB64), iterations: header.iterations },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    const dek = await openEnvelope(header.dekByPbkdf2, passKek);
    const dekKey = await subtle.importKey('raw', dek, 'AES-GCM', false, ['decrypt']);
    const payload = JSON.parse(
      utf8(await subtle.decrypt({ name: 'AES-GCM', iv: b64(header.dataIvB64) }, dekKey, bytes.slice(12 + n))),
    );
    expect(payload.note).toEqual({ text: 'hello' });

    const mnemKek = await hkdfAesKey(b64(payload.__recoveryEntropyB64), b64(header.mnemSaltB64), 'dox-vault-master-v1');
    expect(new Uint8Array(await openEnvelope(header.dekByMnemonic, mnemKek))).toEqual(new Uint8Array(dek));
  });
});

// --- reader: written from docs/vault.md, sharing no code with the library ---

const subtle = globalThis.crypto.subtle;

function b64(s: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function utf8(b: ArrayBuffer | Uint8Array): string {
  return new TextDecoder().decode(b);
}

function hex(b: ArrayBuffer): string {
  return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
}

function sha256(s: string): Promise<ArrayBuffer> {
  return subtle.digest('SHA-256', new TextEncoder().encode(s));
}

/** Keys sorted at every level, no whitespace, undefined members left out. */
function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const entries = Object.entries(v).filter(([, x]) => x !== undefined);
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, x]) => `${JSON.stringify(k)}:${canonical(x)}`).join(',')}}`;
}

function metaSignable(info: VaultInfo): unknown {
  const { kty, crv, x, y } = info.ownerKey;
  return {
    t: 'lox/4/meta',
    vault: info.id,
    keyId: info.keyId,
    name: info.name,
    renamedAt: info.renamedAt ?? null,
    type: info.type ?? 'dox',
    ownerKey: { kty, crv, x, y },
    retiredKeys: info.retiredKeys ?? [],
  };
}

async function verify(key: VaultInfo['ownerKey'], value: unknown, sig: string): Promise<boolean> {
  const pub = await subtle.importKey('jwk', key, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, b64(sig), new TextEncoder().encode(canonical(value)));
}

async function argon2Kek(
  passphrase: string,
  p: { saltB64: string; memoryKiB: number; passes: number; parallelism: number },
): Promise<CryptoKey> {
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

async function hkdfAesKey(ikm: BufferSource, salt: Uint8Array<ArrayBuffer>, info: string): Promise<CryptoKey> {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}

function openEnvelope(env: { v: number; algo: string; iv: string; data: string }, key: CryptoKey): Promise<ArrayBuffer> {
  expect([env.v, env.algo]).toEqual([1, 'AES-GCM']);
  return subtle.decrypt({ name: 'AES-GCM', iv: b64(env.iv) }, key, b64(env.data));
}

function gunzip(bytes: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer> {
  return new Response(new Response(bytes).body!.pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
}

const PURPOSE_BYTE: Record<string, number> ={ doc: 1, manifest: 2, assets: 3, token: 4, thumb: 5, file: 6 };

async function openFile(
  dek: Uint8Array<ArrayBuffer>,
  vaultId: string,
  purpose: string,
  identity: string,
  file: ArrayBuffer,
): Promise<ArrayBuffer> {
  const bytes = new Uint8Array(file);
  const header = bytes.subarray(0, 5);
  expect([...header]).toEqual([0x4c, 0x4f, 0x58, 0x04, PURPOSE_BYTE[purpose]]);
  const key = await hkdfAesKey(dek, new Uint8Array(32), `lox/4/${purpose}`);
  const tail = new TextEncoder().encode(`${vaultId}\u0000${identity}`);
  const aad = new Uint8Array(5 + tail.length);
  aad.set(header);
  aad.set(tail, 5);
  return subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(5, 17), additionalData: aad }, key, bytes.slice(17));
}
