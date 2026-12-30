import {
  canonicalJson,
  generateOwnerKey,
  importSigner,
  ownerKeyFingerprint,
  publicOf,
  signValue,
  verifyValue,
} from './owner-signature';
import { vi } from 'vitest';
import { argon2, deriveArgon2Kek, isAcceptableArgon2, KeyDerivationError } from './passphrase-kdf';
import { purposeOfFile, VaultCipher, VaultCipherError } from './vault-cipher';

const dek = () => globalThis.crypto.getRandomValues(new Uint8Array(32));
const text = (s: string) => new TextEncoder().encode(s);
const read = (b: ArrayBuffer) => new TextDecoder().decode(b);

describe('VaultCipher', () => {
  it('round-trips a file under its purpose and identity', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const sealed = await cipher.seal('doc', 'doc-a', text('hello'));
    expect(read(await cipher.open('doc', 'doc-a', sealed))).toBe('hello');
  });

  it('starts every file with the format-4 header and its purpose', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const bytes = new Uint8Array(await cipher.seal('manifest', 'manifest.enc', text('{}')));
    expect([...bytes.subarray(0, 5)]).toEqual([0x4c, 0x4f, 0x58, 0x04, 2]);
  });

  it('compresses JSON files and reads them back', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const manifest = {
      version: 1,
      items: Array.from({ length: 200 }, (_, i) => ({ id: `doc-${i}`, name: 'Invoice.pdf', tags: ['tax'] })),
    };
    const sealed = await cipher.sealJson('manifest', 'manifest.enc', manifest);
    expect(sealed.byteLength).toBeLessThan(JSON.stringify(manifest).length / 4);
    expect(await cipher.openJson('manifest', 'manifest.enc', sealed)).toEqual(manifest);
  });

  it('reads a JSON file written uncompressed by an earlier build', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const sealed = await cipher.seal('assets', 'assets.enc', text('{"assets":[]}'));
    expect(await cipher.openJson('assets', 'assets.enc', sealed)).toEqual({ assets: [] });
  });

  it('refuses a document moved to another id', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const sealed = await cipher.seal('doc', 'doc-a', text('a'));
    await expect(cipher.open('doc', 'doc-b', sealed)).rejects.toBeInstanceOf(VaultCipherError);
  });

  it('refuses a document presented as the manifest, even with its header rewritten', async () => {
    const cipher = await VaultCipher.create(dek(), 'vault-1');
    const sealed = new Uint8Array(await cipher.seal('doc', 'manifest.enc', text('{"items":[]}')));
    await expect(cipher.open('manifest', 'manifest.enc', sealed)).rejects.toThrow(/Not a "manifest" file/);
    sealed[4] = 2; // claim to be a manifest
    await expect(cipher.open('manifest', 'manifest.enc', sealed)).rejects.toBeInstanceOf(VaultCipherError);
  });

  it('refuses a file copied from another vault with the same key', async () => {
    const key = dek();
    const a = await VaultCipher.create(key, 'vault-a');
    const b = await VaultCipher.create(key, 'vault-b');
    const sealed = await a.seal('doc', 'doc-1', text('x'));
    await expect(b.open('doc', 'doc-1', sealed)).rejects.toBeInstanceOf(VaultCipherError);
  });

  it('refuses a flipped byte and a file in the old layout', async () => {
    const cipher = await VaultCipher.create(dek(), 'v');
    const sealed = new Uint8Array(await cipher.seal('file', 'x.enc', text('x')));
    sealed[sealed.length - 1] ^= 1;
    await expect(cipher.open('file', 'x.enc', sealed)).rejects.toBeInstanceOf(VaultCipherError);
    const oldLayout = globalThis.crypto.getRandomValues(new Uint8Array(64));
    await expect(cipher.open('file', 'x.enc', oldLayout)).rejects.toThrow(/Not a format-4/);
  });

  it('passes on a failure that is not about the file, and says so for one that is', async () => {
    const cipher = await VaultCipher.create(dek(), 'v', [dek()]);
    const sealed = await cipher.seal('doc', 'doc-1', text('x'));
    const decrypt = vi
      .spyOn(crypto.subtle, 'decrypt')
      .mockRejectedValue(new RangeError('Array buffer allocation failed'));
    try {
      // Not "failed authentication": the file is fine, and a caller must not replace it.
      await expect(cipher.open('doc', 'doc-1', sealed)).rejects.toBeInstanceOf(RangeError);
      // Nor is a retired key tried: it would fail the same way.
      expect(decrypt).toHaveBeenCalledTimes(1);
    } finally {
      decrypt.mockRestore();
    }
    expect(read(await cipher.open('doc', 'doc-1', sealed))).toBe('x');
  });

  it('names the purpose of the indexes by file name', () => {
    expect(purposeOfFile('manifest.enc')).toBe('manifest');
    expect(purposeOfFile('assets.enc')).toBe('assets');
    expect(purposeOfFile('other.enc')).toBe('file');
  });
});

describe('owner signatures', () => {
  it('verifies what the owner signed, whatever the field order', async () => {
    const key = await generateOwnerKey();
    const signer = await importSigner(key);
    const sig = await signValue(signer, { b: 1, a: { d: [1, 2], c: 'x' } });
    expect(await verifyValue(publicOf(key), { a: { c: 'x', d: [1, 2] }, b: 1 }, sig)).toBe(true);
  });

  it('rejects a changed value, another key and junk', async () => {
    const key = await generateOwnerKey();
    const other = await generateOwnerKey();
    const sig = await signValue(await importSigner(key), { role: 'reader' });
    expect(await verifyValue(publicOf(key), { role: 'owner' }, sig)).toBe(false);
    expect(await verifyValue(publicOf(other), { role: 'reader' }, sig)).toBe(false);
    expect(await verifyValue(publicOf(key), { role: 'reader' }, 'not-a-signature')).toBe(false);
    expect(await verifyValue(publicOf(key), { role: 'reader' }, undefined)).toBe(false);
  });

  it('fingerprints the same key the same way, and different keys differently', async () => {
    const key = await generateOwnerKey();
    const fp = await ownerKeyFingerprint(key);
    expect(fp).toMatch(/^[0-9a-f]{32}$/);
    expect(await ownerKeyFingerprint(publicOf(key))).toBe(fp);
    expect(await ownerKeyFingerprint(await generateOwnerKey())).not.toBe(fp);
  });

  it('encodes canonically', () => {
    expect(canonicalJson({ b: [1, { d: 1, c: undefined }], a: 'x' })).toBe('{"a":"x","b":[1,{"d":1}]}');
  });
});

describe('Argon2id', () => {
  const params = { memoryKiB: 1024, passes: 1, parallelism: 1 };
  const salt = new Uint8Array(16).fill(7);

  it('derives the same key for the same passphrase and salt, and not for another', async () => {
    const k1 = await deriveArgon2Kek('correct horse', salt, params);
    const k2 = await deriveArgon2Kek('correct horse', salt, params);
    const k3 = await deriveArgon2Kek('correct hörse', salt, params);
    const iv = new Uint8Array(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k1, text('dek'));
    expect(read(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, k2, ct))).toBe('dek');
    await expect(crypto.subtle.decrypt({ name: 'AES-GCM', iv }, k3, ct)).rejects.toBeDefined();
  });

  it('says that the key could not be derived when that is what failed', async () => {
    const hash = vi
      .spyOn(argon2, 'hash')
      .mockRejectedValue(new RangeError('WebAssembly: out of memory'));
    try {
      const failed = await deriveArgon2Kek('correct horse', salt, params).catch((e) => e);
      expect(failed).toBeInstanceOf(KeyDerivationError);
      expect(failed.cause).toBeInstanceOf(RangeError);
    } finally {
      hash.mockRestore();
    }
  });

  it('refuses parameters a tampered slot could use to make cracking cheap or hang the device', async () => {
    expect(isAcceptableArgon2({ memoryKiB: 8, passes: 1, parallelism: 1 })).toBe(false);
    expect(isAcceptableArgon2({ memoryKiB: 256 * 1024, passes: 1, parallelism: 1 })).toBe(true);
    expect(isAcceptableArgon2({ memoryKiB: 256 * 1024 + 1, passes: 1, parallelism: 1 })).toBe(false);
    expect(isAcceptableArgon2({ memoryKiB: 65536, passes: 3, parallelism: 1 })).toBe(true);
    await expect(deriveArgon2Kek('x', salt, { memoryKiB: 8, passes: 1, parallelism: 1 })).rejects.toThrow();
  });
});
