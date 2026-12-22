import { TestBed } from '@angular/core/testing';
import { CryptoService } from './crypto.service';

/**
 * Create a Uint8Array in the current realm via structuredClone.
 * Fixes cross-realm ArrayBuffer issues in Node/Vitest environments
 * where crypto.subtle rejects foreign ArrayBuffer instances.
 */
function ownedBuf(size: number, fill?: number): Uint8Array<ArrayBuffer> {
  const u8 = new Uint8Array(size);
  if (fill !== undefined) u8.fill(fill);
  return structuredClone(u8) as Uint8Array<ArrayBuffer>;
}

describe('CryptoService', () => {
  let service: CryptoService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(CryptoService);
  });

  // ---------------------------------------------------------------------------
  // Base64
  // ---------------------------------------------------------------------------

  describe('b64enc / b64dec', () => {
    it('should roundtrip an empty buffer', () => {
      const buf = new Uint8Array(0);
      expect(service.b64dec(service.b64enc(buf))).toEqual(buf);
    });

    it('should roundtrip arbitrary bytes', () => {
      const buf = new Uint8Array([0, 1, 127, 128, 255]);
      const encoded = service.b64enc(buf);
      expect(service.b64dec(encoded)).toEqual(buf);
    });

    it('should produce valid base64 strings', () => {
      const buf = new Uint8Array([72, 101, 108, 108, 111]); // "Hello"
      expect(service.b64enc(buf)).toBe(btoa('Hello'));
    });

    it('should accept ArrayBuffer as input to b64enc', () => {
      const buf = new Uint8Array([1, 2, 3]);
      const encoded = service.b64enc(buf.buffer);
      expect(service.b64dec(encoded)).toEqual(buf);
    });

    it('should roundtrip a buffer spanning several chunks', () => {
      // Straddles the internal chunk boundary in both directions, which is where
      // a chunked encoder can drop or duplicate bytes.
      const buf = new Uint8Array(0x8000 * 2 + 123);
      for (let i = 0; i < buf.length; i++) buf[i] = (i * 31) & 0xff;
      expect(service.b64dec(service.b64enc(buf))).toEqual(buf);
    });

    it('should roundtrip a buffer exactly one chunk long', () => {
      const buf = new Uint8Array(0x8000);
      for (let i = 0; i < buf.length; i++) buf[i] = i & 0xff;
      expect(service.b64dec(service.b64enc(buf))).toEqual(buf);
    });
  });

  describe('b64urlEnc / b64urlDec', () => {
    it('should roundtrip arbitrary bytes', () => {
      const buf = new Uint8Array([0, 63, 128, 191, 255]);
      const encoded = service.b64urlEnc(buf);
      const decoded = service.b64urlDec(encoded);
      expect(decoded).toEqual(buf);
    });

    it('should not contain +, /, or = characters', () => {
      const buf = new Uint8Array([0xff, 0xff, 0xfe, 0xfb, 0xef]);
      const encoded = service.b64urlEnc(buf);
      expect(encoded).not.toMatch(/[+/=]/);
    });
  });

  // ---------------------------------------------------------------------------
  // PBKDF2 key derivation
  // ---------------------------------------------------------------------------

  describe('derivePbkdf2Kek', () => {
    it('should derive a CryptoKey from a passphrase and salt', async () => {
      const salt = service.b64enc(crypto.getRandomValues(new Uint8Array(32)));
      const key = await service.derivePbkdf2Kek('test-passphrase', salt, 1000);
      expect(key).toBeDefined();
      expect(key.type).toBe('secret');
    });

    it('should derive the same key for the same inputs (encrypt/decrypt roundtrip)', async () => {
      const salt = service.b64enc(ownedBuf(32, 0));
      const key1 = await service.derivePbkdf2Kek('same-pass', salt, 1000);
      const key2 = await service.derivePbkdf2Kek('same-pass', salt, 1000);

      const plaintext = new TextEncoder().encode('test data');
      const envelope = await service.encryptBytes(plaintext, key1);
      const decrypted = await service.decryptBytes(envelope, key2);
      expect(new TextDecoder().decode(decrypted)).toBe('test data');
    });

    it('should derive different keys for different passphrases', async () => {
      const salt = service.b64enc(ownedBuf(32, 0));
      const key1 = await service.derivePbkdf2Kek('pass-a', salt, 1000);
      const key2 = await service.derivePbkdf2Kek('pass-b', salt, 1000);

      const plaintext = new TextEncoder().encode('test data');
      const envelope = await service.encryptBytes(plaintext, key1);
      await expect(service.decryptBytes(envelope, key2)).rejects.toThrow();
    });
  });

  // ---------------------------------------------------------------------------
  // HKDF seed-based derivation
  // ---------------------------------------------------------------------------

  describe('deriveMasterKeyFromSeed', () => {
    it('should derive a master key from a seed', async () => {
      const seed = ownedBuf(16);
      crypto.getRandomValues(seed);
      const salt = ownedBuf(32);
      crypto.getRandomValues(salt);
      const key = await service.deriveMasterKeyFromSeed(seed.buffer as ArrayBuffer, salt);
      expect(key.type).toBe('secret');
    });

    it('should produce deterministic keys for the same seed and salt', async () => {
      const seed = ownedBuf(16, 0);
      const salt = ownedBuf(32, 0);
      const key1 = await service.deriveMasterKeyFromSeed(seed.buffer as ArrayBuffer, salt);
      const key2 = await service.deriveMasterKeyFromSeed(seed.buffer as ArrayBuffer, salt);

      const plaintext = new TextEncoder().encode('deterministic test');
      const envelope = await service.encryptBytes(plaintext, key1);
      const decrypted = await service.decryptBytes(envelope, key2);
      expect(new TextDecoder().decode(decrypted)).toBe('deterministic test');
    });

    it('should produce different keys for different seeds', async () => {
      const salt = ownedBuf(32, 0);
      const seed1 = ownedBuf(16, 0);
      const seed2 = ownedBuf(16, 1);
      const key1 = await service.deriveMasterKeyFromSeed(seed1.buffer as ArrayBuffer, salt);
      const key2 = await service.deriveMasterKeyFromSeed(seed2.buffer as ArrayBuffer, salt);

      const plaintext = new TextEncoder().encode('test');
      const envelope = await service.encryptBytes(plaintext, key1);
      await expect(service.decryptBytes(envelope, key2)).rejects.toThrow();
    });
  });

  // ---------------------------------------------------------------------------
  // AES-GCM encryption / decryption (envelope format)
  // ---------------------------------------------------------------------------

  describe('encryptBytes / decryptBytes', () => {
    let masterKey: CryptoKey;

    beforeEach(async () => {
      masterKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    });

    it('should roundtrip plaintext through envelope encryption', async () => {
      const plaintext = new TextEncoder().encode('Hello, Vault!');
      const envelope = await service.encryptBytes(plaintext, masterKey);

      expect(envelope.v).toBe(1);
      expect(envelope.algo).toBe('AES-GCM');
      expect(envelope.iv).toBeTruthy();
      expect(envelope.data).toBeTruthy();

      const decrypted = await service.decryptBytes(envelope, masterKey);
      expect(new TextDecoder().decode(decrypted)).toBe('Hello, Vault!');
    });

    it('should produce different ciphertexts for the same plaintext (random IV)', async () => {
      const plaintext = new TextEncoder().encode('same data');
      const env1 = await service.encryptBytes(plaintext, masterKey);
      const env2 = await service.encryptBytes(plaintext, masterKey);
      expect(env1.iv).not.toBe(env2.iv);
    });

    it('should fail decryption with the wrong key', async () => {
      const plaintext = new TextEncoder().encode('secret');
      const envelope = await service.encryptBytes(plaintext, masterKey);

      const wrongKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await expect(service.decryptBytes(envelope, wrongKey)).rejects.toThrow();
    });

    it('should roundtrip empty plaintext', async () => {
      const plaintext = new Uint8Array(0);
      const envelope = await service.encryptBytes(plaintext, masterKey);
      const decrypted = await service.decryptBytes(envelope, masterKey);
      expect(decrypted.byteLength).toBe(0);
    });
  });

  // ---------------------------------------------------------------------------
  // AES-GCM binary format (IV prepended)
  // ---------------------------------------------------------------------------

  // ---------------------------------------------------------------------------
  // DEK generation and wrapping (share-passphrase handoff)
  // ---------------------------------------------------------------------------

  describe('generateDek / importDek / wrap-with-KEK', () => {
    it('generates a 32-byte DEK and a usable AES-GCM CryptoKey', async () => {
      const { rawKey, key } = await service.generateDek();
      expect(rawKey.byteLength).toBe(32);
      expect(key.type).toBe('secret');
      const plaintext = new TextEncoder().encode('dek roundtrip');
      const env = await service.encryptBytes(plaintext, key);
      const decrypted = await service.decryptBytes(env, key);
      expect(new TextDecoder().decode(decrypted)).toBe('dek roundtrip');
    });

    it('roundtrips a DEK wrapped under a PBKDF2 KEK (share-passphrase path)', async () => {
      const saltB64 = service.b64enc(ownedBuf(32, 7));
      const kek = await service.derivePbkdf2Kek('share-secret', saltB64, 1000);
      const { rawKey: dekRaw, key: dek } = await service.generateDek();

      const wrapped = await service.encryptBytes(dekRaw, kek);
      // Recipient unwraps with the same passphrase + salt
      const recipientKek = await service.derivePbkdf2Kek('share-secret', saltB64, 1000);
      const unwrapped = await service.decryptBytes(wrapped, recipientKek);
      const recipientDek = await service.importDek(unwrapped);

      // DEK reconstructed by recipient must decrypt data encrypted under owner's DEK
      const env = await service.encryptBytes(new TextEncoder().encode('shared'), dek);
      const out = await service.decryptBytes(env, recipientDek);
      expect(new TextDecoder().decode(out)).toBe('shared');
    });

    it('fails to unwrap a DEK with the wrong share passphrase', async () => {
      const saltB64 = service.b64enc(ownedBuf(32, 9));
      const kek = await service.derivePbkdf2Kek('right', saltB64, 1000);
      const { rawKey } = await service.generateDek();
      const wrapped = await service.encryptBytes(rawKey, kek);

      const wrongKek = await service.derivePbkdf2Kek('wrong', saltB64, 1000);
      await expect(service.decryptBytes(wrapped, wrongKek)).rejects.toThrow();
    });
  });

  describe('encryptBinary / decryptBinary', () => {
    let masterKey: CryptoKey;

    beforeEach(async () => {
      masterKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    });

    it('should roundtrip plaintext through binary encryption', async () => {
      const plaintext = new TextEncoder().encode('Binary test');
      const encrypted = await service.encryptBinary(plaintext, masterKey);

      expect(encrypted.byteLength).toBeGreaterThan(12);
      // structuredClone to fix cross-realm ArrayBuffer in Node/Vitest
      const decrypted = await service.decryptBinary(structuredClone(encrypted), masterKey);
      expect(new TextDecoder().decode(decrypted)).toBe('Binary test');
    });

    it('should prepend 12-byte IV', async () => {
      const plaintext = new Uint8Array([42]);
      const encrypted = await service.encryptBinary(plaintext, masterKey);
      // 12 (IV) + 1 (data) + 16 (auth tag) = 29
      expect(encrypted.byteLength).toBe(29);
    });

    it('should fail decryption with the wrong key', async () => {
      const plaintext = new TextEncoder().encode('secret binary');
      const encrypted = await service.encryptBinary(plaintext, masterKey);

      const wrongKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await expect(service.decryptBinary(encrypted, wrongKey)).rejects.toThrow();
    });
  });
});
