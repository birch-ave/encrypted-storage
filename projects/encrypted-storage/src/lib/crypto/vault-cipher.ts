/**
 * Encryption of a vault's files, format 4 (`docs/vault.md`).
 *
 * The vault's data key (DEK) never encrypts anything itself. Each purpose gets
 * its own key, expanded from the DEK with HKDF, and every ciphertext is bound to
 * where it belongs: the AAD names the vault, the purpose and the file's
 * identity (a document id, a file name). Moved, renamed, relabelled or copied
 * from another vault, a ciphertext fails authentication instead of decrypting
 * as the wrong thing.
 *
 * One layout for every encrypted file:
 *
 *     "LOX" 0x04 | purpose (1 byte) | iv (12) | ciphertext ‖ tag (16)
 *
 * The 5-byte header is part of the AAD too.
 */

/** What a ciphertext is for. Each has its own subkey. */
export type CipherPurpose = 'doc' | 'manifest' | 'assets' | 'token' | 'thumb' | 'file';

const PURPOSE_BYTE: Readonly<Record<CipherPurpose, number>> = {
  doc: 1,
  manifest: 2,
  assets: 3,
  token: 4,
  thumb: 5,
  file: 6,
};

const MAGIC = [0x4c, 0x4f, 0x58, 0x04]; // "LOX", format 4
const HEADER_LENGTH = MAGIC.length + 1;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

const encoder = new TextEncoder();

/** Thrown when a ciphertext is not a format-4 file of the expected purpose, or fails authentication. */
export class VaultCipherError extends Error {
  readonly code = 'VAULT_CIPHER';
  constructor(message: string) {
    super(message);
    this.name = 'VaultCipherError';
  }
}

/**
 * The value in a plaintext `VaultCipher.sealJson` made, once `open` has decrypted
 * it. Apart from `open` for a caller that has to tell a file that does not
 * authenticate from one whose content is not what it should be.
 */
export async function parseOpenedJson<T = any>(opened: ArrayBuffer): Promise<T> {
  const plaintext = new Uint8Array(opened);
  const json = isGzip(plaintext) ? await gunzip(plaintext) : plaintext;
  return JSON.parse(new TextDecoder().decode(json));
}

/** Whether `e` is Web Crypto saying that a ciphertext does not authenticate under the key. */
export function isAuthenticationFailure(e: unknown): boolean {
  return (e as { name?: unknown } | null)?.name === 'OperationError';
}

/** The purpose a file name is encrypted under: the indexes have their own keys, anything else is `file`. */
export function purposeOfFile(name: string): CipherPurpose {
  if (name === 'manifest.enc') return 'manifest';
  if (name === 'assets.enc') return 'assets';
  return 'file';
}

/**
 * The open vault's keys. Holds no raw key material: the subkeys are
 * non-extractable, and the DEK bytes it was made from are not kept.
 */
export class VaultCipher {
  private constructor(
    readonly vaultId: string,
    private readonly keys: ReadonlyMap<CipherPurpose, CryptoKey>,
    /** Ciphers of the vault's earlier DEKs (`VaultInfo.retiredKeys`): tried by {@link open}, never used to seal. */
    readonly retired: readonly VaultCipher[] = [],
  ) {}

  /**
   * Expands the purpose subkeys from the DEK, for the vault with this id.
   * `retiredDeks` are the vault's earlier DEKs, newest first: files written
   * under them still open, and nothing new is sealed with them.
   */
  static async create(
    rawDek: BufferSource,
    vaultId: string,
    retiredDeks: readonly BufferSource[] = [],
  ): Promise<VaultCipher> {
    const retired = await Promise.all(retiredDeks.map((dek) => VaultCipher.create(dek, vaultId)));
    return new VaultCipher(vaultId, await subkeysOf(rawDek), retired);
  }

  /**
   * The subkey of one purpose, for code that keeps its own envelope format:
   * the cloud token files, which never leave the device.
   */
  key(purpose: CipherPurpose): CryptoKey {
    return this.keys.get(purpose)!;
  }

  /** The current subkey of `purpose`, then the retired ones, newest first. */
  keysFor(purpose: CipherPurpose): CryptoKey[] {
    return [this.key(purpose), ...this.retired.map((c) => c.key(purpose))];
  }

  /** Encrypts `plaintext` as the file `identity` of `purpose`. */
  async seal(purpose: CipherPurpose, identity: string, plaintext: BufferSource): Promise<ArrayBuffer> {
    const header = headerOf(purpose);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: this.#aad(header, identity) },
      this.key(purpose),
      toBytes(plaintext),
    );
    const out = new Uint8Array(HEADER_LENGTH + IV_LENGTH + ct.byteLength);
    out.set(header, 0);
    out.set(iv, HEADER_LENGTH);
    out.set(new Uint8Array(ct), HEADER_LENGTH + IV_LENGTH);
    return out.buffer;
  }

  /** Decrypts the file `identity` of `purpose`. Throws {@link VaultCipherError} for anything else. */
  async open(purpose: CipherPurpose, identity: string, data: BufferSource): Promise<ArrayBuffer> {
    const bytes = toBytes(data);
    const header = headerOf(purpose);
    if (bytes.length < HEADER_LENGTH + IV_LENGTH + TAG_LENGTH) {
      throw new VaultCipherError('Not a vault file: too short');
    }
    for (let i = 0; i < HEADER_LENGTH; i++) {
      if (bytes[i] !== header[i]) {
        throw new VaultCipherError(
          i < MAGIC.length ? 'Not a format-4 vault file' : `Not a "${purpose}" file`,
        );
      }
    }
    // No key id in the file: AES-GCM tells a wrong key apart reliably, so the
    // current key is tried first and the retired ones after it.
    const params = {
      name: 'AES-GCM',
      iv: bytes.subarray(HEADER_LENGTH, HEADER_LENGTH + IV_LENGTH),
      additionalData: this.#aad(header, identity),
    };
    const body = bytes.subarray(HEADER_LENGTH + IV_LENGTH);
    for (const key of this.keysFor(purpose)) {
      try {
        return await crypto.subtle.decrypt(params, key, body);
      } catch (e) {
        // `OperationError` is AES-GCM saying this key does not authenticate
        // the file: try the next one. Anything else is the decryption itself
        // failing, such as no memory for a large file. That says nothing about
        // the file, and passed off as "failed authentication" it would have a
        // caller treat a good file as damaged.
        if (!isAuthenticationFailure(e)) throw e;
      }
    }
    throw new VaultCipherError(`"${identity}" failed authentication: altered, moved or not this vault's`);
  }

  /**
   * Encrypts `value` as the file `identity` of `purpose`: its JSON text,
   * UTF-8 encoded and gzip-compressed. The plaintext of `manifest.enc`,
   * `assets.enc` and the other `*.enc` files written through `writeEncrypted`.
   */
  async sealJson(purpose: CipherPurpose, identity: string, value: unknown): Promise<ArrayBuffer> {
    return this.seal(purpose, identity, await gzip(encoder.encode(JSON.stringify(value))));
  }

  /**
   * Decrypts and parses what {@link sealJson} made. A plaintext without the
   * gzip magic is read as plain UTF-8 JSON, as earlier builds wrote it: JSON
   * text never starts with the byte 0x1F, so the two cannot be confused.
   */
  async openJson<T = any>(purpose: CipherPurpose, identity: string, data: BufferSource): Promise<T> {
    return parseOpenedJson<T>(await this.open(purpose, identity, data));
  }

  /** Whether `data` was sealed with the current DEK (not only a retired one). */
  async isCurrent(purpose: CipherPurpose, identity: string, data: BufferSource): Promise<boolean> {
    if (!this.retired.length) return true;
    const bare = new VaultCipher(this.vaultId, this.keys);
    return bare.open(purpose, identity, data).then(
      () => true,
      () => false,
    );
  }

  /** Header, then vault id and identity, separated so no two pairs encode alike. */
  #aad(header: Uint8Array, identity: string): Uint8Array<ArrayBuffer> {
    const tail = encoder.encode(`${this.vaultId}\u0000${identity}`);
    const aad = new Uint8Array(header.length + tail.length);
    aad.set(header, 0);
    aad.set(tail, header.length);
    return aad;
  }
}

async function subkeysOf(rawDek: BufferSource): Promise<Map<CipherPurpose, CryptoKey>> {
  const base = await crypto.subtle.importKey('raw', toBytes(rawDek), 'HKDF', false, ['deriveKey']);
  const keys = new Map<CipherPurpose, CryptoKey>();
  for (const purpose of Object.keys(PURPOSE_BYTE) as CipherPurpose[]) {
    keys.set(
      purpose,
      await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(`lox/4/${purpose}`) },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      ),
    );
  }
  return keys;
}

/** Whether `data` starts like a file of this format, whatever key it is under. */
export function hasVaultFileHeader(data: ArrayBuffer): boolean {
  const bytes = new Uint8Array(data);
  return bytes.length > HEADER_LENGTH && MAGIC.every((b, i) => bytes[i] === b);
}

function isGzip(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

function gzip(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return pipeBytes(bytes, new CompressionStream('gzip'));
}

function gunzip(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return pipeBytes(bytes, new DecompressionStream('gzip'));
}

async function pipeBytes(
  bytes: Uint8Array<ArrayBuffer>,
  transform: CompressionStream | DecompressionStream,
): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Response(new Response(bytes).body!.pipeThrough(transform));
  return new Uint8Array(await out.arrayBuffer());
}

function headerOf(purpose: CipherPurpose): Uint8Array<ArrayBuffer> {
  return new Uint8Array([...MAGIC, PURPOSE_BYTE[purpose]]);
}

/** A typed-array copy of any `BufferSource` (WebCrypto shims in tests reject bare buffers). */
export function toBytes(src: BufferSource): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(src.byteLength);
  out.set(
    ArrayBuffer.isView(src) ? new Uint8Array(src.buffer, src.byteOffset, src.byteLength) : new Uint8Array(src),
  );
  return out;
}
