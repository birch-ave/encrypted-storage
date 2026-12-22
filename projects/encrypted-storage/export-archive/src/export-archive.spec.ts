import {
  EXPORT_ARCHIVE_FORMAT,
  EXPORT_ARCHIVE_VERSION,
  ExportArchiveWriter,
  sanitizeEntryName,
} from './export-archive';

/**
 * Checks "Export archive" in `docs/vault.md` against the code.
 *
 * The writer produces an archive; everything below the `--- reader ---` line
 * then reads it using only what the document and the ZIP and WinZip AES
 * specifications describe, with a hand-written ZIP parser and plain WebCrypto,
 * not zip.js. When this fails, the format changed: update the document and this
 * reader together.
 */

const PASSWORD = 'correct horse';
const enc = new TextEncoder();
const dec = new TextDecoder();

interface Collected {
  sink: WritableStream<Uint8Array>;
  bytes: () => Uint8Array<ArrayBuffer>;
  aborted: () => unknown;
}

function collect(): Collected {
  const chunks: Uint8Array[] = [];
  let abortReason: unknown;
  const sink = new WritableStream<Uint8Array>({
    write: (chunk) => void chunks.push(chunk.slice()),
    abort: (reason) => void (abortReason = reason ?? 'aborted'),
  });
  return {
    sink,
    bytes: () => {
      const out = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
      let at = 0;
      for (const c of chunks) {
        out.set(c, at);
        at += c.byteLength;
      }
      return out;
    },
    aborted: () => abortReason,
  };
}

async function writeSample(password?: string, innerName?: string) {
  const out = collect();
  const writer = new ExportArchiveWriter(out.sink, {
    vaultType: 'dox',
    vaultName: 'Tax Papers',
    password,
    innerName,
    extraNames: ['vault-metadata.csv'],
  });
  const notice = await writer.addFile(['Taxes', '2025'], 'Notice ä.pdf', enc.encode('%PDF notice'), {
    id: 'doc-1',
    modified: new Date('2025-03-01T10:00:00Z'),
  });
  const loose = await writer.addFile([], 'receipt.jpg', enc.encode('jpeg bytes').buffer, { id: 'doc-2' });
  await writer.addExtra('vault-metadata.csv', 'id,fileName\r\ndoc-1,Notice ä.pdf');
  const manifest = await writer.close({ items: ['doc-1', 'doc-2'] });
  return { bytes: out.bytes(), manifest, notice, loose };
}

describe('docs/vault.md: export archive', () => {
  describe('without a password', () => {
    let zip: ParsedZip;
    let written: Awaited<ReturnType<typeof writeSample>>;

    beforeAll(async () => {
      written = await writeSample();
      zip = parseZip(written.bytes);
    });

    it('lays out the files in their folders, the extras and manifest.json at the root', () => {
      expect(zip.entries.map((e) => e.name)).toEqual([
        'Taxes/2025/Notice ä.pdf',
        'receipt.jpg',
        'vault-metadata.csv',
        'manifest.json',
      ]);
    });

    it('stores every entry uncompressed, with a UTF-8 name and a CRC-32', () => {
      for (const entry of zip.entries) {
        expect(entry.method).toBe(0);
        expect(entry.flags & 0x0800).toBe(0x0800);
        expect(entry.flags & 0x0001).toBe(0);
        expect(entry.crc32).toBe(crc32(plainData(zip, entry)));
      }
    });

    it('can be read from front to back: local headers carry sizes and CRC-32', () => {
      expect(readForward(written.bytes)).toEqual(contents(zip));
    });

    it('writes the manifest the document describes', () => {
      const manifest = JSON.parse(dec.decode(plainData(zip, entry(zip, 'manifest.json'))));
      expect(manifest.format).toBe('lox-export');
      expect(manifest.version).toBe(1);
      expect(Date.parse(manifest.createdAt)).not.toBeNaN();
      expect(manifest.vaultType).toBe('dox');
      expect(manifest.vaultName).toBe('Tax Papers');
      expect(manifest.app).toEqual({ items: ['doc-1', 'doc-2'] });
      expect(manifest.files).toEqual([
        { id: 'doc-1', path: 'Taxes/2025/Notice ä.pdf', size: 11, sha256: written.notice.sha256 },
        { id: 'doc-2', path: 'receipt.jpg', size: 10, sha256: written.loose.sha256 },
      ]);
      expect(manifest).toEqual(JSON.parse(JSON.stringify(written.manifest)));
    });

    it('lists the SHA-256 of each file`s plaintext', async () => {
      const manifest = JSON.parse(dec.decode(plainData(zip, entry(zip, 'manifest.json'))));
      for (const file of manifest.files) {
        const data = plainData(zip, entry(zip, file.path));
        expect(data.byteLength).toBe(file.size);
        expect(await sha256Hex(data)).toBe(file.sha256);
      }
      expect(dec.decode(plainData(zip, entry(zip, 'receipt.jpg')))).toBe('jpeg bytes');
    });
  });

  describe('with a password', () => {
    let outer: ParsedZip;
    let inner: ParsedZip;
    let written: Awaited<ReturnType<typeof writeSample>>;

    beforeAll(async () => {
      written = await writeSample(PASSWORD, 'LOX-export-2026-12-13.zip');
      outer = parseZip(written.bytes);
      inner = parseZip(await aesData(outer, outer.entries[0], PASSWORD));
    });

    it('holds one entry, the inner ZIP, so no file or folder name is readable', () => {
      expect(outer.entries.map((e) => e.name)).toEqual(['LOX-export-2026-12-13.zip']);
    });

    it('encrypts that entry with WinZip AES-256 (AE-2) over STORE, CRC-32 zeroed', () => {
      const [e] = outer.entries;
      expect(e.flags & 0x0001).toBe(1);
      expect(e.flags & 0x0800).toBe(0x0800);
      expect(e.method).toBe(99);
      expect(e.crc32).toBe(0);
      expect(e.aes).toEqual({ vendorVersion: 2, strength: 3, method: 0 });
    });

    it('streams that entry: Zip64 sizes in its local header, a data descriptor after the data', () => {
      const [e] = outer.entries;
      expect(e.flags & 0x0008).toBe(0x0008);
      const view = new DataView(outer.bytes.buffer, outer.bytes.byteOffset);
      const at = e.localHeaderOffset;
      let x = at + 30 + view.getUint16(at + 26, true);
      const end = x + view.getUint16(at + 28, true);
      const ids: number[] = [];
      for (; x + 4 <= end; x += 4 + view.getUint16(x + 2, true)) ids.push(view.getUint16(x, true));
      expect(ids).toContain(0x0001);
    });

    it('decrypts, with PBKDF2-HMAC-SHA1 and AES-CTR checked by the HMAC, to the plain layout', async () => {
      expect(inner.entries.map((e) => e.name)).toEqual([
        'Taxes/2025/Notice ä.pdf',
        'receipt.jpg',
        'vault-metadata.csv',
        'manifest.json',
      ]);
      for (const e of inner.entries) {
        expect(e.method).toBe(0);
        expect(e.flags & 0x0001).toBe(0);
        expect(e.crc32).toBe(crc32(plainData(inner, e)));
      }
      const manifest = JSON.parse(dec.decode(plainData(inner, entry(inner, 'manifest.json'))));
      expect(manifest).toEqual(JSON.parse(JSON.stringify(written.manifest)));
      for (const file of manifest.files) {
        expect(await sha256Hex(plainData(inner, entry(inner, file.path)))).toBe(file.sha256);
      }
    });

    it('has an inner ZIP that can be read from front to back', () => {
      expect(readForward(inner.bytes)).toEqual(contents(inner));
    });

    it('turns away a wrong password', async () => {
      await expect(aesData(outer, outer.entries[0], 'wrong')).rejects.toThrow(/password/);
    });

    it('names the inner ZIP lox-export.zip by default, and always ends it in .zip', async () => {
      const name = async (innerName?: string) => {
        const out = collect();
        const writer = new ExportArchiveWriter(out.sink, { vaultType: 'dox', password: PASSWORD, innerName });
        await writer.close({});
        return parseZip(out.bytes()).entries[0].name;
      };
      expect(await name()).toBe('lox-export.zip');
      expect(await name('Backup: März')).toBe('Backup_ März.zip');
    });
  });

  describe('names', () => {
    it('sanitizes as the document lists', () => {
      expect(sanitizeEntryName('a/b:c?"d<e>f|g*h\\i.pdf')).toBe('a_b_c__d_e_f_g_h_i.pdf');
      expect(sanitizeEntryName('tab\there\u0001.txt')).toBe('tab here.txt');
      expect(sanitizeEntryName('  spaced   out  ')).toBe('spaced out');
      expect(sanitizeEntryName('trailing. . ')).toBe('trailing');
      expect(sanitizeEntryName('CON')).toBe('_CON');
      expect(sanitizeEntryName('lpt1.pdf')).toBe('_lpt1.pdf');
      expect(sanitizeEntryName('CONTRACT.pdf')).toBe('CONTRACT.pdf');
      expect(sanitizeEntryName('')).toBe('unnamed');
      expect(sanitizeEntryName('..')).toBe('unnamed');
    });

    it('numbers clashing paths, ignoring case, and keeps the reserved root names free', async () => {
      const out = collect();
      const writer = new ExportArchiveWriter(out.sink, {
        vaultType: 'dox',
        extraNames: ['vault-metadata.csv'],
      });
      const paths: string[] = [];
      const add = async (folders: string[], name: string) =>
        paths.push((await writer.addFile(folders, name, enc.encode('x'), { id: String(paths.length) })).path);
      await add([], 'Scan.pdf');
      await add([], 'scan.PDF');
      await add([], 'Scan.pdf');
      await add([], 'manifest.json');
      await add([], 'Vault-Metadata.csv');
      await add(['Sub'], 'manifest.json');
      await add(['a:b'], 'README');
      await add(['a:b'], 'readme');
      await writer.close({});

      expect(paths).toEqual([
        'Scan.pdf',
        'scan (2).PDF',
        'Scan (3).pdf',
        'manifest (2).json',
        'Vault-Metadata (2).csv',
        'Sub/manifest.json',
        'a_b/README',
        'a_b/readme (2)',
      ]);
      expect(parseZip(out.bytes()).entries.map((e) => e.name)).toContain('manifest.json');
    });
  });

  describe('misuse and failure', () => {
    it('writes a file whose modification date is invalid, instead of failing the export', async () => {
      const out = collect();
      const writer = new ExportArchiveWriter(out.sink, { vaultType: 'dox' });
      await writer.addFile([], 'old.pdf', enc.encode('x'), { id: 'x', modified: new Date('not a date') });
      await writer.close({});
      expect(parseZip(out.bytes()).entries.map((e) => e.name)).toEqual(['old.pdf', 'manifest.json']);
    });

    it('rejects a duplicate id and an undeclared extra', async () => {
      const writer = new ExportArchiveWriter(collect().sink, { vaultType: 'dox' });
      await writer.addFile([], 'a', enc.encode('a'), { id: 'x' });
      await expect(writer.addFile([], 'b', enc.encode('b'), { id: 'x' })).rejects.toThrow();
      await expect(writer.addExtra('notes.txt', 'x')).rejects.toThrow();
    });

    it('aborts the sink, so a file sink discards the half-written archive', async () => {
      const out = collect();
      const writer = new ExportArchiveWriter(out.sink, { vaultType: 'dox' });
      await writer.addFile([], 'a', enc.encode('a'), { id: 'a' });
      await writer.abort(new Error('read failed'));
      expect(out.aborted()).toEqual(new Error('read failed'));
      await expect(writer.addFile([], 'b', enc.encode('b'), { id: 'b' })).rejects.toThrow();
      await expect(writer.abort()).resolves.toBeUndefined();
    });
  });
});

// --- reader: the ZIP and WinZip AES specifications, nothing from the writer ---

interface ZipEntry {
  name: string;
  flags: number;
  method: number;
  crc32: number;
  compressedSize: number;
  localHeaderOffset: number;
  aes?: { vendorVersion: number; strength: number; method: number };
}
interface ParsedZip {
  bytes: Uint8Array<ArrayBuffer>;
  entries: ZipEntry[];
}

/** Central directory only; the archives here are small, so no Zip64 records. */
function parseZip(bytes: Uint8Array<ArrayBuffer>): ParsedZip {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = bytes.byteLength - 22;
  while (eocd >= 0 && view.getUint32(eocd, true) !== 0x06054b50) eocd--;
  if (eocd < 0) throw new Error('no end of central directory');
  const count = view.getUint16(eocd + 10, true);
  let at = view.getUint32(eocd + 16, true);

  const entries: ZipEntry[] = [];
  for (let i = 0; i < count; i++) {
    if (view.getUint32(at, true) !== 0x02014b50) throw new Error('bad central directory');
    const nameLength = view.getUint16(at + 28, true);
    const extraLength = view.getUint16(at + 30, true);
    const commentLength = view.getUint16(at + 32, true);
    const entry: ZipEntry = {
      flags: view.getUint16(at + 8, true),
      method: view.getUint16(at + 10, true),
      crc32: view.getUint32(at + 16, true),
      compressedSize: view.getUint32(at + 20, true),
      localHeaderOffset: view.getUint32(at + 42, true),
      name: dec.decode(bytes.subarray(at + 46, at + 46 + nameLength)),
    };
    // Extra fields: id, size, data. 0x9901 is the WinZip AES record.
    let x = at + 46 + nameLength;
    const end = x + extraLength;
    while (x + 4 <= end) {
      const id = view.getUint16(x, true);
      const size = view.getUint16(x + 2, true);
      if (id === 0x9901) {
        if (dec.decode(bytes.subarray(x + 6, x + 8)) !== 'AE') throw new Error('bad AES record');
        entry.aes = {
          vendorVersion: view.getUint16(x + 4, true),
          strength: bytes[x + 8],
          method: view.getUint16(x + 9, true),
        };
      }
      x += 4 + size;
    }
    entries.push(entry);
    at = end + commentLength;
  }
  return { bytes, entries };
}

/** Every entry's name and data, by the central directory. */
function contents(zip: ParsedZip): [string, Uint8Array][] {
  return zip.entries.map((e) => [e.name, plainData(zip, e)]);
}

/**
 * The same by the local headers alone, as a streaming unzip tool reads a ZIP.
 * Such a tool can't tell where a STORE entry ends when its size only follows in
 * a data descriptor; Java's ZipInputStream, for one, refuses those entries.
 */
function readForward(bytes: Uint8Array<ArrayBuffer>): [string, Uint8Array][] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const found: [string, Uint8Array][] = [];
  let at = 0;
  while (view.getUint32(at, true) === 0x04034b50) {
    if (view.getUint16(at + 6, true) & 0x0008) throw new Error('STORE entry with a data descriptor');
    const nameEnd = at + 30 + view.getUint16(at + 26, true);
    const start = nameEnd + view.getUint16(at + 28, true);
    const data = bytes.slice(start, start + view.getUint32(at + 18, true));
    if (view.getUint32(at + 22, true) !== data.byteLength) throw new Error('bad size');
    if (view.getUint32(at + 14, true) !== crc32(data)) throw new Error('bad CRC-32');
    found.push([dec.decode(bytes.subarray(at + 30, nameEnd)), data]);
    at = start + data.byteLength;
  }
  if (view.getUint32(at, true) !== 0x02014b50) throw new Error('no central directory after the entries');
  return found;
}

function entry(zip: ParsedZip, name: string): ZipEntry {
  const found = zip.entries.find((e) => e.name === name);
  if (!found) throw new Error(`no entry ${name}`);
  return found;
}

/** The entry's raw data, after its local header. */
function rawData(zip: ParsedZip, entry: ZipEntry): Uint8Array<ArrayBuffer> {
  const view = new DataView(zip.bytes.buffer, zip.bytes.byteOffset);
  const at = entry.localHeaderOffset;
  if (view.getUint32(at, true) !== 0x04034b50) throw new Error('bad local header');
  const start = at + 30 + view.getUint16(at + 26, true) + view.getUint16(at + 28, true);
  return zip.bytes.slice(start, start + entry.compressedSize);
}

function plainData(zip: ParsedZip, entry: ZipEntry): Uint8Array<ArrayBuffer> {
  if (entry.method !== 0 || entry.flags & 1) throw new Error('not a plain STORE entry');
  return rawData(zip, entry);
}

/**
 * WinZip AES, strength 3: salt (16) ‖ password verifier (2) ‖ ciphertext ‖
 * HMAC-SHA1 truncated to 10 bytes. PBKDF2-HMAC-SHA1, 1000 iterations, gives
 * the AES key (32), the HMAC key (32) and the verifier (2). AES-CTR runs a
 * 16-byte little-endian counter from 1.
 */
async function aesData(zip: ParsedZip, entry: ZipEntry, password: string): Promise<Uint8Array<ArrayBuffer>> {
  const raw = rawData(zip, entry);
  const salt = raw.slice(0, 16);
  const verifier = raw.slice(16, 18);
  const ciphertext = raw.slice(18, raw.byteLength - 10);
  const mac = raw.slice(raw.byteLength - 10);

  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 1000 }, base, 66 * 8),
  );
  if (derived[64] !== verifier[0] || derived[65] !== verifier[1]) throw new Error('wrong password');

  const hmacKey = await crypto.subtle.importKey('raw', derived.slice(32, 64), { name: 'HMAC', hash: 'SHA-1' }, false, [
    'sign',
  ]);
  const expected = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, ciphertext)).slice(0, 10);
  if (expected.some((b, i) => b !== mac[i])) throw new Error('authentication failed');

  // WebCrypto's AES-CTR counts big-endian, so build the keystream block by block:
  // AES-CBC with a zero IV over one block is AES applied to that block.
  const aesKey = await crypto.subtle.importKey('raw', derived.slice(0, 32), 'AES-CBC', false, ['encrypt']);
  const plain = new Uint8Array(ciphertext.byteLength);
  for (let block = 0; block * 16 < ciphertext.byteLength; block++) {
    const counter = new Uint8Array(16);
    new DataView(counter.buffer).setUint32(0, block + 1, true);
    const stream = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, aesKey, counter),
    );
    for (let i = 0; i < 16 && block * 16 + i < ciphertext.byteLength; i++) {
      plain[block * 16 + i] = ciphertext[block * 16 + i] ^ stream[i];
    }
  }
  return plain;
}

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

async function sha256Hex(data: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

// Pin the constants the document names, so a change to them shows up here too.
it('names the format and version the document names', () => {
  expect(EXPORT_ARCHIVE_FORMAT).toBe('lox-export');
  expect(EXPORT_ARCHIVE_VERSION).toBe(1);
});
