// The native build: zip.js's default build fetches an inline WebAssembly module
// from a data: URL, which the apps' CSP (connect-src) blocks and reports. The
// native one uses the platform's own streams and WebCrypto, and needs neither.
import {
  Uint8ArrayReader,
  ZipWriter,
  type ZipWriterConstructorOptions,
} from '@zip.js/zip.js/index-native.js';

/** `format` of every export manifest. A reader rejects any other value. */
export const EXPORT_ARCHIVE_FORMAT = 'lox-export';
/** Version of the archive layout and the container fields of the manifest. */
export const EXPORT_ARCHIVE_VERSION = 1;
/** The manifest's entry, at the archive's root. */
export const EXPORT_MANIFEST_NAME = 'manifest.json';
/** Default name of the inner ZIP in a password-protected archive. */
export const EXPORT_INNER_ARCHIVE_NAME = 'lox-export.zip';

/** One exported file, as listed in the manifest. */
export interface ExportArchiveFile {
  /** The caller's id for the file, unique within the archive. */
  id: string;
  /** Entry path inside the archive, `/`-separated. */
  path: string;
  /** Size of the plaintext in bytes. */
  size: number;
  /** SHA-256 of the plaintext, lowercase hex. */
  sha256: string;
}

/**
 * `manifest.json`. The container fields are this library's; `app` belongs to
 * the app that wrote the archive and is opaque here.
 */
export interface ExportArchiveManifest<App = unknown> {
  format: typeof EXPORT_ARCHIVE_FORMAT;
  version: typeof EXPORT_ARCHIVE_VERSION;
  /** ISO timestamp of the export. */
  createdAt: string;
  /** The vault's type, e.g. `dox`, so an import can turn away the wrong app's archive. */
  vaultType: string;
  /** The vault's name, to suggest for the vault an import creates. */
  vaultName?: string;
  /** Every file written, in archive order. Failed files are not listed. */
  files: ExportArchiveFile[];
  app: App;
}

export interface ExportArchiveOptions {
  vaultType: string;
  vaultName?: string;
  /**
   * Protects the archive. The files, folders and manifest then go into an inner
   * ZIP, which is the one entry of an outer ZIP encrypted with WinZip AES-256
   * (AE-2): ZIP never encrypts entry names, so nesting is what hides them.
   * Empty or absent writes one plain ZIP.
   */
  password?: string;
  /**
   * Name of the inner ZIP in a protected archive, the one name readable without
   * the password. Sanitized; `.zip` is added when missing. Defaults to
   * {@link EXPORT_INNER_ARCHIVE_NAME}.
   */
  innerName?: string;
  /**
   * Root-level names the caller adds with {@link ExportArchiveWriter.addExtra},
   * such as a CSV for spreadsheets. Files never take these names.
   */
  extraNames?: readonly string[];
}

export interface AddFileOptions {
  /** Unique within the archive; links the file to the caller's own metadata in `app`. */
  id: string;
  /** Stored as the entry's modification date. An invalid date is ignored: the entry gets the time of the export. */
  modified?: Date;
}

/** Characters not allowed in file or folder names on common filesystems. */
const ILLEGAL_NAME_CHARS = /[\\/:*?"<>|]/g;
/** Names Windows reserves for devices, with or without an extension. */
const WINDOWS_DEVICE_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

/**
 * Turns `name` into a name every common filesystem accepts: illegal and
 * control characters become `_` or are dropped, whitespace collapses, trailing
 * dots and spaces go (Windows), and Windows device names get a leading `_`.
 * Never returns an empty name, `.` or `..`.
 */
export function sanitizeEntryName(name: string): string {
  const cleaned = Array.from((name ?? '').replace(ILLEGAL_NAME_CHARS, '_').replace(/\s+/g, ' '))
    .filter((ch) => ch.charCodeAt(0) >= 0x20 && ch.charCodeAt(0) !== 0x7f)
    .join('')
    .trim()
    .replace(/[. ]+$/, '');
  if (!cleaned) return 'unnamed';
  return WINDOWS_DEVICE_NAME.test(cleaned) ? `_${cleaned}` : cleaned;
}

/**
 * Streams an export archive into `sink`: a ZIP that any unzip tool opens, with
 * the files laid out in folders and a `manifest.json` that lets an import
 * rebuild the vault. See "Export archive" in `docs/vault.md`.
 *
 * Entries are STORE (no compression). With a password the archive is nested:
 * the layout above goes into an inner ZIP that streams, as it is written, into
 * the single AES-256 entry of the outer ZIP. Either way each file is written as
 * soon as it is added, so memory holds one file at a time, whatever the size of
 * the archive. `close()` writes the manifest last.
 *
 * On any failure call `abort()`: it aborts the sink, which for a
 * `FileSystemWritableFileStream` discards the half-written file.
 */
export class ExportArchiveWriter {
  readonly #out: WritableStreamDefaultWriter<Uint8Array>;
  /** The archive the files go into: the only one, or the inner one when protected. */
  readonly #zip: ZipWriter<unknown>;
  /** The protected archive's outer ZIP, and its one entry, still being written. */
  readonly #outer?: { zip: ZipWriter<unknown>; entry: Promise<unknown> };
  readonly #options: ExportArchiveOptions;
  readonly #files: ExportArchiveFile[] = [];
  readonly #ids = new Set<string>();
  /** Lower-cased paths taken so far: names differing only in case clash on Windows and macOS. */
  readonly #taken = new Set<string>();
  readonly #extras: Set<string>;
  #done = false;

  constructor(sink: WritableStream<Uint8Array>, options: ExportArchiveOptions) {
    this.#options = options;
    this.#extras = new Set((options.extraNames ?? []).map((n) => n.toLowerCase()));
    for (const name of [EXPORT_MANIFEST_NAME, ...this.#extras]) this.#taken.add(name.toLowerCase());

    // zip.js holds the stream it is given until it closes it. Handing it a
    // forwarder instead keeps the sink's writer here, so abort() can reach it.
    this.#out = sink.getWriter();
    const out = this.#out;
    const forward = new WritableStream<Uint8Array>({
      write: (chunk) => out.write(chunk),
      close: () => out.close(),
      abort: (reason) => out.abort(reason),
    });

    const zipOptions: ZipWriterConstructorOptions = {
      level: 0,
      // Bit 11 on every entry: names are UTF-8. Without it, Windows tools read
      // them as code page 437 and garble anything outside ASCII.
      useUnicodeFileNames: true,
      // The apps' CSP allows workers from 'self' only; zip.js would start its
      // own from a blob: URL. STORE needs no compression worker anyway.
      useWebWorkers: false,
    };
    // For the ZIP the files go into: sizes and CRC-32 in the local headers, not in
    // a data descriptor after the data. Tools that read a ZIP front to back can't
    // tell where a STORE entry ends otherwise. zip.js holds each entry back for it.
    const filesOptions: ZipWriterConstructorOptions = { ...zipOptions, dataDescriptor: false };
    if (!options.password) {
      this.#zip = new ZipWriter(forward, filesOptions);
      return;
    }

    // Protected: the inner ZIP is piped into the outer one's single entry while
    // it is written. The entry's size is unknown up front, so zip.js gives it a
    // Zip64 local header and a data descriptor.
    const pipe = new TransformStream<Uint8Array, Uint8Array>();
    const outer = new ZipWriter(forward, zipOptions);
    const entry = outer.add(innerArchiveName(options.innerName), pipe.readable, {
      password: options.password,
      encryptionStrength: 3,
    });
    // Awaited in close(); until then a failure surfaces through the pipe.
    entry.catch(() => {});
    this.#outer = { zip: outer, entry };
    this.#zip = new ZipWriter(pipe.writable, filesOptions);
  }

  /**
   * Writes one file under `folders` (outermost first). Folder and file names
   * are sanitized; a path already taken gets ` (2)`, ` (3)`… before the file's
   * extension.
   *
   * @returns the manifest entry, with the path the file got.
   */
  async addFile(
    folders: readonly string[],
    fileName: string,
    data: ArrayBuffer | Uint8Array<ArrayBuffer>,
    options: AddFileOptions,
  ): Promise<ExportArchiveFile> {
    this.#assertOpen();
    if (this.#ids.has(options.id)) throw new Error(`Duplicate file id: ${options.id}`);
    this.#ids.add(options.id);

    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const path = this.#claimPath(folders.map(sanitizeEntryName), sanitizeEntryName(fileName));
    // zip.js throws on an invalid Date; one bad timestamp must not end the export.
    const modified = options.modified && !isNaN(options.modified.getTime()) ? options.modified : undefined;
    await this.#zip.add(path, new Uint8ArrayReader(bytes), { lastModDate: modified });

    const file: ExportArchiveFile = {
      id: options.id,
      path,
      size: bytes.byteLength,
      sha256: await sha256Hex(bytes),
    };
    this.#files.push(file);
    return file;
  }

  /** Writes one of the {@link ExportArchiveOptions.extraNames} at the root. */
  async addExtra(name: string, data: Uint8Array<ArrayBuffer> | string): Promise<void> {
    this.#assertOpen();
    if (!this.#extras.delete(name.toLowerCase())) {
      throw new Error(`Not a declared extra, or already written: ${name}`);
    }
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    await this.#zip.add(name, new Uint8ArrayReader(bytes));
  }

  /**
   * Writes `manifest.json` with `app` as its app block, finishes the ZIP and
   * closes the sink.
   *
   * @returns the manifest that was written.
   */
  async close<App>(app: App): Promise<ExportArchiveManifest<App>> {
    this.#assertOpen();
    const manifest: ExportArchiveManifest<App> = {
      format: EXPORT_ARCHIVE_FORMAT,
      version: EXPORT_ARCHIVE_VERSION,
      createdAt: new Date().toISOString(),
      vaultType: this.#options.vaultType,
      ...(this.#options.vaultName ? { vaultName: this.#options.vaultName } : {}),
      files: [...this.#files],
      app,
    };
    const json = new TextEncoder().encode(JSON.stringify(manifest, null, 2));
    await this.#zip.add(EXPORT_MANIFEST_NAME, new Uint8ArrayReader(json));
    // Closing the inner ZIP ends the pipe, which completes the outer entry.
    await this.#zip.close();
    if (this.#outer) {
      await this.#outer.entry;
      await this.#outer.zip.close();
    }
    this.#done = true;
    return manifest;
  }

  /** Gives up: aborts the sink, so a file sink discards what was written. Never throws. */
  async abort(reason?: unknown): Promise<void> {
    if (this.#done) return;
    this.#done = true;
    try {
      await this.#out.abort(reason);
    } catch {
      // Already errored or closed: nothing left to discard.
    }
  }

  #assertOpen(): void {
    if (this.#done) throw new Error('Export archive is already closed');
  }

  #claimPath(folders: string[], fileName: string): string {
    const dot = fileName.lastIndexOf('.');
    const base = dot > 0 ? fileName.slice(0, dot) : fileName;
    const ext = dot > 0 ? fileName.slice(dot) : '';

    let candidate = [...folders, fileName].join('/');
    for (let n = 2; this.#taken.has(candidate.toLowerCase()); n++) {
      candidate = [...folders, `${base} (${n})${ext}`].join('/');
    }
    this.#taken.add(candidate.toLowerCase());
    return candidate;
  }
}

function innerArchiveName(name: string | undefined): string {
  const clean = sanitizeEntryName(name ?? EXPORT_INNER_ARCHIVE_NAME);
  return /\.zip$/i.test(clean) ? clean : `${clean}.zip`;
}

async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}
