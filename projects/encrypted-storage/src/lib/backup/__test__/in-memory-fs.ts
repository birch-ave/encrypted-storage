/**
 * In-memory `FileSystemDirectoryHandle` / `FileHandle` doubles for tests.
 * Shared between `backup-engine.spec.ts` and `backup.service.spec.ts`.
 */

/**
 * Monotonic stand-in for file mtimes. A real handle always reports one, and the
 * engine's (size, mtime) fast path — and `inspect()`, which relies on it
 * entirely — is meaningless without it.
 *
 * Seeded from the wall clock so freshness/staleness maths sees plausibly recent
 * files; a counter from there on, so two writes in the same millisecond still
 * differ and the sequence stays deterministic within a run.
 */
let mtimeClock = Date.now();
const nextMtime = () => ++mtimeClock;

function readBlob(blob: Blob): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.onerror = () => reject(reader.error);
    reader.readAsArrayBuffer(blob);
  });
}

class InMemoryWritable {
  #chunks: ArrayBuffer[] = [];
  #file: InMemoryFileHandle;
  #truncateAt: number | null = null;

  constructor(file: InMemoryFileHandle) {
    this.#file = file;
  }

  async write(data: ArrayBuffer | ArrayBufferView | Blob) {
    // A real writable takes a Blob as readily as a buffer.
    // jsdom's Blob has no arrayBuffer(); FileReader reads it.
    if (data instanceof Blob) data = await readBlob(data);
    else if (ArrayBuffer.isView(data)) {
      data = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    }
    this.#chunks.push(data);
  }

  async truncate(size: number) {
    this.#truncateAt = size;
  }

  async close() {
    if (this.#file._closeError) throw this.#file._closeError;
    let totalLen = 0;
    for (const c of this.#chunks) totalLen += c.byteLength;
    const combined = new Uint8Array(totalLen);
    let offset = 0;
    for (const c of this.#chunks) {
      combined.set(new Uint8Array(c), offset);
      offset += c.byteLength;
    }
    const finalLen = this.#truncateAt ?? combined.byteLength;
    this.#file._setData(combined.slice(0, finalLen).buffer as ArrayBuffer);
  }
}

export class InMemoryFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  #data: Uint8Array;
  #lastModified: number;
  /** Test hook: when set, a writable's `close()` throws this instead of committing. */
  _closeError: Error | null = null;

  constructor(name: string, data?: ArrayBuffer) {
    this.name = name;
    this.#data = data ? new Uint8Array(data) : new Uint8Array(0);
    this.#lastModified = nextMtime();
  }

  _setData(data: ArrayBuffer) {
    this.#data = new Uint8Array(data);
    this.#lastModified = nextMtime();
  }

  _setLastModified(time: number) {
    this.#lastModified = time;
  }

  async getFile() {
    const bytes = this.#data;
    return {
      name: this.name,
      size: bytes.byteLength,
      lastModified: this.#lastModified,
      arrayBuffer: () => Promise.resolve(structuredClone(bytes).buffer),
      text: () => Promise.resolve(new TextDecoder().decode(bytes)),
    };
  }

  async createWritable() {
    return new InMemoryWritable(this);
  }
}

export class InMemoryDirectoryHandle {
  readonly kind = 'directory' as const;
  readonly name: string;
  #files = new Map<string, InMemoryFileHandle>();
  #dirs = new Map<string, InMemoryDirectoryHandle>();
  #writeError: Error | null = null;
  #removeError: Error | null = null;

  constructor(name: string) {
    this.name = name;
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<InMemoryFileHandle> {
    let fh = this.#files.get(name);
    if (!fh) {
      if (!options?.create) throw new DOMException('File not found', 'NotFoundError');
      // Like OPFS and most providers: the (empty) file exists from here on,
      // before anything has been written to it.
      fh = new InMemoryFileHandle(name);
      this.#files.set(name, fh);
    }
    fh._closeError = this.#writeError;
    return fh;
  }

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<InMemoryDirectoryHandle> {
    if (this.#dirs.has(name)) return this.#dirs.get(name)!;
    if (options?.create) {
      const dir = new InMemoryDirectoryHandle(name);
      this.#dirs.set(name, dir);
      return dir;
    }
    throw new DOMException('Directory not found', 'NotFoundError');
  }

  async removeEntry(name: string) {
    if (this.#removeError) throw this.#removeError;
    if (!this.#files.delete(name) && !this.#dirs.delete(name)) {
      throw new DOMException('Entry not found', 'NotFoundError');
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterableIterator<[string, InMemoryFileHandle | InMemoryDirectoryHandle]> {
    for (const [name, fh] of this.#files) yield [name, fh];
    for (const [name, dir] of this.#dirs) yield [name, dir];
  }

  /** Test helper: add a file with content. */
  addFile(name: string, content: string | Uint8Array): void {
    const data = typeof content === 'string' ? new TextEncoder().encode(content) : content;
    const fh = new InMemoryFileHandle(name, data.buffer as ArrayBuffer);
    this.#files.set(name, fh);
  }

  /**
   * Test helper: every write through a handle obtained from now on fails at
   * `close()` with `error` — a full disk, a dropped connection. `null` heals it.
   */
  failWrites(error: Error | null): void {
    this.#writeError = error;
  }

  /** Test helper: every `removeEntry` fails with `error` until reset with `null`. */
  failRemoves(error: Error | null): void {
    this.#removeError = error;
  }

  /** Test helper: check if a file exists. */
  hasFile(name: string): boolean {
    return this.#files.has(name);
  }

  /** Test helper: read file content as string. */
  async readFile(name: string): Promise<string> {
    const fh = this.#files.get(name);
    if (!fh) throw new Error(`File "${name}" not found`);
    const file = await fh.getFile();
    return file.text();
  }

  /** Test helper: give a file the mtime `time`, as if it had last been written then. */
  setFileTime(name: string, time: number): void {
    const fh = this.#files.get(name);
    if (!fh) throw new Error(`File "${name}" not found`);
    fh._setLastModified(time);
  }

  /** Test helper: bump a file's mtime without changing its bytes. */
  async touchFile(name: string): Promise<void> {
    const fh = this.#files.get(name);
    if (!fh) throw new Error(`File "${name}" not found`);
    const file = await fh.getFile();
    fh._setData((await file.arrayBuffer()) as ArrayBuffer);
  }
}
