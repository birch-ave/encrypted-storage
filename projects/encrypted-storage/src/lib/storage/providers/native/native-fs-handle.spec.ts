import { vi } from 'vitest';
import { CapacitorFilesystemPlugin, CapacitorFsExtras, atomicFileExtras, createCapacitorFs } from './capacitor-fs';
import { FileTooLargeError, NativeDirEntry, NativeFs, isAlreadyExists, isNotFound } from './native-fs';
import { NativeDirectoryHandle } from './native-fs-handle';
import { NativeStorageProvider, toFolderName } from './native-storage.provider';
import { isExternalSyncArtifact } from '../../../sync/external-sync';
import { isExcludedFromBackup } from '../../../backup/backup.types';

/**
 * In-memory `NativeFs` — the Electron-shaped backend: bytes in, bytes out, no
 * encoding step. Missing paths throw a "does not exist" error the handles
 * recognise as NotFound, matching what both real backends surface.
 */
class FakeNativeFs implements NativeFs {
  files = new Map<string, Uint8Array>();
  dirs = new Set<string>(['']);

  async mkdir(o: { path: string; recursive?: boolean }): Promise<void> {
    const parts = o.path.split('/');
    let cur = '';
    for (let i = 0; i < parts.length; i++) {
      // Building cumulatively rather than with a truthy check keeps the leading
      // slash of an absolute path (a user-chosen vault location) intact.
      cur = i === 0 ? parts[i] : `${cur}/${parts[i]}`;
      if (!parts[i]) continue;
      if (!o.recursive && cur === o.path && this.dirs.has(o.path)) {
        throw new Error('Directory exists');
      }
      this.dirs.add(cur);
    }
  }

  async rmdir(o: { path: string; recursive?: boolean }): Promise<void> {
    if (!this.dirs.has(o.path)) throw new Error('Directory does not exist');
    const prefix = `${o.path}/`;
    const hasChildren =
      [...this.files.keys()].some(k => k.startsWith(prefix)) ||
      [...this.dirs].some(d => d.startsWith(prefix));
    if (hasChildren && !o.recursive) throw new Error('Directory not empty');
    for (const k of [...this.files.keys()]) if (k.startsWith(prefix)) this.files.delete(k);
    for (const d of [...this.dirs]) if (d === o.path || d.startsWith(prefix)) this.dirs.delete(d);
  }

  async readdir(o: { path: string }): Promise<{ files: NativeDirEntry[] }> {
    if (!this.dirs.has(o.path)) throw new Error('Directory does not exist');
    const prefix = o.path ? `${o.path}/` : '';
    const seen = new Map<string, 'file' | 'directory'>();
    const sizes = new Map<string, number>();
    for (const [k, v] of this.files) {
      if (prefix ? k.startsWith(prefix) : true) {
        const rest = k.slice(prefix.length);
        if (rest && !rest.includes('/')) {
          seen.set(rest, 'file');
          sizes.set(rest, v.byteLength);
        }
      }
    }
    for (const d of this.dirs) {
      if (d && d !== o.path && (prefix ? d.startsWith(prefix) : true)) {
        const rest = d.slice(prefix.length);
        if (rest && !rest.includes('/')) seen.set(rest, 'directory');
      }
    }
    return {
      files: [...seen].map(([name, type]) => ({ name, type, size: sizes.get(name) ?? 0, mtime: 1 })),
    };
  }

  async readFile(o: { path: string }): Promise<{ data: Uint8Array }> {
    const bytes = this.files.get(o.path);
    if (!bytes) throw new Error('File does not exist');
    return { data: bytes };
  }

  async writeFile(o: { path: string; data: Uint8Array }): Promise<{ uri: string }> {
    this.files.set(o.path, new Uint8Array(o.data));
    const parent = o.path.split('/').slice(0, -1).join('/');
    if (parent) this.dirs.add(parent);
    return { uri: `mem://${o.path}` };
  }

  async deleteFile(o: { path: string }): Promise<void> {
    if (!this.files.has(o.path)) throw new Error('File does not exist');
    this.files.delete(o.path);
  }

  async stat(o: { path: string }): Promise<{ type: 'file' | 'directory'; size: number; mtime?: number }> {
    if (this.files.has(o.path)) return { type: 'file', size: this.files.get(o.path)!.byteLength, mtime: 1 };
    if (this.dirs.has(o.path)) return { type: 'directory', size: 0, mtime: 1 };
    throw new Error('does not exist');
  }
}

/**
 * In-memory `@capacitor/filesystem` — the mobile-shaped backend, which moves
 * file contents as base64 strings. Wrapped by `createCapacitorFs`, it must give
 * the handles exactly the same behaviour as the byte-shaped backend above; that
 * equivalence is what lets one provider serve both platforms.
 */
class FakeCapacitorPlugin implements CapacitorFilesystemPlugin {
  inner = new FakeNativeFs();

  mkdir(o: { path: string; recursive?: boolean }) {
    return this.inner.mkdir(o);
  }
  rmdir(o: { path: string; recursive?: boolean }) {
    return this.inner.rmdir(o);
  }
  readdir(o: { path: string }) {
    return this.inner.readdir(o);
  }
  async readFile(o: { path: string }): Promise<{ data: string }> {
    const { data } = await this.inner.readFile(o);
    let binary = '';
    for (const b of data) binary += String.fromCharCode(b);
    return { data: btoa(binary) };
  }
  async writeFile(o: { path: string; data: string }): Promise<{ uri: string }> {
    const binary = atob(o.data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return this.inner.writeFile({ path: o.path, data: bytes });
  }
  deleteFile(o: { path: string }) {
    return this.inner.deleteFile(o);
  }
  async rename(o: { from: string; to: string }): Promise<void> {
    const bytes = this.inner.files.get(o.from);
    if (!bytes) throw new Error('The source object does not exist');
    this.inner.files.delete(o.to);
    this.inner.files.set(o.to, bytes);
    this.inner.files.delete(o.from);
  }
  stat(o: { path: string }) {
    return this.inner.stat(o);
  }
}

const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const enc = (s: string) => new TextEncoder().encode(s);

/**
 * Reads persisted bytes straight from the fake FS. The test realm's jsdom
 * `File`/`Blob` don't implement `.text()`/`.arrayBuffer()`, so asserting on the
 * stored bytes (rather than on the returned `File` body) dodges that gap.
 */
function stored(fs: FakeNativeFs, path: string): Uint8Array {
  const b = fs.files.get(path);
  if (!b) throw new Error(`no file at ${path}`);
  return b;
}

function root(fs: NativeFs): NativeDirectoryHandle {
  return new NativeDirectoryHandle(fs, 'DATA', 'vaults/v1', 'v1');
}

async function writeText(dir: NativeDirectoryHandle, name: string, text: string): Promise<void> {
  const fh = await dir.getFileHandle(name, { create: true });
  const w = await fh.createWritable();
  await w.write(enc(text));
  await w.close();
}

describe('NativeDirectoryHandle', () => {
  let fs: FakeNativeFs;

  beforeEach(async () => {
    fs = new FakeNativeFs();
    await fs.mkdir({ path: 'vaults/v1', recursive: true });
  });

  it('refuses names that are not a plain entry name, as a real directory handle does', async () => {
    const dir = root(fs);
    const before = new Map(fs.files);
    for (const name of ['..', '.', '', '../v2/vault.json', 'docs/a.enc', '..\\v2\\vault.json', 'a\0b']) {
      await expect(dir.getFileHandle(name, { create: true })).rejects.toThrow(TypeError);
      await expect(dir.getDirectoryHandle(name, { create: true })).rejects.toThrow(TypeError);
      await expect(dir.removeEntry(name, { recursive: true })).rejects.toThrow(TypeError);
    }
    // Nothing was written or created on the way to refusing.
    expect(fs.files).toEqual(before);
    expect([...fs.dirs].sort()).toEqual(['', 'vaults', 'vaults/v1']);
  });

  it('creates and persists a file, exposing name + size via getFile', async () => {
    const dir = root(fs);
    await writeText(dir, 'vault.json', '{"version":1}');
    const file = await (await dir.getFileHandle('vault.json')).getFile();
    expect(file.name).toBe('vault.json');
    expect(file.size).toBe(13);
    expect(dec(stored(fs, 'vaults/v1/vault.json'))).toBe('{"version":1}');
  });

  it('throws NotFoundError for a missing file without create', async () => {
    const dir = root(fs);
    await expect(dir.getFileHandle('missing.bin')).rejects.toThrow(/could not be found/);
  });

  it('preserves binary data byte-for-byte', async () => {
    const dir = root(fs);
    const bytes = new Uint8Array([0, 1, 2, 253, 254, 255, 128, 64]);
    const fh = await dir.getFileHandle('blob.bin', { create: true });
    const w = await fh.createWritable();
    await w.write(bytes);
    await w.close();
    expect([...stored(fs, 'vaults/v1/blob.bin')]).toEqual([...bytes]);
    expect([...(await (await dir.getFileHandle('blob.bin')).readBytes())]).toEqual([...bytes]);
  });

  it('createWritable with keepExistingData reads back and appends', async () => {
    const dir = root(fs);
    await writeText(dir, 'log.txt', 'AB');
    const w = await (await dir.getFileHandle('log.txt')).createWritable({ keepExistingData: true });
    await w.write('CD');
    await w.close();
    expect(dec(stored(fs, 'vaults/v1/log.txt'))).toBe('ABCD');
  });

  it('truncate limits written bytes', async () => {
    const dir = root(fs);
    const fh = await dir.getFileHandle('t.txt', { create: true });
    const w = await fh.createWritable();
    await w.write('HELLO');
    await w.truncate(3);
    await w.close();
    expect(dec(stored(fs, 'vaults/v1/t.txt'))).toBe('HEL');
  });

  it('creates nested directories and lists entries', async () => {
    const dir = root(fs);
    const sub = await dir.getDirectoryHandle('documents', { create: true });
    await writeText(sub, 'a.pdf', 'pdf-a');
    await writeText(dir, 'vault.json', '{}');

    const names: string[] = [];
    for await (const key of dir.keys()) names.push(key);
    expect(names.sort()).toEqual(['documents', 'vault.json']);

    const entries: Record<string, string> = {};
    for await (const [name, handle] of sub.entries()) entries[name] = handle.kind;
    expect(entries).toEqual({ 'a.pdf': 'file' });
  });

  it('removeEntry deletes files and recursive dirs', async () => {
    const dir = root(fs);
    const sub = await dir.getDirectoryHandle('nested', { create: true });
    await writeText(sub, 'x.txt', 'x');
    await writeText(dir, 'y.txt', 'y');

    await dir.removeEntry('y.txt');
    await expect(dir.getFileHandle('y.txt')).rejects.toThrow(/could not be found/);

    await dir.removeEntry('nested', { recursive: true });
    await expect(dir.getDirectoryHandle('nested')).rejects.toThrow(/could not be found/);
  });

  it('getFileInfo returns size without a body read', async () => {
    const dir = root(fs);
    await writeText(dir, 'meta.txt', 'hello');
    const fh = await dir.getFileHandle('meta.txt');
    const info = await fh.getFileInfo();
    expect(info.size).toBe(5);
  });
});

describe('NativeDirectoryHandle over the Capacitor backend', () => {
  let plugin: FakeCapacitorPlugin;
  let fs: NativeFs;

  beforeEach(async () => {
    plugin = new FakeCapacitorPlugin();
    fs = createCapacitorFs(plugin);
    await fs.mkdir({ path: 'vaults/v1', recursive: true });
  });

  it('round-trips text through the adapter base64 boundary', async () => {
    const dir = root(fs);
    await writeText(dir, 'vault.json', '{"kdf":"pbkdf2"}');
    expect(dec(stored(plugin.inner, 'vaults/v1/vault.json'))).toBe('{"kdf":"pbkdf2"}');
    expect(dec(await (await dir.getFileHandle('vault.json')).readBytes())).toBe('{"kdf":"pbkdf2"}');
  });

  it('preserves binary data through the base64 round-trip', async () => {
    const dir = root(fs);
    const bytes = new Uint8Array([0, 1, 2, 253, 254, 255, 128, 64]);
    const w = await (await dir.getFileHandle('blob.bin', { create: true })).createWritable();
    await w.write(bytes);
    await w.close();
    expect([...stored(plugin.inner, 'vaults/v1/blob.bin')]).toEqual([...bytes]);
    expect([...(await (await dir.getFileHandle('blob.bin')).readBytes())]).toEqual([...bytes]);
  });

  it('appends via keepExistingData, exercising decode-then-encode', async () => {
    const dir = root(fs);
    await writeText(dir, 'log.txt', 'AB');
    const w = await (await dir.getFileHandle('log.txt')).createWritable({ keepExistingData: true });
    await w.write('CD');
    await w.close();
    expect(dec(stored(plugin.inner, 'vaults/v1/log.txt'))).toBe('ABCD');
  });
});

/**
 * Android's plugin writes in place: open with truncate, then write from offset
 * 0, each call on its own IO coroutine. Modelled here with a yield between the
 * two steps so overlapping calls interleave the way they do on a device.
 */
class InPlaceCapacitorPlugin extends FakeCapacitorPlugin {
  override async writeFile(o: { path: string; data: string }): Promise<{ uri: string }> {
    const binary = atob(o.data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    this.inner.files.set(o.path, new Uint8Array(0));
    await new Promise(r => setTimeout(r, 0));
    const current = this.inner.files.get(o.path) ?? new Uint8Array(0);
    const next = new Uint8Array(Math.max(current.length, bytes.length));
    next.set(current);
    next.set(bytes);
    this.inner.files.set(o.path, next);
    return { uri: o.path };
  }
}

describe('createCapacitorFs over an in-place writer', () => {
  it('serializes overlapping writes to one file so no stale tail survives', async () => {
    const inPlace = new InPlaceCapacitorPlugin();
    const adapted = createCapacitorFs(inPlace);
    await adapted.mkdir({ path: 'vaults/v1', recursive: true });

    await Promise.all([
      adapted.writeFile({ path: 'vaults/v1/manifest.enc', data: enc('{"data":"LONGER-OLDER"}') }),
      adapted.writeFile({ path: 'vaults/v1/manifest.enc', data: enc('{"data":"newer"}') }),
    ]);

    expect(dec(stored(inPlace.inner, 'vaults/v1/manifest.enc'))).toBe('{"data":"newer"}');
  });

  it('keeps the queue moving after a failed write', async () => {
    const inPlace = new InPlaceCapacitorPlugin();
    const adapted = createCapacitorFs(inPlace);
    const original = inPlace.writeFile.bind(inPlace);
    let calls = 0;
    inPlace.writeFile = async o => {
      if (calls++ === 0) throw new Error('disk full');
      return original(o);
    };

    const first = adapted.writeFile({ path: 'a.txt', data: enc('one') });
    const second = adapted.writeFile({ path: 'a.txt', data: enc('two') });
    await expect(first).rejects.toThrow('disk full');
    await second;
    expect(dec(stored(inPlace.inner, 'a.txt'))).toBe('two');
  });

  it('writes through a temporary, so a crash before the rename leaves the original intact', async () => {
    const plugin = new InPlaceCapacitorPlugin();
    const adapted = createCapacitorFs(plugin);
    await adapted.mkdir({ path: 'vaults/v1', recursive: true });
    await adapted.writeFile({ path: 'vaults/v1/vault.json', data: enc('{"dek":"original"}') });

    // The process "dies" after the temporary is written but before the rename.
    plugin.rename = async () => {
      throw new Error('killed');
    };
    // ...and the cleanup of the temporary never runs either.
    plugin.deleteFile = async () => {
      throw new Error('killed');
    };
    await expect(
      adapted.writeFile({ path: 'vaults/v1/vault.json', data: enc('{"dek":"repl') }),
    ).rejects.toThrow('killed');

    expect(dec(stored(plugin.inner, 'vaults/v1/vault.json'))).toBe('{"dek":"original"}');
    const { files } = await adapted.readdir({ path: 'vaults/v1' });
    const leftovers = files.map(f => f.name).filter(n => n !== 'vault.json');
    expect(leftovers).toHaveLength(1);
    // The leftover is one the vault listing and the backup walk already skip.
    expect(isExternalSyncArtifact(leftovers[0])).toBe(true);
    expect(isExcludedFromBackup(`vaults/v1/${leftovers[0]}`)).toBe(true);
  });

  it('keeps the temporary when a failed rename has already deleted the target', async () => {
    const plugin = new FakeCapacitorPlugin();
    const adapted = createCapacitorFs(plugin);
    await adapted.writeFile({ path: 'v1/vault.json', data: enc('old') });
    plugin.rename = async o => {
      plugin.inner.files.delete(o.to);
      throw new Error('rename failed');
    };

    await expect(adapted.writeFile({ path: 'v1/vault.json', data: enc('new') })).rejects.toThrow(
      'rename failed',
    );
    expect([...plugin.inner.files.values()].map(dec)).toEqual(['new']);
  });

  it('puts the file in place with the shell\'s atomic replace where there is one', async () => {
    const plugin = new FakeCapacitorPlugin();
    plugin.rename = async () => {
      throw new Error('must not be used');
    };
    const replaced: string[] = [];
    const adapted = createCapacitorFs(plugin, async o => {
      replaced.push(`${o.directory}:${o.to}`);
      plugin.inner.files.set(o.to, plugin.inner.files.get(o.from)!);
      plugin.inner.files.delete(o.from);
    });

    await adapted.writeFile({ path: 'v1/vault.json', directory: 'DOCUMENTS', data: enc('new') });
    expect(replaced).toEqual(['DOCUMENTS:v1/vault.json']);
    expect([...plugin.inner.files.keys()]).toEqual(['v1/vault.json']);
  });

  it('removes the temporary when the write itself fails', async () => {
    const plugin = new FakeCapacitorPlugin();
    const adapted = createCapacitorFs(plugin);
    await adapted.mkdir({ path: 'vaults/v1', recursive: true });
    await adapted.writeFile({ path: 'vaults/v1/x.bin', data: enc('old') });
    plugin.rename = async () => {
      throw new Error('rename failed');
    };
    await expect(adapted.writeFile({ path: 'vaults/v1/x.bin', data: enc('x') })).rejects.toThrow();
    expect([...plugin.inner.files.keys()]).toEqual(['vaults/v1/x.bin']);
    expect(dec(stored(plugin.inner, 'vaults/v1/x.bin'))).toBe('old');
  });
});

describe('NativeStorageProvider', () => {
  let fs: FakeNativeFs;

  beforeEach(() => {
    fs = new FakeNativeFs();
  });

  it('connect creates a vault dir and serialize/restore round-trips', async () => {
    const provider = new NativeStorageProvider(fs);
    const handle = await provider.connect({ folderId: 'vault-abc' });

    const w = await (await handle.getFileHandle('vault.json', { create: true })).createWritable();
    await w.write('{"kdf":"pbkdf2"}');
    await w.close();

    const config = provider.serialize(handle);
    expect(config['path']).toBe('vaults/vault-abc');
    expect(config['vaultId']).toBe('vault-abc');

    const restored = await provider.restore(config);
    const rfh = await restored.getFileHandle('vault.json');
    expect(rfh.name).toBe('vault.json');
    expect(dec(stored(fs, 'vaults/vault-abc/vault.json'))).toBe('{"kdf":"pbkdf2"}');
  });

  it('isSameVault compares by path', () => {
    const provider = new NativeStorageProvider(fs);
    expect(provider.isSameVault({ path: 'vaults/a' }, { path: 'vaults/a' })).toBe(true);
    expect(provider.isSameVault({ path: 'vaults/a' }, { path: 'vaults/b' })).toBe(false);
  });

  it('deleteVaultData removes the vault tree', async () => {
    const provider = new NativeStorageProvider(fs);
    const handle = await provider.connect({ folderId: 'vault-del' });
    await handle.getFileHandle('vault.json', { create: true });
    await (await handle.getDirectoryHandle('docs', { create: true })).getFileHandle('d1.enc', { create: true });

    await provider.deleteVaultData(provider.serialize(handle));
    expect([...fs.files.keys()].some(k => k.includes('vault-del'))).toBe(false);
    expect([...fs.dirs].some(d => d.includes('vault-del'))).toBe(false);
  });

  it('deleteVaultData keeps the folder while it holds files of the user', async () => {
    const provider = new NativeStorageProvider(fs);
    const handle = await provider.connect({ folderId: 'vault-del' });
    await handle.getFileHandle('vault.json', { create: true });
    await handle.getFileHandle('Tax 2025.pdf', { create: true });
    await fs.mkdir({ path: 'vaults/vault-del/Empty', recursive: true });

    await provider.deleteVaultData(provider.serialize(handle));
    expect([...fs.files.keys()]).toEqual(['vaults/vault-del/Tax 2025.pdf']);
    expect(fs.dirs.has('vaults/vault-del/Empty')).toBe(true);
  });

  it('deleteVaultData removes a folder that only holds what the system put there', async () => {
    const provider = new NativeStorageProvider(fs);
    const handle = await provider.connect({ folderId: 'vault-del' });
    await handle.getFileHandle('vault.json', { create: true });
    await handle.getFileHandle('desktop.ini', { create: true });

    await provider.deleteVaultData(provider.serialize(handle));
    expect(fs.dirs.has('vaults/vault-del')).toBe(false);
  });

  it('serves the user-visible Documents root the app actually registers', async () => {
    const provider = new NativeStorageProvider(fs, { directory: 'DOCUMENTS', root: 'LOX' });

    const handle = await provider.connect({ name: 'Tax Papers' });
    expect(provider.serialize(handle)['path']).toBe('LOX/Tax Papers');

    const w = await (await handle.getFileHandle('vault.json', { create: true })).createWritable();
    await w.write('{"kdf":"argon2"}');
    await w.close();
    expect(dec(stored(fs, 'LOX/Tax Papers/vault.json'))).toBe('{"kdf":"argon2"}');
  });

  it('owns() tells two instances on different roots apart', async () => {
    const vaults = new NativeStorageProvider(fs, { directory: 'DOCUMENTS', root: 'LOX' });
    const cache = new NativeStorageProvider(fs, { directory: 'CACHE', root: 'thumbs' });

    const vaultHandle = await vaults.connect({ folderId: 'v1' });
    const cacheHandle = await cache.connect({ folderId: 'v1' });

    expect(vaults.owns(vaultHandle)).toBe(true);
    expect(vaults.owns(cacheHandle)).toBe(false);
    expect(cache.owns(cacheHandle)).toBe(true);
    expect(cache.owns(vaultHandle)).toBe(false);
    // Serializing a foreign handle must throw, not silently claim it — the
    // vault registry keys entries by provider type.
    expect(() => vaults.serialize(cacheHandle)).toThrow(/does not belong/);
  });

  it('names the folder after the vault, and suffixes on collision', async () => {
    const provider = new NativeStorageProvider(fs, { directory: 'DOCUMENTS', root: 'LOX' });

    const first = await provider.connect({ name: 'Papers' });
    expect(first.name).toBe('Papers');

    // A second vault with the same name must not land in the first one's folder.
    const second = await provider.connect({ name: 'Papers' });
    expect(second.name).toBe('Papers-2');

    const third = await provider.connect({ name: 'Papers' });
    expect(third.name).toBe('Papers-3');
  });

  it('falls back to a generated id when the name yields no usable folder name', async () => {
    const provider = new NativeStorageProvider(fs, { directory: 'DOCUMENTS', root: 'LOX' });
    const handle = await provider.connect({ name: '///' });
    expect(handle.name).toMatch(/^vault-/);
  });

  it('describeLocation reports the path, and the absolute one when the backend knows it', async () => {
    const bare = new NativeStorageProvider(fs, { directory: 'DOCUMENTS', root: 'LOX' });
    const handle = await bare.connect({ name: 'Papers' });

    const unknown = await bare.describeLocation(bare.serialize(handle));
    expect(unknown.folderName).toBe('Papers');
    expect(unknown.relativePath).toBe('LOX/Papers');
    // The in-memory fake implements neither describe nor reveal.
    expect(unknown.absolutePath).toBeNull();
    expect(unknown.canReveal).toBe(false);

    // Methods live on the prototype, so bind them rather than spreading.
    const rich: NativeFs = {
      mkdir: o => fs.mkdir(o),
      rmdir: o => fs.rmdir(o),
      readdir: o => fs.readdir(o),
      readFile: o => fs.readFile(o),
      writeFile: o => fs.writeFile(o),
      deleteFile: o => fs.deleteFile(o),
      stat: o => fs.stat(o),
      describe: async ({ path }) => ({ absolutePath: `/home/me/Documents/${path}` }),
      reveal: async () => {},
    };
    const provider = new NativeStorageProvider(rich, { directory: 'DOCUMENTS', root: 'LOX' });
    const located = await provider.describeLocation({ path: 'LOX/Papers' });
    expect(located.absolutePath).toBe('/home/me/Documents/LOX/Papers');
    expect(located.canReveal).toBe(true);
  });

  it('listVaults returns only directories holding a valid vault.json', async () => {
    const provider = new NativeStorageProvider(fs);

    const good = await provider.connect({ folderId: 'vault-good' });
    const w = await (await good.getFileHandle('vault.json', { create: true })).createWritable();
    await w.write('{"version":4,"id":"v-1","keyId":"k-1","keys":[],"name":"Papers","type":"dox"}');
    await w.close();

    // A directory with no vault.json, and one whose vault.json is not a vault.
    await provider.connect({ folderId: 'vault-empty' });
    const junk = await provider.connect({ folderId: 'vault-junk' });
    const jw = await (await junk.getFileHandle('vault.json', { create: true })).createWritable();
    await jw.write('{"hello":"world"}');
    await jw.close();

    const vaults = await provider.listVaults();
    expect(vaults.map(v => v.id)).toEqual(['vault-good']);
    expect(vaults[0].name).toBe('Papers');
    expect(vaults[0].type).toBe('dox');
    expect(provider.serialize(vaults[0].handle)['path']).toBe('vaults/vault-good');
  });

  it('listVaults returns empty when the root does not exist yet', async () => {
    expect(await new NativeStorageProvider(fs).listVaults()).toEqual([]);
  });
});

describe('toFolderName', () => {
  it('keeps a readable name', () => {
    expect(toFolderName('Tax Papers 2026')).toBe('Tax Papers 2026');
  });

  it('collapses path separators and Windows-illegal characters', () => {
    expect(toFolderName('a/b\\c:d*e?f"g<h>i|j')).toBe('a b c d e f g h i j');
  });

  it('trims trailing dots and spaces, which Windows silently drops', () => {
    expect(toFolderName('Papers... ')).toBe('Papers');
  });

  it('caps the length', () => {
    expect(toFolderName('x'.repeat(200)).length).toBe(48);
  });

  it('rejects Windows device names and empty results', () => {
    expect(toFolderName('CON')).toBe('');
    expect(toFolderName('nul.txt')).toBe('');
    expect(toFolderName('   ')).toBe('');
    expect(toFolderName(undefined)).toBe('');
  });
});

describe('NativeStorageProvider with a user-chosen location', () => {
  let fs: FakeNativeFs;
  let picked: string | null;
  let lastDefaultPath: string | undefined;

  /** The vault store as the app registers it, plus a stub folder dialog. */
  function vaultStore(): NativeStorageProvider {
    const backend: NativeFs = {
      mkdir: o => fs.mkdir(o),
      rmdir: o => fs.rmdir(o),
      readdir: o => fs.readdir(o),
      readFile: o => fs.readFile(o),
      writeFile: o => fs.writeFile(o),
      deleteFile: o => fs.deleteFile(o),
      stat: o => fs.stat(o),
      describe: async ({ path }) => ({ absolutePath: `/home/me/Documents/${path}` }),
      reveal: async () => {},
      pickDirectory: async o => {
        lastDefaultPath = o?.defaultPath;
        return picked ? { absolutePath: picked } : null;
      },
    };
    return new NativeStorageProvider(backend, {
      directory: 'DOCUMENTS',
      root: 'LOX',
      allowAbsolute: true,
    });
  }

  beforeEach(() => {
    fs = new FakeNativeFs();
    picked = null;
    lastDefaultPath = undefined;
  });

  it('offers a location choice only when the backend has a folder dialog', () => {
    expect(vaultStore().canPickLocation()).toBe(true);
    // No pickDirectory on the in-memory fake, so no choice to offer (mobile).
    expect(new NativeStorageProvider(fs, { allowAbsolute: true }).canPickLocation()).toBe(false);
    // A fixed-location instance never offers one, dialog or not.
    expect(
      new NativeStorageProvider(fs, { directory: 'CACHE', root: 'thumbs' }).canPickLocation(),
    ).toBe(false);
  });

  it('passes the current location to the dialog and returns the pick', async () => {
    const provider = vaultStore();
    picked = '/mnt/vaults';
    expect(await provider.pickLocation('/home/me/Documents/LOX')).toBe('/mnt/vaults');
    expect(lastDefaultPath).toBe('/home/me/Documents/LOX');

    picked = null;
    expect(await provider.pickLocation()).toBeNull();
  });

  it('creates the vault inside the chosen folder, not the default root', async () => {
    const provider = vaultStore();
    const handle = await provider.connect({ name: 'Tax Papers', parentPath: '/mnt/vaults' });

    const config = provider.serialize(handle);
    expect(config['path']).toBe('/mnt/vaults/Tax Papers');
    expect(config['directory']).toBe('ABSOLUTE');
    expect(fs.dirs.has('/mnt/vaults/Tax Papers')).toBe(true);
    // Nothing was created in the default root.
    expect([...fs.dirs].some(d => d.startsWith('LOX/'))).toBe(false);
  });

  it('tolerates a trailing separator on the chosen folder', async () => {
    const provider = vaultStore();
    const handle = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults/' });
    expect(provider.serialize(handle)['path']).toBe('/mnt/vaults/Papers');
  });

  it('suffixes on collision inside the chosen folder', async () => {
    const provider = vaultStore();
    const first = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults' });
    const second = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults' });
    expect(first.name).toBe('Papers');
    expect(second.name).toBe('Papers-2');
  });

  it('round-trips a chosen location through serialize/restore', async () => {
    const provider = vaultStore();
    const handle = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults' });
    const w = await (await handle.getFileHandle('vault.json', { create: true })).createWritable();
    await w.write('{"kdf":"argon2"}');
    await w.close();

    const restored = await provider.restore(provider.serialize(handle));
    // Reads the file through the restored handle's own path, proving the
    // absolute location survived the round-trip.
    expect((await restored.getFileHandle('vault.json')).name).toBe('vault.json');
    expect(dec(stored(fs, '/mnt/vaults/Papers/vault.json'))).toBe('{"kdf":"argon2"}');
  });

  it('treats a config with no directory key as living in the default root', async () => {
    const provider = vaultStore();
    // Shape written before locations were choosable.
    const legacy = { path: 'LOX/Papers', vaultId: 'Papers' };
    const restored = await provider.restore(legacy);
    expect(provider.serialize(restored)['directory']).toBe('DOCUMENTS');
    expect(fs.dirs.has('LOX/Papers')).toBe(true);
  });

  it('does not confuse same-named vaults in different roots', () => {
    const provider = vaultStore();
    const inDefault = { directory: 'DOCUMENTS', path: 'LOX/Papers' };
    const chosen = { directory: 'ABSOLUTE', path: '/mnt/vaults/Papers' };
    expect(provider.isSameVault(inDefault, inDefault)).toBe(true);
    expect(provider.isSameVault(inDefault, chosen)).toBe(false);
    // Same relative path, different root: still two different vaults.
    expect(
      provider.isSameVault(
        { directory: 'DOCUMENTS', path: 'LOX/Papers' },
        { directory: 'ABSOLUTE', path: 'LOX/Papers' },
      ),
    ).toBe(false);
  });

  it('openAt adopts an existing folder without creating anything', async () => {
    const provider = vaultStore();
    const handle = await provider.openAt('/mnt/vaults/Papers/');
    expect(handle.name).toBe('Papers');
    expect(provider.serialize(handle)).toEqual({
      directory: 'ABSOLUTE',
      path: '/mnt/vaults/Papers',
      vaultId: 'Papers',
    });
    // Adoption must not create the folder — a missing vault has to stay missing.
    expect(fs.dirs.has('/mnt/vaults/Papers')).toBe(false);
  });

  it('openAt canonicalizes a folder that lives in the default root', async () => {
    const provider = vaultStore();
    await fs.mkdir({ path: 'LOX/Papers', recursive: true });

    // The dialog hands back an absolute path; the folder scan addresses the very
    // same folder relative to the root. Both must be one identity, or the vault
    // list shows it twice.
    const adopted = await provider.openAt('/home/me/Documents/LOX/Papers');
    expect(provider.serialize(adopted)).toEqual({
      directory: 'DOCUMENTS',
      path: 'LOX/Papers',
      vaultId: 'Papers',
    });
    expect(
      provider.isSameVault(
        provider.serialize(adopted),
        { directory: 'DOCUMENTS', path: 'LOX/Papers' },
      ),
    ).toBe(true);
  });

  it('openAt keeps a folder outside the default root absolute', async () => {
    const provider = vaultStore();
    await fs.mkdir({ path: '/mnt/vaults/Papers', recursive: true });

    const adopted = await provider.openAt('/mnt/vaults/Papers');
    expect(provider.serialize(adopted)['directory']).toBe('ABSOLUTE');
    // Nor does a folder nested deeper than the scan looks.
    await fs.mkdir({ path: 'LOX/Sub/Papers', recursive: true });
    const deeper = await provider.openAt('/home/me/Documents/LOX/Sub/Papers');
    expect(provider.serialize(deeper)['directory']).toBe('ABSOLUTE');
  });

  it('openAt matches the root folder case-insensitively, keeping the on-disk name', async () => {
    const provider = vaultStore();
    await fs.mkdir({ path: 'LOX/Papers', recursive: true });

    // Windows and macOS dialogs can hand back a case the filesystem doesn't use.
    const adopted = await provider.openAt('/home/me/documents/lox/papers');
    expect(provider.serialize(adopted)['path']).toBe('LOX/Papers');
  });

  it('canonicalizes a stored config that names a root folder by absolute path', async () => {
    const provider = vaultStore();
    await fs.mkdir({ path: 'LOX/Papers', recursive: true });

    // Written before openAt canonicalized — the shape that duplicated the entry.
    const stale = { directory: 'ABSOLUTE', path: '/home/me/Documents/LOX/Papers', vaultId: 'Papers' };
    expect(await provider.canonicalizeConfig(stale)).toEqual({
      directory: 'DOCUMENTS',
      path: 'LOX/Papers',
      vaultId: 'Papers',
    });

    // Configs that already are canonical, or point elsewhere, are left alone.
    const elsewhere = { directory: 'ABSOLUTE', path: '/mnt/vaults/Papers', vaultId: 'Papers' };
    expect(await provider.canonicalizeConfig(elsewhere)).toEqual(elsewhere);
    const inRoot = { directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' };
    expect(await provider.canonicalizeConfig(inRoot)).toEqual(inRoot);
  });

  it('reports the location of a chosen-folder vault, and the default root', async () => {
    const provider = vaultStore();
    const handle = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults' });

    const located = await provider.describeLocation(provider.serialize(handle));
    expect(located.folderName).toBe('Papers');
    expect(located.relativePath).toBe('/mnt/vaults/Papers');
    expect(located.canReveal).toBe(true);

    const root = await provider.describeRoot();
    expect(root.relativePath).toBe('LOX');
    expect(root.absolutePath).toBe('/home/me/Documents/LOX');
  });

  it('deletes a chosen-folder vault from its own root', async () => {
    const provider = vaultStore();
    const handle = await provider.connect({ name: 'Papers', parentPath: '/mnt/vaults' });
    await handle.getFileHandle('vault.json', { create: true });

    await provider.deleteVaultData(provider.serialize(handle));
    expect([...fs.files.keys()].some(k => k.includes('/mnt/vaults/Papers'))).toBe(false);
    expect(fs.dirs.has('/mnt/vaults/Papers')).toBe(false);
  });

  it('refuses handles from a fixed-location instance', async () => {
    const store = vaultStore();
    const cache = new NativeStorageProvider(fs, { directory: 'CACHE', root: 'thumbs' });
    const cacheHandle = await cache.connect({ folderId: 'v1' });
    expect(store.owns(cacheHandle)).toBe(false);
    expect(() => store.serialize(cacheHandle)).toThrow(/does not belong/);
  });

  it('a fixed-location instance refuses absolute handles', async () => {
    const store = vaultStore();
    const cache = new NativeStorageProvider(fs, { directory: 'CACHE', root: 'thumbs' });
    const chosen = await store.connect({ name: 'Papers', parentPath: '/mnt/vaults' });
    expect(cache.owns(chosen)).toBe(false);
  });

  describe('lookup', () => {
    it('finds a folder in the default root, addressing it as restore would', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: 'LOX/Papers', recursive: true });
      const config = { directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' };

      const found = await provider.lookup(config);

      expect(found.status).toBe('found');
      if (found.status !== 'found') return;
      expect(found.handle.name).toBe('Papers');
      expect(provider.serialize(found.handle)).toEqual(config);
    });

    it('reports a folder deleted from the default root as gone, without recreating it', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: 'LOX', recursive: true });

      const found = await provider.lookup({ directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' });

      expect(found).toEqual({ status: 'gone' });
      expect(fs.dirs.has('LOX/Papers')).toBe(false);
    });

    it('treats a legacy config with no directory key as living in the default root', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: 'LOX', recursive: true });
      expect(await provider.lookup({ path: 'LOX/Papers', vaultId: 'Papers' })).toEqual({ status: 'gone' });
    });

    it('keeps a missing folder at a chosen location unreachable: its drive may be unplugged', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: '/mnt/vaults', recursive: true });

      const found = await provider.lookup({ directory: 'ABSOLUTE', path: '/mnt/vaults/Papers', vaultId: 'Papers' });

      expect(found).toEqual({ status: 'unreachable' });
      expect(fs.dirs.has('/mnt/vaults/Papers')).toBe(false);
    });

    it('finds a folder at a chosen location', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: '/mnt/vaults/Papers', recursive: true });
      const found = await provider.lookup({ directory: 'ABSOLUTE', path: '/mnt/vaults/Papers', vaultId: 'Papers' });
      expect(found.status).toBe('found');
    });

    it('does not call a vault gone when the default root itself is missing', async () => {
      const provider = vaultStore();
      const found = await provider.lookup({ directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' });
      expect(found).toEqual({ status: 'unreachable' });
      expect(fs.dirs.has('LOX')).toBe(false);
    });

    it('does not call a vault gone when the backend fails for another reason', async () => {
      const provider = vaultStore();
      await fs.mkdir({ path: 'LOX', recursive: true });
      fs.stat = async () => {
        throw new Error('EIO: i/o error, stat');
      };
      const found = await provider.lookup({ directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' });
      expect(found).toEqual({ status: 'unreachable' });
    });

    it('says so when the folder was refused: the user can pick it again', async () => {
      const provider = vaultStore();
      for (const error of [
        new Error('EACCES: permission denied'),
        // What the desktop shell answers for a folder that is not, or no longer, granted.
        new Error("Error invoking remote method 'fs:stat': Error: EPERM: no permission for that folder: D:\\Vaults\\Papers"),
      ]) {
        fs.stat = async () => {
          throw error;
        };
        const found = await provider.lookup({ directory: 'ABSOLUTE', path: 'D:\\Vaults\\Papers', vaultId: 'Papers' });
        expect(found).toEqual({ status: 'unreachable', reason: 'permission' });
      }
    });

    it('does not mistake a file for the vault folder', async () => {
      const provider = vaultStore();
      await fs.writeFile({ path: 'LOX/Papers', data: new Uint8Array() });
      const found = await provider.lookup({ directory: 'DOCUMENTS', path: 'LOX/Papers', vaultId: 'Papers' });
      expect(found).toEqual({ status: 'unreachable' });
    });
  });
});

/** A failure as a backend reports it: Node's words through Electron, or a Capacitor plugin's code. */
const coded = (message: string, code?: string) => Object.assign(new Error(message), code ? { code } : {});
const NO_ACCESS = () => coded("EACCES: permission denied, stat 'C:\\Users\\x\\Documents\\LOX\\Papers'");

describe('isNotFound', () => {
  it('takes the code of a failure that crossed from the Electron main process', () => {
    const wrap = (m: string) => new Error(`Error invoking remote method 'fs:stat': Error: ${m}`);
    expect(isNotFound(wrap("ENOENT: no such file or directory, stat 'C:\\LOX\\Papers\\vault.json'"))).toBe(true);
    expect(isNotFound(wrap("ENOTDIR: not a directory, scandir 'C:\\LOX\\Papers\\vault.json\\x'"))).toBe(true);
    expect(isNotFound(wrap("EACCES: permission denied, open 'C:\\LOX\\Papers\\vault.json'"))).toBe(false);
    expect(isNotFound(wrap("EBUSY: resource busy or locked, open 'C:\\LOX\\Papers\\vault.json'"))).toBe(false);
    expect(isNotFound(wrap('EPERM: no permission for that folder: D:\\Vaults\\Papers'))).toBe(false);
  });

  it('does not read "not there" out of the name of the vault', () => {
    const path = 'LOX/File not found - does not exist/vault.json';
    const busy = new Error(
      `Error invoking remote method 'fs:stat': Error: EBUSY: resource busy or locked, stat 'C:\\Docs\\${path}'`,
    );
    expect(isNotFound(busy, path)).toBe(false);
    // A backend with words only, which names the path without quoting it.
    expect(isNotFound(new Error(`Could not open ${path}: permission denied`), path)).toBe(false);
    expect(isNotFound(new Error(`Could not open ${path}: no such file`), path)).toBe(true);
    // One that quotes it, asked by a caller that does not know the path.
    expect(isNotFound(new Error(`Could not open '${path}': permission denied`))).toBe(false);
  });

  it('goes by the code of a Capacitor plugin, not by its words', () => {
    const at = "at 'LOX/Papers/vault.json' ";
    expect(isNotFound(coded(`'stat' failed because file ${at}does not exist.`, 'OS-PLUG-FILE-0008'))).toBe(true);
    expect(isNotFound(coded('Unable to do file operation, user denied permission request.', 'OS-PLUG-FILE-0007'))).toBe(
      false,
    );
    expect(isNotFound(coded('No such file or directory', 'ENOENT'))).toBe(true);
    expect(isNotFound(coded('Permission denied', 'EACCES'))).toBe(false);
    // "Something else went wrong" has the cause in its words only.
    const other = (cause: string) => coded(`'readFile' failed with: ${cause}`, 'OS-PLUG-FILE-0013');
    expect(isNotFound(other('/storage/emulated/0/Documents/x: open failed: ENOENT (No such file or directory)'))).toBe(true);
    expect(isNotFound(other('/storage/emulated/0/Documents/x: open failed: EACCES (Permission denied)'))).toBe(false);
  });

  it('knows the error the handles themselves throw', () => {
    expect(isNotFound(new DOMException('gone', 'NotFoundError'))).toBe(true);
    expect(isNotFound(new DOMException('no', 'NotAllowedError'))).toBe(false);
  });

  it('tells "already there" from any other failure to create a folder', () => {
    expect(isAlreadyExists(coded("Directory at 'LOX/Papers' already exists, cannot be overwritten.", 'OS-PLUG-FILE-0010'))).toBe(true);
    expect(isAlreadyExists(new Error("EEXIST: file already exists, mkdir 'C:\\LOX\\Papers'"))).toBe(true);
    expect(isAlreadyExists(new Error("EACCES: permission denied, mkdir 'C:\\LOX\\already exists'"))).toBe(false);
    expect(isAlreadyExists(coded('Missing parent directory', 'OS-PLUG-FILE-0011'))).toBe(false);
  });
});

describe('a file that could not be looked at', () => {
  let fs: FakeNativeFs;

  beforeEach(async () => {
    fs = new FakeNativeFs();
    await fs.mkdir({ path: 'vaults/v1', recursive: true });
    await fs.writeFile({ path: 'vaults/v1/vault.json', data: enc('{"keys":[]}') });
  });

  it('is not created over: getFileHandle with create throws and writes nothing', async () => {
    fs.stat = async () => {
      throw NO_ACCESS();
    };
    const writes = vi.spyOn(fs, 'writeFile');

    await expect(root(fs).getFileHandle('vault.json', { create: true })).rejects.toThrow(/EACCES/);

    expect(writes).not.toHaveBeenCalled();
    expect(dec(stored(fs, 'vaults/v1/vault.json'))).toBe('{"keys":[]}');
  });

  it('is not taken for a missing folder either', async () => {
    fs.stat = async () => {
      throw NO_ACCESS();
    };
    const mkdir = vi.spyOn(fs, 'mkdir');
    await expect(root(fs).getDirectoryHandle('docs', { create: true })).rejects.toThrow(/EACCES/);
    expect(mkdir).not.toHaveBeenCalled();
  });

  it('never gets a file where a folder of that name is', async () => {
    await fs.mkdir({ path: 'vaults/v1/docs', recursive: true });
    const writes = vi.spyOn(fs, 'writeFile');
    await expect(root(fs).getFileHandle('docs', { create: true })).rejects.toMatchObject({ name: 'NotFoundError' });
    expect(writes).not.toHaveBeenCalled();
    expect(fs.dirs.has('vaults/v1/docs')).toBe(true);
  });

  it('is not overwritten by a write that asked to keep what is there', async () => {
    const handle = await root(fs).getFileHandle('vault.json');
    fs.readFile = async () => {
      throw new Error("EBUSY: resource busy or locked, open 'vaults/v1/vault.json'");
    };
    await expect(handle.createWritable({ keepExistingData: true })).rejects.toThrow(/EBUSY/);
    expect(dec(stored(fs, 'vaults/v1/vault.json'))).toBe('{"keys":[]}');
  });

  it('still starts from nothing when the file to keep is really not there', async () => {
    const handle = await root(fs).getFileHandle('vault.json');
    fs.files.delete('vaults/v1/vault.json');
    const w = await handle.createWritable({ keepExistingData: true });
    await w.write('new');
    await w.close();
    expect(dec(stored(fs, 'vaults/v1/vault.json'))).toBe('new');
  });
});

describe('NativeStorageProvider when the folder could not be looked at', () => {
  let fs: FakeNativeFs;

  beforeEach(async () => {
    fs = new FakeNativeFs();
    await fs.mkdir({ path: 'vaults/Papers', recursive: true });
    await fs.writeFile({ path: 'vaults/Papers/vault.json', data: enc('{"version":4}') });
  });

  it('does not hand out the name of a folder it could not look at', async () => {
    fs.stat = async () => {
      throw NO_ACCESS();
    };
    // Before, "Papers" counted as free and a restore was copied into the vault there.
    await expect(new NativeStorageProvider(fs).connect({ name: 'Papers' })).rejects.toThrow(/EACCES/);
  });

  it('gives a second vault of the same name its own folder', async () => {
    const handle = await new NativeStorageProvider(fs).connect({ name: 'Papers' });
    expect(handle.name).toBe('Papers-2');
  });

  it('fails to connect when the folder cannot be created', async () => {
    fs.mkdir = async () => {
      throw new Error("EACCES: permission denied, mkdir 'vaults/New'");
    };
    await expect(new NativeStorageProvider(fs).connect({ name: 'New' })).rejects.toThrow(/EACCES/);
  });

  it('opens a folder that is already there, however the backend says so', async () => {
    for (const error of [
      coded("Directory at 'vaults/Papers' already exists, cannot be overwritten.", 'OS-PLUG-FILE-0010'),
      new Error('Unable to create directory, file exists'),
    ]) {
      fs.mkdir = async () => {
        throw error;
      };
      const handle = await new NativeStorageProvider(fs).connect({ folderId: 'Papers' });
      expect(handle.name).toBe('Papers');
    }
  });

  it('restore creates a folder only when it is certainly not there', async () => {
    const provider = new NativeStorageProvider(fs);
    const mkdir = vi.spyOn(fs, 'mkdir');

    await provider.restore({ path: 'vaults/Papers', vaultId: 'Papers' });
    expect(mkdir).not.toHaveBeenCalled();

    const stat = fs.stat.bind(fs);
    fs.stat = async () => {
      throw NO_ACCESS();
    };
    const handle = await provider.restore({ path: 'vaults/Papers', vaultId: 'Papers' });
    expect(mkdir).not.toHaveBeenCalled();
    // The handle says why when it is read.
    await expect(handle.getFileHandle('vault.json')).rejects.toThrow(/EACCES/);

    fs.stat = stat;
    await provider.restore({ path: 'vaults/Fresh', vaultId: 'Fresh' });
    expect(fs.dirs.has('vaults/Fresh')).toBe(true);
  });

  it('listVaults throws when the root is there but cannot be listed', async () => {
    fs.readdir = async () => {
      throw new Error("EACCES: permission denied, scandir 'vaults'");
    };
    await expect(new NativeStorageProvider(fs).listVaults()).rejects.toThrow(/EACCES/);
  });

  it('listVaults lists the other vaults when the vault.json of one cannot be read', async () => {
    await fs.mkdir({ path: 'vaults/Locked', recursive: true });
    await fs.writeFile({ path: 'vaults/Locked/vault.json', data: enc('{}') });
    await fs.writeFile({
      path: 'vaults/Papers/vault.json',
      data: enc(JSON.stringify({ version: 4, id: 'i', keyId: 'k', name: 'Papers', ownerKey: {}, keys: [] })),
    });
    const read = fs.readFile.bind(fs);
    fs.readFile = async (o) => {
      if (o.path.startsWith('vaults/Locked/')) throw new Error("EACCES: permission denied, open 'x'");
      return read(o);
    };
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    const vaults = await new NativeStorageProvider(fs).listVaults();

    expect(vaults.map((v) => v.id)).toEqual(['Papers']);
    expect(warn).toHaveBeenCalledTimes(1);
    warn.mockRestore();
  });
});

describe("createCapacitorFs with the shell's own plugin", () => {
  let plugin: FakeCapacitorPlugin;

  beforeEach(async () => {
    plugin = new FakeCapacitorPlugin();
    await plugin.mkdir({ path: 'LOX/Papers', recursive: true });
    await plugin.inner.writeFile({ path: 'LOX/Papers/vault.json', data: enc('{}') });
  });

  /** The Android plugin as it is: no access reads as "does not exist" and as an empty folder. */
  function withoutAccess(): void {
    plugin.stat = async (o) => {
      throw coded(`'stat' failed because file at '${o.path}' does not exist.`, 'OS-PLUG-FILE-0008');
    };
    plugin.readdir = async () => ({ files: [] });
  }

  const honest = (): CapacitorFsExtras => ({
    stat: async () => {
      throw coded('Permission denied', 'EACCES');
    },
    list: async () => {
      throw coded('Permission denied', 'EACCES');
    },
  });

  it('takes a file it has no access to for missing without it, which is the bug', async () => {
    withoutAccess();
    const dir = new NativeDirectoryHandle(createCapacitorFs(plugin), 'DOCUMENTS', 'LOX/Papers', 'Papers');
    await expect(dir.getFileHandle('vault.json')).rejects.toMatchObject({ name: 'NotFoundError' });
    const names: string[] = [];
    for await (const name of dir.keys()) names.push(name);
    expect(names).toEqual([]);
  });

  it('says so with it: neither missing nor an empty folder', async () => {
    withoutAccess();
    const fs = createCapacitorFs(plugin, honest());
    const dir = new NativeDirectoryHandle(fs, 'DOCUMENTS', 'LOX/Papers', 'Papers');

    await expect(dir.getFileHandle('vault.json')).rejects.toMatchObject({ code: 'EACCES' });
    await expect(dir.getFileHandle('vault.json', { create: true })).rejects.toMatchObject({ code: 'EACCES' });
    await expect(dir.keys().next()).rejects.toMatchObject({ code: 'EACCES' });
    // Nothing was put in the place of the file that could not be looked at.
    expect(dec(stored(plugin.inner, 'LOX/Papers/vault.json'))).toBe('{}');
    expect([...plugin.inner.files.keys()]).toEqual(['LOX/Papers/vault.json']);
  });

  it('still creates a file that is certainly not there', async () => {
    const extras: CapacitorFsExtras = {
      stat: async (o) => {
        try {
          return await plugin.inner.stat(o);
        } catch {
          throw coded('No such file or directory', 'ENOENT');
        }
      },
      list: (o) => plugin.inner.readdir(o),
    };
    const dir = new NativeDirectoryHandle(createCapacitorFs(plugin, extras), 'DOCUMENTS', 'LOX/Papers', 'Papers');
    await writeText(dir, 'manifest.enc', 'index');
    expect(dec(stored(plugin.inner, 'LOX/Papers/manifest.enc'))).toBe('index');
  });

  it('does without a method the installed plugin does not have yet, and asks only once', async () => {
    const stat = vi.fn(async () => {
      throw coded('"AtomicFile.stat()" is not implemented on android', 'UNIMPLEMENTED');
    });
    const list = vi.fn(async () => {
      throw coded('"AtomicFile.list()" is not implemented on android', 'UNIMPLEMENTED');
    });
    const fs = createCapacitorFs(plugin, { stat, list });

    expect((await fs.stat({ path: 'LOX/Papers/vault.json', directory: 'DOCUMENTS' })).type).toBe('file');
    expect((await fs.stat({ path: 'LOX/Papers', directory: 'DOCUMENTS' })).type).toBe('directory');
    expect((await fs.readdir({ path: 'LOX/Papers', directory: 'DOCUMENTS' })).files.map((f) => f.name)).toEqual([
      'vault.json',
    ]);
    await fs.readdir({ path: 'LOX/Papers', directory: 'DOCUMENTS' });
    expect(stat).toHaveBeenCalledTimes(1);
    expect(list).toHaveBeenCalledTimes(1);
  });

  it('asks the Capacitor plugin about a folder the shell does not map', async () => {
    const extras = honest();
    const fs = createCapacitorFs(plugin, extras);
    expect((await fs.stat({ path: 'LOX/Papers/vault.json', directory: 'EXTERNAL' })).type).toBe('file');
    expect((await fs.stat({ path: 'LOX/Papers/vault.json' })).type).toBe('file');
  });

  it('passes every part of an AtomicFile plugin on', async () => {
    const calls: string[] = [];
    const extras = atomicFileExtras({
      replace: async () => void calls.push('replace'),
      stat: async () => (calls.push('stat'), { type: 'file', size: 1 }),
      list: async () => (calls.push('list'), { files: [] }),
      limits: async () => (calls.push('limits'), { maxMemory: 1024 }),
    });
    const fs = createCapacitorFs(plugin, extras);
    await fs.stat({ path: 'LOX/Papers/vault.json', directory: 'DOCUMENTS' });
    await fs.readdir({ path: 'LOX/Papers', directory: 'DOCUMENTS' });
    await fs.writeFile({ path: 'LOX/Papers/a.bin', directory: 'DOCUMENTS', data: enc('a') });
    expect(calls).toEqual(['stat', 'list', 'limits', 'replace']);
  });

  it('refuses a file the native side has no memory for, before anything is written', async () => {
    const replace = vi.fn(async () => {});
    const fs = createCapacitorFs(plugin, { replace, limits: async () => ({ maxMemory: 40 }) });
    const writes = vi.spyOn(plugin, 'writeFile');

    const tooLarge = fs.writeFile({ path: 'LOX/Papers/vault.json', directory: 'DOCUMENTS', data: new Uint8Array(11) });

    await expect(tooLarge).rejects.toBeInstanceOf(FileTooLargeError);
    await expect(tooLarge).rejects.toMatchObject({ name: 'FileTooLargeError', size: 11, limit: 10 });
    expect(writes).not.toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
    expect(dec(stored(plugin.inner, 'LOX/Papers/vault.json'))).toBe('{}');
    expect([...plugin.inner.files.keys()]).toEqual(['LOX/Papers/vault.json']);

    // One that fits still goes through.
    await fs.writeFile({ path: 'LOX/Papers/vault.json', directory: 'DOCUMENTS', data: enc('0123456789') });
    expect(writes).toHaveBeenCalledTimes(1);
  });

  it('writes as before when the shell cannot say how much memory it has', async () => {
    const fs = createCapacitorFs(plugin, {
      limits: async () => {
        throw coded('"AtomicFile.limits()" is not implemented on android', 'UNIMPLEMENTED');
      },
    });
    await fs.writeFile({ path: 'LOX/Papers/big.bin', directory: 'DOCUMENTS', data: new Uint8Array(4096) });
    expect(stored(plugin.inner, 'LOX/Papers/big.bin').byteLength).toBe(4096);
  });
});

