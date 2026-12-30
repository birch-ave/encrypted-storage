import { isVaultInfoShape, VaultType } from '../../../vault.types';
import {
  ConnectOptions,
  ProviderConfig,
  StorageLocation,
  StorageProvider,
  StoredVaultLookup,
  VaultListing,
} from '../../storage-provider';
import {
  ABSOLUTE_DIRECTORY,
  NativeFs,
  isAlreadyExists,
  isNotFound,
  isPermissionDenied,
  joinPath,
  readAsBytes,
} from './native-fs';
import { NativeDirectoryHandle } from './native-fs-handle';
import { deleteVaultFiles } from '../../vault-deletion';

/** Windows device names that can never be a directory, whatever the extension. */
const RESERVED_NAMES = new Set([
  'con', 'prn', 'aux', 'nul',
  'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
  'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9',
]);

/** Path separators plus the characters Windows forbids in a name. */
const ILLEGAL_CHARS = /[/\\:*?"<>|]/g;
/** Any path separator, either flavour — absolute paths may use either. */
const PATH_SEPARATOR = /[/\\]/;
/** One or more trailing path separators. */
const TRAILING_SEPARATORS = /[/\\]+$/;
/** Path with both separator flavours reduced to `/`, for prefix comparison. */
function normalizeSeparators(path: string): string {
  return path.replace(/[/\\]/g, '/');
}

/**
 * Drops control characters and DEL, which no filesystem accepts. Written as a
 * code-point filter rather than a regex so the source carries no literal
 * control characters.
 */
function stripControlChars(value: string): string {
  let out = '';
  for (const ch of value) {
    const code = ch.codePointAt(0)!;
    if (code >= 0x20 && code !== 0x7f) out += ch;
  }
  return out;
}

/**
 * Turns a vault name into a folder name that is safe on every target
 * filesystem. Returns `''` when nothing usable survives, so the caller can fall
 * back to a generated id.
 *
 * This matters more than it looks now that the vault *is* the folder: it's what
 * the user browses to in Finder / Explorer / Files, so `Tax Papers` beats
 * `vault-9f3c1a…`.
 */
export function toFolderName(name: string | undefined): string {
  const cleaned = stripControlChars(name ?? '')
    .replace(ILLEGAL_CHARS, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 48)
    // Windows silently drops trailing dots and spaces; strip them so the folder
    // on disk matches the path we record.
    .replace(/[. ]+$/, '');
  if (!cleaned) return '';
  if (RESERVED_NAMES.has(cleaned.toLowerCase().split('.')[0])) return '';
  return cleaned;
}

/** Configures which native directory + root a provider instance serves. */
export interface NativeStorageOptions {
  /** Provider `type` key (default `native`). */
  type?: string;
  displayName?: string;
  /** Opaque directory key the backend maps to a root: `DATA`, `DOCUMENTS`, `CACHE`. */
  directory?: string;
  /** Sub-path root under the directory (default `vaults`). */
  root?: string;
  /** Whether a vault here can be restored on another device. */
  crossDevice?: boolean;
  /**
   * Whether this instance accepts vaults at absolute, user-granted paths. Set
   * for the vault store so the user can keep vaults wherever they like; left
   * off for fixed-location instances such as the thumbnail cache.
   */
  allowAbsolute?: boolean;
}

/**
 * Vault storage on the device's real filesystem, via a `NativeFs` backend
 * (`@capacitor/filesystem` on iOS/Android, an Electron IPC bridge on desktop).
 *
 * Each vault is one directory under `<directory>/<root>/`, named after the
 * vault. On a native shell that directory is the vault — there is no second
 * copy and no sync engine, so what the user sees in their file manager is the
 * real thing. Dropping a vault folder in from another machine is therefore all
 * it takes for `listVaults()` to find it.
 */
export class NativeStorageProvider implements StorageProvider {
  readonly type: string;
  readonly displayName: string;
  readonly crossDevice: boolean;

  readonly #directory: string;
  readonly #root: string;
  readonly #allowAbsolute: boolean;
  readonly #fs: NativeFs;
  /** Resolved lazily; `undefined` means "not looked up yet", `null` "unknown". */
  #rootAbsolute: string | null | undefined;

  constructor(fs: NativeFs, options: NativeStorageOptions = {}) {
    this.#fs = fs;
    this.type = options.type ?? 'native';
    this.displayName = options.displayName ?? 'Device Storage';
    this.crossDevice = options.crossDevice ?? false;
    this.#directory = options.directory ?? 'DATA';
    this.#root = options.root ?? 'vaults';
    this.#allowAbsolute = options.allowAbsolute ?? false;
  }

  /**
   * Creates (or re-opens) a vault folder.
   *
   * `options.parentPath` puts it inside a folder the user chose — the path is
   * then absolute and addressed with the `ABSOLUTE` directory key, which the
   * backend only honours for folders the user has actually granted. Without it
   * the vault goes in this provider's default root.
   */
  async connect(options?: ConnectOptions): Promise<FileSystemDirectoryHandle> {
    const parent = options?.parentPath?.replace(TRAILING_SEPARATORS, '');
    const directory = parent ? ABSOLUTE_DIRECTORY : this.#directory;
    const base = parent ?? this.#root;
    const vaultId = options?.folderId ?? (await this.#allocateFolderName(options?.name, base, directory));
    const path = joinPath(base, vaultId);
    await this.#makeFolder(path, directory);
    return this.#handle(path, vaultId, directory);
  }

  /**
   * Opens the vault folder at an absolute path the user has already granted,
   * without creating anything. Used to adopt an existing vault folder from
   * wherever the user keeps it.
   *
   * A path that lands inside the default root is addressed the way the folder
   * scan addresses it, not as an absolute one. Otherwise the same folder would
   * carry two identities — `ABSOLUTE:/…/LOX/Papers` and `DOCUMENTS:LOX/Papers`
   * — and `isSameVault` would call one vault two.
   */
  async openAt(absolutePath: string): Promise<FileSystemDirectoryHandle> {
    const trimmed = absolutePath.replace(TRAILING_SEPARATORS, '');
    const inRoot = await this.#childOfRoot(trimmed);
    if (inRoot) return this.#handle(joinPath(this.#root, inRoot), inRoot, this.#directory);
    const name = trimmed.split(PATH_SEPARATOR).pop() || trimmed;
    return this.#handle(trimmed, name, ABSOLUTE_DIRECTORY);
  }

  /**
   * Rewrites a config that addresses a folder in the default root by absolute
   * path into the form the folder scan produces. Configs stored before `openAt`
   * canonicalized still carry the absolute form, so comparisons canonicalize
   * both sides rather than trusting what was written.
   */
  async canonicalizeConfig(config: ProviderConfig): Promise<ProviderConfig> {
    if (this.#directoryOf(config) !== ABSOLUTE_DIRECTORY) return config;
    const path = config['path'] as string | undefined;
    if (!path) return config;
    const inRoot = await this.#childOfRoot(path.replace(TRAILING_SEPARATORS, ''));
    if (!inRoot) return config;
    return { directory: this.#directory, path: joinPath(this.#root, inRoot), vaultId: inRoot };
  }

  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> {
    const path = config['path'] as string;
    const vaultId = config['vaultId'] as string;
    if (!path) throw new Error('Cannot restore native vault: no path in config');
    const directory = this.#directoryOf(config);
    // Re-created only when it is certainly not there: guards against a first
    // open on a fresh install where only the parent root exists. A folder that
    // could not be looked at is left alone; reading from the handle says why.
    if ((await this.#probe(path, directory)) === 'missing') await this.#makeFolder(path, directory);
    return this.#handle(path, vaultId ?? path.split('/').pop() ?? path, directory);
  }

  /**
   * Finds the folder a stored config names without creating it, unlike
   * `restore`, which recreates a deleted vault folder as an empty one.
   *
   * A missing folder counts as `gone` only when it lived in a built-in root and
   * its parent is still there: then it was deleted. A folder at a user-chosen
   * absolute path may sit on a drive that is unplugged right now, and a missing
   * parent means the root itself is not reachable, so both stay `unreachable`.
   */
  async lookup(config: ProviderConfig): Promise<StoredVaultLookup> {
    const path = (config['path'] as string | undefined)?.replace(TRAILING_SEPARATORS, '');
    if (!path) return { status: 'unreachable' };
    const directory = this.#directoryOf(config);
    const vaultId = (config['vaultId'] as string | undefined) ?? path.split(PATH_SEPARATOR).pop() ?? path;

    const here = await this.#probe(path, directory);
    if (here === 'directory') {
      return { status: 'found', handle: this.#handle(path, vaultId, directory) };
    }
    if (here === 'denied') return { status: 'unreachable', reason: 'permission' };
    if (here !== 'missing' || directory === ABSOLUTE_DIRECTORY) return { status: 'unreachable' };

    const parent = path.split(PATH_SEPARATOR).slice(0, -1).join('/');
    const root = parent ? await this.#probe(parent, directory) : 'directory';
    return root === 'directory' ? { status: 'gone' } : { status: 'unreachable' };
  }

  /**
   * True when this handle belongs to *this* provider instance. More than one
   * instance can be registered (e.g. the vault store and the thumbnail cache),
   * so class identity alone is not enough — the directory key and root prefix
   * are what tell them apart. Absolute handles belong to whichever instance
   * accepts them, which is only ever the vault store.
   */
  owns(handle: FileSystemDirectoryHandle): boolean {
    const h = handle as unknown as NativeDirectoryHandle;
    if (!(h instanceof NativeDirectoryHandle)) return false;
    if (h._directory === ABSOLUTE_DIRECTORY) return this.#allowAbsolute;
    if (h._directory !== this.#directory) return false;
    return h._path === this.#root || h._path.startsWith(`${this.#root}/`);
  }

  serialize(handle: FileSystemDirectoryHandle): ProviderConfig {
    if (!this.owns(handle)) {
      throw new Error(`Handle does not belong to the "${this.type}" native provider`);
    }
    const h = handle as unknown as NativeDirectoryHandle;
    // `directory` is recorded so a vault in a user-chosen folder still resolves
    // after a restart. Configs written before locations were choosable have no
    // `directory` and fall back to this provider's default root.
    return { directory: h._directory, path: h._path, vaultId: h.name };
  }

  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean {
    return (
      !!a['path'] && a['path'] === b['path'] && this.#directoryOf(a) === this.#directoryOf(b)
    );
  }

  async deleteVaultData(config: ProviderConfig): Promise<void> {
    const path = config['path'] as string;
    if (!path) return;
    const directory = this.#directoryOf(config);
    const name = path.split(PATH_SEPARATOR).pop() ?? path;
    if ((await deleteVaultFiles(this.#handle(path, name, directory))).length) return;
    // Not recursive: whatever turned up in the folder since then stays.
    await this.#fs.rmdir({ path, directory, recursive: false }).catch(() => {
      /* already gone, or open in another program: an empty folder does no harm */
    });
  }

  /**
   * Lists every directory under the root that holds a valid vault.json.
   *
   * Throws when the root is there but could not be listed. "No vaults" would
   * invite the user to start over next to the ones that are only out of reach.
   */
  async listVaults(): Promise<VaultListing[]> {
    let entries;
    try {
      entries = (await this.#fs.readdir({ path: this.#root, directory: this.#directory })).files;
    } catch (err) {
      // Root doesn't exist yet — no vaults on this device.
      if (isNotFound(err, this.#root)) return [];
      throw err;
    }

    const vaults: VaultListing[] = [];
    for (const entry of entries) {
      if (entry.type !== 'directory') continue;
      const path = joinPath(this.#root, entry.name);
      try {
        const { data } = await this.#fs.readFile({
          path: joinPath(path, 'vault.json'),
          directory: this.#directory,
        });
        const info = JSON.parse(new TextDecoder().decode(await readAsBytes(data)));
        if (isVaultInfoShape(info)) {
          vaults.push({
            id: entry.name,
            name: info.name,
            type: (info.type as VaultType) ?? 'dox',
            handle: this.#handle(path, entry.name, this.#directory),
          });
        }
      } catch (err) {
        // Not a vault directory — skip. One whose vault.json could not be read
        // is skipped too, but that is worth a line: its vault is not gone.
        if (!(err instanceof SyntaxError) && !isNotFound(err, path)) {
          console.warn(`[NativeStorageProvider] Could not read vault.json in "${entry.name}":`, err);
        }
      }
    }
    return vaults;
  }

  /**
   * Where the vault's files actually are, for display in Settings. Returns the
   * absolute path when the backend can name one, plus whether the folder can be
   * opened in the OS file manager.
   */
  async describeLocation(config: ProviderConfig): Promise<StorageLocation> {
    const path = (config['path'] as string) ?? this.#root;
    const directory = this.#directoryOf(config);
    let absolutePath: string | null = null;
    try {
      absolutePath = (await this.#fs.describe?.({ path, directory }))?.absolutePath ?? null;
    } catch {
      // A backend that can't resolve a path just leaves it unknown.
    }
    return {
      folderName: path.split(PATH_SEPARATOR).pop() ?? path,
      relativePath: path,
      absolutePath,
      canReveal: !!this.#fs.reveal,
    };
  }

  /** Opens the vault's folder in the OS file manager. */
  async reveal(config: ProviderConfig): Promise<void> {
    if (!this.#fs.reveal) throw new Error('This platform cannot open folders');
    const path = (config['path'] as string) ?? this.#root;
    await this.#fs.reveal({ path, directory: this.#directoryOf(config) });
  }

  /** True when the platform can offer the user a choice of folder. */
  canPickLocation(): boolean {
    return !!this.#fs.pickDirectory && this.#allowAbsolute;
  }

  /**
   * Asks the user for a folder to keep vaults in. Returns its absolute path, or
   * `null` if they cancelled. Picking is also what grants access to it.
   */
  async pickLocation(defaultPath?: string): Promise<string | null> {
    if (!this.#fs.pickDirectory) throw new Error('This platform cannot pick folders');
    const picked = await this.#fs.pickDirectory({ defaultPath });
    return picked?.absolutePath ?? null;
  }

  /** The default location new vaults go in when the user doesn't choose one. */
  async describeRoot(): Promise<StorageLocation> {
    let absolutePath: string | null = null;
    try {
      absolutePath =
        (await this.#fs.describe?.({ path: this.#root, directory: this.#directory }))?.absolutePath ?? null;
    } catch {
      // Unknown is fine — the UI falls back to the relative path.
    }
    return {
      folderName: this.#root.split('/').pop() ?? this.#root,
      relativePath: this.#root,
      absolutePath,
      canReveal: !!this.#fs.reveal,
    };
  }

  /**
   * The directory key a stored config resolves against. Configs written before
   * locations were choosable carry no key and belong to the default root.
   */
  #directoryOf(config: ProviderConfig): string {
    return (config['directory'] as string) ?? this.#directory;
  }

  /**
   * Picks a folder name inside `parent` derived from the vault name, falling
   * back to a generated id when the name yields nothing usable. Suffixes `-2`,
   * `-3`, … on collision so two vaults called "Papers" can coexist.
   */
  async #allocateFolderName(name: string | undefined, parent: string, directory: string): Promise<string> {
    const base = toFolderName(name);
    if (!base) return `vault-${crypto.randomUUID()}`;

    for (let i = 1; i <= 50; i++) {
      const candidate = i === 1 ? base : `${base}-${i}`;
      if (!(await this.#exists(joinPath(parent, candidate), directory))) return candidate;
    }
    return `${base}-${crypto.randomUUID().slice(0, 8)}`;
  }

  /**
   * The on-disk name of the direct child of the default root that this absolute
   * path names, or `null` when the path is somewhere else entirely.
   *
   * Only a *direct* child can alias a scanned vault — the scan lists one level
   * — so anything deeper stays absolute. The child is read back from the root
   * listing rather than taken from the path, because the folder dialog may hand
   * back a different case than the filesystem stores on Windows and macOS.
   */
  async #childOfRoot(absolutePath: string): Promise<string | null> {
    const rootAbsolute = await this.#rootAbsolutePath();
    if (!rootAbsolute) return null;

    const path = normalizeSeparators(absolutePath);
    const prefix = `${normalizeSeparators(rootAbsolute)}/`;
    if (!path.toLowerCase().startsWith(prefix.toLowerCase())) return null;

    const rest = path.slice(prefix.length);
    if (!rest || rest.includes('/')) return null;

    try {
      const { files } = await this.#fs.readdir({ path: this.#root, directory: this.#directory });
      const match = files.find(
        (f) => f.type === 'directory' && f.name.toLowerCase() === rest.toLowerCase(),
      );
      return match?.name ?? null;
    } catch {
      // No root yet, so nothing in it to alias.
      return null;
    }
  }

  /** The default root's absolute path, resolved once per provider instance. */
  async #rootAbsolutePath(): Promise<string | null> {
    if (this.#rootAbsolute === undefined) {
      try {
        this.#rootAbsolute =
          (await this.#fs.describe?.({ path: this.#root, directory: this.#directory }))
            ?.absolutePath ?? null;
      } catch {
        this.#rootAbsolute = null;
      }
    }
    return this.#rootAbsolute;
  }

  /**
   * What is at `path`: a directory, something else, nothing (`missing`),
   * `denied` when the backend refused to look, or `unknown` when it failed for
   * another reason.
   */
  async #probe(
    path: string,
    directory: string,
  ): Promise<'directory' | 'file' | 'missing' | 'denied' | 'unknown'> {
    try {
      return (await this.#fs.stat({ path, directory })).type;
    } catch (err) {
      if (isNotFound(err, path)) return 'missing';
      return isPermissionDenied(err) ? 'denied' : 'unknown';
    }
  }

  /**
   * False only when nothing is at `path`. Throws when it could not look: a name
   * taken for free then would be handed out again, and a restore would be copied
   * into the vault that already has it.
   */
  async #exists(path: string, directory: string): Promise<boolean> {
    try {
      await this.#fs.stat({ path, directory });
      return true;
    } catch (err) {
      if (isNotFound(err, path)) return false;
      throw err;
    }
  }

  /** Creates the folder at `path`. One that is already there is fine; any other failure throws. */
  async #makeFolder(path: string, directory: string): Promise<void> {
    try {
      await this.#fs.mkdir({ path, directory, recursive: true });
    } catch (err) {
      // Backends word "already there" differently, so the folder itself is asked.
      if (isAlreadyExists(err, path) || (await this.#probe(path, directory)) === 'directory') return;
      throw err;
    }
  }

  #handle(path: string, name: string, directory: string): FileSystemDirectoryHandle {
    return new NativeDirectoryHandle(
      this.#fs,
      directory,
      path,
      name,
    ) as unknown as FileSystemDirectoryHandle;
  }
}
