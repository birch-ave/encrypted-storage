import { NativeFs, bytesToBase64 } from './native-fs';

/**
 * The slice of `@capacitor/filesystem`'s plugin surface this adapter drives.
 * Declared locally so the adapter is testable with an in-memory fake and
 * doesn't hard-depend on the concrete plugin at the type level.
 */
export interface CapacitorFilesystemPlugin {
  mkdir(options: { path: string; directory?: string; recursive?: boolean }): Promise<void>;
  rmdir(options: { path: string; directory?: string; recursive?: boolean }): Promise<void>;
  readdir(options: {
    path: string;
    directory?: string;
  }): Promise<{ files: { name: string; type: 'file' | 'directory'; size: number; mtime?: number }[] }>;
  readFile(options: {
    path: string;
    directory?: string;
    encoding?: string;
  }): Promise<{ data: string | Blob }>;
  writeFile(options: {
    path: string;
    data: string;
    directory?: string;
    recursive?: boolean;
    encoding?: string;
  }): Promise<{ uri: string }>;
  deleteFile(options: { path: string; directory?: string }): Promise<void>;
  /**
   * Moves `from` onto `to`, replacing an existing file. Used for atomic writes;
   * the real plugin's Android/iOS implementations delete the target and then
   * rename, so no truncated body is ever visible.
   */
  rename(options: { from: string; to: string; directory?: string; toDirectory?: string }): Promise<void>;
  stat(options: {
    path: string;
    directory?: string;
  }): Promise<{ type: 'file' | 'directory'; size: number; mtime?: number }>;
  /** Present on the real plugin; absent on older fakes, hence optional. */
  getUri?(options: { path: string; directory?: string }): Promise<{ uri: string }>;
}

/**
 * Adapts `@capacitor/filesystem` to `NativeFs`.
 *
 * The only real work is the byte channel: the plugin moves file contents as
 * base64 strings, so writes are encoded here — at the backend boundary — rather
 * than inside the handles, which keeps the 33% inflation off the Electron path.
 * Reads need no conversion: `readAsBytes` already understands the plugin's
 * base64 string (on-device) and `Blob` (web fallback).
 *
 * File operations are also serialized per path. The Android plugin writes in
 * place — truncate, then write — on its own IO coroutine per call, so two
 * overlapping writes to one file both truncate first and then both write from
 * offset 0: the result is the shorter body followed by the longer one's tail,
 * which is how `manifest.enc` ended up as unparseable JSON. A read overlapping
 * a write sees a half-written file, which the backup engine would then upload.
 * Electron is immune (temp file + rename), so the queue lives here.
 *
 * Writes are atomic as well: the body goes to a sibling temporary
 * (`<name>.tmp-<time>-<n>`) that is then renamed over the target. Writing in
 * place, a process kill mid-write leaves the target truncated — fatal for
 * `vault.json`, the only copy of a vault's wrapped data key. The temporary's
 * name matches `WRITE_TEMP` in `sync/external-sync.ts` (as Electron's
 * `<name>.tmp-<pid>-<n>` does), so one left behind by a crash is skipped by the
 * vault listing and the backup walk (`isExternalSyncArtifact`) and never
 * shadows the real file. It is deliberately not hidden from `readdir`: the
 * adapter stays an honest view of the disk.
 *
 * Residual window: the plugin's `rename` deletes the target before moving the
 * temporary onto it, so a kill exactly in between leaves no target but a
 * complete temporary. The vault refuses to create a new vault in a folder that
 * still holds `manifest.enc` or documents, so that surfaces as an error with the
 * data recoverable from the temporary — never as a silently re-keyed vault.
 */
export function createCapacitorFs(plugin: CapacitorFilesystemPlugin): NativeFs {
  let tempCounter = 0;
  const tails = new Map<string, Promise<unknown>>();
  const serialized = <T>(options: { path: string; directory?: string }, op: () => Promise<T>): Promise<T> => {
    const key = `${options.directory ?? ''}|${options.path}`;
    const run = (tails.get(key) ?? Promise.resolve()).then(op, op);
    const tail = run.catch(() => {});
    tails.set(key, tail);
    void tail.then(() => {
      if (tails.get(key) === tail) tails.delete(key);
    });
    return run;
  };

  const fs: NativeFs = {
    mkdir: options => plugin.mkdir(options),
    rmdir: options => plugin.rmdir(options),
    readdir: options => plugin.readdir(options),
    readFile: options => serialized(options, () => plugin.readFile(options)),
    writeFile: ({ data, ...rest }) =>
      serialized(rest, async () => {
        const suffix = `.tmp-${Date.now()}-${tempCounter++}`;
        const temp = `${rest.path}${suffix}`;
        const { directory } = rest;
        let uri: string;
        try {
          ({ uri } = await plugin.writeFile({ ...rest, path: temp, data: bytesToBase64(data) }));
          await plugin.rename({ from: temp, to: rest.path, directory, toDirectory: directory });
        } catch (err) {
          // Best effort: a temporary that survives anyway is skipped by every walk.
          await plugin.deleteFile({ path: temp, directory }).catch(() => {});
          throw err;
        }
        return { uri: uri.endsWith(suffix) ? uri.slice(0, -suffix.length) : uri };
      }),
    deleteFile: options => serialized(options, () => plugin.deleteFile(options)),
    stat: options => serialized(options, () => plugin.stat(options)),
  };

  if (plugin.getUri) {
    fs.describe = async ({ path = '', directory }) => {
      const { uri } = await plugin.getUri!({ path, directory });
      // Android/iOS hand back a file:// URI; the UI wants a readable path.
      const absolutePath = uri.startsWith('file://') ? decodeURIComponent(uri.slice('file://'.length)) : uri;
      return { absolutePath };
    };
  }

  // No `reveal`: neither iOS nor Android exposes a dependable "open this folder
  // in the file manager" intent, so the UI shows the path without the action.

  return fs;
}
