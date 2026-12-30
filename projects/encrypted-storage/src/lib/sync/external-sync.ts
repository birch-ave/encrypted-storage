/**
 * Recognising the files a third-party sync client leaves in a vault folder.
 *
 * A vault is an ordinary directory, so nothing stops a user from putting one
 * inside Syncthing, a Dropbox desktop folder, or Google Drive for Desktop —
 * and people do, because it is the obvious way to get a vault onto a second
 * machine. Those clients drop bookkeeping of their own alongside our files:
 * folder markers, ignore lists, version history, half-transferred temporaries,
 * and — the one that costs data — conflict copies.
 *
 * Nothing in a vault is ever dot-prefixed, so "starts with a dot" is a safe and
 * complete rule for the marker and temp families. The two named files are the
 * Windows/macOS junk that is *not* dot-prefixed. Conflict copies get their own
 * treatment in {@link originalNameForConflict}, because unlike everything else
 * here they carry real vault content and have to be reconciled rather than
 * ignored — see `SyncConflictHealer`.
 */

/**
 * Syncthing's conflict copy: `<stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<device>.<ext>`,
 * where `<device>` is the first characters of the peer's device ID. A file with
 * no extension gets the suffix appended at the end instead.
 */
const SYNC_CONFLICT = /^(.*)\.sync-conflict-\d{8}-\d{6}-[A-Za-z0-9]+(\.[^.]*)?$/;

/**
 * The Electron backend writes through a temporary and renames onto the target
 * (`fs-handlers.ts`), which is what makes its writes atomic. The temporary is
 * visible in the folder for the duration, so an external sync client will try
 * to replicate it and our own directory walks will find it.
 */
export const WRITE_TEMP = /\.tmp-\d+-\d+$/;

/** Not dot-prefixed, and not ours. */
const PLATFORM_JUNK = new Set(['desktop.ini', 'thumbs.db']);

/** True for a Syncthing conflict copy — a file that holds real content we must reconcile. */
export function isSyncConflictCopy(name: string): boolean {
  return SYNC_CONFLICT.test(name);
}

/**
 * The name a conflict copy is a copy *of*, or `null` when `name` is not one.
 *
 * Nested suffixes (a conflict copy that itself conflicted) are peeled until the
 * name stops matching, so the result is always a real vault path.
 */
export function originalNameForConflict(name: string): string | null {
  if (!SYNC_CONFLICT.test(name)) return null;
  let current = name;
  for (let guard = 0; guard < 10; guard++) {
    const match = SYNC_CONFLICT.exec(current);
    if (!match) return current;
    current = `${match[1]}${match[2] ?? ''}`;
  }
  return current;
}

/**
 * True for any entry a third-party sync client owns: its markers and ignore
 * lists, its version history, its in-flight temporaries, our own write
 * temporaries, conflict copies, and platform junk.
 *
 * Takes a single path segment — a file or directory *name*, not a path — so a
 * directory walk can skip a whole subtree (`.stversions/`) by testing its name.
 */
export function isExternalSyncArtifact(name: string): boolean {
  return (
    name.startsWith('.') ||
    WRITE_TEMP.test(name) ||
    isSyncConflictCopy(name) ||
    PLATFORM_JUNK.has(name.toLowerCase())
  );
}

/**
 * The ignore rules to give a sync client that shares a vault folder.
 *
 * Two things must not be replicated. The cloud token files are per-device OAuth
 * refresh tokens — another device cannot use them, and spreading a credential
 * across machines is worth avoiding on its own. The write temporaries exist for
 * milliseconds and syncing a partial file wastes transfers at best.
 *
 * Conflict copies are deliberately *not* ignored: a peer can only reconcile a
 * conflict it can see.
 */
export const RECOMMENDED_STIGNORE = [
  '// LOX vault',
  '// Per-device cloud credentials; useless on another device.',
  'gdrive-token.enc',
  'dropbox-token.enc',
  'onedrive-token.enc',
  '// In-flight writes.',
  '*.tmp-*',
  '// What a backup run removed or replaced on this device, kept here for 30 days.',
  '.lox-trash',
  '// Second copies of the key files; each device keeps its own.',
  '.lox-copies',
].join('\n');
