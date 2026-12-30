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
 * treatment in {@link conflictOriginal}, because unlike everything else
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

/** The name of a document without `.enc`: a random UUID in lower case. */
const DOCUMENT_STEM = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

/**
 * The files of a vault that a desktop sync client can leave a second copy of:
 * `vault.json`, the two indexes, and a document (`docs/<uuid>.enc`, by its
 * name alone). Either the first three groups match or the last three: the
 * stem, what the client added, the extension.
 *
 * Unlike Syncthing's, the names these clients give a conflict copy are ordinary
 * file names: `report (1).enc` may be a file the user or an app put there. So
 * they are only recognised next to these names, which no app and no user picks
 * by accident. A false match would leave an app's own file out of the backup.
 */
const CLIENT_CONFLICT = new RegExp(
  `^(?:(vault)(.+)(\\.json)|(manifest|assets|${DOCUMENT_STEM})(.+)(\\.enc))$`,
);

/**
 * What a desktop sync client puts between stem and extension of a conflict copy.
 *
 * - ` (…)`: Dropbox (`manifest (Ann's conflicted copy 2026-09-02).enc`, in the
 *   language of the client, numbered ` (1)` when it happens twice a day),
 *   Google Drive for desktop and browsers (`manifest (1).enc`), Nextcloud.
 * - `[…]`: the older Google Drive client (`manifest[Conflict 1].enc`).
 * - `-HOST`: OneDrive appends the computer name (`manifest-DESKTOP-4KJ2L1M.enc`,
 *   then `-2`). Only names without lower-case letters, as Windows keeps them:
 *   `assets-archive.enc` is more likely an app's own file.
 * - ` 2`: iCloud Drive.
 *
 * Anyone who can write to a shared folder chooses the names this runs on. No
 * part may therefore be a repeated group with `.+` in it, whose matching time
 * doubles with every bracket; `\(.+\)` alone already spans several of them.
 */
const CLIENT_SUFFIX = /^(?: ?\(.+\)|(?: ?\[[^\]]+\])+|-(?=[A-Z0-9_-]*[A-Z])[A-Z0-9_-]+| \d+)$/;
/** Anything after a separator that says "conflict": Synology Drive and others. */
const SAYS_CONFLICT = /^[ _-].*conflict/i;

/**
 * The vault file a desktop sync client's conflict copy is a copy of, or `null`
 * when `name` is not one. Dropbox, OneDrive, Google Drive, iCloud Drive,
 * Nextcloud and Synology Drive name theirs differently; see `CLIENT_SUFFIX`.
 * Syncthing's copies are {@link originalNameForConflict}'s.
 */
export function originalNameForClientConflict(name: string): string | null {
  const match = CLIENT_CONFLICT.exec(name);
  if (!match) return null;
  const [stem, suffix, ext] = match[1] ? match.slice(1, 4) : match.slice(4, 7);
  return CLIENT_SUFFIX.test(suffix) || SAYS_CONFLICT.test(suffix) ? `${stem}${ext}` : null;
}

/**
 * The file `name` is a conflict copy of, whichever sync client made the copy,
 * or `null` when it is not one.
 */
export function conflictOriginal(name: string): string | null {
  return originalNameForConflict(name) ?? originalNameForClientConflict(name);
}

/**
 * True for a conflict copy, of Syncthing or of a desktop sync client — a file
 * that holds real content we must reconcile.
 */
export function isSyncConflictCopy(name: string): boolean {
  return SYNC_CONFLICT.test(name) || originalNameForClientConflict(name) !== null;
}

/**
 * The name a Syncthing conflict copy is a copy *of*, or `null` when `name` is
 * not one. {@link conflictOriginal} also knows the copies of other clients.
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
