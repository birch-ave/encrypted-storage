# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## 2.4.0 - unreleased

Backup and sync, for apps that start runs by themselves:

- `SyncRunOptions.limit`: a run that would copy more files or bytes changes nothing and
  reports how much it is in `SyncReport.exceeded`.
- `SyncRunOptions.signal` stops a run after the file it is copying. Locking the vault and
  removing a destination do too. Before, such a run went on to its end.
- `SyncRunOptions.only: 'descriptor'` uploads `vault.json` and nothing else, for an
  invite or a revocation.
- Ten or more documents deleted in the vault are held before they are deleted in the
  backup: `SyncReport.heldOutgoing`, answered with `resolveHeldDeletions(type, choice,
  'outgoing')`. Before, they went at once. **An app that does not show this question
  should call `approveDeletions` for deletions the user confirmed**, or the indexes wait.
- New `BackupService.approveDeletions(ids)`: deletions named before they are made are
  carried over without a question.
- Mass deletions are counted over 24 hours, in both directions, and stay held until they
  are answered. An answer applies to the documents the user was asked about.
- Deletions are carried out last in a run, and only when the index got through. Before,
  a run cut short could leave files deleted that no index marked, and other devices
  brought them back.
- A document that the backup's index marks as deleted counts as an incoming deletion even
  while its file is still there.
- Both indexes are looked at again right before they are merged or uploaded, so documents
  deleted during a long run are asked about as well.
- When the backup loses its `vault.json`, its index or both, questions about deletions made
  in the vault and the 24-hour count stay. Connecting the destination anew clears them.
- `runBackup` during another run waits and then runs. Before, it returned the run in
  progress and dropped its own options.
- The first run after a lock and an unlock waits for one of the same vault that is still
  ending, up to two minutes.
- New signals `BackupService.localChanges` and `indexUploads`.
- A cloud run that fails while the device is offline ends as `offline`, not `error`.
- Files pulled during a save show up once the save is done. Before, they stayed unseen
  until the next reload.
- A destination connected anew forgets the stored sync state of the one before it.

## 2.3.0 - 2026-12-31

Folder vault:

- Documents whose index entry was lost are listed again at the next unlock, under a
  made-up name. Before, they stayed in `docs/` unseen: after a save that was cut short
  between the document and the index, or an index that another save replaced.
  `VaultService.recoveredIndex` reports this with `indexIntact: true`.
- A `vault.json` put back to an earlier state no longer costs the later key or
  passphrase: what the copy in `.lox-copies/` has is taken over at unlock, and the copy
  is never overwritten with less.
- A missing `vault.json` is rebuilt from all temporary files and the copy, merged.
  Before, the newest temporary file won, and an old one could bring a replaced
  passphrase back. Temporary files older than `vault.json` are removed after every save.
- Unlocking no longer fails when the app's own storage (IndexedDB) cannot be read or
  written. `listVaults()` still lists the vaults in the default folder then.
- `KeyDerivationError` (new export) is thrown when Argon2 could not run, for lack of
  memory or because its code did not load. Before, that read as a wrong passphrase.
- A file that could not be decrypted for a reason other than its content is no longer
  replaced from a copy.
- Changing the passphrase succeeds when the PIN cannot be removed afterwards. Before,
  it was reported as failed although only the new passphrase opened the vault.
- An index copy dated by a wrong clock no longer hides later ones: recovery merges all
  copies that open, and the copy just written is never the one removed.
- A restore never writes into a folder that already holds a vault, and a failed one
  removes only what it added. `restoreFromBackup` and `restoreFromHandle` take
  `{ shared }`, so a shared vault is known as one before its first unlock.
- A failed read of this device's recipient keys is no longer taken for "none" and
  written back.
- New `VaultWriteLock`: a save of the index, a save of `vault.json` and a sync's merge of
  either run one after the other.

Backup and sync:

- A sync no longer copies an older `vault.json` over a later one in the backup. Before,
  a vault folder put back from an old copy could replace the backup's current key. A
  backup index that does not open is reported, not overwritten.
- "Keep them" after a mass deletion brings the documents back on every device: their
  index entries get `restoredAt`, which wins over the deletion. Before, the entries
  stayed deleted.
- While a mass deletion waits for an answer, the indexes wait too.
- Confirming a mass deletion removes only documents an index marks as deleted. Before,
  it removed every file missing from the backup, the index included.
- A backup run and a save of the app no longer overwrite each other's index.
- A damaged document is replaced from the side that still has the synced copy.
- A file other than a document that goes missing on one side is put back. Before, it
  was deleted on the other.
- Conflict copies made by the Dropbox, OneDrive, Google Drive, iCloud Drive, Nextcloud
  and Synology clients are merged like Syncthing's. One copy that does not open no
  longer keeps the others from being merged.
- The sync trash is purged only when its name, its files' times and the run that first
  saw it all say it is older than 30 days.
- A restore stops when a file arrives shorter than the backup listed it.
- A `vault.json` in the backup that does not check out is replaced by the vault's when
  that one holds its key. Otherwise the run ends there, so nothing is uploaded under a key
  the backup has no copy of.
- A backup copy that the vault's replaces is kept in `.lox-trash` and reported in the
  new `SyncReport.conflicts`.

Storage providers:

- A folder or file that could not be looked at is no longer taken for a missing or an
  empty one. `listVaults()` rejects when the vaults folder cannot be listed, and
  `lookup()` answers `reason: 'permission'` when the folder was refused.
- `createCapacitorFs` takes the shell's own `stat`, `list` and `limits` (see
  `atomicFileExtras`); an app with an `AtomicFile` plugin that has them gets them by
  itself. Android's own answer "does not exist" for a file it may not read.
- A write too large for the device fails with `FileTooLargeError` before anything is
  written.
- Google Drive: removing an entry moves it to the Drive trash, and a folder that is not
  empty goes only with `recursive`. Before, it was deleted for good.
- Google Drive: a create that is retried no longer leaves two files of one name, and
  where there are two, every operation uses the same one.
- Google Drive: a backup folder that is in the trash fails with
  `DriveFolderTrashedError`. Before, it read as an empty backup.
- Google Drive and OneDrive: large files are uploaded in sessions that resume. OneDrive
  retries requests that were throttled or failed.
- Every cloud request has a time limit.

Single-file vault:

- The previous version is kept as `<file>.bak` and opened when the vault file is missing
  or damaged. Before, an interrupted save could leave a vault that no longer opened.
- A damaged vault file is reported as `VaultDamagedError`. Before, it could look like a
  wrong passphrase.
- Locking no longer drops changes that could not be saved: `logout()` tries again, then
  rejects with `VaultSaveFailedError` and the vault stays open.
  `logout({ discardUnsaved: true })` locks anyway. `deleteVault` does and takes the same.
- `createVault` refuses a path where only the backup of another vault is left.
- A vault file changed by another program is kept as a conflict copy, not overwritten.
- `VaultIO`: `write` takes `keepBackup`, `readBackup` and `keepAside` are new and
  optional, and `exists` must reject when it could not look.

`lox-decrypt.mjs`:

- It goes on when a retired key does not open. Before, it stopped and decrypted nothing.
- With `--damaged` it opens a vault whose signing key is damaged.
- It writes the decrypted index as `index.json`, and deleted documents, the sync trash,
  conflict copies and unfinished saves into folders of their own. Every file it did not
  read is listed with the reason. Before, these were skipped without a word.
- A document and a folder of the same name both come out, and no file is ever
  overwritten.
- It needs no package from Node 24.7 on, says which Node it needs, and refuses an output
  folder inside the vault.

## 2.2.0 - 2026-12-30

- A restore from a backup that is interrupted no longer leaves half a vault that passes
  for the whole one. `vault.json` is copied last, a failed restore is removed again, and
  one cut off by closing the app is removed by the next restore. Before, trying again
  opened the incomplete vault, which was not linked to its backup.
- A restore fails when a file did not arrive whole.
- `deleteVaultByHandle` with `deleteBackups` never deletes the backup of a vault that
  someone else shared. It is the owner's folder, and is reported in `backupFailures`.
- A shared vault still opens with the recipient's passphrase after the app's storage was
  cleared. The recipient's key was only kept there; now a copy, wrapped under the
  passphrase, is also in `.lox-copies/` of the recipient's vault folder. It is written
  the next time the vault is opened, and never backed up. `lox-decrypt.mjs` opens shared
  vaults with it.
- Two devices that each revoked someone while apart can sync again. Before, each had moved
  the vault to a key of its own, and no sync could ever merge the two. Now the owner's
  device moves the vault to a new key that opens the files of both. As long as they
  cannot be merged, a sync uploads nothing under the other key.
- `VaultService.runBackup` runs a second time when the first run brought in another key.
- Changing the passphrase, inviting someone or renaming the vault is refused with
  `dox.app.sharing.error-key-changed` when another device changed the key since the vault
  was opened. Before, the new passphrase or invite did not open the vault.

## 2.1.1 - 2026-12-30

- The copy of `manifest.enc` in `.lox-copies/` is written after every save. Before, it
  could be ten minutes old, and documents added since then came back without their
  names when the index was damaged.
- Conflict copies and temporary files that a sync client or a write that was cut short
  leaves in `.lox-copies/` are removed after seven days. Before, they stayed forever.

## 2.1.0 - 2026-12-30

- A vault keeps second copies of its key files in `.lox-copies/`: the current
  `vault.json`, and `manifest.enc` for the last seven days it was saved on. A
  lost or damaged file is restored from them when the vault is opened. Documents
  that the restored index does not list are added to it under a made-up name;
  `VaultService.recoveredIndex` says when that happened. `lox-decrypt.mjs` does
  the same, and goes on with invalid signatures when run with `--damaged`.
- Sync carries a deleted document over only when an index marks it as deleted.
  Before, a document that went missing in the vault was deleted from the backup,
  and one that went missing in the backup was removed from the vault. Now it is
  put back. A mass deletion is held for the user only when it is a real one.
- Sync no longer copies a damaged file, or an index that lost entries, over a good
  copy in the backup. The vault gets the good copy. Where that is not possible or
  the damage not certain, both sides stay as they are, and the file is reported in
  the new `BackupResult.damaged` and `SyncReport.damaged`.
- Sync uploads `vault.json` first and the indexes last, and stops when `vault.json`
  does not arrive.
- `writeEncrypted('manifest.enc', …)` keeps the entries a sync brought in since the
  app last read the file. An entry goes away by being marked as deleted, never by
  being left out.
- Conflict repair no longer takes a file that is busy for a missing one, and never
  leaves `vault.json` without an owner slot.
- An index file (`manifest.enc`, `assets.enc`) that an interrupted save on a phone
  left missing is put back from the complete temporary file, as `vault.json`
  already was. Temporary files that a later save made outdated are removed.
- `fileExists` returns false only when the file is not there, and throws when it
  could not look. Before, a locked file counted as missing, and an app that then
  wrote a new one lost what was in it.
- Deleting a vault removes the vault's own files only. Before, it removed the whole
  folder with everything the user kept in it, other vaults included.
  `deleteVaultByHandle` returns the paths it left alone as `keptFiles`.
- `deleteVault`, `deleteVaultByHandle` and `removeSharedVault` reject when a file of the
  vault could not be removed, and the vault stays listed. Before, that went unnoticed.
- Deleting a Google Drive backup moves its folder to the Drive trash instead of
  deleting it for good.
- When a save fails on a phone after the old file is gone, the new content is kept.
- `createCapacitorFs` takes an optional `AtomicReplace`. An app that ships a
  Capacitor plugin named `AtomicFile` with a `replace` method gets it by itself.

## 2.0.2 - 2026-12-23

- Merging two copies of `manifest.enc` or `assets.enc` keeps everything in them.
  Before, a sync removed whatever was not one of the lists the library knew, such
  as an app's own document types, from every device. Devices on an older version
  still do, so update all apps that open a vault before relying on this.

## 2.0.1 - 2026-12-22

- Export archives open in more unzip tools. Each file's size and checksum are now
  written before its data, where tools that read a ZIP from front to back need
  them. Archives made with 2.0.0 are complete; tools that go by the ZIP's central
  directory, such as 7-Zip, open them.

## 2.0.0 - 2026-12-22

First public release. Folder vaults use format 4, single-file vaults format 1.

Compared with the earlier, private `encrypted-storage` package:

- The package is now called `@birch-ave/encrypted-storage`.
- Removed `CryptoService.deriveMasterKey` and `CryptoService.derivePbkdf2Bits`.
  Use `derivePbkdf2Kek`, which gives the same key as `deriveMasterKey`.
- Security: restoring a backup of a vault that is already on the device takes
  only what the owner signed. Before, whoever could write to the backup could
  lock the owner out of the local copy.
- Security: an index file missing from a backup is put back. Before, the vault's
  own index was removed as well.
- Security: repairing an altered `vault.json` always keeps an owner key slot the
  passphrase opens, never goes back to a retired key, and refuses a vault id that
  nothing confirms.
- The key made for a join request is dropped from memory on lock.
- Names are escaped in Google Drive queries and OneDrive paths.
