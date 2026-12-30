# Changelog

Versions follow [Semantic Versioning](https://semver.org).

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
