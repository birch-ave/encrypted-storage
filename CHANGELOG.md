# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## Unreleased

- An index file (`manifest.enc`, `assets.enc`) that an interrupted save on a phone
  left missing is put back from the complete temporary file, as `vault.json`
  already was. Temporary files that a later save made outdated are removed.
- `fileExists` returns false only when the file is not there, and throws when it
  could not look. Before, a locked file counted as missing, and an app that then
  wrote a new one lost what was in it.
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
