# @birch-ave/encrypted-storage

A local-first Angular library for encrypted document vaults. A vault lives on the device and works offline. Backups go to a local folder, Google Drive, Dropbox or OneDrive, and the same backup folder can be shared with other people. Files are encrypted with AES-256-GCM, under a random key that a passphrase unlocks (Argon2id).

The encryption, and how to decrypt a vault without this library, is specified in [docs/vault.md](docs/vault.md). It has **not** been independently audited.

This is the encryption, sync and sharing code of [LOX](https://lox.birch-ave.com), a document vault for desktop and Android. The LOX app itself is closed source, so this repository shows how vaults are protected, not what else the app does.

**Who it protects against** (in full in [docs/vault.md](docs/vault.md#who-it-protects-against)):

- Someone with a copy of your vault, such as a cloud provider, learns only names, sizes and dates listed under [what is not protected](docs/vault.md#what-is-not-protected), and has to guess the passphrase.
- Someone who can write to your backup cannot forge or swap files unnoticed.
- Someone whose access you revoked cannot read what is written afterwards.
- **Not** against malware on your device, or a weak passphrase.

## Architecture

```
VaultService
  |  reads/writes via FileSystemDirectoryHandle
  v
Primary storage (always available, no network)
  native shell (Capacitor, Electron): a real folder, Documents/LOX by default
  browser:                            Origin Private File System (OPFS)
  |  synced by BackupService / BackupEngine, on demand
  v
Backup destinations: local folder (browser only) | Google Drive | Dropbox | OneDrive | custom StorageProvider
```

Each vault is an independent encrypted directory. Users can create several and attach one or more backup destinations to each. All backends sit behind the browser's `FileSystemDirectoryHandle` interface, so `VaultService` does not care which one it talks to.

### Sync strategy

The backup engine uses a **three-way merge** based on SHA-256 hashes stored in a per-device manifest:

| Primary (device) | Backup | Base hash | Action |
|---|---|---|---|
| changed | unchanged | known | Push to backup |
| unchanged | changed | known | Verify, then pull to primary (index files: merge) |
| new file | missing | none | Push to backup |
| missing | new file | none | Verify, then pull to primary |
| deleted | present | known | Delete from backup (ten or more wait for the user) |
| present | deleted | known | Move to the vault's trash (a mass deletion waits for the user; an index file is put back) |
| both changed | both changed | known | Smart merge |

**The backup is not trusted.** Whoever can write to the cloud folder can tamper with it, roll it back or empty it, so nothing comes into the vault unchecked:

- **Verified before applied.** Every backup copy passes `VaultFileVerifier` first: `docs/<id>.enc` and the other `*.enc` files must decrypt as that file of this vault, and `vault.json` must carry the owner's signature under the owner key this device trusts. Anything else, including a file a vault never holds, is reported in `BackupResult.rejected` and changes neither side.
- **Index files are always merged.** `manifest.enc`, `assets.enc` and `vault.json` are merged even when only the backup changed, so an old copy put back into the backup (a rollback) can neither remove an entry nor undo a deletion; the vault keeps its copy and the backup gets it back. The merger returns an input unchanged when it already holds the union, so devices don't re-upload the index to each other.
- **Local trash.** A file the backup deleted, or a document it replaced, is moved into `.lox-trash/<run>/` in the vault, not deleted, and kept for 30 days (`TRASH_RETENTION_MS`). The dot keeps it out of every backup.
- **Mass deletions wait.** Ten or more deletions made in the backup, or half the vault, are held (`BackupResult.held`) until the user answers with `SyncRunOptions.massDeletion`: `apply` carries them over (into the trash), `keep` restores the backup from the vault. Ten or more made in the vault are held as well (`heldOutgoing`, answered with `outgoingDeletion`): `apply` deletes them in the backup, `keep` brings them back from it. Deletions carried over in the last 24 hours count too, so many small portions add up. A hold stays until it is answered, and an answer is only for the documents the destination had reported as held when `runBackup` or `resolveHeldDeletions` was called.
- **The index goes first.** A run handles `vault.json`, then the files to copy, then the indexes, then the deletions. Nothing is deleted on either side unless the index that proves it got through. While a deletion is held, the indexes and every other deletion wait; documents still sync. Until the answer, a restore from the backup lists documents added since under a made-up name, so tell the user that a question is waiting.

`BackupService.syncReports` exposes what each destination's last run trashed, rejected and held; `needsAttention` is true while a held deletion or a rejected file waits.

**Deletions the user already confirmed** are not asked about again when the app names them first:

```typescript
await this.#backup.approveDeletions(ids); // before the documents are deleted
```

**Smart merge for structured files** (`manifest.enc`, `assets.enc`): The engine decrypts both versions, unions items by ID with latest-wins on `updatedAt`, and re-encrypts. Two devices adding different documents offline will auto-merge on reconnect — no user intervention needed. Whatever else an app keeps in these files is carried over too: any list of records with an `id` is unioned the same way, and a key only one side has is kept. For another value that differs, every device settles on the same one, but not necessarily the latest; keep such values as records with an `id` and `updatedAt` if the latest must win. Records are deleted by setting `deletedAt`; a record or key that is just left out comes back from the other side.

**`vault.json`** is synced too — a backup has to be self-describing to be restorable — and merged as plaintext: key slots are unioned (revocations always win), the later rename wins. Of two copies with different keys (`keyId`), the one that lists the other's key as retired wins. Two that do not know each other's key, or a copy written by a newer version, are not merged: the path is reported as an error and both copies stay as they are.

**Opaque blobs** (`docs/*.enc`): Primary wins on conflict (extremely rare — would require re-encrypting the same document on two offline devices).

**Never synced**: the cloud token files (`gdrive-token.enc`, `dropbox-token.enc`, `onedrive-token.enc`) and `.lox-trash/`.

**When it runs.** Only when the app calls `VaultService.runBackup()`; there is no timer. After an unlock and after writes the library checks how far each backup is behind, and `BackupService.freshness` reports it. Runs never overlap: a call made during another waits and then does its own work, and one that still waits when the vault is locked resolves without running.

**Runs the user did not start.** An app that starts runs by itself can keep them from surprising anyone:

```typescript
await this.#vault.runBackup('google', {
  limit: { files: 50, bytes: 100_000_000 }, // over it, nothing changes: SyncReport.exceeded has the numbers
  signal: controller.signal,                // stops after the file being copied; the next run goes on
});
await this.#vault.runBackup('google', { only: 'descriptor' }); // vault.json alone, after an invite or a revocation
```

`BackupService.localChanges` goes up with every change the app makes to the vault, so an `effect` on it can schedule the next run. `indexUploads` goes up when a run uploaded an index or `vault.json`. An upload replaces the backup's copy without a check, so two devices that upload at the same moment can overwrite each other, and only the device whose entries are missing can put them back: let one more run follow soon after.

## Features

- **Local-first** - the vault is on the device; no account or network needed
- **Backup and restore** - to a local folder, Google Drive, Dropbox, OneDrive or your own `StorageProvider`
- **Sharing** - give other people reader or writer access to a vault, and revoke it
- **Tamper checks** - whatever comes from a backup is verified before it is applied
- **Smart merging** - index files are merged by item id, latest change wins
- **Several vaults** per device, each with its own key
- **Quick unlock** - a device-local PIN, where the platform offers secure key storage
- **Export** - a vault's files as a ZIP that any unzip tool opens
- **Lifecycle hooks and signals** for reactive UIs

## Installation

```bash
npm install @birch-ave/encrypted-storage
```

### Entry points

| Import | Contents | Peer dependencies |
|---|---|---|
| `@birch-ave/encrypted-storage` | Everything: OPFS vaults, cloud providers, backup, sharing, and all of the below | `@angular/core`, `@angular/common`, `idb`, `@capacitor/*` |
| `@birch-ave/encrypted-storage/local-file-vault` | `LocalFileVault` (one encrypted file behind a host-supplied `VaultIO`), `CryptoService`, mnemonic helpers, `QuickUnlockService` | `@angular/core`, `idb` |
| `@birch-ave/encrypted-storage/export-archive` | `ExportArchiveWriter`: a vault's files as one ZIP, optionally with a password. Load it lazily; it brings in zip.js | none |

Desktop apps that store a single vault file (Electron, Tauri) should import from
`@birch-ave/encrypted-storage/local-file-vault` only. It never imports Capacitor or a cloud
provider, so they do not need to install those.

## Quick start

### 1. Provide configuration

List the cloud providers you want. Without any, vaults and local folder backups still work.

```typescript
import { provideEncryptedStorage } from '@birch-ave/encrypted-storage';

export const appConfig: ApplicationConfig = {
  providers: [
    provideEncryptedStorage({
      gdrive: {
        clientId: '...',          // Web application client (web)
        webTokenUrl: 'https://…/api/google-token', // your server, which holds the Web client's secret
        desktopClientId: '...',   // Desktop app client (Electron; its secret stays in main)
        androidClientId: '...',   // Android client (no secret)
        scopes: ['https://www.googleapis.com/auth/drive.file'],
      },
      // dropbox: DropboxConfig, onedrive: OneDriveConfig
    }),
  ],
};
```

The config never carries a client secret: it is compiled into a bundle that every platform shares. See `gdriveClientForPlatform` for which client and token endpoint each platform uses.

### 2. Create or unlock a vault

```typescript
import { VaultService } from '@birch-ave/encrypted-storage';

export class AppComponent {
  #vault = inject(VaultService);

  async createNew() {
    await this.#vault.createVault('my-vault');

    // Make the data key, wrap it with the passphrase and write vault.json
    await this.#vault.initializeVault({ type: 'passphrase', passphrase: 'my-passphrase' });
  }

  async restoreExisting() {
    // Copy an existing vault from a backup onto this device
    const result = await this.#vault.restoreFromBackup('google', { folderId: '…' });
    // This device already has that vault: open it instead of making a second copy
    if (result.kind === 'duplicate') await this.#vault.openVault(result.handle);

    await this.#vault.initializeVault({ type: 'passphrase', passphrase: 'my-passphrase' });
  }
}
```

On first use this creates a `vault.json` (see [vault.json format](#vaultjson-format)) holding a random data key wrapped by the passphrase. On subsequent opens the passphrase unwraps it again. Existing vaults are listed with `listVaults()` and opened with `openVault()`.

### 3. Configure backups

After a vault is unlocked, attach backup targets. A backup goes into a
**destination**: a folder on the provider that holds backups. The destination is
a container, not a vault — the vault's files land in a subfolder of it named
after the vault, so one destination can hold the backups of several vaults, and
folders that are vaults themselves are never offered as one.

```typescript
// Let the user pick a destination folder (after authenticateProvider())
const destinations = await this.#vault.listBackupDestinations('google');

// ...or make a new one
const destination = await this.#vault.createBackupDestination('google', 'Vault backups');

// Attach it: the vault gets its own folder inside the destination
await this.#vault.addBackup('google', destination);

// Providers without a browsable list (the local folder picker) take the OS dialog
await this.#vault.addBackup('local');

// List configured backups
const backups = await this.#vault.getBackups();

// Remove a backup
await this.#vault.removeBackup('local');
```

Then run it, and again whenever the user asks for a backup:

```typescript
await this.#vault.runBackup();          // every destination
await this.#vault.runBackup('google');  // or just one
```

Re-attaching the same destination from a second device adopts the vault's
existing folder — matched on the vault's id, not its name — instead of
laying down a second copy.

### 4. Read and write encrypted data

```typescript
// Write a JSON-serialisable object
await this.#vault.writeEncrypted('settings.enc', { theme: 'dark' });

// Read it back
const settings = await this.#vault.readEncrypted<{ theme: string }>('settings.enc');

// Raw bytes: a document ('doc') or thumbnail ('thumb') and its id.
// The result decrypts only as that same item of this vault.
const encrypted = await this.#vault.encryptBinary(rawBytes, 'doc', id);
const decrypted = await this.#vault.decryptBinary(encrypted, 'doc', id);
```

Each write generates a fresh random IV, so writing the same data twice produces different ciphertext.

### 5. Register lifecycle hooks

Services that need to react to vault events can register callbacks:

```typescript
export class DocumentsService {
  #vault = inject(VaultService);

  constructor() {
    // Called once when a brand-new vault is created
    this.#vault.registerSetup(async () => {
      await this.#vault.writeEncrypted('manifest.enc', { documents: [] });
    });

    // Called every time an existing vault is unlocked
    this.#vault.registerInit(async () => {
      const manifest = await this.#vault.readEncrypted('manifest.enc');
      // hydrate local state...
    });

    // Called on logout / vault lock
    this.#vault.registerCleanup(async () => {
      // clear in-memory state...
    });
  }
}
```

### 6. Monitor backups

```typescript
import { BackupService } from '@birch-ave/encrypted-storage';

export class StatusComponent {
  #backup = inject(BackupService);

  freshness = this.#backup.freshness;           // are the backups up to date, and if not, how far behind
  progress = this.#backup.backupProgress;       // percent while running, otherwise null
  needsAttention = this.#backup.needsAttention; // a held mass deletion or a rejected file

  keepMyFiles(provider: string) {
    return this.#backup.resolveHeldDeletions(provider, 'keep');
  }
}
```

### 7. Lock the vault

```typescript
this.#vault.logout();
```

This drops the keys from memory and runs all registered cleanup callbacks.

## Authentication flow

Every file in a vault is encrypted with one random AES-256-GCM data key (DEK). The DEK is never derived from a secret; instead, each way into the vault is a *key slot* in `vault.json` holding the DEK wrapped by a key of its own:

- the owner's passphrase slot — Argon2id (64 MiB, 3 passes, random 32-byte salt) stretches the passphrase into the wrapping key, which also wraps the owner's signing key;
- recipient slots, one per share — the DEK wrapped to the public key (ECDH P-256) the recipient's device sent in a *join request*: an ephemeral key agreement, HKDF, AES-GCM. Only the device holding the private key opens it; that key stays on the device, wrapped under a passphrase the recipient picked (Argon2id): in the app's storage and, so that clearing that storage locks nobody out, in `.lox-copies/` of the vault folder.

A wrong passphrase fails the AES-GCM authentication of every slot it is tried against. Changing the passphrase rewrites one slot and re-encrypts nothing.

Sharing is two messages, neither of them secret: the recipient's join request (`createJoinKey`, `buildJoinRequest`), and the owner's invite naming the folder, the slot and the owner-key fingerprint (`createInvite`, `buildInvite`). Both screens show a check code of the recipient key (`recipientCheckCode`) to compare.

Revoking a recipient (`revokeInvite`) tombstones their slot and moves the vault to a new DEK — *new key for new data*. The owner slot and every remaining recipient slot are wrapped again for it, and the old DEK goes into `retiredKeys`, wrapped under the new one, so every current member still reads older files. Nothing is re-encrypted. Files written before the switch stay readable to the revoked person if they kept them; nothing written after is. A session that is open when the new `vault.json` syncs in follows the change with the passphrase it unlocked with, or locks itself (`lockReason`).

The DEK never encrypts a file itself: each purpose (documents, the manifest, assets, thumbnails, cloud tokens) gets its own HKDF subkey, and every file's AAD names the vault, the purpose and the file (`VaultCipher`). A ciphertext moved, renamed or copied from another vault fails to decrypt.

```typescript
// Create a new vault with passphrase
await vault.initializeVault({ type: 'passphrase', passphrase: 'correct horse battery staple' });

// Unlock an existing passphrase vault
await vault.initializeVault({ type: 'passphrase', passphrase: 'correct horse battery staple' });

// Join a shared vault. The recipient's device makes its key and shows the request…
const request = await vault.createJoinKey('recipient passphrase');
const text = encodeShareText(buildJoinRequest({ key: request.publicKey }));
// …the owner turns it into a slot and sends back the invite…
const { slotId } = await vault.createInvite(parseJoinRequest(text), { role: 'reader' });
// …and the recipient's device opens the slot with its key.
await vault.initializeVault({ type: 'recipient', passphrase: 'recipient passphrase', slotId, ownerKeyFingerprint });
```

### vault.json format

`vault.json` is plaintext — it is what holds the wrapped keys — and lives in the vault folder and in every backup. Format 4, the only one this build opens (specified in [docs/vault.md](docs/vault.md)):

```jsonc
{
  "version": 4,
  "id": "6f1c…",            // stable vault identity, fixed at creation; part of every AAD
  "keyId": "k-9a0b…",       // names the DEK every live slot wraps; changes on revoke
  "retiredKeys": [{ "id": "k-…", "wrappedDek": { … }, "retiredAt": "…" }], // earlier DEKs, under the current one
  "name": "Tax Papers",     // label only; "renamedAt" stamps the last rename
  "type": "dox",            // optional, 'dox' | 'pix'
  "ownerKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "metaSig": "…",           // owner signature over id, keyId, name, renamedAt, type, ownerKey, retiredKeys
  "keys": [                 // every slot signed by the owner; revoked ones stay as signed tombstones
    { "id": "…", "kind": "passphrase", "role": "owner", "kdf": "ARGON2ID",
      "memoryKiB": 65536, "passes": 3, "parallelism": 1, "saltB64": "…",
      "wrappedDek": { … }, "wrappedSigningKey": { … }, "createdAt": "…", "sig": "…" },
    { "id": "…", "kind": "recipient", "role": "reader", "kdf": "ECDH-P256",
      "recipientKey": { … }, "ephemeralKey": { … }, "saltB64": "…", "wrappedDek": { … },
      "createdAt": "…", "label": "Ann", "sig": "…" }
  ]
}
```

Of two copies with different key ids, the one whose `retiredKeys` names the other's key id wins whole; two that do not know each other's key are refused.

Nothing is taken on trust. A device checks `vault.json` against the owner key it trusts — derived from the owner's own slot, or pinned when a recipient joined (checked against the fingerprint in the invite QR code) — and drops every unsigned slot or tombstone. A stripped or forged copy can neither lock the owner out nor promote a recipient.

Compatibility:

- **Formats 1–3** are no longer opened: unlocking throws `VaultFormatUnsupportedError`, and nothing is written.
- **Newer formats** are listed, but unlocking throws `VaultVersionError` ("update the app"), and the merge refuses them, so an older build never rewrites a newer file.
- Read a vault's id with `vaultIdOf(info)`, never off the file directly.

## Reactive state

`VaultService` exposes Angular signals for reactive UI binding:

| Signal | Type | Description |
|---|---|---|
| `vault` | `Signal<Vault \| null>` | Currently active vault |
| `masterKey` | `Signal<CryptoKey \| null>` | Non-null exactly while a vault is unlocked; encrypt through the service |
| `role` | `Signal<VaultRole>` | `'owner'` \| `'writer'` \| `'reader'` — what the slot that opened the vault may do |
| `invites` | `Signal<RecipientKeySlot[]>` | Everyone the open vault was shared with, revoked ones included |
| `lockReason` | `Signal<'access-ended' \| 'key-changed' \| null>` | Why the vault locked itself, if it did |

Vaults on this device are listed with `listVaults()` (a method, not a signal).

`BackupService` exposes backup state:

| Signal | Type | Description |
|---|---|---|
| `freshness` | `Signal<BackupFreshness>` | Whether the backups are up to date, and since when they are not |
| `providerStates` | `Signal<ProviderBackupState[]>` | Status and last backup time per destination |
| `isBackingUp`, `backupProgress` | `Signal<boolean>`, `Signal<number \| null>` | The run in progress |
| `syncReports`, `needsAttention` | `Signal<Record<string, SyncReport>>`, `Signal<boolean>` | What the last run trashed, rejected, held back, or did not start because of its limit |
| `localChanges`, `indexUploads` | `Signal<number>` | Counters that go up with a change of the vault, and with an uploaded index |
| `isOffline` | `Signal<boolean>` | Connectivity |

## Storage providers

### Native folder (primary in Capacitor and Electron)

A vault is an ordinary folder on disk, in `Documents/LOX` unless the user picks another place (desktop). Electron apps supply the file access through a preload bridge, `window.nativeFs` (`NativeFsBridge`).

### OPFS (primary in the browser)

The browser's Origin Private File System: no prompts, no network. The library asks for persistent storage (`navigator.storage.persist()`), but a browser may still evict it, so attach a backup.

### Local folder (backup, browser only)

A folder the user picks with `showDirectoryPicker()`. Needs a user gesture, and permission again in each session.

### Google Drive, Dropbox, OneDrive (backup)

Sign-in uses OAuth 2 with PKCE. The refresh token is stored on the device, encrypted with a key of the vault. Backups go into a destination folder the user picks or creates, one subfolder per vault. Sharing a vault from within the app needs Google Drive or Dropbox.

### Custom providers

Implement the `StorageProvider` interface:

```typescript
import { StorageProvider, ProviderConfig } from '@birch-ave/encrypted-storage';

export class MyProvider implements StorageProvider {
  readonly type = 'my-backend';
  readonly displayName = 'My Backend';
  readonly crossDevice = true; // can restore a vault on a new device

  async connect(): Promise<FileSystemDirectoryHandle> { /* ... */ }
  async restore(config: ProviderConfig): Promise<FileSystemDirectoryHandle> { /* ... */ }
  serialize(handle: FileSystemDirectoryHandle): ProviderConfig { /* ... */ }
  isSameVault(a: ProviderConfig, b: ProviderConfig): boolean { /* ... */ }
  async deleteVaultData(config: ProviderConfig): Promise<void> { /* ... */ }
}
```

Register it with `inject(StorageService).register(new MyProvider())`. The interface's optional methods add browsing, destinations and sign-out.

## Security model

The full specification — primitives, key hierarchy, the byte layout of every file and [what is not protected](docs/vault.md#what-is-not-protected) — is in [docs/vault.md](docs/vault.md). This table is about folder vaults (`VaultService`).

| Aspect | Detail |
|---|---|
| Data key | Random AES-256 DEK per vault, wrapped once per key slot |
| Key derivation | Passphrase slot: Argon2id (64 MiB, 3 passes, bounds-checked), 32-byte random salt. Recipient slot: ECDH P-256 with a one-time key, then HKDF-SHA256 |
| Encryption | AES-256-GCM, 12-byte random IV per operation, one HKDF subkey per purpose, AAD = vault id + purpose + file |
| Integrity of vault.json | Every slot and the descriptive fields signed by the owner (ECDSA P-256); unsigned entries are dropped |
| Verification | AES-GCM authentication of the wrapped DEK |
| Key handling | The DEK's `CryptoKey` is non-extractable, but its raw bytes are held in memory while unlocked (needed to wrap new slots). Both are dropped on lock |
| Token storage | Cloud refresh tokens encrypted with the vault's token subkey, device-local |
| Sync manifest | Per-device state stored in IndexedDB, not inside the vault; never synced |

**The single-file vault is weaker against guessing.** `LocalFileVault` derives its key with PBKDF2-SHA256 (600,000 iterations), which graphics cards attack far more cheaply than Argon2id, so it needs a stronger passphrase. It also does not normalise the passphrase: one with accents or umlauts, typed on macOS and on Windows, can give two different keys. Its 12-word recovery phrase opens the vault like the passphrase does. See [Single-file vault](docs/vault.md#single-file-vault).

## Public API

`src/public-api.ts` lists every export. The main ones:

- `VaultService` - vault lifecycle, encrypted read/write, backups, sharing, quick unlock
- `BackupService` - backup state
- `StorageService` - registry of storage providers
- `provideEncryptedStorage` - configuration
- `buildJoinRequest`, `parseJoinRequest`, `buildInvite`, `parseInvite`, `encodeShareText`, `recipientCheckCode` - the two messages of a share
- `LocalFileVault`, `VAULT_IO`, `LOCAL_FILE_VAULT_CONFIG` - the single-file vault
- `CryptoService`, `entropyToMnemonic`, `mnemonicToEntropy` - low-level helpers
- `VaultTamperedError`, `VaultVersionError`, `VaultFormatUnsupportedError`, `VaultAccessEndedError`, `ReadOnlyVaultError` - errors worth telling apart

## Checking a vault without this library

[`tools/lox-decrypt.mjs`](tools/lox-decrypt.mjs) is a single script that opens a folder vault and decrypts its documents. Next to the documents it writes the decrypted index, and it puts deleted documents, the sync trash, conflict copies and unfinished saves into folders of their own; every file it did not read is listed with the reason. It needs Node 20 or later, and `hash-wasm` only before Node 24.7. It shares no code with the library; the tests run it against vaults the library wrote.

## Contributing, security, licence

- Report vulnerabilities privately: [SECURITY.md](SECURITY.md)
- Building, tests and pull requests: [CONTRIBUTING.md](CONTRIBUTING.md)
- [Apache License 2.0](LICENSE). It does not cover the LOX name and logo; see [NOTICE](NOTICE).
