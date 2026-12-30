# LOX vault format

This document describes how `@birch-ave/encrypted-storage` encrypts a vault: the
cryptographic primitives, how keys are derived and wrapped, and the exact
layout of every file it writes. It is written so that someone can audit the
design, or decrypt their own vault without LOX, from this page alone.

The library has two vault formats:

- **Folder vault, format 4** (`VaultService`): a directory holding `vault.json`
  and one encrypted file per document. This is what the LOX app uses, what gets
  backed up to Google Drive / Dropbox / OneDrive, and what can be shared. Most
  of this document is about it.
- **Single-file vault, format 1** (`LocalFileVault`, entry point
  `@birch-ave/encrypted-storage/local-file-vault`): one file holding a header and a single
  encrypted body, for desktop apps that store one vault file. See
  [Single-file vault](#single-file-vault).

**Notation.** `‖` is concatenation. `b64` is standard Base64 with padding;
`b64url` is the URL-safe alphabet without padding. Strings are UTF-8. "Random"
means `crypto.getRandomValues`. Every primitive is WebCrypto, except Argon2id,
which comes from `hash-wasm`.

## Security

### Who it protects against

| Attacker | Has | What the format guarantees |
|---|---|---|
| Someone with a copy of the vault (stolen backup, cloud provider) | All files, no secret | Learns nothing but [metadata](#what-is-not-protected); must brute-force an Argon2id passphrase |
| Cloud-side writer (compromised cloud account, other members of a shared folder) | Write access to the folder, no key | Cannot change, swap, move or forge any file undetected; cannot add, remove or alter key slots |
| Reader or writer recipient | The data key | Cannot become owner, issue invites or revoke anyone |
| Revoked recipient | An old data key | Cannot read anything written after the revocation (but see [What is not protected](#what-is-not-protected) if they can still write to the folder) |

Out of scope: malware on the user's own device, and a writer recipient deleting
documents (a writer may legitimately delete; the sync engine's local trash makes
that recoverable).

### Primitives

| Use | Primitive | Parameters |
|---|---|---|
| Encryption (AEAD) | AES-256-GCM | 96-bit random IV per encryption, 128-bit tag |
| Passphrase → key | Argon2id (v1.3) | 64 MiB, 3 passes, 1 lane, 32-byte random salt, 32-byte output |
| Key → subkeys | HKDF-SHA256 | Domain-separated by `info`, see below |
| Owner signatures | ECDSA P-256, SHA-256 | Signature is raw `r ‖ s` (64 bytes), b64 |
| Sharing | ECDH P-256 | One-time ephemeral key per wrap |
| Fingerprints, check codes | SHA-256 | Truncated, see [Sharing](#sharing) |

**AES-256-GCM.** Every IV is 12 random bytes. With random IVs a single key
should not seal more than about 2³² messages. That is far beyond what a
document vault writes, and the bound is per *subkey*: each
[purpose](#subkeys-and-binding) has its own key, and the data key itself is
replaced whenever a recipient is revoked.

**Argon2id.** Memory-hard, so a GPU gains little over the phone that set the
passphrase. The default cost is about 0.5 s in desktop Chrome. The cost is
stored in each slot, so it can be raised for new slots without a format change.
Passphrases are normalised to Unicode NFC first, so the same passphrase typed on
macOS and Windows derives the same key. A slot's stored cost is only run if it
lies within bounds, so a tampered slot can neither make cracking cheap nor hang
the device:

| Parameter | Minimum | Maximum |
|---|---|---|
| `memoryKiB` | 1024 (1 MiB) | 262144 (256 MiB) |
| `passes` | 1 | 10 |
| `parallelism` | 1 | 4 |

**ECDSA P-256** rather than Ed25519, because P-256 is in WebCrypto everywhere
LOX runs, including older Android WebViews.

**HKDF uses.** Every HKDF call has its own `info`, so no two derivations can
yield the same key:

| `info` | Input key | Salt | Result |
|---|---|---|---|
| `lox/4/doc`, `lox/4/manifest`, `lox/4/assets`, `lox/4/token`, `lox/4/thumb`, `lox/4/file` | DEK | 32 zero bytes | One AES-256-GCM subkey per purpose |
| `lox/4/recipient-ecdh` | ECDH shared secret (32 bytes) | Slot's `saltB64` (32 random bytes) | KEK of a recipient slot |
| `lox/4/retired-key/<keyId>` | Current DEK | 32 zero bytes | KEK of one [retired key](#retired-keys) |

### Encryption

#### Data key

Every vault has one random 256-bit **data key (DEK)**. It is never derived from
a secret, so changing a passphrase or adding a member never re-encrypts a file.
Each way into the vault is a **key slot** in `vault.json` holding the DEK wrapped
by a key of its own (as in LUKS):

- **Owner slot** (`kind: "passphrase"`): Argon2id turns the owner's passphrase
  into a key-encryption key (KEK). It wraps the DEK *and* the owner's private
  signing key. The signing key is deliberately not wrapped by anything derived
  from the DEK, because recipients hold the DEK.
- **Recipient slot** (`kind: "recipient"`): the DEK wrapped to a P-256 public key
  that the recipient's device generated (see [Sharing](#sharing)). Only the
  device holding the private key can open it.

A wrong secret fails AES-GCM authentication on every slot it is tried against;
that failure is the "wrong passphrase" answer.

The DEK is named by `keyId` (`k-` followed by 32 random hex digits). It changes
only when the owner revokes a recipient.

#### Subkeys and binding

The DEK never encrypts a file itself. HKDF expands it into one subkey per
**purpose**, and every encrypted file carries additional authenticated data
(AAD) naming the vault, the purpose and the file. A ciphertext that is moved,
renamed, relabelled or copied from another vault fails authentication instead
of decrypting as the wrong thing.

| Purpose | Byte | Used for | Identity in the AAD |
|---|---|---|---|
| `doc` | 1 | `docs/<id>.enc`, the documents | The document id `<id>` |
| `manifest` | 2 | `manifest.enc`, the document index | `manifest.enc` |
| `assets` | 3 | `assets.enc` | `assets.enc` |
| `token` | 4 | Cloud refresh tokens, device-local | none (see [Device-local state](#device-local-state)) |
| `thumb` | 5 | Thumbnail cache, device-local | The item id |
| `file` | 6 | Any other top-level `*.enc` | The file name |

The file layout is in [Encrypted files](#encrypted-files).

#### Retired keys

Revoking a recipient moves the vault to a new DEK: *new key for new data*.
Nothing is re-encrypted. The old DEK is kept in `retiredKeys`, wrapped under a
key derived from the new DEK, so whoever holds the current DEK can still read
everything written before. Files carry no key id; a reader tries the current
subkey first, then each retired one, newest first. AES-GCM tells a wrong key
apart reliably.

#### Integrity

`vault.json` is plaintext: it has to be read before anything is unlocked.
Nothing in it is taken on trust.

- The owner has an ECDSA P-256 key pair. The public half is `ownerKey`; the
  private half is wrapped in the owner slot.
- The owner signs **every key slot**, live or tombstoned, and the **descriptive
  fields** (`metaSig`: id, key id, name, rename time, type, owner key, retired
  keys).
- A device checks `vault.json` against the owner key **it** trusts, never the one
  the file names:
  - an owner device takes it from its own slot: whatever the passphrase opens
    is genuine, and the signing key inside yields the owner key;
  - a recipient device checks the key in `vault.json` against the fingerprint
    in the invite on first join, then pins it.

  Both pin the key per vault id on the device.
- A file whose `ownerKey` differs from the trusted key, or whose `metaSig` does
  not verify, is refused. Slots without a valid signature are **dropped**. So a
  cloud-side writer can neither add a slot, nor tombstone the owner's slot, nor
  promote a reader.
- If an owner unlocks a `vault.json` that someone altered or re-signed with a key
  of their own, the owner's device drops the foreign entries and writes the file
  back signed with the real key. The file it writes always holds an owner slot
  the passphrase opens.

Every encrypted file is authenticated by AES-GCM, with the AAD binding it to its
vault, purpose and identity.

#### What is not protected

- **Metadata.** `vault.json` shows the vault name and type, how many members
  there are, their labels and roles, and when slots were created and revoked.
  The folder shows how many documents there are, their ids, their sizes and
  modification times.
- **Rollback of a single document.** An older version of `docs/<id>.enc` still
  decrypts as `<id>`. The sync engine keeps the vault's copy of a document when
  both sides changed, and merges the index files so a rollback cannot drop
  entries, but the format itself carries no version.
- **Rollback of `vault.json`.** Sync merges any copy monotonically (revocations
  and key changes only move forward), so a rolled-back *backup* changes nothing
  on a device that has the vault. Two cases are not covered. A fresh device
  restoring from a backup sees whatever validly signed copy that backup holds.
  And in a vault folder that another program syncs (Syncthing, a cloud
  provider's desktop client), someone with write access can put an older signed
  `vault.json` in place while the vault is locked. The device pins the owner
  key, not the key generation, so it opens the older one, and what it writes
  then is under a key that a since-revoked recipient may hold. A device that has
  had the vault open notices when only `vault.json` was put back, since its copy
  in `.lox-copies/` is then ahead of the file, and takes over what the copy has
  (see [Damaged files](#damaged-files)). That covers a sync program or a restored
  backup of the folder. It does not stop someone who puts back both files.
  There is deliberately no version counter: vaults are edited on several devices
  at once and merged, and a copy with a higher number but less in it would block
  that merge.
- **Rollback for a reader.** A reader's device takes the owner's index files as
  they are, so an older copy put into the backup hides newer entries from the
  reader until the owner's device syncs again.
- **Reader vs. writer.** Both roles hold the DEK and can technically encrypt.
  Read-only is enforced by the app and by the cloud provider's folder
  permissions, not cryptographically. Neither role can sign, so neither can
  touch `vault.json`.
- **A revoked recipient** keeps whatever DEK and files they already had. Files
  under a retired DEK stay readable, and nothing tells an old one from one
  sealed with that DEK today. So a revoked recipient who can still *write* to
  the folder can plant or replace files that members accept. Take away their
  folder access when you revoke them.
- **Descriptive fields after a repair.** When `metaSig` does not verify and the
  copy in `.lox-copies/` cannot stand in (see [Damaged files](#damaged-files)), the
  owner's device signs the name, type, key id and retired keys as it finds them.
  A backup has no `.lox-copies/`, so there it has no other copy to compare with.
- **`version`** is not signed. Changing it only makes devices refuse to open the
  vault.
- **Memory.** While a vault is unlocked, the raw DEK, the retired DEKs, the
  secret that unlocked it and (for the owner) the private signing key are held
  in JavaScript memory, because they are needed to wrap new slots and to follow
  a re-key. They are dropped on lock. A recipient key made for a join request
  stays usable without its passphrase until the next lock. The `CryptoKey` subkeys are
  non-extractable.

### Overview

```
 passphrase ──NFC──► Argon2id(salt, cost) ──► KEK ─┬─► AES-GCM-unwrap ──► DEK ◄─┐
                                                   └─► AES-GCM-unwrap ──► owner signing key (ECDSA P-256)
                                                                                  │
 recipient passphrase ─► Argon2id ─► AES-GCM-unwrap ─► recipient private key      │
        ECDH(private key, slot.ephemeralKey) ─► HKDF(salt, "lox/4/recipient-ecdh") ─► KEK ─► AES-GCM-unwrap ─┘

 DEK ──HKDF("lox/4/<purpose>")──► subkey ──AES-256-GCM(iv, AAD = header ‖ vaultId ‖ 0x00 ‖ identity)──► file
 DEK ──HKDF("lox/4/retired-key/<id>")──► AES-GCM-unwrap ──► retired DEK ──► its subkeys (read only)

 owner signing key ──ECDSA──► slot.sig, metaSig   (checked against the pinned owner key)
```

## Format

### Folder layout

```
<vault>/
  vault.json          plaintext JSON: identity, owner key, key slots
  manifest.enc        document index           (purpose manifest)
  assets.enc          app assets index         (purpose assets)
  <name>.enc          other app files          (purpose file)
  docs/<id>.enc       one file per document    (purpose doc)
  .lox-trash/         local trash of the sync engine; never backed up
    <run>/<path>                  a file as it was at <vault>/<path>
  .lox-copies/        second copies of the key files; never backed up
    vault.json                    the same as <vault>/vault.json
    manifest.enc.<YYYY-MM-DD>     manifest.enc as last saved that day, seven at most
    share-key-<check code>.json   a recipient's share key; only on the recipient's device
  <name>.tmp-<a>-<b>  a save that has not finished, next to the file it is for
```

The files in `.lox-copies/` are byte for byte what the vault held: a copy of the
index still has `manifest.enc` as its identity in the AAD. The copy of the current
day is written after every save, once `manifest.enc` itself is complete. See
[Damaged files](#damaged-files) and [Share key](#share-key).

What `manifest.enc` and `assets.enc` contain is up to the app; to the library
they are encrypted, gzip-compressed UTF-8 JSON (see
[Encrypted files](#encrypted-files)). What the LOX app keeps in `manifest.enc` is in
[The index of the LOX app](#the-index-of-the-lox-app). Backups hold the same files
under the same names. A backup that holds any other file is rejected on sync.

**Trash.** A sync that removes a file from the vault, or replaces one with the
backup's copy, first puts the vault's file into `.lox-trash/<run>/<path>`. `<run>`
is the time the run started, in milliseconds since 1970 as a decimal number, and
`<path>` is where the file was: a document is at `.lox-trash/<run>/docs/<id>.enc`.
The files are unchanged, so each decrypts as what it was at `<path>`. A run that
replaces the backup's copy of a file with the vault's, because both had changed
and they cannot be merged, puts the backup's copy there the same way. A later run
deletes the folder of a run once it is 30 days old: by its name, by when a run
first saw it, and by the modification time of every file in it. All three have to
be that old, and nothing is deleted while the clock is behind any of them.
Nothing else reads the trash.

**Unfinished saves.** A file is saved by writing `<name>.tmp-<a>-<b>` next to it
(two decimal numbers that only make the name unique) and then renaming that over
`<name>`. A save that was cut short can leave the temporary file behind. It is
either incomplete, and then does not open, or complete, and then it is `<name>`
as it was about to be: it decrypts under the identity of `<name>`. On some phones
the rename removes `<name>` first, so that after a cut the complete temporary
file is the only one there is. LOX then puts it back for `vault.json`,
`manifest.enc` and `assets.enc` when it next reads the file. A reader that finds
an index missing takes the newest temporary file of it that opens: it is later
than any copy in `.lox-copies/`. A missing `vault.json` is another matter: a
temporary file left by an old save can hold a passphrase or a key that has been
replaced since. LOX therefore [merges](#merging-two-copies-of-vaultjson) the copy
in `.lox-copies/` with every complete temporary file, so that the later key and
the later passphrase win, and removes temporary files older than `vault.json`
after every save of it. A simpler reader takes the copy, which follows every
change, and a temporary file only when there is no copy.

**Conflict copies.** A program that syncs the folder itself, such as Syncthing,
keeps the losing version of a file that changed on two devices as
`<stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<device><.ext>`. LOX names a damaged
`vault.json` or `manifest.enc` it sets aside the same way, with `LOX` for the
device (see [Damaged files](#damaged-files)). Such a file is unchanged but for its
name: it decrypts under the identity of the file it is a copy of, so
`docs/<id>.sync-conflict-….enc` as the document `<id>` and
`manifest.sync-conflict-….enc` as `manifest.enc`.

The desktop programs of cloud drives name theirs differently, by adding to the
stem: ` (…)` (Dropbox: `manifest (Ann's conflicted copy 2026-09-02).enc`, in the
user's language; Google Drive: `manifest (1).enc`), `[…]`, `-<COMPUTER>` in
capitals (OneDrive: `manifest-DESKTOP-4KJ2L1M.enc`), ` <number>` (iCloud Drive),
or a separator and text that says `conflict`. LOX takes such a name for a
conflict copy only of `vault.json`, `manifest.enc`, `assets.enc` and a document
whose `<id>` is a UUID. LOX merges the conflict copies of `vault.json` and the
indexes into the file and then removes them. A copy that does not open is left
where it is.

### vault.json

```jsonc
{
  "version": 4,
  "id": "6f1c2a7e-0b39-4c4e-9a51-3d2f0c8e9b17",
  "keyId": "k-9a0b3c4d5e6f708192a3b4c5d6e7f809",
  "retiredKeys": [
    {
      "id": "k-1f2e3d4c5b6a79880716253443526170",
      "wrappedDek": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
      "retiredAt": "2026-12-06T10:15:00.000Z"
    }
  ],
  "name": "Tax Papers",
  "renamedAt": "2026-12-01T08:00:00.000Z",
  "type": "dox",
  "ownerKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "metaSig": "…",
  "keys": [
    {
      "id": "0d6b…",
      "kind": "passphrase",
      "role": "owner",
      "kdf": "ARGON2ID",
      "memoryKiB": 65536,
      "passes": 3,
      "parallelism": 1,
      "saltB64": "…",
      "wrappedDek": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
      "wrappedSigningKey": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
      "createdAt": "2026-11-30T09:00:00.000Z",
      "sig": "…"
    },
    {
      "id": "a41e…",
      "kind": "recipient",
      "role": "reader",
      "kdf": "ECDH-P256",
      "recipientKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
      "ephemeralKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
      "saltB64": "…",
      "wrappedDek": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
      "createdAt": "2026-12-02T14:30:00.000Z",
      "label": "Ann",
      "sig": "…"
    }
  ]
}
```

| Field | Type | Meaning |
|---|---|---|
| `version` | number | Format, `4`. |
| `id` | string | Random UUID, fixed at creation, identical in every copy. Part of every AAD. Identifies the vault; the name never does. |
| `keyId` | string | Names the current DEK. Changes when the owner revokes a recipient. |
| `retiredKeys` | array, optional | Earlier DEKs, newest first. See [Retired keys](#retired-keys-1). |
| `name` | string | Display name. |
| `renamedAt` | ISO time, optional | Last rename; the later one wins when two copies merge. |
| `type` | `"dox"` \| `"pix"`, optional | App mode; absent means `"dox"`. |
| `ownerKey` | JWK | The owner's public ECDSA key: `kty`, `crv`, `x`, `y` (b64url, 32 bytes each). |
| `metaSig` | b64 | Owner signature over the descriptive fields. |
| `keys` | array | The key slots, sorted by `createdAt`. Revoked slots stay as tombstones. |

#### AES-GCM envelope

Keys inside `vault.json` (and the device-local secrets) are wrapped into a JSON
envelope, with no AAD:

```json
{ "v": 1, "algo": "AES-GCM", "iv": "<b64, 12 bytes>", "data": "<b64, ciphertext ‖ 16-byte tag>" }
```

#### Signatures

A signature covers the **canonical JSON** of a value: object keys sorted by
UTF-16 code unit at every level, no whitespace, members whose value is
`undefined` left out, otherwise exactly `JSON.stringify`. The UTF-8 bytes of that
string are signed with ECDSA P-256 / SHA-256; the signature is the 64-byte raw
`r ‖ s` (WebCrypto's format, not DER), b64.

A **slot** signature (`sig`) covers:

```jsonc
{ "t": "lox/4/slot", "vault": <id>, "keyId": <keyId>, "slot": <the slot without "sig"> }
```

So a slot is bound to its vault and to the DEK generation; a re-key re-signs
every slot.

The **descriptive** signature (`metaSig`) covers:

```jsonc
{
  "t": "lox/4/meta",
  "vault": <id>,
  "keyId": <keyId>,
  "name": <name>,
  "renamedAt": <renamedAt or null>,
  "type": <type or "dox">,
  "ownerKey": { "kty": "EC", "crv": "P-256", "x": <x>, "y": <y> },
  "retiredKeys": <retiredKeys or []>
}
```

#### Key slots

Fields every slot has:

| Field | Meaning |
|---|---|
| `id` | Random UUID. Names the slot in an invite and in a revocation; kept across a re-key. |
| `kind` | `"passphrase"` (owner) or `"recipient"` |
| `role` | `"owner"` for passphrase slots; `"reader"` or `"writer"` for recipient slots |
| `createdAt` | ISO time |
| `revokedAt` | ISO time; present only on tombstones |
| `sig` | Owner signature, see above |

##### Passphrase (owner) slot

| Field | Meaning |
|---|---|
| `kdf` | `"ARGON2ID"` |
| `memoryKiB`, `passes`, `parallelism` | Argon2id cost, within the bounds above |
| `saltB64` | 32 random bytes |
| `wrappedDek` | Envelope: the 32 raw DEK bytes |
| `wrappedSigningKey` | Envelope: UTF-8 JSON `{"kty":"EC","crv":"P-256","x":…,"y":…,"d":…}`, the owner's private key |

`KEK = Argon2id(NFC(passphrase), salt, memoryKiB, passes, parallelism, 32 bytes)`,
used as an AES-256-GCM key for both envelopes.

A vault can hold several live owner slots for a moment (a passphrase changed on
one device while another was offline). They are tried newest first.

##### Recipient slot

| Field | Meaning |
|---|---|
| `kdf` | `"ECDH-P256"` |
| `recipientKey` | The recipient device's public key (JWK, from the join request) |
| `ephemeralKey` | The owner's one-time public key for this wrap |
| `saltB64` | 32 random bytes |
| `wrappedDek` | Envelope: the 32 raw DEK bytes |
| `label` | Optional; who the slot was issued to |

```
shared = ECDH(recipient private key, ephemeralKey)            (256 bits)
KEK    = HKDF-SHA256(shared, salt = saltB64, info = "lox/4/recipient-ecdh")
DEK    = AES-256-GCM-decrypt(KEK, wrappedDek)
```

##### Tombstones

A revoked slot keeps only `id`, `kind`, `role`, `createdAt`, `revokedAt`, and for
recipients `label` and the public `recipientKey` (so the recipient's device can
say "access ended" rather than "wrong passphrase"). Nothing in it unwraps the
DEK. It is signed like a live slot. Slots are tombstoned rather than removed
because copies of `vault.json` merge by union: a deleted slot would come back
with the first older copy, while a tombstone only ever spreads.

#### Retired keys

| Field | Meaning |
|---|---|
| `id` | The `keyId` the vault had while this DEK was current |
| `wrappedDek` | Envelope: the 32 raw bytes of that DEK |
| `retiredAt` | ISO time |

`KEK = HKDF-SHA256(current DEK, salt = 32 zero bytes, info = "lox/4/retired-key/" ‖ id)`.

Each re-key re-wraps the whole list under the new DEK, so only the current DEK
is ever needed to read it.

### Encrypted files

Every `*.enc` file in the vault, and every thumbnail, has one layout:

```
offset  length  content
0       4       "LOX" 0x04          (4C 4F 58 04)
4       1       purpose byte        (see the table above)
5       12      IV
17      n       AES-256-GCM ciphertext
17+n    16      GCM tag
```

```
key = HKDF-SHA256(DEK, salt = 32 zero bytes, info = "lox/4/" ‖ purpose)
AAD = bytes[0..5] ‖ UTF-8(vaultId ‖ 0x00 ‖ identity)
```

The 5-byte header is part of the AAD, so the purpose byte cannot be changed
either. The identity is the one in the [purpose table](#subkeys-and-binding).
The plaintext of a document is its original bytes; the plaintext of
`manifest.enc`, `assets.enc` and other `*.enc` files written through
`writeEncrypted` is UTF-8 JSON, gzip-compressed (RFC 1952). The manifest is
rewritten and uploaded whole on every change, and its repetitive JSON shrinks
to a fraction. A reader treats a plaintext that does not start with the gzip
magic `1F 8B` as uncompressed UTF-8 JSON, as builds before December 2026 wrote
it; JSON text cannot start with `1F`.

### Merging two copies of vault.json

Backups carry `vault.json`, so two devices can hold different copies. Each copy
is first checked against the trusted owner key; a copy that fails contributes
nothing.

- **Same `keyId`:** the key slots are unioned by `id`. A tombstone beats a live
  slot; of two tombstones the earlier `revokedAt` wins. The name (with its
  `metaSig`, and the other fields that signature covers) comes from the copy
  with the later `renamedAt`. The merge is monotonic, so every device converges.
- **Different `keyId`:** the copy whose `retiredKeys` names the other's `keyId`
  is the later generation and wins whole. Two copies that do not know each
  other's key are refused and left as they are.
- **Newer `version`:** never merged or rewritten.

The same check and merge apply when a user restores a backup of a vault that is
already on the device. Before the first unlock there, no owner key is pinned,
and the one the local copy names is used.

A sync never copies one `vault.json` over another. Where vault and backup differ,
the two are merged by these rules, so a device that is behind takes the later
generation from the backup and does not put its older one back.

A backup that has lost `vault.json` is treated as a new, empty one. One that has
lost only an index file (`manifest.enc`, `assets.enc`) gets it back: a vault
never deletes its index, so its absence is never taken as a deletion. The same
holds for every file but a document: only a document that an index marks as
deleted (see [The index of the LOX app](#the-index-of-the-lox-app)) is removed
from the other side, also when the user confirms a mass deletion.

### Compatibility

- `version` 4 is the only format this build opens or writes.
- Formats 1–3 are refused (`VaultFormatUnsupportedError`); nothing is written.
- A newer format is listed, but unlocking throws `VaultVersionError` ("update the
  app"), and sync never rewrites it.

## Procedures

### Unlocking as the owner

1. Parse `vault.json`; require `version == 4` and the fields `id`, `keyId`,
   `ownerKey`, `keys`.
2. For each live passphrase slot, newest `createdAt` first, signed or not:
   1. Skip it unless `kdf == "ARGON2ID"` and the cost is within bounds.
   2. Derive the KEK and decrypt `wrappedDek` and `wrappedSigningKey`. On a GCM
      failure, try the next slot.
   3. The owner key is the public half of the unwrapped signing key.
3. Check `vault.json` against that owner key ([Integrity](#integrity)), and keep
   only the slots that verify.
   1. If the slot just opened does not verify, use a signed owner slot the
      passphrase opens instead, with the DEK from that one. If there is none,
      sign the opened slot again. Refuse it when a signed tombstone has its
      `id` (the passphrase was replaced), or when `retiredKeys` is not empty and
      none of them opens with its DEK (the slot is from an earlier generation).
   2. If the descriptive fields do not verify, sign them again. The vault `id`
      must be confirmed first, because under a wrong one no file opens: by a
      slot whose signature verifies, by the device's pin for that `id`, or by
      `manifest.enc` decrypting under it. Otherwise refuse the file and leave
      it as it is.
   3. If anything changed, write the file back.
4. Pin the owner key for `id` on the device. The vault is open by now: when the
   device's storage cannot be written, the unlock still succeeds.
5. [Open the retired keys](#retired-keys-1) with the DEK and derive the subkeys.

No slot opens: wrong passphrase. That is what a GCM failure says. When no key
could be derived at all, for example because the device has no memory for
Argon2id, nothing is known about the passphrase, and LOX reports that as an error
of its own (`KeyDerivationError`).

### Unlocking as a recipient

1. Take the trusted owner key from the device's pin. On first join, there is
   none: compute the fingerprint of `vault.json`'s `ownerKey` and require it to
   equal the invite's `ownerKey` fingerprint.
2. Check `vault.json` against the owner key; drop unsigned slots.
3. Find the live recipient slot (the invite's `slotId`, or any whose
   `recipientKey` matches one of the device's keys).
4. Open the device's stored recipient key with the recipient's passphrase
   (Argon2id, as for an owner slot; the envelope holds the private JWK).
5. Unwrap the DEK as in [Recipient slot](#recipient-slot).

If the device's key appears only in a tombstone, access has ended.

Every unlock keeps the recipient key and the owner key in both places: on the device
and in the [share key](#share-key) file. When the device has lost its own (the app's
storage was cleared, the app was reinstalled), the file stands in for both: steps 1 and
4 use what the passphrase opens in it.

### Reading a file

Derive the subkey of the file's purpose from the current DEK, check the 5-byte
header, and decrypt with the AAD above. On a GCM failure try the same purpose's
subkey of each retired DEK, newest first. If none opens the file, it is
corrupt, has been moved, or belongs to another vault.

A retired key whose `wrappedDek` does not open under the current DEK is left out,
and the rest are used: only the files written while that key was current are lost
with it.

The identity in the AAD is that of the place a file was written for, not of the
name it has now. A copy of a file under another name, in `.lox-copies/`, in
`.lox-trash/`, as a [conflict copy or an unfinished save](#folder-layout), opens
under the identity of the original.

### Damaged files

- **`vault.json`** that is not JSON or does not open and has an invalid
  signature is replaced by `.lox-copies/vault.json`, if that one's signatures are
  valid. There is one copy only, and it follows every change: an older one would
  still open with a replaced passphrase.
- **`vault.json`** that is missing is put together from the temporary files of
  unfinished saves and from `.lox-copies/vault.json`,
  [merged](#merging-two-copies-of-vaultjson) like the copies of two devices. No
  single one is taken: a temporary file left by an old save can hold a passphrase
  or a key that has been replaced since, and the copy can lack what a save that
  was cut short had just added. Where two of them cannot be merged, the newest
  temporary file goes before an older one and the copy comes last. The copy only
  counts when the folder holds `manifest.enc` or a document. Every write of
  `vault.json`, and every unlock, removes the temporary files of it that are
  older than the file.
- **`vault.json` that is behind its copy.** The copy is written after the file, so
  it only holds more than the file (a slot, a revocation, a later key) when the
  file was put back to an earlier state: by a program that syncs the folder, from
  a backup of the folder, or by hand. Unlocking merges the two, counting only
  what the owner signed, and writes the result to both. For a later key the
  credentials are tried against it first. When they do not open it, or when the
  copy revokes the slot that just opened the vault, both files stay as they are
  and the vault is open with what the file holds. The copy is never made equal to
  a file that has less: after a re-key it can be the only wrapped copy of the key
  that the documents written since are encrypted with. A passphrase that does not
  open the file is tried against the merge of file and copy; if that opens, the
  merge replaces the file, which is kept as a conflict copy.
- **`manifest.enc`** that is missing or does not open is replaced by what its
  copies that open say, merged like the versions of two devices (see
  [The index of the LOX app](#the-index-of-the-lox-app)). All of them, not the newest: the
  date in a copy's name is the clock's at the time, and one saved while the clock
  ran ahead would hide every later one. Every document in `docs/` that the result
  does not list, not even as deleted, gets an entry with a made-up name and an
  `updatedAt` of 1970, so the real entry wins should it turn up.
- **Documents that `manifest.enc` does not list.** The first time a session reads
  a `manifest.enc` that opens, every `docs/<id>.enc` that decrypts as `<id>` and
  that the index lists neither as there nor as deleted gets the same kind of
  entry, and the index is saved with them. Such a document was written but the
  save of the index that names it was cut short, or the index was replaced by one
  that did not know it. A reader's device shows the entries and saves nothing. A
  file that does not open gets no entry, stays where it is and is tried again at
  the next unlock.
- Only a file that is itself at fault is replaced: one that fails authentication
  or does not hold what it should. When decrypting fails for another reason, such
  as no memory for it, the file is left alone and the error is reported.
- The damaged file is kept as `<name>.sync-conflict-<date>-<time>-LOX.<ext>` and
  merged back if it ever opens: it can also be another device's version whose key
  has not arrived yet.

### Share key

`.lox-copies/share-key-<check code>.json` holds a recipient key as the device stores it
(`recipient-keys` in [Device-local state](#device-local-state)), and one more field. The
check code in the name is the recipient's, in lowercase and without spaces.

```jsonc
{
  "publicKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "kdf": "ARGON2ID", "memoryKiB": 65536, "passes": 3, "parallelism": 1, "saltB64": "…",
  "wrappedPrivateKey": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
  "createdAt": "2026-12-06T10:15:00.000Z",
  "ownerKeyEnvelope": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" }
}
```

`ownerKeyEnvelope` is the JSON `{ "vault": "<vault id>", "ownerKey": { … } }` under the same
KEK as the private key. Whoever can write to the folder but does not know the passphrase
can therefore not name another owner key, and an envelope for another vault is refused.

The file is never backed up, so neither the owner nor the cloud provider gets it. It is as
strong as the recipient's passphrase, like an owner slot is as strong as the owner's: with a
copy of the vault folder, the passphrase can be guessed offline.

### Creating a vault

Random DEK, new ECDSA owner key pair, random vault `id` and `keyId`; one owner
slot from the passphrase, signed; `metaSig` over the descriptive fields; write
`vault.json` and an empty `docs/`; pin the owner key.

### Restoring from a backup

The documents are copied first, then the indexes, and `vault.json` last. Until it is
there the folder is not a vault, so a restore that was cut off is never opened as one. A
file that arrives with another size than the backup lists for it stops the restore. The
next restore removes what it left, unless the folder holds `vault.json` or
`.lox-copies/`.

A restore never writes into a folder that already holds `vault.json`,
`manifest.enc` or a document: it is refused before anything is copied. Into a
folder that holds other files it copies, and when it fails there it removes only
what it added.

### Deleting a vault

Only the files in the [folder layout](#folder-layout) are removed, with their sync
conflict copies and unfinished saves. An `<name>.enc` other than the known ones counts
only if it starts with the header of an [encrypted file](#encrypted-files).
`vault.json` goes last, so an interrupted deletion can be repeated. Anything else in the
folder stays, and the folder itself is removed only when nothing is left in it.

### Changing the passphrase

A new owner slot (fresh salt) wrapping the same DEK and signing key is added, and
the slot that the old passphrase opened becomes a signed tombstone. No file is
re-encrypted.

### Revoking a recipient (re-key)

1. Generate a new DEK and `keyId`.
2. Wrap every remaining recipient slot to the same recipient key again (fresh
   ephemeral key and salt; same `id`, role, label, `createdAt`).
3. Create a new owner slot for the current passphrase. The revoked slots, and any
   owner slot the passphrase does not open, become tombstones.
4. Put the old DEK at the head of `retiredKeys` and re-wrap the whole list under
   the new DEK.
5. Sign every slot and `metaSig` with the new `keyId`.

#### Two keys at once

Two devices that revoke someone while apart each move the vault to a key of their own.
Then neither copy of `vault.json` lists the other's `keyId` in `retiredKeys`. Neither key
can win: whoever was revoked on one device may hold the other's. The owner's open vault puts
the copies together as soon as it meets both, in a backup, as a conflict copy, or in its
folder:

1. Check both copies against the owner key, and open an owner slot of each with the
   owner's passphrase. If either fails, change neither copy.
2. Generate a new DEK and `keyId`.
3. Put both DEKs and everything either copy had retired into `retiredKeys`, under the new DEK.
4. Merge the slots by `id`, a tombstone winning over a live slot. Wrap the live recipient
   slots for the new DEK, and replace the two owner slots with a new one.
5. Take the name with the later `renamedAt`. Sign everything with the new `keyId`.

Every other device sees a copy that retired its own key, and follows as after any re-key.
Until then a sync that cannot merge them leaves both as they are and uploads nothing: files
under one key are of no use next to a `vault.json` that holds the other. The same goes for
step 1 when the passphrase was changed on one device only. Setting it to the same one
on both lets them merge.

An open session on another device that receives the new `vault.json` tries its
unlock secret against the new slots, and locks itself if that fails.

## Sharing

Sharing is two messages, neither of them secret. An invite that itself opened the
vault would work for whoever intercepted it; here only the recipient's private
key does, and that never leaves their device. It is kept there in the app's storage and,
after the first unlock, next to the vault as the [share key](#share-key), both times
wrapped under the recipient's passphrase.

**Join request** (recipient → owner): the recipient's device generates an ECDH
P-256 key pair, stores the private half wrapped under a passphrase the recipient
chooses (Argon2id, as above), and shows:

```json
{ "v": 3, "t": "join", "key": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" }, "label": "Ann" }
```

**Invite** (owner → recipient), after the owner has added a recipient slot for
that key:

```json
{ "v": 3, "t": "invite", "provider": "google", "folderId": "…", "vaultName": "Tax Papers",
  "slotId": "a41e…", "ownerKey": "<owner key fingerprint, 32 hex digits>" }
```

Both travel as a QR code (the JSON) or as one line of text: `lox3` followed by
b64url of the JSON's UTF-8 bytes.

| Value | Computation |
|---|---|
| Owner key fingerprint | SHA-256 over the canonical JSON of `{crv, kty, x, y}`, first 16 bytes, lowercase hex |
| Recipient check code | SHA-256 over the canonical JSON of the recipient's `{crv, kty, x, y}`, first 6 bytes, uppercase hex in three groups of four (`1A2B 3C4D 5E6F`) |

Both screens show the check code. Equal codes mean the owner is wrapping the DEK
to the key the recipient made, not one swapped in on the way.

## Device-local state

Never synced, kept in IndexedDB (database `vault-db`, store `kv`) unless noted:

| Key | Content |
|---|---|
| `owner-key:<vault id>` | The pinned owner public key |
| `recipient-keys` | This device's recipient keys: `publicKey`, Argon2id cost and `saltB64`, `wrappedPrivateKey` (envelope of the private JWK), `createdAt` |
| `gdrive-tokens`, `dropbox-tokens`, `onedrive-tokens` | Cloud refresh tokens, each an [envelope](#aes-gcm-envelope) under the vault's `token` subkey (no AAD); re-stored under the current key after a re-key |
| sync manifests | Per-device sync state (hashes of the last synced files) |
| OPFS `pix-thumbs/<vault id>/<item id>.enc` | Thumbnail cache, in the [file layout](#encrypted-files) with purpose `thumb` |

**Quick unlock (PIN).** On Android and on desktop, the secret that unlocked the
vault can be stored for a PIN. The library never holds a PIN-wrapped secret: a
platform backend does (Android Keystore; Electron `safeStorage`, i.e. DPAPI on
Windows). It checks the PIN itself, counts an attempt before checking it, and
wipes the record after 5 wrong PINs. PINs have at least 4 characters. The web
and iOS builds offer no PIN. Changing the passphrase removes the PIN.

## Single-file vault

`LocalFileVault` stores a whole vault in one file chosen by the user. It is a
separate, simpler format.

```
offset  length  content
0       8       magic: app-specific ASCII (LOCAL_FILE_VAULT_CONFIG.formatMagic)
8       4       header length N, uint32 little-endian
12      N       header, UTF-8 JSON
12+N    rest    body: AES-256-GCM(DEK, iv = dataIvB64) of the UTF-8 JSON payload, ‖ tag
```

Header:

```jsonc
{
  "v": 1,
  "kdf": "PBKDF2",
  "iterations": 600000,
  "saltB64": "…",          // 32 random bytes
  "mnemSaltB64": "…",      // 32 random bytes
  "dekByPbkdf2": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
  "dekByMnemonic": { "v": 1, "algo": "AES-GCM", "iv": "…", "data": "…" },
  "dataIvB64": "…"         // IV of the body; new on every write
}
```

- `DEK`: 32 random bytes, wrapped twice.
- Passphrase KEK: PBKDF2-HMAC-SHA256(passphrase, salt, `iterations`, 256 bits).
  The passphrase is not NFC-normalised.
- Recovery KEK: 16 random bytes of entropy shown as a 12-word BIP-39 English
  mnemonic (4-bit SHA-256 checksum);
  `HKDF-SHA256(entropy, salt = mnemSalt, info = "dox-vault-master-v1")`.
  Recovering with the mnemonic re-wraps `dekByPbkdf2` under a new passphrase and
  new salt.
- The body is the app's key-value payload as JSON, encrypted with the DEK
  directly and no AAD. The key `__recoveryEntropyB64` in it holds the recovery
  entropy, so the phrase can be shown again from an unlocked vault.
- The header is not authenticated. Altering it can make the vault fail to open,
  but cannot reveal or change the body undetected.
- The DEK is the same for the life of the vault. Every write encrypts the whole
  payload again under a new `dataIvB64`.

### Files beside the vault

The vault is one file. Saving it leaves others next to it, all written by the
app's `VaultIO`; the names below are those of the tinyjs backend in
`vault-shell`.

| File | What it is |
| --- | --- |
| `<file>.bak` | The vault as it was before the last save, in the same format. It opens with the same passphrase or recovery phrase. |
| `<file>.tmp-<ms>-<n>` | A save in progress. One left behind by a crash is incomplete and can be deleted. |
| `<name>.damaged-<YYYYMMDD>-<HHMMSS>[-<n>].<ext>` | A vault file that did not open, kept as it was found. |
| `<name>.conflict-<YYYYMMDD>-<HHMMSS>[-<n>].<ext>` | A version of the vault that something else wrote while it was open in the app. A whole vault of its own; it opens like any other. |

`<name>.<ext>` is the vault's file name, so the last two keep its extension.
The app never deletes or overwrites a `damaged` or `conflict` file.

### Saving

1. Before writing, read the vault file and compare its SHA-256 with that of the
   bytes this session last read or wrote. If they differ, something else
   changed the file: keep it as a `conflict` file first. Nothing is merged; the
   file then holds this session's version and the user is told about the copy.
   Without a way to keep the copy, the save fails instead of overwriting.
2. Write the new bytes to a temporary file of a new name and flush it to disk
   (`fsync`, where the runtime has it).
3. Rename the current vault file to `<file>.bak`, replacing the previous backup.
   This step is skipped when the current file is the damaged one, so it never
   replaces a good backup.
4. Rename the temporary file to the vault's name.

A crash between steps 3 and 4 leaves no vault file, only the `.bak`, which then
opens in its place.

Locking saves what an earlier failed write left in memory, in a few attempts.
If that fails too, the vault stays open and `logout()` rejects with
`VaultSaveFailedError`; only `logout({ discardUnsaved: true })` locks without
those changes.

### Opening

Header and body are taken from one read of the file. The secret (passphrase or
recovery phrase) unwraps the DEK from the header, and the DEK must decrypt the
body to JSON.

When the file is missing, is not a vault, or its body does not decrypt, the
`.bak` is tried with the same secret. Because the DEK never changes, a DEK
from either header opens either body:

- file header damaged, file body intact: the DEK comes from the `.bak`, the
  payload from the file. Nothing is lost.
- file body damaged or file missing: the payload comes from the `.bak`. What
  the last save added is lost.

In both cases the damaged file is kept as a `damaged` file before the next save
replaces it, that save leaves the `.bak` alone, and the user is told
(`LocalFileVault.fileNotice`).

The outcomes are kept apart:

- `IncorrectPassphraseError`: the secret unwraps the DEK of neither file. Also
  when the file refuses the secret and only the `.bak` accepts it, unless both
  headers wrap the DEK under the same secret (same `saltB64` or same wrapped
  key). A passphrase replaced since the backup must not open it.
- `VaultDamagedError`: the secret is right, and no body decrypts.
- `VaultVersionError`: the file has a newer `v`. The backup is not tried.
- A file that is there but cannot be read (an I/O error) is an error of its
  own, never "damaged" and never "not found". `exists` answers "no" only when
  the file system says the file is not there.

Recovering with the mnemonic saves twice, so that the `.bak` is also wrapped
under the new passphrase and the old one opens neither file.

## Export archive

`ExportArchiveWriter` (entry point `@birch-ave/encrypted-storage/export-archive`) writes a
vault's files, decrypted, into one ZIP: a backup at rest that any unzip tool
opens without LOX, and that LOX can turn back into a new vault. It is not a
vault format. Nothing in it uses the vault's keys.

**Container.** A standard ZIP (PKWARE APPNOTE). Every entry:

- is stored uncompressed (method 0, STORE);
- has its name in UTF-8 (general purpose flag bit 11);
- uses Zip64 where a size or offset needs it (archives over 4 GiB, over 65,535
  entries, an entry whose size is unknown when its header is written).

**Without a password** the archive is one plain ZIP with the layout below, and
each entry carries its CRC-32. Sizes and CRC-32 are in the local header, with no
data descriptor, so a tool can read the archive from front to back. (Up to 2.0.0
they followed the data in a descriptor. Read those archives by their central
directory.)

**With a password** the archive is nested, because ZIP never encrypts entry
names:

- The **inner ZIP** is a plain ZIP with the layout below, exactly as without a
  password.
- The **outer ZIP** has one entry: the inner ZIP. Its name is the name of the
  exported file, `lox-export.zip` by default, sanitized like every name, and
  ending in `.zip`.
- That entry is encrypted with WinZip AES (AE-2) with a 256-bit key (method 99,
  strength 3, actual method 0):
  - the password is run through PBKDF2-HMAC-SHA1 with 1000 iterations and a
    random 16-byte salt;
  - the data is encrypted with AES-CTR;
  - an HMAC-SHA1-80 over the ciphertext carries the integrity.
  - As AE-2 asks, the CRC-32 is stored as 0.
- The entry is streamed as it is written, so its local header has Zip64 sizes
  and a data descriptor follows the data.
- There is no ZipCrypto.

Opening it takes two steps: the outer ZIP with the password, then the inner ZIP.

**Not protected.** Without a password nothing is. With one, anyone can still read
the outer entry's name, its size (about the size of the export) and its date.
The password's strength is the user's choice.

**Layout** (the plain ZIP, or the inner ZIP of a protected archive).

```
manifest.json            the manifest, below; written last
<extras>                 app files at the root, such as a CSV for spreadsheets
<folder>/…/<file name>   the vault's files
```

Names are sanitized so that every common filesystem accepts them:

- `\ / : * ? " < > |` become `_`;
- control characters are dropped;
- runs of whitespace become one space;
- trailing dots and spaces are removed;
- a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`,
  with or without an extension) gets a leading `_`;
- an empty name becomes `unnamed`.

When a path is taken already (compared ignoring case), ` (2)`, ` (3)`… goes
before the file's extension. Files never take `manifest.json` or an extra's name.

**Manifest.** `manifest.json`, UTF-8 JSON:

```jsonc
{
  "format": "lox-export",          // anything else: not an export archive
  "version": 1,                    // this layout
  "createdAt": "2026-12-13T…Z",
  "vaultType": "dox",              // the app the vault belongs to
  "vaultName": "Tax Papers",       // optional
  "files": [
    {
      "id": "…",                   // unique in the archive
      "path": "Taxes/2025/Notice.pdf",
      "size": 48213,               // plaintext bytes
      "sha256": "9f86d0…"          // SHA-256 of the plaintext, lowercase hex
    }
  ],
  "app": { … }                     // the writing app's own block, below
}
```

`files` lists exactly the files written. A file that could not be read from
the vault is left out of both the archive and `files`. `sha256` lets a reader
check each file, also in an archive without a password.

**The `dox` app block.** `{ "items": [ManifestItem…], "collections":
[Collection…] }`: the document metadata and the collections, as the app keeps
them. Only the items whose file is in `files` are included, matched by `id`;
deleted items and collections (tombstones) are not. Folders follow the
collection tree (`parentId`). The extra is `vault-metadata.csv`: one row per
file, for spreadsheets. An import ignores it.

## The index of the LOX app

What follows is the LOX app's, not the library's: the library encrypts, merges
and recovers `manifest.enc` without knowing most of it. It is here because a
reader needs it to give the documents back their names and folders. Another app
built on the library keeps what it likes in its index.

`manifest.enc`, decrypted and decompressed, is one JSON object:

```jsonc
{
  "version": 2,
  "items": [
    {
      "id": "0b9c2f6e-6f0a-4c1e-9a53-6c1d2b7e8f90",   // the document is docs/<id>.enc
      "fileName": "Notice.pdf",
      "mime": "application/pdf",
      "size": 48213,                                  // plaintext bytes
      "sha256": "9f86d0…",                            // of the plaintext, lowercase hex
      "createdAt": "2026-12-01T08:00:00.000Z",
      "updatedAt": "2026-12-03T10:15:00.000Z",
      "collectionId": "5d0e…",                        // the folder; absent: no folder
      "tags": ["tax"],
      "notes": "…",
      "deletedAt": "2026-12-06T10:15:00.000Z"         // only on a deleted document
    }
  ],
  "collections": [
    { "id": "5d0e…", "name": "2025", "parentId": "77aa…", "notes": "…", "updatedAt": "…", "deletedAt": "…" }
  ],
  "docTypes": [ … ]
}
```

| Field | Meaning |
|---|---|
| `items[].id` | Random UUID, lowercase. Names the file `docs/<id>.enc` and is its identity in the AAD. Never used twice. |
| `items[].fileName` | The name shown, with its extension. Not unique, and not made safe for a filesystem. |
| `items[].sha256` | Optional: documents added by early builds have none until the app has read them once. |
| `items[].collectionId` | The `id` of the folder the document is in. Absent, or an id no live folder has: the document is in no folder. |
| `items[].deletedAt` | A tombstone: the document was deleted and its file removed. The entry stays, so that a merge does not bring the document back. A file that is still there was not removed yet. |
| `items[].restoredAt` | Optional. Set by a sync when the user kept a document that another copy of the index marked as deleted. See the merge below. |
| `items[].tags`, `notes` | What the user typed. Optional. |
| `items[].custom`, `retentionYears`, `retentionFrom`, `recognized` | Optional. The app's own: a photo's capture date, how long to keep the document, and the kind of document and details the app read from it. |
| `collections[]` | The folders. `parentId` is the `id` of the folder a folder is in; absent at the top. `deletedAt` marks a deleted folder like a deleted document. |
| `docTypes[]` | Optional. The document types the user made or changed. |

A document's path is the names of its folders from the top down, then its
`fileName`. A reader has to expect a `parentId` chain that loops, two entries
with one `id`, and names that are equal or no valid file name.

The library reads three things in it. Its merge takes `items`, `collections` and
`docTypes` as lists of records with an `id`, an `updatedAt` and an optional
`deletedAt`, and keeps every other member as it is. Of two records with one `id`,
the one with `deletedAt` wins, otherwise the one with the later `updatedAt`. One
record wins over a deleted one: a record without `deletedAt` whose `restoredAt`
is later than the other's `deletedAt`. A sync writes that when many documents are
gone from the backup at once and the user chooses to keep them: each gets a
`restoredAt` later than its `deletedAt`, loses `deletedAt`, and its file is put
back, so the document returns on every device. A record that is deleted again
after that keeps its `restoredAt`, and stays deleted: a live record wins only
when its `restoredAt` is also later than the deleted one's, so that no clock
running ahead can bring the record back. The later `restoredAt` of two records
that are both live or both deleted is kept. The sync takes an item with
`deletedAt` as the proof that `docs/<id>.enc` was deleted, not lost. And an entry
it makes up for a document no index lists (see [Damaged files](#damaged-files))
has `id`, `fileName`, `mime`, `size`, `createdAt`, `updatedAt` and `sha256`.

## Maintaining this document

This page describes the code, and the code wins. Update it in the same change as
anything that alters the format: `src/lib/crypto/`, `src/lib/sharing/`,
`vault.types.ts`, the key handling in `vault.service.ts`,
`local-file-vault/src/`, and `export-archive/src/`.
`src/lib/crypto/vault-format.spec.ts` decrypts a vault following only the steps
above, with plain WebCrypto and `hash-wasm`; `export-archive/src/export-archive.spec.ts`
reads an export archive the same way, parsing the ZIP and decrypting its AES
entries by hand. `src/lib/lox-decrypt.spec.ts` runs `lox-decrypt.mjs` on vaults that
`VaultService` wrote, including after key rotation and tampering. If the format changes, those specs fail until this page and
the specs are updated together.

The public description of the folder vault on the LOX website (`encryption.html`)
and its independent reader `lox-decrypt.mjs` follow this page too. Update them
with it. The reader is stricter than the app: where the app
drops a slot without a valid signature, or repairs `vault.json` on the owner's device,
it refuses the whole vault.
