import { TestBed } from '@angular/core/testing';
import { CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { GoogleStorageProvider } from './storage/providers/google/google-storage.provider';
import {
  DrivePermission,
  GDriveApiService,
} from './storage/providers/google/gdrive-api.service';
import { GDriveAuthService } from './storage/providers/google/gdrive-auth.service';
import { GDriveTokenService } from './storage/providers/google/gdrive-token.service';
import { newTestRecipient } from './sharing/recipient-key.testing';
import {
  createPassphraseSlot,
  createRecipientSlot,
  mergeKeySlots,
  passphraseSlots,
  recipientSlots,
  signSlot,
  tombstoneOf,
  unwrapAsRecipient,
  unwrapWithPassphrase,
} from './sharing/key-slots';
import { checkVaultInfo, signMeta } from './sharing/vault-trust';
import { generateOwnerKey, importSigner, publicOf } from './crypto/owner-signature';
import { VaultCipher } from './crypto/vault-cipher';
import { LivePassphraseKeySlot, LiveRecipientKeySlot, VaultInfo } from './vault.types';

/**
 * End-to-end vault sharing tests:
 *
 *   1. `GoogleStorageProvider` sharing methods proxy to the Drive API correctly —
 *      the *reach* half of sharing.
 *   2. The owner → recipient invite handoff: a recipient holding vault.json and
 *      the private key recovers the data key and decrypts owner-encrypted
 *      content, without learning the passphrase — the *readability* half.
 *
 * Verifies the sharing protocol without standing up the full `VaultService`
 * (which would require IDB + Crypto + DI for the entire app).
 */

class FakeGDriveApi {
  shareFile =
    vi.fn<(fileId: string, email: string, role: 'reader' | 'writer') => Promise<DrivePermission>>();
  listPermissions = vi.fn<(fileId: string) => Promise<DrivePermission[]>>();
  removePermission = vi.fn<(fileId: string, permissionId: string) => Promise<void>>();
}

describe('vault sharing', () => {
  describe('GoogleStorageProvider sharing methods', () => {
    let api: FakeGDriveApi;
    let provider: GoogleStorageProvider;

    beforeEach(() => {
      api = new FakeGDriveApi();
      const auth = {} as GDriveAuthService;
      const tokens = {} as GDriveTokenService;
      provider = new GoogleStorageProvider(
        api as unknown as GDriveApiService,
        auth,
        tokens,
      );
    });

    it('shareVaultFolder calls Drive API shareFile with role and email', async () => {
      api.shareFile.mockResolvedValue({
        id: 'p_alice',
        role: 'reader',
        type: 'user',
        emailAddress: 'alice@example.com',
      });

      await provider.shareVaultFolder('folder_123', 'alice@example.com', 'reader');

      expect(api.shareFile).toHaveBeenCalledExactlyOnceWith(
        'folder_123',
        'alice@example.com',
        'reader',
      );
    });

    it('shareVaultFolder forwards "writer" role unchanged', async () => {
      api.shareFile.mockResolvedValue({
        id: 'p_bob',
        role: 'writer',
        type: 'user',
        emailAddress: 'bob@example.com',
      });

      await provider.shareVaultFolder('folder_123', 'bob@example.com', 'writer');

      expect(api.shareFile).toHaveBeenCalledExactlyOnceWith(
        'folder_123',
        'bob@example.com',
        'writer',
      );
    });

    // The grant is the thing that happened; the listing is a separate call that
    // can fail on its own. Handing the share back is what lets the UI show it
    // without depending on that second round trip.
    it('shareVaultFolder returns the share Drive created', async () => {
      api.shareFile.mockResolvedValue({
        id: 'p_alice',
        role: 'writer',
        type: 'user',
        emailAddress: 'alice@example.com',
        displayName: 'Alice',
      });

      const share = await provider.shareVaultFolder('folder_123', 'alice@example.com', 'writer');

      expect(share).toEqual({
        id: 'p_alice',
        providerType: 'google',
        emailAddress: 'alice@example.com',
        displayName: 'Alice',
        role: 'writer',
      });
    });

    it('shareVaultFolder falls back to the requested email when Drive omits it', async () => {
      api.shareFile.mockResolvedValue({ id: 'p_carol', role: 'reader', type: 'user' });

      const share = await provider.shareVaultFolder('folder_123', 'carol@example.com', 'reader');

      expect(share.emailAddress).toBe('carol@example.com');
    });

    it('listVaultShares filters out the owner permission', async () => {
      // Google Drive returns `type: 'user'` for owner rows too — the owner is
      // identified by `role: 'owner'`, not by `type`.
      api.listPermissions.mockResolvedValue([
        { id: 'p_owner', role: 'owner', type: 'user', emailAddress: 'me@example.com' },
        { id: 'p_alice', role: 'reader', type: 'user', emailAddress: 'alice@example.com' },
        { id: 'p_bob', role: 'writer', type: 'user', emailAddress: 'bob@example.com' },
      ]);

      const result = await provider.listVaultShares('folder_123');

      expect(api.listPermissions).toHaveBeenCalledExactlyOnceWith('folder_123');
      expect(result.map(p => p.id)).toEqual(['p_alice', 'p_bob']);
    });

    it('listVaultShares returns [] when the API has no non-owner permissions', async () => {
      api.listPermissions.mockResolvedValue([
        { id: 'p_owner', role: 'owner', type: 'user', emailAddress: 'me@example.com' },
      ]);

      expect(await provider.listVaultShares('folder_123')).toEqual([]);
    });

    it('revokeVaultShare calls Drive API removePermission with the permission id', async () => {
      api.removePermission.mockResolvedValue(undefined);

      await provider.revokeVaultShare('folder_123', 'p_alice');

      expect(api.removePermission).toHaveBeenCalledExactlyOnceWith(
        'folder_123',
        'p_alice',
      );
    });

    it('revokeVaultShare propagates API errors', async () => {
      api.removePermission.mockRejectedValue(new Error('permission not found'));

      await expect(provider.revokeVaultShare('folder_123', 'p_unknown')).rejects.toThrow(
        'permission not found',
      );
    });
  });

  // ---------------------------------------------------------------------------
  // End-to-end invite handoff (key-slot format)
  // ---------------------------------------------------------------------------
  //
  // A key-slotted vault encrypts its files under a random DEK and keeps a copy
  // of that DEK in every slot, wrapped by a key of the slot's own. The recipient
  // receives vault.json (which carries the wrapped copies), unwraps their
  // slot with the private key on their device, and decrypts what the owner encrypted —
  // without ever learning the owner's passphrase.

  describe('invite handoff', () => {
    let crypto: CryptoService;

    /** Tiny, for test speed — a real vault uses DEFAULT_ARGON2. */
    const KDF = { memoryKiB: 1024, passes: 1, parallelism: 1 };

    beforeEach(() => {
      TestBed.configureTestingModule({});
      crypto = TestBed.inject(CryptoService);
    });

    /** Mints a signed format-4 vault and encrypts one document under its DEK. */
    async function ownerSetsUpVault(passphrase: string) {
      const { rawKey } = await crypto.generateDek();
      const signingKey = await generateOwnerKey();
      const signer = await importSigner(signingKey);
      const ctx = { id: 'vault-shared', keyId: 'k-shared' };
      const ownerSlot = await signSlot<LivePassphraseKeySlot>(
        signer,
        ctx,
        await createPassphraseSlot(crypto, rawKey, signingKey, passphrase, KDF),
      );
      const meta = { version: 4 as const, ...ctx, name: 'shared-vault', ownerKey: publicOf(signingKey) };
      const vaultJson: VaultInfo = { ...meta, metaSig: await signMeta(signer, meta), keys: [ownerSlot] };
      const cipher = await VaultCipher.create(rawKey, ctx.id);
      const ciphertext = await cipher.seal('doc', 'doc-1', new TextEncoder().encode('top-secret document'));
      return { vaultJson, rawKey, ownerSlot, ciphertext, signer, signingKey, ctx };
    }

    /** What the owner does when issuing an invite. */
    async function issueInvite(
      vaultJson: VaultInfo,
      rawKey: ArrayBuffer,
      signer: CryptoKey,
      role: 'reader' | 'writer',
    ) {
      const invite = await newTestRecipient();
      const slot = await signSlot<LiveRecipientKeySlot>(
        signer,
        vaultJson,
        await createRecipientSlot(crypto, rawKey, invite.publicKey, { role }),
      );
      vaultJson.keys = [...vaultJson.keys, slot];
      return { invite, slot };
    }

    /** What the recipient does with vault.json and a code: check it, find their slot. */
    async function recipientUnwraps(vaultJson: VaultInfo, privateKey: CryptoKey) {
      const checked = await checkVaultInfo(vaultJson, vaultJson.ownerKey);
      for (const slot of recipientSlots(checked)) {
        const rawDek = await unwrapAsRecipient(crypto, slot, privateKey);
        if (rawDek) return { rawDek, slot };
      }
      return null;
    }

    async function revoke(vaultJson: VaultInfo, signer: CryptoKey, slotId: string) {
      const slot = vaultJson.keys.find((s) => s.id === slotId)!;
      const tomb = await signSlot(signer, vaultJson, tombstoneOf(slot, new Date().toISOString()));
      vaultJson.keys = mergeKeySlots(vaultJson.keys, [tomb]);
    }

    it('a recipient with vault.json + the private key of their request can decrypt owner content', async () => {
      const { vaultJson, rawKey, ciphertext, signer, ctx } = await ownerSetsUpVault('correct horse battery');
      const { invite } = await issueInvite(vaultJson, rawKey, signer, 'writer');

      const resolved = await recipientUnwraps(vaultJson, invite.privateKey);
      const cipher = await VaultCipher.create(resolved!.rawDek, ctx.id);
      const plaintext = await cipher.open('doc', 'doc-1', ciphertext);

      expect(new TextDecoder().decode(plaintext)).toBe('top-secret document');
      expect(resolved!.slot.role).toBe('writer');
    });

    it('the invite reveals nothing about the passphrase or the signing key', async () => {
      // The recipient holds the code and the whole of vault.json. Neither the
      // owner slot, the passphrase nor the owner's private key is reachable.
      const { vaultJson, rawKey, signer, signingKey } = await ownerSetsUpVault('correct horse battery');
      const { invite } = await issueInvite(vaultJson, rawKey, signer, 'reader');

      const json = JSON.stringify(vaultJson);
      expect(json).not.toContain('correct horse battery');
      expect(json).not.toContain(signingKey.d);
    });

    it("one recipient cannot use another recipient's slot", async () => {
      const { vaultJson, rawKey, signer } = await ownerSetsUpVault('pw');
      const { invite: first, slot: firstSlot } = await issueInvite(vaultJson, rawKey, signer, 'writer');
      const { slot: secondSlot } = await issueInvite(vaultJson, rawKey, signer, 'reader');

      expect(await unwrapAsRecipient(crypto, secondSlot, first.privateKey)).toBeNull();
      expect(await unwrapAsRecipient(crypto, firstSlot, first.privateKey)).not.toBeNull();
    });

    it('a revoked invite is no longer offered a slot to unwrap', async () => {
      const { vaultJson, rawKey, signer } = await ownerSetsUpVault('pw');
      const { invite, slot } = await issueInvite(vaultJson, rawKey, signer, 'writer');

      await revoke(vaultJson, signer, slot.id);

      expect(await recipientUnwraps(vaultJson, invite.privateKey)).toBeNull();
    });

    it('revoking one invite leaves the others working', async () => {
      const { vaultJson, rawKey, signer } = await ownerSetsUpVault('pw');
      const { slot: goneSlot } = await issueInvite(vaultJson, rawKey, signer, 'writer');
      const { invite: kept } = await issueInvite(vaultJson, rawKey, signer, 'reader');

      await revoke(vaultJson, signer, goneSlot.id);

      expect(await recipientUnwraps(vaultJson, kept.privateKey)).not.toBeNull();
    });

    it('a slot the recipient adds for itself is not offered', async () => {
      // A recipient holds the DEK and could wrap it into a slot of its own — but
      // cannot sign one, so every device that checks vault.json drops it.
      const { vaultJson, rawKey, ctx } = await ownerSetsUpVault('pw');
      const invite = await newTestRecipient();
      const forged = await signSlot<LiveRecipientKeySlot>(
        await importSigner(await generateOwnerKey()),
        ctx,
        await createRecipientSlot(crypto, rawKey, invite.publicKey, { role: 'writer' }),
      );
      vaultJson.keys = [...vaultJson.keys, forged];

      expect(await recipientUnwraps(vaultJson, invite.privateKey)).toBeNull();
    });

    it('changing the passphrase keeps every invite valid and no file re-encrypted', async () => {
      // The whole reason for the indirection: the DEK does not move, so the
      // documents are untouched and the recipients never hear about it.
      const { vaultJson, rawKey, ownerSlot, ciphertext, signer, signingKey, ctx } =
        await ownerSetsUpVault('old one');
      const { invite } = await issueInvite(vaultJson, rawKey, signer, 'writer');

      const replacement = await signSlot<LivePassphraseKeySlot>(
        signer,
        ctx,
        await createPassphraseSlot(crypto, rawKey, signingKey, 'new one', KDF),
      );
      const tomb = await signSlot(signer, ctx, tombstoneOf(ownerSlot, new Date().toISOString()));
      vaultJson.keys = mergeKeySlots(vaultJson.keys, [replacement, tomb]);

      // New passphrase opens it, old one does not, invite unaffected.
      const owners = passphraseSlots(await checkVaultInfo(vaultJson, vaultJson.ownerKey));
      expect(owners.map((s) => s.id)).toEqual([replacement.id]);
      expect(await unwrapWithPassphrase(crypto, owners[0], 'new one')).not.toBeNull();
      expect(await unwrapWithPassphrase(crypto, owners[0], 'old one')).toBeNull();

      const viaInvite = await recipientUnwraps(vaultJson, invite.privateKey);
      const cipher = await VaultCipher.create(viaInvite!.rawDek, ctx.id);
      const plaintext = await cipher.open('doc', 'doc-1', ciphertext);
      expect(new TextDecoder().decode(plaintext)).toBe('top-secret document');
    });
  });
});
