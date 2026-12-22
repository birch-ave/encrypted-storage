import { TestBed } from '@angular/core/testing';
import { CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { generateOwnerKey, importSigner, publicOf, type OwnerPrivateKey } from '../crypto/owner-signature';
import {
  LivePassphraseKeySlot,
  LiveRecipientKeySlot,
  VaultInfo,
  VaultKeyMismatchError,
  VaultKeySlot,
  VaultTamperedError,
} from '../vault.types';
import { newTestRecipient } from './recipient-key.testing';
import {
  createPassphraseSlot,
  createRecipientSlot,
  passphraseSlots,
  signSlot,
  tombstoneOf,
  type UnsignedSlot,
} from './key-slots';
import { checkVaultInfo, mergeVaultInfos, signMeta, verifiedSlots } from './vault-trust';

const KDF = { memoryKiB: 1024, passes: 1, parallelism: 1 };

describe('vault trust', () => {
  let crypto: CryptoService;
  let rawDek: ArrayBuffer;
  let ownerKey: OwnerPrivateKey;
  let signer: CryptoKey;
  /** A key that is not the owner's: an attacker's, or a recipient's own. */
  let otherSigner: CryptoKey;
  let otherKey: OwnerPrivateKey;
  let owner: LivePassphraseKeySlot;
  let invite: LiveRecipientKeySlot;
  let base: VaultInfo;

  const ctx = { id: 'vault-1', keyId: 'k-1' };

  async function signedVault(over: Partial<VaultInfo> = {}, by = signer, key = ownerKey): Promise<VaultInfo> {
    const meta = {
      version: 4 as const,
      ...ctx,
      name: 'Taxes',
      ownerKey: publicOf(key),
      ...over,
    } as VaultInfo;
    return { ...meta, keys: over.keys ?? [], metaSig: over.metaSig ?? (await signMeta(by, meta)) };
  }

  const sign = <T extends VaultKeySlot>(slot: UnsignedSlot<T>, by = signer) => signSlot<T>(by, ctx, slot);

  beforeEach(async () => {
    TestBed.configureTestingModule({});
    crypto = TestBed.inject(CryptoService);
    rawDek = (await crypto.generateDek()).rawKey;
    ownerKey = await generateOwnerKey();
    otherKey = await generateOwnerKey();
    signer = await importSigner(ownerKey);
    otherSigner = await importSigner(otherKey);
    owner = await sign<LivePassphraseKeySlot>(await createPassphraseSlot(crypto, rawDek, ownerKey, 'pw', KDF));
    invite = await sign<LiveRecipientKeySlot>(
      await createRecipientSlot(crypto, rawDek, (await newTestRecipient()).publicKey, { role: 'reader' }),
    );
    base = await signedVault({ keys: [owner, invite] });
  });

  const ids = (info: VaultInfo) => info.keys.map((s) => s.id).sort();

  describe('checkVaultInfo', () => {
    it('accepts a vault the owner signed, unchanged', async () => {
      const checked = await checkVaultInfo(base, publicOf(ownerKey));
      expect(ids(checked)).toEqual([owner.id, invite.id].sort());
    });

    it('ignores a tombstone over the owner slot that nobody, or somebody else, signed', async () => {
      const unsigned = { ...tombstoneOf(owner, '2024-03-01T00:00:00.000Z'), sig: '' } as VaultKeySlot;
      const wrong = await sign(tombstoneOf(owner, '2024-03-01T00:00:00.000Z'), otherSigner);
      for (const tomb of [unsigned, wrong]) {
        const tampered = { ...base, keys: [...base.keys.filter((s) => s.id !== owner.id), tomb] };
        const checked = await checkVaultInfo(tampered, publicOf(ownerKey));
        expect(passphraseSlots(checked)).toEqual([]);
        // …and merged with the local copy, the owner slot survives live.
        const merged = await mergeVaultInfos(base, tampered, publicOf(ownerKey));
        expect(passphraseSlots(merged).map((s) => s.id)).toEqual([owner.id]);
      }
    });

    it('drops an owner slot a recipient added for itself', async () => {
      const forged = await sign<LivePassphraseKeySlot>(
        await createPassphraseSlot(crypto, rawDek, otherKey, 'mine', KDF),
        otherSigner,
      );
      const checked = await checkVaultInfo({ ...base, keys: [...base.keys, forged] }, publicOf(ownerKey));
      expect(ids(checked)).toEqual([owner.id, invite.id].sort());
    });

    it('drops a recipient slot whose role was changed', async () => {
      const promoted = { ...invite, role: 'writer' as const };
      const checked = await checkVaultInfo({ ...base, keys: [owner, promoted] }, publicOf(ownerKey));
      expect(ids(checked)).toEqual([owner.id]);
    });

    it('refuses a vault.json whose owner key was replaced, even when re-signed throughout', async () => {
      const resigned = await signedVault(
        { keys: [await sign({ ...invite, sig: undefined } as never, otherSigner)] },
        otherSigner,
        otherKey,
      );
      await expect(checkVaultInfo(resigned, publicOf(ownerKey))).rejects.toBeInstanceOf(VaultTamperedError);
    });

    it('refuses a renamed vault whose name the owner did not sign', async () => {
      await expect(checkVaultInfo({ ...base, name: 'Phishing' }, publicOf(ownerKey))).rejects.toBeInstanceOf(
        VaultTamperedError,
      );
    });

    it('drops the claims an older build wrote', async () => {
      const claimed = { ...base, claims: { [invite.id]: { claimedAt: 'a', claimedBy: 'phone' } } } as VaultInfo;
      const checked = await checkVaultInfo(claimed, publicOf(ownerKey));
      expect('claims' in checked).toBe(false);
    });

    it('refuses retired keys the owner did not sign', async () => {
      const forged = { ...base, retiredKeys: [{ id: 'k-0', wrappedDek: owner.wrappedDek, retiredAt: 'x' }] };
      await expect(checkVaultInfo(forged, publicOf(ownerKey))).rejects.toBeInstanceOf(VaultTamperedError);
    });
  });

  describe('verifiedSlots', () => {
    it('returns only the slots signed by the given key', async () => {
      const foreign = await sign(
        await createRecipientSlot(crypto, rawDek, (await newTestRecipient()).publicKey, { role: 'writer' }),
        otherSigner,
      );
      const slots = await verifiedSlots({ ...base, keys: [...base.keys, foreign] }, publicOf(ownerKey));
      expect(slots.map((s) => s.id).sort()).toEqual([owner.id, invite.id].sort());
    });
  });

  describe('mergeVaultInfos', () => {
    it('keeps the owner slot when another copy lost it', async () => {
      const stripped = { ...base, keys: [invite] };
      const merged = await mergeVaultInfos(base, stripped, publicOf(ownerKey));
      expect(ids(merged)).toEqual([owner.id, invite.id].sort());
    });

    it('takes nothing from a copy with a replaced owner key, and keeps the good one', async () => {
      const extra = await sign(
        await createRecipientSlot(crypto, rawDek, (await newTestRecipient()).publicKey, { role: 'writer' }),
        otherSigner,
      );
      const hostile = await signedVault({ keys: [extra] }, otherSigner, otherKey);
      for (const [a, b] of [
        [base, hostile],
        [hostile, base],
      ]) {
        const merged = await mergeVaultInfos(a, b, publicOf(ownerKey));
        expect(ids(merged)).toEqual([owner.id, invite.id].sort());
        expect(merged.ownerKey).toEqual(publicOf(ownerKey));
      }
    });

    it('refuses when neither copy checks out', async () => {
      const bad = { ...base, name: 'x' };
      await expect(mergeVaultInfos(bad, { ...bad }, publicOf(ownerKey))).rejects.toBeInstanceOf(VaultTamperedError);
    });

    it('refuses two copies naming different DEKs', async () => {
      await expect(
        mergeVaultInfos(base, { ...base, keyId: 'k-2' }, publicOf(ownerKey)),
      ).rejects.toBeInstanceOf(VaultKeyMismatchError);
    });

    it('takes the later signed rename, with its signature', async () => {
      const renamed = await signedVault({ name: 'Steuern', renamedAt: '2024-05-01T00:00:00.000Z', keys: base.keys });
      const merged = await mergeVaultInfos(base, renamed, publicOf(ownerKey));
      expect(merged.name).toBe('Steuern');
      expect(merged.renamedAt).toBe('2024-05-01T00:00:00.000Z');
      // The result still checks out as a whole.
      expect((await checkVaultInfo(merged, publicOf(ownerKey))).name).toBe('Steuern');
    });

    it('ignores a later rename nobody signed', async () => {
      const forged = { ...base, name: 'Phishing', renamedAt: '2030-01-01T00:00:00.000Z' };
      const merged = await mergeVaultInfos(base, forged, publicOf(ownerKey));
      expect(merged.name).toBe('Taxes');
    });

    describe('across a re-key', () => {
      const ctx2 = { id: 'vault-1', keyId: 'k-2' };
      let rekeyed: VaultInfo;

      beforeEach(async () => {
        const ownerSlot2 = await signSlot<LivePassphraseKeySlot>(
          signer,
          ctx2,
          await createPassphraseSlot(crypto, rawDek, ownerKey, 'pw', KDF),
        );
        const tomb = await signSlot(signer, ctx2, tombstoneOf(invite, '2024-03-01T00:00:00.000Z'));
        rekeyed = await signedVault({
          ...ctx2,
          keys: [ownerSlot2, tomb],
          retiredKeys: [{ id: 'k-1', wrappedDek: owner.wrappedDek, retiredAt: '2024-03-01T00:00:00.000Z' }],
        });
      });

      it('takes the later generation whole, from either side', async () => {
        for (const [a, b] of [
          [base, rekeyed],
          [rekeyed, base],
        ]) {
          const merged = await mergeVaultInfos(a, b, publicOf(ownerKey));
          expect(merged.keyId).toBe('k-2');
          expect(ids(merged)).toEqual(ids(rekeyed));
        }
      });

      it('ignores a "later generation" the owner did not sign', async () => {
        const forged = { ...rekeyed, name: 'Phishing' };
        const merged = await mergeVaultInfos(base, forged, publicOf(ownerKey));
        expect(merged.keyId).toBe('k-1');
      });
    });

    it('lets a signed revocation from either side win', async () => {
      const tomb = await sign(tombstoneOf(invite, '2024-03-01T00:00:00.000Z'));
      const revoked = { ...base, keys: [owner, tomb] };
      for (const [a, b] of [
        [base, revoked],
        [revoked, base],
      ]) {
        const merged = await mergeVaultInfos(a, b, publicOf(ownerKey));
        expect(merged.keys.find((s) => s.id === invite.id)?.revokedAt).toBe('2024-03-01T00:00:00.000Z');
      }
    });
  });
});
