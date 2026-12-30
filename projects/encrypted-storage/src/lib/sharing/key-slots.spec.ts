import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { CryptoService } from '@birch-ave/encrypted-storage/local-file-vault';
import { argon2, KeyDerivationError } from '../crypto/passphrase-kdf';
import {
  generateOwnerKey,
  importSigner,
  publicOf,
  verifyValue,
  type OwnerPrivateKey,
} from '../crypto/owner-signature';
import {
  LivePassphraseKeySlot,
  LiveRecipientKeySlot,
  VaultInfo,
  VaultKeySlot,
} from '../vault.types';
import { newTestRecipient } from './recipient-key.testing';
import { createRecipientKey, openRecipientKey, type RecipientPublicKey } from './recipient-key';
import {
  activeSlots,
  allRecipientSlots,
  createPassphraseSlot,
  createRecipientSlot,
  isLiveSlot,
  mergeKeySlots,
  passphraseSlots,
  recipientSlots,
  signSlot,
  slotSignable,
  tombstoneOf,
  unwrapAsRecipient,
  unwrapWithPassphrase,
} from './key-slots';

/** Tiny, for test speed — a real vault uses DEFAULT_ARGON2. */
const KDF = { memoryKiB: 1024, passes: 1, parallelism: 1 };
const CTX = { id: 'vault-1', keyId: 'k-1' };

describe('key slots', () => {
  let crypto: CryptoService;
  let rawDek: ArrayBuffer;
  let signingKey: OwnerPrivateKey;
  let signer: CryptoKey;

  beforeEach(async () => {
    TestBed.configureTestingModule({});
    crypto = TestBed.inject(CryptoService);
    rawDek = (await crypto.generateDek()).rawKey;
    signingKey = await generateOwnerKey();
    signer = await importSigner(signingKey);
  });

  const bytes = (b: ArrayBuffer | null | undefined) => (b ? Array.from(new Uint8Array(b)) : null);

  async function ownerSlot(passphrase: string): Promise<LivePassphraseKeySlot> {
    return signSlot<LivePassphraseKeySlot>(
      signer,
      CTX,
      await createPassphraseSlot(crypto, rawDek, signingKey, passphrase, KDF),
    );
  }

  async function recipientSlot(
    recipientKey: RecipientPublicKey,
    opts: { role: 'reader' | 'writer'; label?: string } = { role: 'writer' },
  ): Promise<LiveRecipientKeySlot> {
    return signSlot<LiveRecipientKeySlot>(signer, CTX, await createRecipientSlot(crypto, rawDek, recipientKey, opts));
  }

  function vault(keys: VaultKeySlot[]): VaultInfo {
    return { version: 4, ...CTX, name: 'v', ownerKey: publicOf(signingKey), metaSig: '', keys };
  }

  describe('a key that could not be derived', () => {
    afterEach(() => vi.restoreAllMocks());
    const noMemory = () =>
      vi.spyOn(argon2, 'hash').mockRejectedValue(new RangeError('WebAssembly: out of memory'));

    it('is an error of its own for an owner slot, not a wrong passphrase', async () => {
      const slot = await ownerSlot('correct horse');
      noMemory();
      await expect(unwrapWithPassphrase(crypto, slot, 'correct horse')).rejects.toBeInstanceOf(
        KeyDerivationError,
      );
    });

    it('is an error of its own for a recipient key, too', async () => {
      const { stored } = await createRecipientKey(crypto, 'correct horse', KDF);
      expect(await openRecipientKey(crypto, stored, 'wrong horse')).toBeNull();
      noMemory();
      await expect(openRecipientKey(crypto, stored, 'correct horse')).rejects.toBeInstanceOf(
        KeyDerivationError,
      );
    });

    it('a slot whose salt or envelope is damaged still just does not open', async () => {
      const slot = await ownerSlot('correct horse');
      expect(await unwrapWithPassphrase(crypto, { ...slot, saltB64: '%%%' }, 'correct horse')).toBeNull();
      const damaged = { ...slot, wrappedDek: { ...slot.wrappedDek, data: '%%%' } };
      expect(await unwrapWithPassphrase(crypto, damaged, 'correct horse')).toBeNull();
    });
  });

  describe('passphrase slots', () => {
    it('gives the DEK and the signing key back to the right passphrase', async () => {
      const slot = await ownerSlot('correct horse');
      const opened = await unwrapWithPassphrase(crypto, slot, 'correct horse');
      expect(bytes(opened!.rawDek)).toEqual(bytes(rawDek));
      expect(opened!.signingKey).toEqual(signingKey);
    });

    it('returns null for the wrong passphrase instead of throwing', async () => {
      const slot = await ownerSlot('correct horse');
      expect(await unwrapWithPassphrase(crypto, slot, 'wrong horse')).toBeNull();
    });

    it('records Argon2id and its cost in the slot', async () => {
      const slot = await ownerSlot('pw');
      expect(slot.kdf).toBe('ARGON2ID');
      expect({ memoryKiB: slot.memoryKiB, passes: slot.passes, parallelism: slot.parallelism }).toEqual(KDF);
    });

    it('refuses a slot whose stored cost was lowered, even with the right passphrase', async () => {
      const slot = await ownerSlot('pw');
      expect(await unwrapWithPassphrase(crypto, { ...slot, memoryKiB: 8 }, 'pw')).toBeNull();
    });

    it('gives two slots for the same passphrase different salts', async () => {
      const a = await ownerSlot('same');
      const b = await ownerSlot('same');
      expect(a.saltB64).not.toBe(b.saltB64);
      expect(a.id).not.toBe(b.id);
    });

    it('lets a second passphrase reach the same DEK — the point of the format', async () => {
      const first = await ownerSlot('first');
      const second = await ownerSlot('second');
      expect(bytes((await unwrapWithPassphrase(crypto, first, 'first'))!.rawDek)).toEqual(
        bytes((await unwrapWithPassphrase(crypto, second, 'second'))!.rawDek),
      );
    });
  });

  describe('recipient slots', () => {
    it('gives the DEK back to the private key of the requested public key', async () => {
      const recipient = await newTestRecipient();
      const slot = await recipientSlot(recipient.publicKey);
      expect(bytes(await unwrapAsRecipient(crypto, slot, recipient.privateKey))).toEqual(bytes(rawDek));
    });

    it('returns null for another recipient key', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey);
      expect(await unwrapAsRecipient(crypto, slot, (await newTestRecipient()).privateKey)).toBeNull();
    });

    it('stores the recipient key and a one-time ephemeral key, never a secret', async () => {
      const recipient = await newTestRecipient();
      const slot = await recipientSlot(recipient.publicKey);
      expect(slot.recipientKey).toEqual(recipient.publicKey);
      expect(Object.keys(slot.ephemeralKey).sort()).toEqual(['crv', 'kty', 'x', 'y']);
      const other = await recipientSlot(recipient.publicKey);
      expect(other.ephemeralKey).not.toEqual(slot.ephemeralKey);
    });

    it('keeps id and creation time through a re-key', async () => {
      const recipient = await newTestRecipient();
      const slot = await createRecipientSlot(crypto, rawDek, recipient.publicKey, { role: 'reader' }, {
        id: 'kept',
        createdAt: '2024-01-01T00:00:00.000Z',
      });
      expect(slot.id).toBe('kept');
      expect(slot.createdAt).toBe('2024-01-01T00:00:00.000Z');
    });

    it('records the role and label it was issued with', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey, { role: 'reader', label: 'Anna' });
      expect(slot.kind).toBe('recipient');
      expect(slot.role).toBe('reader');
      expect(slot.label).toBe('Anna');
      expect(slot.kdf).toBe('ECDH-P256');
    });
  });

  describe('signing', () => {
    it('signs the whole slot, bound to the vault and key id', async () => {
      const slot = await ownerSlot('pw');
      const key = publicOf(signingKey);
      expect(await verifyValue(key, slotSignable(CTX, slot), slot.sig)).toBe(true);
      expect(await verifyValue(key, slotSignable({ ...CTX, id: 'other' }, slot), slot.sig)).toBe(false);
      expect(await verifyValue(key, slotSignable({ ...CTX, keyId: 'k-2' }, slot), slot.sig)).toBe(false);
    });

    it('a change to any field breaks the signature', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey, { role: 'reader' });
      const promoted = { ...slot, role: 'writer' as const };
      expect(await verifyValue(publicOf(signingKey), slotSignable(CTX, promoted), promoted.sig)).toBe(false);
    });
  });

  describe('tombstones', () => {
    it('keeps metadata only — nothing that unwraps the DEK or the signing key', async () => {
      const owner = await ownerSlot('pw');
      const tomb = tombstoneOf(owner, '2024-03-01T00:00:00.000Z');
      expect(tomb).toEqual({
        id: owner.id,
        kind: 'passphrase',
        role: 'owner',
        createdAt: owner.createdAt,
        revokedAt: '2024-03-01T00:00:00.000Z',
      });
    });

    it('keeps a recipient label, its public key, and an earlier revocation time', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey, { role: 'reader', label: 'Anna' });
      const first = await signSlot(signer, CTX, tombstoneOf(slot, '2024-03-01T00:00:00.000Z'));
      const again = tombstoneOf(first, '2024-04-01T00:00:00.000Z');
      expect(again).toEqual({
        id: slot.id,
        kind: 'recipient',
        role: 'reader',
        label: 'Anna',
        recipientKey: slot.recipientKey,
        createdAt: slot.createdAt,
        revokedAt: '2024-03-01T00:00:00.000Z',
      });
    });
  });

  describe('slot selection', () => {
    it('leaves revoked slots out of the active set but lists them for the owner', async () => {
      const live = await recipientSlot((await newTestRecipient()).publicKey);
      const gone = await signSlot(signer, CTX, tombstoneOf(await recipientSlot((await newTestRecipient()).publicKey), '2024-01-01'));
      const info = vault([live, gone]);
      expect(activeSlots(info).map((s) => s.id)).toEqual([live.id]);
      expect(recipientSlots(info).map((s) => s.id)).toEqual([live.id]);
      expect(allRecipientSlots(info).map((s) => s.id)).toEqual([live.id, gone.id]);
      expect(isLiveSlot(gone)).toBe(false);
    });

    it('treats no vault, or one with an empty slot array, as having no slots', () => {
      expect(activeSlots(null)).toEqual([]);
      expect(passphraseSlots(vault([]))).toEqual([]);
    });

    it('tries the newest owner slot first, so a changed passphrase wins', async () => {
      const older = { ...(await ownerSlot('a')), createdAt: '2024-01-01T00:00:00.000Z' };
      const newer = { ...(await ownerSlot('b')), createdAt: '2024-06-01T00:00:00.000Z' };
      expect(passphraseSlots(vault([older, newer])).map((s) => s.id)).toEqual([newer.id, older.id]);
    });
  });

  describe('mergeKeySlots', () => {
    it('keeps a slot each side added', async () => {
      const owner = await ownerSlot('pw');
      const a = await recipientSlot((await newTestRecipient()).publicKey);
      const b = await recipientSlot((await newTestRecipient()).publicKey);
      const ids = mergeKeySlots([owner, a], [owner, b]).map((s) => s.id);
      expect(new Set(ids)).toEqual(new Set([owner.id, a.id, b.id]));
    });

    it('never un-revokes a slot, whichever side holds the tombstone', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey);
      const tomb = await signSlot(signer, CTX, tombstoneOf(slot, '2024-03-01T00:00:00.000Z'));
      expect(mergeKeySlots([slot], [tomb])).toEqual([tomb]);
      expect(mergeKeySlots([tomb], [slot])).toEqual([tomb]);
    });

    it('keeps the earliest revocation when both sides recorded one', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey);
      const early = await signSlot(signer, CTX, tombstoneOf(slot, '2024-03-01T00:00:00.000Z'));
      const late = await signSlot(signer, CTX, tombstoneOf(slot, '2024-04-01T00:00:00.000Z'));
      expect(mergeKeySlots([late], [early])).toEqual([early]);
      expect(mergeKeySlots([early], [late])).toEqual([early]);
    });

    it('is idempotent', async () => {
      const owner = await ownerSlot('pw');
      const r = await recipientSlot((await newTestRecipient()).publicKey);
      const once = mergeKeySlots([owner], [r]);
      expect(mergeKeySlots(once, once)).toEqual(once);
    });

    it('leaves a live slot untouched — a slot is never rewrapped in place', async () => {
      const slot = await recipientSlot((await newTestRecipient()).publicKey);
      expect(mergeKeySlots([slot], [slot])[0]).toBe(slot);
    });
  });

});
