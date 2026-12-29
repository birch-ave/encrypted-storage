import { ManifestMerger } from '../backup/manifest-merger';
import { InMemoryDirectoryHandle } from '../backup/__test__/in-memory-fs';
import { generateOwnerKey, importSigner, publicOf, type OwnerPublicKey } from '../crypto/owner-signature';
import { VaultCipher } from '../crypto/vault-cipher';
import { signSlot, type UnsignedSlot } from '../sharing/key-slots';
import { signMeta } from '../sharing/vault-trust';
import { SyncConflictHealer } from './sync-conflict-healer';
import { VaultInfo, VaultKeySlot } from '../vault.types';

const VAULT_ID = 'vault-tax-papers';
const KEY_ID = 'k-tax-papers';

describe('SyncConflictHealer', () => {
  let cipher: VaultCipher;
  let signer: CryptoKey;
  let ownerKey: OwnerPublicKey;
  let dir: InMemoryDirectoryHandle;

  beforeEach(async () => {
    cipher = await VaultCipher.create(globalThis.crypto.getRandomValues(new Uint8Array(32)), VAULT_ID);
    const owner = await generateOwnerKey();
    signer = await importSigner(owner);
    ownerKey = publicOf(owner);
    dir = new InMemoryDirectoryHandle('vault');
  });

  function healer(withKey = true) {
    const instance = new SyncConflictHealer(new ManifestMerger(withKey ? cipher : null));
    return { heal: () => instance.heal(dir as unknown as FileSystemDirectoryHandle) };
  }

  /**
   * Writes `obj` as the manifest. A conflict copy holds the very bytes the
   * original had, so it is sealed as `manifest.enc` whatever it is called.
   */
  async function writeEncrypted(name: string, obj: any): Promise<void> {
    const sealed = await cipher.sealJson('manifest', 'manifest.enc', obj);
    dir.addFile(name, new Uint8Array(sealed));
  }

  async function readEncrypted(name: string): Promise<any> {
    const data = (await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer()) as ArrayBuffer;
    return cipher.openJson('manifest', 'manifest.enc', data);
  }

  async function slot(id: string, extra: Record<string, unknown> = {}): Promise<VaultKeySlot> {
    const fields = {
      id,
      kind: 'recipient',
      role: 'writer',
      kdf: 'HKDF-SHA256',
      saltB64: 'c2FsdA==',
      wrappedDek: { v: 1, algo: 'AES-GCM', iv: 'aXY=', data: 'ZGF0YQ==' },
      createdAt: '2026-09-01T00:00:00.000Z',
      ...extra,
    } as UnsignedSlot;
    return signSlot(signer, { id: VAULT_ID, keyId: (extra['keyId'] as string) ?? KEY_ID }, fields);
  }

  async function tombstone(id: string, revokedAt: string): Promise<VaultKeySlot> {
    return signSlot(signer, { id: VAULT_ID, keyId: KEY_ID }, {
      id,
      kind: 'recipient',
      role: 'writer',
      createdAt: '2026-09-01T00:00:00.000Z',
      revokedAt,
    } as UnsignedSlot);
  }

  async function vaultInfo(
    keys: VaultKeySlot[],
    extra: { keyId?: string } = {},
  ): Promise<VaultInfo> {
    const meta = { version: 4 as const, id: VAULT_ID, keyId: extra.keyId ?? KEY_ID, name: 'Tax Papers', ownerKey };
    return { ...meta, metaSig: await signMeta(signer, meta), keys };
  }

  // ---------------------------------------------------------------------------
  // manifest.enc — the failure this class exists to prevent
  // ---------------------------------------------------------------------------

  it('should recover the documents a conflict copy would otherwise strand', async () => {
    // Two devices each added a document while apart. Syncthing kept one
    // manifest and renamed the other; without healing, "b" is gone from the
    // index while docs/b.enc sits in the folder, unreachable.
    await writeEncrypted('manifest.enc', {
      version: 2,
      items: [{ id: 'a', updatedAt: '2026-09-01T00:00:00.000Z' }],
      collections: [],
    });
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', {
      version: 2,
      items: [{ id: 'b', updatedAt: '2026-09-01T00:00:00.000Z' }],
      collections: [],
    });

    const result = await healer().heal();

    expect(result.healed).toEqual(['manifest.enc']);
    expect(result.unreconciled).toEqual([]);

    const merged = await readEncrypted('manifest.enc');
    expect(merged.items.map((i: any) => i.id).sort()).toEqual(['a', 'b']);
    expect(dir.hasFile('manifest.sync-conflict-20260902-101500-ABCDEFG.enc')).toBe(false);
  });

  it('should leave everything alone when the original cannot be read right now', async () => {
    const copy = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });
    await writeEncrypted(copy, { version: 2, items: [{ id: 'b' }], collections: [] });
    const real = dir.getFileHandle.bind(dir);
    const spy = vi.spyOn(dir, 'getFileHandle').mockImplementation(async (name, options) => {
      if (name === 'manifest.enc' && !options?.create) throw new Error('EBUSY: resource busy or locked');
      return real(name, options);
    });
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const result = await healer().heal();
    spy.mockRestore();

    expect(result.unreconciled).toEqual([copy]);
    expect(dir.hasFile(copy)).toBe(true);
    expect((await readEncrypted('manifest.enc')).items.map((i: any) => i.id)).toEqual(['a']);
  });

  it('should keep a deletion deleted rather than resurrect it', async () => {
    await writeEncrypted('manifest.enc', {
      version: 2,
      items: [{ id: 'a', updatedAt: '2026-09-02T00:00:00.000Z', deletedAt: '2026-09-02T00:00:00.000Z' }],
      collections: [],
    });
    // The peer never saw the deletion and still carries a live entry.
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', {
      version: 2,
      items: [{ id: 'a', updatedAt: '2026-09-03T00:00:00.000Z' }],
      collections: [],
    });

    await healer().heal();

    const merged = await readEncrypted('manifest.enc');
    expect(merged.items.length).toBe(1);
    expect(merged.items[0].deletedAt).toBeTruthy();
  });

  it('should fold several conflict copies into one result', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });
    await writeEncrypted('manifest.sync-conflict-20260902-101500-AAAAAAA.enc', {
      version: 2,
      items: [{ id: 'b' }],
      collections: [],
    });
    await writeEncrypted('manifest.sync-conflict-20260903-101500-BBBBBBB.enc', {
      version: 2,
      items: [{ id: 'c' }],
      collections: [],
    });

    const result = await healer().heal();

    expect(result.healed).toEqual(['manifest.enc']);
    const merged = await readEncrypted('manifest.enc');
    expect(merged.items.map((i: any) => i.id).sort()).toEqual(['a', 'b', 'c']);
  });

  it('should converge regardless of which side is the copy', async () => {
    const left = { version: 2, items: [{ id: 'a' }], collections: [] };
    const right = { version: 2, items: [{ id: 'b' }], collections: [] };

    await writeEncrypted('manifest.enc', left);
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', right);
    await healer().heal();
    const oneWay = (await readEncrypted('manifest.enc')).items.map((i: any) => i.id).sort();

    dir = new InMemoryDirectoryHandle('vault');
    await writeEncrypted('manifest.enc', right);
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', left);
    await healer().heal();
    const otherWay = (await readEncrypted('manifest.enc')).items.map((i: any) => i.id).sort();

    expect(oneWay).toEqual(otherWay);
  });

  it('should be a no-op when there is nothing to heal', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });

    const result = await healer().heal();

    expect(result).toEqual({ healed: [], unreconciled: [] });
    expect(await readEncrypted('manifest.enc')).toEqual({
      version: 2,
      items: [{ id: 'a' }],
      collections: [],
    });
  });

  // ---------------------------------------------------------------------------
  // vault.json — must heal before unlock, so without a key
  // ---------------------------------------------------------------------------

  it('should merge key slots without a vault key', async () => {
    dir.addFile('vault.json', JSON.stringify(await vaultInfo([await slot('owner-issued')])));
    const other = await slot('recipient-claimed');
    dir.addFile(
      'vault.sync-conflict-20260902-101500-ABCDEFG.json',
      JSON.stringify(await vaultInfo([other])),
    );

    const result = await healer(false).heal();

    expect(result.healed).toEqual(['vault.json']);
    const merged = JSON.parse(await dir.readFile('vault.json')) as VaultInfo;
    expect(merged.keys.map((k) => k.id).sort()).toEqual(['owner-issued', 'recipient-claimed']);
  });

  it('should keep a revocation revoked', async () => {
    dir.addFile(
      'vault.json',
      JSON.stringify(await vaultInfo([await tombstone('s1', '2026-09-02T00:00:00.000Z')])),
    );
    // A peer that never saw the revocation still lists the slot as live.
    dir.addFile(
      'vault.sync-conflict-20260902-101500-ABCDEFG.json',
      JSON.stringify(await vaultInfo([await slot('s1')])),
    );

    await healer(false).heal();

    const merged = JSON.parse(await dir.readFile('vault.json')) as VaultInfo;
    expect(merged.keys.length).toBe(1);
    expect(merged.keys[0].revokedAt).toBeTruthy();
  });

  it('should not let an unsigned slot in a conflict copy into vault.json', async () => {
    dir.addFile('vault.json', JSON.stringify(await vaultInfo([await slot('s1')])));
    const forged = { ...(await slot('s2')), role: 'owner' } as VaultKeySlot;
    dir.addFile(
      'vault.sync-conflict-20260902-101500-ABCDEFG.json',
      JSON.stringify(await vaultInfo([await slot('s1'), forged])),
    );

    await healer(false).heal();

    const merged = JSON.parse(await dir.readFile('vault.json')) as VaultInfo;
    expect(merged.keys.map((k) => k.id)).toEqual(['s1']);
  });

  it('should keep a conflict copy that names a different key, and leave vault.json alone', async () => {
    const original = JSON.stringify(await vaultInfo([await slot('s1')]));
    dir.addFile('vault.json', original);
    const copy = 'vault.sync-conflict-20260902-101500-ABCDEFG.json';
    dir.addFile(copy, JSON.stringify(await vaultInfo([await slot('s2', { keyId: 'k-other' })], { keyId: 'k-other' })));

    const result = await healer(false).heal();

    expect(result.healed).toEqual([]);
    expect(result.unreconciled).toEqual([copy]);
    expect(await dir.readFile('vault.json')).toBe(original);
    expect(dir.hasFile(copy)).toBe(true);
  });

  it('should keep a conflict copy written by a newer LOX, and leave vault.json alone', async () => {
    const original = JSON.stringify(await vaultInfo([await slot('s1')]));
    dir.addFile('vault.json', original);
    const copy = 'vault.sync-conflict-20260902-101500-ABCDEFG.json';
    dir.addFile(copy, JSON.stringify({ ...(await vaultInfo([await slot('s1')])), version: 5 }));

    const result = await healer(false).heal();

    expect(result.unreconciled).toEqual([copy]);
    expect(await dir.readFile('vault.json')).toBe(original);
  });

  it('should leave encrypted indexes alone when it has no key', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });
    const copy = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
    await writeEncrypted(copy, { version: 2, items: [{ id: 'b' }], collections: [] });

    const result = await healer(false).heal();

    expect(result.healed).toEqual([]);
    expect(result.unreconciled).toEqual([copy]);
    // Still there for the keyed pass that follows unlock.
    expect(dir.hasFile(copy)).toBe(true);
  });

  // ---------------------------------------------------------------------------
  // Refusing to guess
  // ---------------------------------------------------------------------------

  it('should never discard a copy it cannot reconcile', async () => {
    dir.addFile('a1b2c3.enc', 'original blob');
    dir.addFile('a1b2c3.sync-conflict-20260902-101500-ABCDEFG.enc', 'peer blob');

    const result = await healer().heal();

    expect(result.healed).toEqual([]);
    expect(result.unreconciled).toEqual(['a1b2c3.sync-conflict-20260902-101500-ABCDEFG.enc']);
    expect(dir.hasFile('a1b2c3.sync-conflict-20260902-101500-ABCDEFG.enc')).toBe(true);
    expect(await dir.readFile('a1b2c3.enc')).toBe('original blob');
  });

  it('should keep the copy when the merge throws', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [], collections: [] });
    const copy = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
    dir.addFile(copy, 'not an encrypted file');

    const result = await healer().heal();

    expect(result.healed).toEqual([]);
    expect(result.unreconciled).toEqual([copy]);
    expect(dir.hasFile(copy)).toBe(true);
    // The original is untouched, not half-written.
    expect(await readEncrypted('manifest.enc')).toEqual({ version: 2, items: [], collections: [] });
  });

  it('should keep a copy that is a document re-labelled as the manifest', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [], collections: [] });
    const copy = 'manifest.sync-conflict-20260902-101500-ABCDEFG.enc';
    const doc = new Uint8Array(await cipher.seal('doc', 'doc-1', new TextEncoder().encode('{"items":[]}')));
    doc[4] = 2;
    dir.addFile(copy, doc);

    const result = await healer().heal();

    expect(result.unreconciled).toEqual([copy]);
    expect(await readEncrypted('manifest.enc')).toEqual({ version: 2, items: [], collections: [] });
  });

  it('should promote a copy when the original is gone', async () => {
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', {
      version: 2,
      items: [{ id: 'a' }],
      collections: [],
    });

    const result = await healer().heal();

    expect(result.healed).toEqual(['manifest.enc']);
    expect((await readEncrypted('manifest.enc')).items).toEqual([{ id: 'a' }]);
  });

  it('should keep an entry whose blob has not arrived yet', async () => {
    // The index and the blobs are separate files with no transaction between
    // them, so a peer routinely holds a manifest listing a document whose
    // docs/<id>.enc is still in flight. Dropping the entry would read as "this
    // side hasn't got it yet" to the next merge — the entry comes straight back
    // — so a document may only ever leave via an explicit tombstone.
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', {
      version: 2,
      items: [{ id: 'still-syncing' }],
      collections: [],
    });
    // Deliberately: neither docs/a.enc nor docs/still-syncing.enc exists.

    await healer().heal();

    const merged = await readEncrypted('manifest.enc');
    expect(merged.items.map((i: any) => i.id).sort()).toEqual(['a', 'still-syncing']);
    expect(merged.items.every((i: any) => !i.deletedAt)).toBe(true);
  });

  it('should be idempotent', async () => {
    await writeEncrypted('manifest.enc', { version: 2, items: [{ id: 'a' }], collections: [] });
    await writeEncrypted('manifest.sync-conflict-20260902-101500-ABCDEFG.enc', {
      version: 2,
      items: [{ id: 'b' }],
      collections: [],
    });

    await healer().heal();
    const first = await readEncrypted('manifest.enc');
    const second = await healer().heal();

    expect(second).toEqual({ healed: [], unreconciled: [] });
    expect(await readEncrypted('manifest.enc')).toEqual(first);
  });
});
