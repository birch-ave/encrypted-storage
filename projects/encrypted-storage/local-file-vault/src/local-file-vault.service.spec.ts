import { TestBed } from '@angular/core/testing';
import {
  IncorrectPassphraseError,
  VaultChangedOutsideError,
  VaultDamagedError,
  VaultExistsError,
  VaultNotFoundError,
  VaultSaveFailedError,
} from './errors';
import { LocalFileVault } from './local-file-vault.service';
import { LOCAL_FILE_VAULT_CONFIG, LocalFileVaultConfig } from './vault-config';
import { VAULT_IO, VaultIO, VaultWriteOptions } from './vault-io';

/**
 * In-memory {@link VaultIO} so the vault can be created, flushed and re-read
 * without touching a real filesystem.
 */
class MemoryVaultIo implements VaultIO {
  files = new Map<string, ArrayBuffer>();
  lastPath: string | null = null;

  async pickNewVaultLocation() {
    return { filePath: '/vault/test.vault' };
  }
  async pickExistingVault() {
    return { filePath: '/vault/test.vault' };
  }
  async read(filePath: string): Promise<ArrayBuffer> {
    const bytes = this.files.get(filePath);
    if (!bytes) throw new Error('not found');
    return bytes;
  }
  async write(filePath: string, bytes: ArrayBuffer, _options?: VaultWriteOptions): Promise<void> {
    this.files.set(filePath, bytes);
  }
  async exists(filePath: string): Promise<boolean> {
    return this.files.has(filePath);
  }
  async getLastPath(): Promise<string | null> {
    return this.lastPath;
  }
  async setLastPath(filePath: string): Promise<void> {
    this.lastPath = filePath;
  }
  async clearLastPath(): Promise<void> {
    this.lastPath = null;
  }
}

/**
 * A {@link VaultIO} that keeps the replaced file as `<file>.bak` and can keep
 * a file aside, as the tinyjs backend does.
 */
class BackupVaultIo extends MemoryVaultIo {
  /** The options of every write, in order. */
  writes: (VaultWriteOptions | undefined)[] = [];
  #aside = 0;

  override async write(filePath: string, bytes: ArrayBuffer, options?: VaultWriteOptions) {
    this.writes.push(options);
    const old = this.files.get(filePath);
    if (old && options?.keepBackup !== false) this.files.set(`${filePath}.bak`, old);
    this.files.set(filePath, bytes);
  }
  async readBackup(filePath: string): Promise<ArrayBuffer | null> {
    return this.files.get(`${filePath}.bak`) ?? null;
  }
  async keepAside(filePath: string, bytes: ArrayBuffer, kind: 'damaged' | 'conflict') {
    const name = `${filePath}.${kind}-${++this.#aside}`;
    this.files.set(name, bytes);
    return name;
  }
}

/** The header of a vault file, and where its body starts. */
function headerOf(bytes: ArrayBuffer): { header: any; bodyAt: number } {
  const u8 = new Uint8Array(bytes);
  const length = new DataView(u8.buffer).getUint32(8, true);
  return { header: JSON.parse(new TextDecoder().decode(u8.slice(12, 12 + length))), bodyAt: 12 + length };
}

/** `bytes` with one bit of its body flipped. */
function withDamagedBody(bytes: ArrayBuffer): ArrayBuffer {
  const copy = new Uint8Array(bytes.slice(0));
  copy[headerOf(bytes).bodyAt + 3] ^= 1;
  return copy.buffer;
}

/** `bytes` with its header changed by `change`. The header keeps its length. */
function withHeader(bytes: ArrayBuffer, change: (header: any) => void): ArrayBuffer {
  const { header, bodyAt } = headerOf(bytes);
  change(header);
  const json = new TextEncoder().encode(JSON.stringify(header));
  if (json.length !== bodyAt - 12) throw new Error('the header changed its length');
  const copy = new Uint8Array(bytes.slice(0));
  copy.set(json, 12);
  return copy.buffer;
}

const CONFIG: LocalFileVaultConfig = {
  formatMagic: 'TESTVLT1',
  defaultFilename: 'test.vault',
  fileLabel: 'Test Vault',
};

const PATH = '/vault/test.vault';
const PASSPHRASE = 'correct horse battery staple';


describe('LocalFileVault recovery phrase', () => {
  let vault: LocalFileVault;
  let io: MemoryVaultIo;

  beforeEach(() => {
    io = new MemoryVaultIo();
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: CONFIG },
      ],
    });
    vault = TestBed.inject(LocalFileVault);
  });

  it('re-derives the same mnemonic returned at creation', async () => {
    const { mnemonic } = await vault.createVault(PATH, PASSPHRASE);
    expect(mnemonic.split(' ')).toHaveLength(12);
    await expect(vault.getRecoveryMnemonic()).resolves.toBe(mnemonic);
  });

  it('re-derives the mnemonic after a lock + passphrase unlock round-trip', async () => {
    const { mnemonic } = await vault.createVault(PATH, PASSPHRASE);
    await vault.logout();

    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);

    await expect(vault.getRecoveryMnemonic()).resolves.toBe(mnemonic);
  });

  it('throws when the vault is locked', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await vault.logout();
    await expect(vault.getRecoveryMnemonic()).rejects.toThrow(/locked/i);
  });

  it('returns null for a vault whose payload lacks the recovery entropy', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    // Simulate an older vault created before the entropy was persisted by
    // removing the reserved key, then re-reading it from disk.
    await vault.writeEncrypted('__recoveryEntropyB64', undefined);
    await expect(vault.getRecoveryMnemonic()).resolves.toBeNull();
  });
});

describe('LocalFileVault verifyPassphrase', () => {
  let vault: LocalFileVault;
  let io: MemoryVaultIo;

  beforeEach(() => {
    io = new MemoryVaultIo();
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: CONFIG },
      ],
    });
    vault = TestBed.inject(LocalFileVault);
  });

  it('accepts the correct passphrase while the vault stays unlocked', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await expect(vault.verifyPassphrase(PASSPHRASE)).resolves.toBe(true);
    // The gate must not disturb the already-open vault.
    expect(vault.isReady()).toBe(true);
  });

  it('rejects a wrong passphrase without locking the vault', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await expect(vault.verifyPassphrase('wrong passphrase')).resolves.toBe(false);
    expect(vault.isReady()).toBe(true);
  });

  it('verifies after a lock + unlock round-trip', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await vault.logout();
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.verifyPassphrase(PASSPHRASE)).resolves.toBe(true);
  });

  it('returns false when no vault is selected', async () => {
    await expect(vault.verifyPassphrase(PASSPHRASE)).resolves.toBe(false);
  });
});

describe('LocalFileVault writes and locking', () => {
  let vault: LocalFileVault;
  let io: MemoryVaultIo;

  beforeEach(() => {
    io = new MemoryVaultIo();
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: CONFIG },
      ],
    });
    vault = TestBed.inject(LocalFileVault);
  });

  it('keeps header and body consistent across overlapping writes', async () => {
    await vault.createVault(PATH, PASSPHRASE);

    // The first write lands late, so an unserialised second flush would finish
    // first and the stale one would overwrite it — with the other's IV.
    const write = io.write.bind(io);
    let calls = 0;
    io.write = async (path, bytes) => {
      if (calls++ === 0) await new Promise((r) => setTimeout(r, 20));
      return write(path, bytes);
    };

    await Promise.all([vault.writeEncrypted('a', 1), vault.writeEncrypted('b', 2)]);

    await vault.logout();
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
    await expect(vault.readEncrypted<number>('b')).resolves.toBe(2);
  });

  it('keeps flushing after a failed write', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const write = io.write.bind(io);
    let calls = 0;
    io.write = async (path, bytes) => {
      if (calls++ === 0) throw new Error('disk full');
      return write(path, bytes);
    };

    const first = vault.writeEncrypted('a', 1);
    const second = vault.writeEncrypted('b', 2);
    await expect(first).rejects.toThrow('disk full');
    await second;

    await vault.logout();
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.readEncrypted<number>('b')).resolves.toBe(2);
  });

  it('locks even when a cleanup hook throws', async () => {
    let laterHookRan = false;
    vault.registerCleanup(async () => {
      throw new Error('hook failed');
    });
    vault.registerCleanup(async () => {
      laterHookRan = true;
    });
    await vault.createVault(PATH, PASSPHRASE);

    await expect(vault.logout()).rejects.toThrow('hook failed');
    expect(vault.isReady()).toBe(false);
    expect(vault.masterKey()).toBeNull();
    expect(vault.canEnableQuickUnlock()).toBe(false);
    expect(laterHookRan).toBe(true);
  });

  it('lets a write in progress finish before it locks', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const write = io.write.bind(io);
    io.write = async (path, bytes) => {
      await new Promise((r) => setTimeout(r, 20));
      return write(path, bytes);
    };

    const saving = vault.writeEncrypted('a', 1);
    await vault.logout();
    await expect(saving).resolves.toBeUndefined();
    expect(vault.isReady()).toBe(false);

    io.write = write;
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
  });

  it('is forgotten with changes that cannot be saved only when told to', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    io.write = async () => {
      throw new Error('drive removed');
    };
    await expect(vault.writeEncrypted('a', 1)).rejects.toThrow('drive removed');

    await expect(vault.deleteVault()).rejects.toBeInstanceOf(VaultSaveFailedError);
    expect(vault.isReady()).toBe(true);
    expect(io.lastPath).toBe(PATH);

    await vault.deleteVault({ discardUnsaved: true });
    expect(vault.isReady()).toBe(false);
    expect(io.lastPath).toBeNull();
  });

  it('stays open when the last changes cannot be saved, and locks without them only when told to', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const write = io.write.bind(io);
    io.write = async () => {
      await new Promise((r) => setTimeout(r, 10));
      throw new Error('disk full');
    };

    const saving = vault.writeEncrypted('a', 1);
    const locking = vault.logout();
    await expect(saving).rejects.toThrow('disk full');
    await expect(locking).rejects.toBeInstanceOf(VaultSaveFailedError);
    expect(vault.isReady()).toBe(true);
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);

    await vault.logout({ discardUnsaved: true });
    expect(vault.isReady()).toBe(false);

    io.write = write;
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.fileExists('a')).resolves.toBe(false);
  });

  it('saves changes whose write failed before it locks', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const write = io.write.bind(io);
    let calls = 0;
    io.write = async (path, bytes) => {
      if (calls++ === 0) throw new Error('file is locked');
      return write(path, bytes);
    };

    await expect(vault.writeEncrypted('a', 1)).rejects.toThrow('file is locked');
    await vault.logout();
    expect(vault.isReady()).toBe(false);

    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(PASSPHRASE);
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
  });

  it('does not overwrite a file that changed outside when it cannot keep that version', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const other = new Uint8Array([1, 2, 3]).buffer;
    io.files.set(PATH, other);

    await expect(vault.writeEncrypted('a', 1)).rejects.toBeInstanceOf(VaultChangedOutsideError);
    expect(io.files.get(PATH)).toBe(other);
  });
});

describe('LocalFileVault damaged files and the backup', () => {
  let vault: LocalFileVault;
  let io: BackupVaultIo;

  beforeEach(() => {
    io = new BackupVaultIo();
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: CONFIG },
      ],
    });
    vault = TestBed.inject(LocalFileVault);
  });

  /** A vault saved three times, locked: the file holds a and b, the backup only a. */
  async function savedTwice(): Promise<void> {
    await vault.createVault(PATH, PASSPHRASE);
    await vault.writeEncrypted('a', 1);
    await vault.writeEncrypted('b', 2);
    await vault.logout();
  }

  const reopen = async (passphrase = PASSPHRASE) => {
    await vault.openExistingVault(PATH);
    await vault.unlockWithPassphrase(passphrase);
  };

  it('reports a damaged file as damaged, not as a wrong passphrase', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await vault.logout();
    io.files.set(PATH, withDamagedBody(io.files.get(PATH)!));

    await vault.openExistingVault(PATH);
    await expect(vault.unlockWithPassphrase(PASSPHRASE)).rejects.toBeInstanceOf(VaultDamagedError);
    expect(vault.isReady()).toBe(false);
  });

  it('takes header and body from one read of the file', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    const first = io.files.get(PATH)!;
    await vault.writeEncrypted('a', 1);
    const second = io.files.get(PATH)!;
    await vault.logout();
    io.files.delete(`${PATH}.bak`);

    // Selected while the file held one version, unlocked when it held the next:
    // a sync client replaced it while the passphrase was typed.
    io.files.set(PATH, first);
    await vault.openExistingVault(PATH);
    io.files.set(PATH, second);
    await vault.unlockWithPassphrase(PASSPHRASE);

    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
    expect(vault.fileNotice()).toBeNull();
  });

  it('opens the backup when the file is damaged, and keeps the damaged file', async () => {
    await savedTwice();
    const backup = io.files.get(`${PATH}.bak`)!;
    const damaged = new ArrayBuffer(io.files.get(PATH)!.byteLength); // all zeros, as after a power cut
    io.files.set(PATH, damaged);
    io.writes = [];

    await reopen();

    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
    await expect(vault.fileExists('b')).resolves.toBe(false);
    const notice = vault.fileNotice();
    expect(notice).toEqual({ kind: 'file-damaged', lostLastSave: true, keptAs: `${PATH}.damaged-1` });
    expect(io.files.get(`${PATH}.damaged-1`)).toBe(damaged);
    // The file is whole again, and the backup, the only good copy until then, was left alone.
    expect(io.writes).toEqual([{ keepBackup: false }]);
    expect(io.files.get(`${PATH}.bak`)).toBe(backup);

    await vault.logout();
    await reopen();
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
    expect(vault.fileNotice()).toBeNull();
  });

  it('opens the backup when a save was cut short and left no file', async () => {
    await savedTwice();
    io.files.delete(PATH);
    io.lastPath = PATH;

    await expect(vault.getLastVaultPath()).resolves.toBe(PATH);
    await reopen();

    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
    expect(vault.fileNotice()).toEqual({ kind: 'file-damaged', lostLastSave: true, keptAs: null });
    expect(io.files.has(PATH)).toBe(true);
  });

  it('loses nothing when only the key in the header is damaged', async () => {
    await savedTwice();
    io.files.set(
      PATH,
      withHeader(io.files.get(PATH)!, (h) => {
        const data: string = h.dekByPbkdf2.data;
        h.dekByPbkdf2.data = (data[0] === 'A' ? 'B' : 'A') + data.slice(1);
      }),
    );

    await reopen();

    await expect(vault.readEncrypted<number>('b')).resolves.toBe(2);
    expect(vault.fileNotice()).toMatchObject({ kind: 'file-damaged', lostLastSave: false });
    await expect(vault.verifyPassphrase(PASSPHRASE)).resolves.toBe(true);
  });

  it('still calls a wrong passphrase wrong when there is a backup', async () => {
    await savedTwice();
    await vault.openExistingVault(PATH);
    await expect(vault.unlockWithPassphrase('not the passphrase')).rejects.toBeInstanceOf(
      IncorrectPassphraseError,
    );
    expect(vault.isReady()).toBe(false);
    expect(vault.fileNotice()).toBeNull();
  });

  it('does not open a backup from before the passphrase was replaced', async () => {
    const { mnemonic } = await vault.createVault(PATH, PASSPHRASE);
    await vault.writeEncrypted('a', 1);
    await vault.logout();
    const old = io.files.get(PATH)!;

    await vault.openExistingVault(PATH);
    await vault.unlockWithMnemonic(mnemonic, 'a new passphrase');
    await vault.logout();

    // The backup follows the new passphrase by itself ...
    expect(headerOf(io.files.get(`${PATH}.bak`)!).header.saltB64).toBe(
      headerOf(io.files.get(PATH)!).header.saltB64,
    );
    // ... and an older one that something put back is not taken for a repair.
    io.files.set(`${PATH}.bak`, old);
    await vault.openExistingVault(PATH);
    await expect(vault.unlockWithPassphrase(PASSPHRASE)).rejects.toBeInstanceOf(
      IncorrectPassphraseError,
    );
    expect(vault.isReady()).toBe(false);
    await vault.unlockWithPassphrase('a new passphrase');
    await expect(vault.readEncrypted<number>('a')).resolves.toBe(1);
  });

  it('never takes a newer version of the format for a damaged file', async () => {
    await savedTwice();
    const newer = withHeader(io.files.get(PATH)!, (h) => (h.v = 2));
    io.files.set(PATH, newer);

    await expect(vault.openExistingVault(PATH)).rejects.toMatchObject({ code: 'VAULT_VERSION' });
    expect(io.files.get(PATH)).toBe(newer);
  });

  it('keeps a version that something else wrote while the vault was open', async () => {
    await savedTwice();
    await reopen();
    const theirs = withDamagedBody(io.files.get(PATH)!);
    io.files.set(PATH, theirs);

    await vault.writeEncrypted('c', 3);

    expect(vault.fileNotice()).toEqual({ kind: 'changed-outside', keptAs: `${PATH}.conflict-1` });
    expect(io.files.get(`${PATH}.conflict-1`)).toBe(theirs);
    // Told once: the next save finds the file as this session left it.
    vault.fileNotice.set(null);
    await vault.writeEncrypted('d', 4);
    expect(vault.fileNotice()).toBeNull();

    await vault.logout();
    await reopen();
    await expect(vault.readEncrypted<number>('c')).resolves.toBe(3);
  });

  it('does not save over a file it cannot read', async () => {
    await savedTwice();
    await reopen();
    const onDisk = io.files.get(PATH)!;
    const read = io.read.bind(io);
    io.read = async () => {
      throw new Error('EBUSY');
    };

    await expect(vault.writeEncrypted('c', 3)).rejects.toThrow('EBUSY');
    expect(io.files.get(PATH)).toBe(onDisk);

    io.read = read;
    await vault.logout();
    await reopen();
    await expect(vault.readEncrypted<number>('c')).resolves.toBe(3);
  });
});

describe('LocalFileVault typed errors', () => {
  let vault: LocalFileVault;
  let io: MemoryVaultIo;

  beforeEach(() => {
    io = new MemoryVaultIo();
    TestBed.configureTestingModule({
      providers: [
        LocalFileVault,
        { provide: VAULT_IO, useValue: io },
        { provide: LOCAL_FILE_VAULT_CONFIG, useValue: CONFIG },
      ],
    });
    vault = TestBed.inject(LocalFileVault);
  });

  it('throws VaultExistsError when creating over an existing file', async () => {
    io.files.set(PATH, new ArrayBuffer(1));
    await expect(vault.createVault(PATH, PASSPHRASE)).rejects.toBeInstanceOf(VaultExistsError);
  });

  it('throws VaultExistsError when only the backup of a vault is left', async () => {
    const old = new ArrayBuffer(1);
    (io as VaultIO).readBackup = async () => old;
    await expect(vault.createVault(PATH, PASSPHRASE)).rejects.toBeInstanceOf(VaultExistsError);
    expect(io.files.size).toBe(0);
  });

  it('creates nothing when it could not look whether a file is there', async () => {
    io.exists = async () => {
      throw new Error('EPERM');
    };
    await expect(vault.createVault(PATH, PASSPHRASE)).rejects.toThrow('EPERM');
    expect(io.files.size).toBe(0);
    expect(vault.isReady()).toBe(false);
  });

  it('throws VaultNotFoundError for a missing file', async () => {
    await expect(vault.openExistingVault('/vault/missing.vault')).rejects.toBeInstanceOf(
      VaultNotFoundError,
    );
  });

  it('throws IncorrectPassphraseError for a wrong passphrase', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    await vault.logout();
    await vault.openExistingVault(PATH);
    await expect(vault.unlockWithPassphrase('wrong passphrase')).rejects.toBeInstanceOf(
      IncorrectPassphraseError,
    );
    expect(vault.isReady()).toBe(false);
  });
});
