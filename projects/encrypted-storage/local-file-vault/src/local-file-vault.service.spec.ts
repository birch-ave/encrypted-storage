import { TestBed } from '@angular/core/testing';
import { IncorrectPassphraseError, VaultExistsError, VaultNotFoundError } from './errors';
import { LocalFileVault } from './local-file-vault.service';
import { LOCAL_FILE_VAULT_CONFIG, LocalFileVaultConfig } from './vault-config';
import { VAULT_IO, VaultIO } from './vault-io';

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
  async write(filePath: string, bytes: ArrayBuffer): Promise<void> {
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

  it('locks after a write in progress fails', async () => {
    await vault.createVault(PATH, PASSPHRASE);
    io.write = async () => {
      await new Promise((r) => setTimeout(r, 10));
      throw new Error('disk full');
    };

    const saving = vault.writeEncrypted('a', 1);
    await vault.logout();
    await expect(saving).rejects.toThrow('disk full');
    expect(vault.isReady()).toBe(false);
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
