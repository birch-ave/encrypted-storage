/**
 * Thrown by {@link LocalFileVault.openExistingVault} when the file's 8-byte
 * magic header does not match the magic configured for this app. The most
 * common cause is that the user opened a `.vault` file produced by a
 * different vault-style app in the same family.
 */
export class VaultFormatMismatchError extends Error {
  readonly code = 'VAULT_FORMAT_MISMATCH';
  constructor(
    readonly expectedMagic: string,
    readonly actualMagic: string,
  ) {
    super(`Vault file has magic "${actualMagic}", expected "${expectedMagic}"`);
    this.name = 'VaultFormatMismatchError';
  }
}

/**
 * Thrown when the file is too short to contain a header, or the header JSON
 * cannot be parsed.
 */
export class VaultCorruptError extends Error {
  readonly code = 'VAULT_CORRUPT';
  constructor(message: string) {
    super(message);
    this.name = 'VaultCorruptError';
  }
}

/**
 * Thrown when the file's header declares a version this build does not
 * support.
 */
export class VaultVersionError extends Error {
  readonly code = 'VAULT_VERSION';
  constructor(readonly version: number) {
    super(`Unsupported vault version ${version}`);
    this.name = 'VaultVersionError';
  }
}

/**
 * Thrown by {@link LocalFileVault.unlockWithPassphrase} when the passphrase
 * does not unwrap the vault key.
 */
export class IncorrectPassphraseError extends Error {
  readonly code = 'INCORRECT_PASSPHRASE';
  constructor() {
    super('Incorrect passphrase');
    this.name = 'IncorrectPassphraseError';
  }
}

/**
 * Thrown by {@link LocalFileVault.openExistingVault} when no file exists at
 * the given path (it was moved or deleted, or its path is no longer approved).
 */
export class VaultNotFoundError extends Error {
  readonly code = 'VAULT_NOT_FOUND';
  constructor() {
    super('Vault file not found');
    this.name = 'VaultNotFoundError';
  }
}

/**
 * Thrown by {@link LocalFileVault.createVault} when a file already exists at
 * the chosen location. The vault never overwrites a file.
 */
export class VaultExistsError extends Error {
  readonly code = 'VAULT_EXISTS';
  constructor() {
    super('A vault file already exists at this location');
    this.name = 'VaultExistsError';
  }
}
