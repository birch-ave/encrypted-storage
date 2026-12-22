import { type OwnerPublicKey } from '../crypto/owner-signature';
import { purposeOfFile, VaultCipher } from '../crypto/vault-cipher';
import { checkVaultInfo } from '../sharing/vault-trust';
import { assertSupportedVaultFormat, VaultTamperedError } from '../vault.types';
import { type FileVerifier } from './backup-engine';

/** Thrown for a backup path that names nothing a vault holds. */
export class UnknownVaultFileError extends Error {
  constructor(path: string) {
    super(`"${path}" is not a file a vault holds`);
    this.name = 'UnknownVaultFileError';
  }
}

const DOCUMENT = /^docs\/([^/]+)\.enc$/;
const TOP_LEVEL_ENCRYPTED = /^[^/]+\.enc$/;

/**
 * Checks a file from the backup before a run lets it into the vault.
 *
 * Every file a vault holds can be checked:
 *
 *  - `vault.json` must be a supported format for this vault id, name the owner
 *    key this device trusts, and carry the owner's signature (`checkVaultInfo`);
 *  - `docs/<id>.enc` must decrypt as the document `<id>` of this vault;
 *  - any other top-level `*.enc` must decrypt as that file of this vault.
 *
 * Anything else is refused. A vault never writes it, so a backup that has one
 * got it from somewhere else.
 */
export class VaultFileVerifier implements FileVerifier {
  constructor(
    private cipher: VaultCipher,
    private ownerKey: OwnerPublicKey,
  ) {}

  async verify(path: string, data: ArrayBuffer): Promise<void> {
    if (path === 'vault.json') {
      const info: unknown = JSON.parse(new TextDecoder().decode(data));
      assertSupportedVaultFormat(info);
      if (info.id !== this.cipher.vaultId) {
        throw new VaultTamperedError('vault.json belongs to another vault');
      }
      await checkVaultInfo(info, this.ownerKey);
      return;
    }
    const doc = DOCUMENT.exec(path);
    if (doc) {
      await this.cipher.open('doc', doc[1], data);
      return;
    }
    if (TOP_LEVEL_ENCRYPTED.test(path)) {
      await this.cipher.open(purposeOfFile(path), path, data);
      return;
    }
    throw new UnknownVaultFileError(path);
  }
}

/** Refuses everything: for an engine that has no key to check with. */
export const REJECT_ALL: FileVerifier = {
  async verify(path: string): Promise<void> {
    throw new Error(`No vault key to verify "${path}" with`);
  },
};
