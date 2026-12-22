/**
 * Provider-agnostic representation of a vault share. Each storage provider
 * that supports sharing maps its native permission/membership records to
 * this shape so the UI never needs to know which provider it is reading.
 */
export interface VaultShare {
  /** Provider-specific permission or membership ID used for revocation. */
  id: string;
  /** Which cloud provider this share lives on. */
  providerType: 'google' | 'dropbox';
  emailAddress?: string;
  displayName?: string;
  /** Normalized role. Providers map their native role enums to these two. */
  role: 'reader' | 'writer';
  /** True for invitees who have not yet accepted (currently Dropbox-only). */
  pending?: boolean;
}
