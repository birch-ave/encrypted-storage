import { isRecipientPublicKey, recipientPublicOf, type RecipientPublicKey } from './recipient-key';

/**
 * The two messages of a share.
 *
 *  1. **Join request**, recipient → owner: the public key the recipient's
 *     device made, and a label. Not secret.
 *  2. **Invite**, owner → recipient: which folder, which slot, and the
 *     fingerprint of the owner key. Not secret either: the slot it names opens
 *     only with the private key that never left the recipient's device.
 *
 * Both travel as a QR code (the JSON) or as one line of text (the same JSON,
 * base64url, behind a prefix), so either survives a chat client.
 */

/** Cloud providers whose folders can carry a shared vault. */
const SHARE_PROVIDERS = ['google', 'dropbox'] as const;
export type ShareProvider = (typeof SHARE_PROVIDERS)[number];

/** What a join request carries. */
export interface JoinRequestPayload {
  v: 3;
  t: 'join';
  key: RecipientPublicKey;
  /** What the recipient calls themselves; the owner may change it. */
  label?: string;
}

/** What an invite carries. */
export interface InvitePayload {
  v: 3;
  t: 'invite';
  provider: ShareProvider;
  folderId: string;
  vaultName: string;
  slotId: string;
  /**
   * Fingerprint of the vault's owner key (`ownerKeyFingerprint`). The recipient
   * checks the key in `vault.json` against it before trusting it, so a folder
   * whose `vault.json` someone else replaced is refused.
   */
  ownerKey: string;
}

export type ParsedJoinRequest = Omit<JoinRequestPayload, 'v' | 't'>;
export type ParsedInvite = Omit<InvitePayload, 'v' | 't'>;

/** Longest label kept from a join request. */
const MAX_LABEL = 80;

/** Serializes a join request for a QR code. */
export function buildJoinRequest(req: ParsedJoinRequest): string {
  const payload: JoinRequestPayload = { v: 3, t: 'join', key: recipientPublicOf(req.key) };
  if (req.label) payload.label = req.label.slice(0, MAX_LABEL);
  return JSON.stringify(payload);
}

/** Serializes an invite for a QR code. */
export function buildInvite(invite: ParsedInvite): string {
  return JSON.stringify({ v: 3, t: 'invite', ...invite } satisfies InvitePayload);
}

/**
 * Marks base64url-encoded share text. Without it a pasted message is just a
 * blob of characters — the prefix is what lets the reader tell one from a
 * mistyped passphrase and say so.
 */
const SHARE_TEXT_PREFIX = 'lox3';

/** A QR payload as one pasteable line. */
export function encodeShareText(json: string): string {
  const bytes = new TextEncoder().encode(json);
  const bin = Array.from(bytes, (b) => String.fromCharCode(b)).join('');
  return SHARE_TEXT_PREFIX + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Undoes {@link encodeShareText}, or null when this isn't share text at all. */
function decodeShareText(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith(SHARE_TEXT_PREFIX)) return null;
  const b64 = trimmed.slice(SHARE_TEXT_PREFIX.length).replace(/-/g, '+').replace(/_/g, '/');
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function parseJson(raw: string): any {
  try {
    return JSON.parse(decodeShareText(raw) ?? raw);
  } catch {
    return null;
  }
}

/**
 * Reads an invite — scanned from a QR code, or pasted as text. Throws a
 * translation key when it is not one: a join request pasted on the wrong
 * device, a code from an older LOX, or anything else.
 */
export function parseInvite(raw: string): ParsedInvite {
  const p = parseJson(raw);
  if (p?.v === 3 && p.t === 'join') throw new Error('dox.app.login.scan.error-is-request');
  if (p?.v !== 3 || p.t !== 'invite') {
    throw new Error(p && typeof p.v === 'number' && p.v < 3 ? 'dox.app.login.scan.error-old' : 'dox.app.login.scan.error-invalid');
  }
  if (
    !SHARE_PROVIDERS.includes(p.provider) ||
    typeof p.folderId !== 'string' ||
    !p.folderId ||
    typeof p.slotId !== 'string' ||
    !p.slotId ||
    typeof p.ownerKey !== 'string' ||
    !/^[0-9a-f]{32}$/.test(p.ownerKey)
  ) {
    throw new Error('dox.app.login.scan.error-invalid');
  }
  return {
    provider: p.provider,
    folderId: p.folderId,
    vaultName: typeof p.vaultName === 'string' ? p.vaultName : '',
    slotId: p.slotId,
    ownerKey: p.ownerKey,
  };
}

/** Reads a join request. Throws a translation key when it is not one. */
export function parseJoinRequest(raw: string): ParsedJoinRequest {
  const p = parseJson(raw);
  if (p?.v === 3 && p.t === 'invite') throw new Error('dox.app.sharing.request.error-is-invite');
  if (p?.v !== 3 || p.t !== 'join' || !isRecipientPublicKey(p.key)) {
    throw new Error('dox.app.sharing.request.error-invalid');
  }
  const label = typeof p.label === 'string' ? p.label.trim().slice(0, MAX_LABEL) : '';
  return label ? { key: recipientPublicOf(p.key), label } : { key: recipientPublicOf(p.key) };
}
