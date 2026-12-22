import {
  buildInvite,
  buildJoinRequest,
  encodeShareText,
  parseInvite,
  parseJoinRequest,
  type ParsedInvite,
} from './invite';
import { recipientCheckCode, type RecipientPublicKey } from './recipient-key';

const KEY: RecipientPublicKey = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
};

const INVITE: ParsedInvite = {
  provider: 'google',
  folderId: 'folder-1',
  vaultName: 'Family',
  slotId: 'slot-1',
  ownerKey: '0123456789abcdef0123456789abcdef', // made up; gitleaks:allow
};

describe('share messages', () => {
  describe('invite', () => {
    it('round-trips through the QR payload and through share text', () => {
      const json = buildInvite(INVITE);
      expect(parseInvite(json)).toEqual(INVITE);
      expect(parseInvite(encodeShareText(json))).toEqual(INVITE);
    });

    it('carries no secret: only folder, vault name, slot and owner fingerprint', () => {
      expect(Object.keys(JSON.parse(buildInvite(INVITE))).sort()).toEqual(
        ['folderId', 'ownerKey', 'provider', 'slotId', 't', 'v', 'vaultName'].sort(),
      );
    });

    it('requires the owner-key fingerprint', () => {
      const { ownerKey: _ownerKey, ...rest } = INVITE;
      expect(() => parseInvite(JSON.stringify({ v: 3, t: 'invite', ...rest }))).toThrowError(
        'dox.app.login.scan.error-invalid',
      );
    });

    it('rejects an unknown provider', () => {
      expect(() => parseInvite(buildInvite({ ...INVITE, provider: 'ftp' as never }))).toThrowError(
        'dox.app.login.scan.error-invalid',
      );
    });

    it('tells a code from an older LOX apart', () => {
      const v2 = JSON.stringify({ v: 2, provider: 'google', folderId: 'f', slotId: 's', code: 'a b c' });
      expect(() => parseInvite(v2)).toThrowError('dox.app.login.scan.error-old');
    });

    it('tells a join request scanned on the wrong side apart', () => {
      expect(() => parseInvite(buildJoinRequest({ key: KEY }))).toThrowError('dox.app.login.scan.error-is-request');
    });

    it('rejects garbage', () => {
      expect(() => parseInvite('not json')).toThrowError('dox.app.login.scan.error-invalid');
      expect(() => parseInvite('lox3!!!')).toThrowError('dox.app.login.scan.error-invalid');
    });
  });

  describe('join request', () => {
    it('round-trips with and without a label', () => {
      expect(parseJoinRequest(buildJoinRequest({ key: KEY }))).toEqual({ key: KEY });
      const text = encodeShareText(buildJoinRequest({ key: KEY, label: '  Anna  ' }));
      expect(parseJoinRequest(text)).toEqual({ key: KEY, label: 'Anna' });
    });

    it('keeps only the public coordinates of the key', () => {
      const raw = JSON.stringify({ v: 3, t: 'join', key: { ...KEY, d: 'secret', extra: 1 } });
      expect(parseJoinRequest(raw).key).toEqual(KEY);
    });

    it('rejects a malformed key', () => {
      const raw = JSON.stringify({ v: 3, t: 'join', key: { ...KEY, x: 'short' } });
      expect(() => parseJoinRequest(raw)).toThrowError('dox.app.sharing.request.error-invalid');
    });

    it('tells an invite pasted on the wrong side apart', () => {
      expect(() => parseJoinRequest(buildInvite(INVITE))).toThrowError('dox.app.sharing.request.error-is-invite');
    });
  });

  describe('check code', () => {
    it('is three groups of four hex digits, stable for a key', async () => {
      const code = await recipientCheckCode(KEY);
      expect(code).toMatch(/^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/);
      expect(await recipientCheckCode({ ...KEY })).toBe(code);
    });

    it('differs for another key', async () => {
      const other = { ...KEY, x: KEY.x.slice(0, -1) + (KEY.x.endsWith('U') ? 'V' : 'U') };
      expect(await recipientCheckCode(other)).not.toBe(await recipientCheckCode(KEY));
    });
  });
});
