import type { RecipientPublicKey } from './recipient-key';

/** A recipient key pair for specs: the public key a join request carries, and the private key that opens its slot. */
export async function newTestRecipient(): Promise<{ publicKey: RecipientPublicKey; privateKey: CryptoKey }> {
  const pair = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const jwk = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey);
  return { publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! }, privateKey: pair.privateKey };
}
