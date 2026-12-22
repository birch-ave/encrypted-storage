import { BIP39_WORDLIST } from './bip39-wordlist';

/**
 * Converts 128-bit entropy to a 12-word BIP-39 mnemonic.
 *
 * Algorithm: append a 4-bit SHA-256 checksum to the 128-bit entropy,
 * split the resulting 132 bits into twelve 11-bit indices, and look up
 * each index in the BIP-39 English wordlist.
 */
export async function entropyToMnemonic(entropy: Uint8Array): Promise<string> {
  if (entropy.length !== 16) throw new Error('Expected 16 bytes (128 bits) of entropy');

  // Hash a copy of the view, not `entropy.buffer` — the latter ignores
  // byteOffset/byteLength, so a caller handing us a subarray would have had the
  // wrong bytes hashed.
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(entropy)));
  const checksum = hash[0] >> 4; // top 4 bits

  // Build a bit array: 128 bits of entropy + 4 bits of checksum = 132 bits
  const bits = new Uint8Array(132);
  for (let i = 0; i < 128; i++) {
    bits[i] = (entropy[i >> 3] >> (7 - (i & 7))) & 1;
  }
  for (let i = 0; i < 4; i++) {
    bits[128 + i] = (checksum >> (3 - i)) & 1;
  }

  // Split into twelve 11-bit indices
  const words: string[] = [];
  for (let w = 0; w < 12; w++) {
    let idx = 0;
    for (let b = 0; b < 11; b++) {
      idx = (idx << 1) | bits[w * 11 + b];
    }
    words.push(BIP39_WORDLIST[idx]);
  }

  return words.join(' ');
}

/**
 * Converts a 12-word BIP-39 mnemonic back to 128-bit entropy.
 * Validates the checksum and throws on mismatch.
 */
export async function mnemonicToEntropy(mnemonic: string): Promise<Uint8Array> {
  const words = mnemonic.trim().toLowerCase().split(/\s+/);
  if (words.length !== 12) throw new Error('Expected 12 words');

  // Look up word indices
  const indices = words.map((w) => {
    const idx = BIP39_WORDLIST.indexOf(w);
    if (idx === -1) throw new Error(`Unknown mnemonic word: "${w}"`);
    return idx;
  });

  // Reconstruct 132 bits
  const bits = new Uint8Array(132);
  for (let w = 0; w < 12; w++) {
    for (let b = 0; b < 11; b++) {
      bits[w * 11 + b] = (indices[w] >> (10 - b)) & 1;
    }
  }

  // Extract 128 bits of entropy
  const entropy = new Uint8Array(16);
  for (let i = 0; i < 128; i++) {
    entropy[i >> 3] |= bits[i] << (7 - (i & 7));
  }

  // Validate checksum
  // Hash a copy of the view, not `entropy.buffer` — the latter ignores
  // byteOffset/byteLength, so a caller handing us a subarray would have had the
  // wrong bytes hashed.
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(entropy)));
  const expectedChecksum = hash[0] >> 4;
  let actualChecksum = 0;
  for (let i = 0; i < 4; i++) {
    actualChecksum = (actualChecksum << 1) | bits[128 + i];
  }

  if (actualChecksum !== expectedChecksum) {
    throw new Error('Invalid mnemonic checksum');
  }

  return entropy;
}
