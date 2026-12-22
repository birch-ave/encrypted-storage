import { entropyToMnemonic, mnemonicToEntropy } from './mnemonic';

describe('mnemonic', () => {
  describe('entropyToMnemonic', () => {
    it('should produce a 12-word mnemonic from 16 bytes of entropy', async () => {
      const entropy = (crypto.getRandomValues(new Uint8Array(16)));
      const mnemonic = await entropyToMnemonic(entropy);
      const words = mnemonic.split(' ');
      expect(words.length).toBe(12);
      words.forEach(w => expect(w.length).toBeGreaterThan(0));
    });

    it('should throw for non-16-byte entropy', async () => {
      await expect(entropyToMnemonic(new Uint8Array(15))).rejects.toThrow('Expected 16 bytes (128 bits) of entropy');
      await expect(entropyToMnemonic(new Uint8Array(17))).rejects.toThrow('Expected 16 bytes (128 bits) of entropy');
      await expect(entropyToMnemonic(new Uint8Array(0))).rejects.toThrow('Expected 16 bytes (128 bits) of entropy');
    });

    it('should produce deterministic output for the same entropy', async () => {
      const entropy = (new Uint8Array(16).fill(0));
      const m1 = await entropyToMnemonic(entropy);
      const m2 = await entropyToMnemonic(entropy);
      expect(m1).toBe(m2);
    });

    it('should produce different mnemonics for different entropy', async () => {
      const e1 = (new Uint8Array(16).fill(0));
      const e2 = (new Uint8Array(16).fill(1));
      const m1 = await entropyToMnemonic(e1);
      const m2 = await entropyToMnemonic(e2);
      expect(m1).not.toBe(m2);
    });
  });

  describe('mnemonicToEntropy', () => {
    it('should roundtrip entropy through mnemonic conversion', async () => {
      const entropy = (crypto.getRandomValues(new Uint8Array(16)));
      const mnemonic = await entropyToMnemonic(entropy);
      const recovered = await mnemonicToEntropy(mnemonic);
      expect(Array.from(recovered)).toEqual(Array.from(entropy));
    });

    it('should roundtrip all-zeros entropy', async () => {
      const entropy = (new Uint8Array(16).fill(0));
      const mnemonic = await entropyToMnemonic(entropy);
      const recovered = await mnemonicToEntropy(mnemonic);
      expect(Array.from(recovered)).toEqual(Array.from(entropy));
    });

    it('should roundtrip all-ones entropy', async () => {
      const entropy = (new Uint8Array(16).fill(0xff));
      const mnemonic = await entropyToMnemonic(entropy);
      const recovered = await mnemonicToEntropy(mnemonic);
      expect(Array.from(recovered)).toEqual(Array.from(entropy));
    });

    it('should handle extra whitespace and mixed case', async () => {
      const entropy = (new Uint8Array(16).fill(0));
      const mnemonic = await entropyToMnemonic(entropy);
      const padded = '  ' + mnemonic.toUpperCase().split(' ').join('   ') + '  ';
      const recovered = await mnemonicToEntropy(padded);
      expect(Array.from(recovered)).toEqual(Array.from(entropy));
    });

    it('should throw for wrong word count', async () => {
      await expect(mnemonicToEntropy('one two three')).rejects.toThrow('Expected 12 words');
    });

    it('should throw for unknown words', async () => {
      const fake = 'zzzzz ' + 'abandon '.repeat(11).trim();
      await expect(mnemonicToEntropy(fake)).rejects.toThrow(/Unknown mnemonic word/);
    });

    it('should throw on invalid checksum', async () => {
      const entropy = (new Uint8Array(16).fill(0));
      const mnemonic = await entropyToMnemonic(entropy);
      const words = mnemonic.split(' ');
      words[11] = words[11] === 'abandon' ? 'ability' : 'abandon';
      await expect(mnemonicToEntropy(words.join(' '))).rejects.toThrow('Invalid mnemonic checksum');
    });
  });

  describe('roundtrip with multiple random values', () => {
    it('should correctly roundtrip 10 random entropy values', async () => {
      for (let i = 0; i < 10; i++) {
        const entropy = (crypto.getRandomValues(new Uint8Array(16)));
        const mnemonic = await entropyToMnemonic(entropy);
        const recovered = await mnemonicToEntropy(mnemonic);
        expect(Array.from(recovered)).toEqual(Array.from(entropy));
      }
    });
  });
});
