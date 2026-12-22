import { sha256Hex } from './hash';


describe('sha256Hex', () => {
  it('should hash empty data to the known SHA-256 of empty input', async () => {
    const hash = await sha256Hex(new Uint8Array(0));
    expect(hash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('should hash "hello" correctly', async () => {
    const hash = await sha256Hex(new TextEncoder().encode('hello'));
    expect(hash).toBe('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
  });

  it('should return a 64-character hex string', async () => {
    const data = crypto.getRandomValues(new Uint8Array(100));
    const hash = await sha256Hex(data);
    expect(hash.length).toBe(64);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('should produce different hashes for different data', async () => {
    const h1 = await sha256Hex(new TextEncoder().encode('data1'));
    const h2 = await sha256Hex(new TextEncoder().encode('data2'));
    expect(h1).not.toBe(h2);
  });

  it('should produce the same hash for the same data', async () => {
    const buf = (new TextEncoder().encode('deterministic'));
    const h1 = await sha256Hex(buf);
    const h2 = await sha256Hex(buf);
    expect(h1).toBe(h2);
  });
});
