/** Computes a hex-encoded SHA-256 hash of the given data. */
export async function sha256Hex(data: BufferSource): Promise<string> {
  // Hand WebCrypto a view rather than a bare ArrayBuffer: it is equivalent per
  // spec, costs nothing (the view aliases the same memory), and some
  // implementations accept only views. See asBytes() in crypto.service.ts.
  const bytes = ArrayBuffer.isView(data)
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : new Uint8Array(data);
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}
