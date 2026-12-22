/** AES-GCM envelope (matches CryptoService.encryptBytes output). */
export interface AesGcmEnvelope {
  v: 1;
  algo: 'AES-GCM';
  iv: string;
  data: string;
}
