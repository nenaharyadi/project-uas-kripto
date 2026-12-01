/**
 * sha256.js
 * Implementasi murni SHA-256 (FIPS 180-4) dan MGF1-SHA256 (RFC 8017 Appendix B.2.1)
 */
(function (root) {
  'use strict';

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  const H_INIT = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(input) {
    const data = input instanceof Uint8Array
      ? input
      : (typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input));

    const msgLen = data.length;
    const bitLenHi = Math.floor((msgLen * 8) / 0x100000000);
    const bitLenLo = (msgLen * 8) >>> 0;

    // Padding: 0x80, diikuti nol hingga panjang ≡ 56 (mod 64), lalu 8 byte panjang bit big-endian
    const padLen = ((msgLen + 9 + 63) >> 6) << 6;
    const padded = new Uint8Array(padLen);
    padded.set(data);
    padded[msgLen] = 0x80;

    const view = new DataView(padded.buffer);
    view.setUint32(padLen - 8, bitLenHi, false);
    view.setUint32(padLen - 4, bitLenLo, false);

    let h0 = H_INIT[0], h1 = H_INIT[1], h2 = H_INIT[2], h3 = H_INIT[3];
    let h4 = H_INIT[4], h5 = H_INIT[5], h6 = H_INIT[6], h7 = H_INIT[7];

    const W = new Uint32Array(64);

    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        W[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }

      let a = h0, b = h1, c = h2, d = h3;
      let e = h4, f = h5, g = h6, h = h7;

      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    const digest = new Uint8Array(32);
    const outView = new DataView(digest.buffer);
    outView.setUint32(0, h0, false);
    outView.setUint32(4, h1, false);
    outView.setUint32(8, h2, false);
    outView.setUint32(12, h3, false);
    outView.setUint32(16, h4, false);
    outView.setUint32(20, h5, false);
    outView.setUint32(24, h6, false);
    outView.setUint32(28, h7, false);
    return digest;
  }

  function sha256Hex(input) {
    const bytes = sha256Bytes(input);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  /**
   * MGF1 dengan SHA-256 sesuai RFC 8017 Appendix B.2.1 (untuk RSAES-OAEP)
   */
  function mgf1Sha256(seedBytes, maskLen) {
    const hLen = 32;
    const output = new Uint8Array(maskLen);
    const blocks = Math.ceil(maskLen / hLen);
    const combined = new Uint8Array(seedBytes.length + 4);
    combined.set(seedBytes, 0);
    const counterView = new DataView(combined.buffer, seedBytes.length, 4);

    let offset = 0;
    for (let counter = 0; counter < blocks; counter++) {
      counterView.setUint32(0, counter, false);
      const hash = sha256Bytes(combined);
      const copyLen = Math.min(hLen, maskLen - offset);
      output.set(hash.subarray(0, copyLen), offset);
      offset += copyLen;
    }
    return output;
  }

  const SHA256 = {
    HASH_LEN: 32,
    bytes: sha256Bytes,
    hex: sha256Hex,
    mgf1: mgf1Sha256
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = SHA256;
  } else {
    root.SHA256 = SHA256;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
