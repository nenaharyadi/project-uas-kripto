/**
 * rsa-core.js
 * Implementasi murni algoritma RSA (KeyGen, Enkripsi, Dekripsi, Padding, Digital Signature, Trace Blok #1)
 * Mengacu pada RFC 8017 (PKCS #1 v2.2) dan spesifikasi Praktikum Kriptografi.
 */
(function (root) {
  'use strict';

  const MathLib = (typeof module !== 'undefined' && module.exports)
    ? require('./crypto-math.js')
    : root.CryptoMath;

  const HashLib = (typeof module !== 'undefined' && module.exports)
    ? require('./sha256.js')
    : root.SHA256;

  // RFC 8017 Section 9.2 — ASN.1 DER DigestInfo prefix untuk SHA-256
  const SHA256_DIGEST_INFO_PREFIX = MathLib.hexToBytes('3031300d060960864801650304020105000420');

  function xorBytes(a, b) {
    if (a.length !== b.length) {
      throw new Error(`XOR gagal: panjang byte berbeda (${a.length} vs ${b.length}).`);
    }
    const out = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) {
      out[i] = a[i] ^ b[i];
    }
    return out;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const arr of arrays) total += arr.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const arr of arrays) {
      out.set(arr, offset);
      offset += arr.length;
    }
    return out;
  }

  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= (a[i] ^ b[i]);
    }
    return diff === 0;
  }

  /**
   * Membangun pasangan kunci RSA lengkap dari parameter prima p, q, dan eksponen publik e
   * Menyertakan trace lengkap: Miller-Rabin, n, phi(n), GCD, Extended Euclidean Algorithm, CRT
   */
  function buildKeyFromPrimes(pIn, qIn, eIn) {
    const p = MathLib.parseBigIntInput(pIn, 'auto');
    const q = MathLib.parseBigIntInput(qIn, 'auto');
    const e = MathLib.parseBigIntInput(eIn, 'auto');

    if (p < 2n || q < 2n) {
      throw new Error('p dan q harus bilangan prima >= 2.');
    }
    if (p === q) {
      throw new Error('p dan q tidak boleh sama (p ≠ q) agar modulus tidak mudah difaktorkan.');
    }

    const pCheck = MathLib.isProbablePrimeWithTrace(p, 16);
    if (!pCheck.isPrime) {
      throw new Error(`p bukan bilangan prima: ${pCheck.reason}`);
    }
    const qCheck = MathLib.isProbablePrimeWithTrace(q, 16);
    if (!qCheck.isPrime) {
      throw new Error(`q bukan bilangan prima: ${qCheck.reason}`);
    }

    const n = p * q;
    const phi = (p - 1n) * (q - 1n);
    const lambda = MathLib.lcm(p - 1n, q - 1n);

    if (e <= 1n || e >= phi) {
      throw new Error(`Eksponen publik e harus memenuhi 1 < e < φ(n). Saat ini φ(n) = ${phi.toString().slice(0, 40)}${phi.toString().length > 40 ? '...' : ''}`);
    }

    const gcdTrace = MathLib.gcdWithTrace(e, phi);
    if (gcdTrace.gcd !== 1n) {
      throw new Error(`gcd(e, φ(n)) = ${gcdTrace.gcd} ≠ 1. Pilih nilai e yang relatif prima terhadap φ(n).`);
    }

    const invTrace = MathLib.modInverseWithTrace(e, phi);
    if (!invTrace.exists) {
      throw new Error('Invers modular d = e⁻¹ mod φ(n) tidak ditemukan.');
    }

    const d = invTrace.inverse;

    // Parameter CRT (Chinese Remainder Theorem)
    const dp = d % (p - 1n);
    const dq = d % (q - 1n);
    const qInvRes = MathLib.modInverseWithTrace(q, p);
    const qInv = qInvRes.exists ? qInvRes.inverse : null;

    const bits = MathLib.bitLength(n);
    const kBytes = MathLib.byteLength(n);

    return {
      source: 'primes',
      p,
      q,
      n,
      phi,
      lambda,
      e,
      d,
      dp,
      dq,
      qInv,
      bits,
      kBytes,
      checkEdModPhi: MathLib.mod(e * d, phi) === 1n,
      trace: {
        pCheck,
        qCheck,
        gcdTrace,
        invTrace
      }
    };
  }

  /**
   * Membangun kunci RSA dari parameter langsung (n, e, dan opsional d)
   * Berguna saat menguji test vector standar yang hanya menyediakan (n, e, d)
   */
  function buildKeyFromRaw(nIn, eIn, dIn = null) {
    const n = MathLib.parseBigIntInput(nIn, 'auto');
    const e = MathLib.parseBigIntInput(eIn, 'auto');
    const d = (dIn !== null && dIn !== undefined && String(dIn).trim() !== '')
      ? MathLib.parseBigIntInput(dIn, 'auto')
      : null;

    if (n < 6n) throw new Error('Modulus n terlalu kecil.');
    if (e <= 1n || e >= n) throw new Error('Eksponen publik e harus memenuhi 1 < e < n.');
    if (d !== null && (d <= 0n || d >= n)) throw new Error('Eksponen privat d harus memenuhi 0 < d < n.');

    // Uji konsistensi cepat dengan pesan uji kecil jika d tersedia
    let quickVerify = null;
    if (d !== null) {
      const probe = 42n < n ? 42n : 2n;
      const c = MathLib.modPow(probe, e, n);
      const m = MathLib.modPow(c, d, n);
      quickVerify = (m === probe);
      if (!quickVerify) {
        throw new Error('Kunci (n, e, d) tidak konsisten: (m^e)^d mod n ≠ m.');
      }
    }

    return {
      source: 'raw',
      p: null,
      q: null,
      n,
      phi: null,
      lambda: null,
      e,
      d,
      dp: null,
      dq: null,
      qInv: null,
      bits: MathLib.bitLength(n),
      kBytes: MathLib.byteLength(n),
      checkEdModPhi: quickVerify,
      trace: null
    };
  }

  /**
   * Pembangkit Pasangan Kunci RSA otomatis dari nol (CSPRNG + Miller-Rabin + EEA)
   */
  function generateKeyPair(totalBits = 512, preferredE = 65537n) {
    const bits = Number(totalBits);
    if (!Number.isInteger(bits) || bits < 16 || bits > 2048) {
      throw new Error('Ukuran kunci harus antara 16 hingga 2048 bit.');
    }
    const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const pBits = Math.floor(bits / 2);
    const qBits = bits - pBits;

    let pGen, qGen, p, q, phi, e;
    let totalAttempts = 0;

    while (true) {
      pGen = MathLib.generatePrime(pBits, bits >= 512 ? 16 : 12);
      qGen = MathLib.generatePrime(qBits, bits >= 512 ? 16 : 12);
      totalAttempts += pGen.attempts + qGen.attempts;
      p = pGen.prime;
      q = qGen.prime;
      if (p === q) continue;
      // Pastikan p > q secara konvensi
      if (p < q) {
        [p, q] = [q, p];
        [pGen, qGen] = [qGen, pGen];
      }
      // Pastikan |p - q| tidak terlalu kecil untuk kunci >= 64 bit (mitigasi Fermat)
      if (bits >= 64) {
        const minDiff = 1n << BigInt(Math.max(4, pBits - 16));
        if (p - q < minDiff) continue;
      }

      phi = (p - 1n) * (q - 1n);
      e = BigInt(preferredE);
      if (e >= phi || e < 3n) {
        // Cari e kecil yang umum untuk kunci edukasi kecil (mis. 17, 7, 5, 3, ...)
        const candidates = [65537n, 257n, 17n, 11n, 7n, 5n, 3n];
        e = 0n;
        for (const cand of candidates) {
          if (cand < phi && MathLib.gcd(cand, phi) === 1n) {
            e = cand;
            break;
          }
        }
        if (e === 0n) {
          for (let cand = 3n; cand < phi; cand += 2n) {
            if (MathLib.gcd(cand, phi) === 1n) {
              e = cand;
              break;
            }
          }
        }
      }
      if (e > 1n && e < phi && MathLib.gcd(e, phi) === 1n) {
        break;
      }
    }

    const keypair = buildKeyFromPrimes(p, q, e);
    const elapsedMs = Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2));
    keypair.generationMeta = {
      requestedBits: bits,
      actualBits: keypair.bits,
      pAttempts: pGen.attempts,
      qAttempts: qGen.attempts,
      totalAttempts,
      elapsedMs
    };
    return keypair;
  }

  /**
   * Memeriksa kompatibilitas mode padding dengan ukuran kunci saat ini
   */
  function getPaddingCapabilities(keypair) {
    const k = keypair.kBytes;
    const rawChunkBytes = Math.max(1, Math.floor((keypair.bits - 1) / 8));
    const pkcs1MaxBytes = k - 11;
    const oaepMaxBytes = k - 2 * HashLib.HASH_LEN - 2; // k - 66
    const sigPkcs1Supported = k >= (SHA256_DIGEST_INFO_PREFIX.length + HashLib.HASH_LEN + 11); // k >= 62 bytes (~496 bit)

    return {
      kBytes: k,
      bits: keypair.bits,
      'textbook-int': { supported: true, maxBlockBytes: rawChunkBytes },
      'textbook-utf8': { supported: keypair.n > 255n, maxBlockBytes: rawChunkBytes, reason: keypair.n <= 255n ? 'Modulus n harus > 255 untuk mengenkripsi byte UTF-8 penuh.' : null },
      'pkcs1-v15': { supported: pkcs1MaxBytes >= 1, maxBlockBytes: Math.max(0, pkcs1MaxBytes), reason: pkcs1MaxBytes < 1 ? `Butuh modulus minimal 12 byte (≥ 96 bit), saat ini ${k} byte.` : null },
      'oaep-sha256': { supported: oaepMaxBytes >= 1, maxBlockBytes: Math.max(0, oaepMaxBytes), reason: oaepMaxBytes < 1 ? `OAEP SHA-256 butuh modulus minimal 67 byte (≥ 536 bit, mis. 1024-bit), saat ini ${k} byte.` : null },
      'rsassa-pkcs1-v15': { supported: sigPkcs1Supported, reason: !sigPkcs1Supported ? `RSASSA-PKCS1-v1_5 SHA-256 butuh modulus ≥ 62 byte (≥ 512 bit), saat ini ${k} byte.` : null }
    };
  }

  // ==================== PADDING HELPERS ====================

  /**
   * RFC 8017 Section 7.2.1 — EME-PKCS1-v1_5 Encode
   */
  function pkcs1v15Pad(msgBytes, k, fixedPS = null) {
    const maxLen = k - 11;
    if (maxLen < 1) {
      throw new Error(`Modulus terlalu kecil untuk PKCS#1 v1.5 (k = ${k} byte, minimal 12 byte).`);
    }
    if (msgBytes.length > maxLen) {
      throw new Error(`Blok pesan (${msgBytes.length} byte) melebihi kapasitas PKCS#1 v1.5 (${maxLen} byte).`);
    }
    const psLen = k - msgBytes.length - 3;
    let ps;
    if (fixedPS) {
      ps = fixedPS instanceof Uint8Array ? fixedPS : MathLib.hexToBytes(fixedPS);
      if (ps.length !== psLen) {
        throw new Error(`Panjang PS deterministik (${ps.length} byte) harus tepat ${psLen} byte.`);
      }
      for (let i = 0; i < ps.length; i++) {
        if (ps[i] === 0) throw new Error('PS pada PKCS#1 v1.5 tidak boleh mengandung byte 0x00.');
      }
    } else {
      ps = MathLib.randomNonZeroBytes(psLen);
    }

    const em = new Uint8Array(k);
    em[0] = 0x00;
    em[1] = 0x02;
    em.set(ps, 2);
    em[2 + psLen] = 0x00;
    em.set(msgBytes, 3 + psLen);

    return {
      em,
      segments: [
        { name: '0x00', role: 'Leading Zero (menjamin EM < n)', offset: 0, length: 1, hex: '00', kind: 'header' },
        { name: 'BT (0x02)', role: 'Block Type 0x02 (Enkripsi Kunci Publik)', offset: 1, length: 1, hex: '02', kind: 'tag' },
        { name: `PS (${psLen}B)`, role: 'Padding String acak non-nol (CSPRNG)', offset: 2, length: psLen, hex: MathLib.bytesToHex(ps), kind: 'random' },
        { name: '0x00', role: 'Delimiter pemisah padding & pesan', offset: 2 + psLen, length: 1, hex: '00', kind: 'delim' },
        { name: `M (${msgBytes.length}B)`, role: 'Payload plainteks blok', offset: 3 + psLen, length: msgBytes.length, hex: MathLib.bytesToHex(msgBytes), kind: 'payload' }
      ],
      psHex: MathLib.bytesToHex(ps)
    };
  }

  /**
   * RFC 8017 Section 7.2.2 — EME-PKCS1-v1_5 Decode
   */
  function pkcs1v15Unpad(em) {
    if (em.length < 11) {
      throw new Error('Error dekripsi PKCS#1 v1.5: panjang blok tidak valid.');
    }
    if (em[0] !== 0x00 || em[1] !== 0x02) {
      throw new Error(`Error dekripsi PKCS#1 v1.5: header tidak valid (diharapkan 00 02, ditemukan ${em[0].toString(16).padStart(2, '0')} ${em[1].toString(16).padStart(2, '0')}).`);
    }
    let sepIdx = -1;
    for (let i = 2; i < em.length; i++) {
      if (em[i] === 0x00) {
        sepIdx = i;
        break;
      }
    }
    if (sepIdx === -1 || sepIdx < 10) {
      throw new Error('Error dekripsi PKCS#1 v1.5: delimiter 0x00 tidak ditemukan atau panjang PS < 8 byte.');
    }
    const ps = em.subarray(2, sepIdx);
    const msg = em.subarray(sepIdx + 1);
    return {
      msgBytes: new Uint8Array(msg),
      segments: [
        { name: '0x00', role: 'Leading Zero', offset: 0, length: 1, hex: '00', kind: 'header' },
        { name: 'BT (0x02)', role: 'Block Type 0x02', offset: 1, length: 1, hex: '02', kind: 'tag' },
        { name: `PS (${ps.length}B)`, role: 'Padding String non-nol terverifikasi', offset: 2, length: ps.length, hex: MathLib.bytesToHex(ps), kind: 'random' },
        { name: '0x00', role: 'Delimiter', offset: sepIdx, length: 1, hex: '00', kind: 'delim' },
        { name: `M (${msg.length}B)`, role: 'Payload plainteks hasil ekstraksi', offset: sepIdx + 1, length: msg.length, hex: MathLib.bytesToHex(msg), kind: 'payload' }
      ]
    };
  }

  /**
   * RFC 8017 Section 7.1.1 — EME-OAEP Encode (SHA-256 + MGF1-SHA256)
   */
  function oaepPad(msgBytes, k, labelStr = '', fixedSeed = null) {
    const hLen = HashLib.HASH_LEN; // 32
    const maxLen = k - 2 * hLen - 2;
    if (maxLen < 1) {
      throw new Error(`OAEP SHA-256 membutuhkan modulus minimal ${2 * hLen + 3} byte (≥ 536 bit). Saat ini ${k} byte.`);
    }
    if (msgBytes.length > maxLen) {
      throw new Error(`Blok pesan (${msgBytes.length} byte) melebihi kapasitas OAEP (${maxLen} byte).`);
    }

    const labelBytes = MathLib.utf8ToBytes(labelStr || '');
    const lHash = HashLib.bytes(labelBytes);
    const psLen = k - msgBytes.length - 2 * hLen - 2;
    const ps = new Uint8Array(psLen); // seluruhnya 0x00
    const db = concatBytes(lHash, ps, new Uint8Array([0x01]), msgBytes);

    let seed;
    if (fixedSeed) {
      seed = fixedSeed instanceof Uint8Array ? fixedSeed : MathLib.hexToBytes(fixedSeed);
      if (seed.length !== hLen) {
        throw new Error(`Seed OAEP deterministik harus tepat ${hLen} byte (64 karakter hex).`);
      }
    } else {
      seed = MathLib.randomBytes(hLen);
    }

    const dbMask = HashLib.mgf1(seed, k - hLen - 1);
    const maskedDB = xorBytes(db, dbMask);
    const seedMask = HashLib.mgf1(maskedDB, hLen);
    const maskedSeed = xorBytes(seed, seedMask);
    const em = concatBytes(new Uint8Array([0x00]), maskedSeed, maskedDB);

    return {
      em,
      oaepDetail: {
        lHashHex: MathLib.bytesToHex(lHash),
        seedHex: MathLib.bytesToHex(seed),
        dbHex: MathLib.bytesToHex(db),
        dbMaskHex: MathLib.bytesToHex(dbMask),
        maskedDBHex: MathLib.bytesToHex(maskedDB),
        seedMaskHex: MathLib.bytesToHex(seedMask),
        maskedSeedHex: MathLib.bytesToHex(maskedSeed)
      },
      segments: [
        { name: '0x00', role: 'Leading Zero Y (menjamin EM < n)', offset: 0, length: 1, hex: '00', kind: 'header' },
        { name: `maskedSeed (${hLen}B)`, role: 'seed ⊕ MGF1(maskedDB, 32)', offset: 1, length: hLen, hex: MathLib.bytesToHex(maskedSeed), kind: 'random' },
        { name: `maskedDB (${maskedDB.length}B)`, role: '(lHash || PS || 0x01 || M) ⊕ MGF1(seed)', offset: 1 + hLen, length: maskedDB.length, hex: MathLib.bytesToHex(maskedDB), kind: 'payload' }
      ]
    };
  }

  /**
   * RFC 8017 Section 7.1.2 — EME-OAEP Decode (SHA-256 + MGF1-SHA256)
   */
  function oaepUnpad(em, labelStr = '') {
    const hLen = HashLib.HASH_LEN;
    const k = em.length;
    if (k < 2 * hLen + 2) {
      throw new Error('Error dekripsi OAEP: panjang blok terlalu kecil.');
    }

    const y = em[0];
    const maskedSeed = em.subarray(1, 1 + hLen);
    const maskedDB = em.subarray(1 + hLen);

    const seedMask = HashLib.mgf1(maskedDB, hLen);
    const seed = xorBytes(maskedSeed, seedMask);
    const dbMask = HashLib.mgf1(seed, k - hLen - 1);
    const db = xorBytes(maskedDB, dbMask);

    const lHashExpected = HashLib.bytes(MathLib.utf8ToBytes(labelStr || ''));
    const lHashActual = db.subarray(0, hLen);

    let sepIdx = -1;
    let badPadding = false;
    for (let i = hLen; i < db.length; i++) {
      if (sepIdx === -1) {
        if (db[i] === 0x01) {
          sepIdx = i;
        } else if (db[i] !== 0x00) {
          badPadding = true;
          break;
        }
      }
    }

    const lHashValid = bytesEqual(lHashActual, lHashExpected);
    if (y !== 0x00 || !lHashValid || sepIdx === -1 || badPadding) {
      throw new Error('Error dekripsi OAEP: validasi integritas padding gagal (Y, lHash, atau delimiter 0x01 tidak cocok).');
    }

    const psLen = sepIdx - hLen;
    const msgBytes = new Uint8Array(db.subarray(sepIdx + 1));

    return {
      msgBytes,
      oaepDetail: {
        lHashExpectedHex: MathLib.bytesToHex(lHashExpected),
        lHashActualHex: MathLib.bytesToHex(lHashActual),
        lHashValid,
        seedHex: MathLib.bytesToHex(seed),
        dbHex: MathLib.bytesToHex(db)
      },
      segments: [
        { name: '0x00', role: 'Leading Zero Y = 0x00 (Valid)', offset: 0, length: 1, hex: '00', kind: 'header' },
        { name: `lHash (${hLen}B)`, role: 'SHA-256(Label) cocok', offset: 1, length: hLen, hex: MathLib.bytesToHex(lHashActual), kind: 'tag' },
        { name: `PS (${psLen}B)`, role: 'Zero Padding String dalam DB', offset: 1 + hLen, length: psLen, hex: MathLib.bytesToHex(db.subarray(hLen, sepIdx)), kind: 'random' },
        { name: '0x01', role: 'Delimiter OAEP', offset: 1 + sepIdx, length: 1, hex: '01', kind: 'delim' },
        { name: `M (${msgBytes.length}B)`, role: 'Payload plainteks hasil ekstraksi', offset: 2 + sepIdx, length: msgBytes.length, hex: MathLib.bytesToHex(msgBytes), kind: 'payload' }
      ]
    };
  }

  // ==================== ENCRYPTION ====================

  /**
   * Enkripsi RSA lengkap mendukung:
   * - mode: 'textbook-int' | 'textbook-utf8' | 'pkcs1-v15' | 'oaep-sha256'
   * - Menghasilkan cipherteks (Hex, Base64, Decimal blok) dan Step-by-Step Trace blok ke-1
   */
  function encrypt(keypair, plaintext, options = {}) {
    const mode = options.mode || 'pkcs1-v15';
    const label = options.label || '';
    const fixedPS = options.fixedPS || null;
    const fixedSeed = options.fixedSeed || null;
    const intRadix = options.intRadix || 'auto';

    const { n, e, kBytes } = keypair;
    const blocks = [];
    let firstBlockTrace = null;

    if (mode === 'textbook-int') {
      // Mendukung satu atau banyak bilangan bulat (dipisah spasi / koma / baris baru)
      const tokens = String(plaintext).trim().split(/[\s,;]+/).filter(Boolean);
      if (tokens.length === 0) throw new Error('Plainteks bilangan bulat tidak boleh kosong.');

      for (let i = 0; i < tokens.length; i++) {
        const m = MathLib.parseBigIntInput(tokens[i], intRadix);
        if (m < 0n || m >= n) {
          throw new Error(`Blok #${i + 1}: nilai pesan m = ${m} harus memenuhi 0 ≤ m < n (${n}).`);
        }
        let c;
        let modPowTrace = null;
        if (i === 0) {
          modPowTrace = MathLib.modPowWithTrace(m, e, n);
          c = modPowTrace.result;
          const mBytes = MathLib.bigIntToBytes(m, Math.max(1, MathLib.byteLength(m)));
          firstBlockTrace = {
            operation: 'encrypt',
            mode,
            blockIndex: 1,
            totalBlocks: tokens.length,
            rawInputText: tokens[0],
            rawBytesHex: MathLib.bytesToHex(mBytes),
            paddedHex: MathLib.bigIntToHex(m, kBytes),
            segments: [
              { name: `M₁ (Integer)`, role: `Nilai bilangan bulat m < n (tanpa padding)`, offset: 0, length: mBytes.length, hex: MathLib.bytesToHex(mBytes), kind: 'payload' }
            ],
            inputInt: m,
            exponentLabel: 'e',
            exponent: e,
            modulus: n,
            outputInt: c,
            outputHex: MathLib.bigIntToHex(c, kBytes),
            modPowTrace
          };
        } else {
          c = MathLib.modPow(m, e, n);
        }
        blocks.push({ index: i + 1, m, c, cBytes: MathLib.bigIntToBytes(c, kBytes) });
      }
    } else if (mode === 'textbook-utf8') {
      const allBytes = MathLib.utf8ToBytes(String(plaintext));
      if (allBytes.length === 0) throw new Error('Plainteks UTF-8 tidak boleh kosong.');
      if (n <= 255n) throw new Error('Modulus n harus > 255 untuk enkripsi UTF-8. Gunakan kunci lebih besar atau mode Integer.');

      const chunkSize = Math.max(1, Math.floor((keypair.bits - 1) / 8));
      const totalBlocks = Math.ceil(allBytes.length / chunkSize);

      for (let i = 0; i < totalBlocks; i++) {
        const chunk = allBytes.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, allBytes.length));
        const m = MathLib.bytesToBigInt(chunk);
        if (m >= n) {
          throw new Error(`Blok #${i + 1} menghasilkan bilangan m ≥ n. Gunakan ukuran kunci lebih besar.`);
        }
        let c;
        if (i === 0) {
          const modPowTrace = MathLib.modPowWithTrace(m, e, n);
          c = modPowTrace.result;
          firstBlockTrace = {
            operation: 'encrypt',
            mode,
            blockIndex: 1,
            totalBlocks,
            rawInputText: MathLib.bytesToUtf8(chunk),
            rawBytesHex: MathLib.bytesToHex(chunk),
            paddedHex: MathLib.bytesToHex(chunk),
            segments: [
              { name: `UTF-8 Blok #1 (${chunk.length}B)`, role: 'Byte UTF-8 langsung (OS2IP, tanpa padding)', offset: 0, length: chunk.length, hex: MathLib.bytesToHex(chunk), kind: 'payload' }
            ],
            inputInt: m,
            exponentLabel: 'e',
            exponent: e,
            modulus: n,
            outputInt: c,
            outputHex: MathLib.bigIntToHex(c, kBytes),
            modPowTrace
          };
        } else {
          c = MathLib.modPow(m, e, n);
        }
        blocks.push({ index: i + 1, m, c, cBytes: MathLib.bigIntToBytes(c, kBytes) });
      }
    } else if (mode === 'pkcs1-v15') {
      const allBytes = options.rawBytes instanceof Uint8Array
        ? options.rawBytes
        : MathLib.utf8ToBytes(String(plaintext));
      const maxChunk = kBytes - 11;
      if (maxChunk < 1) {
        throw new Error(`Modulus terlalu kecil untuk PKCS#1 v1.5 (k = ${kBytes} byte, butuh ≥ 12 byte / 96 bit).`);
      }
      const totalBlocks = Math.max(1, Math.ceil(allBytes.length / maxChunk));
      for (let i = 0; i < totalBlocks; i++) {
        const chunk = allBytes.subarray(i * maxChunk, Math.min((i + 1) * maxChunk, allBytes.length));
        const padded = pkcs1v15Pad(chunk, kBytes, i === 0 ? fixedPS : null);
        const m = MathLib.bytesToBigInt(padded.em);
        let c;
        if (i === 0) {
          const modPowTrace = MathLib.modPowWithTrace(m, e, n);
          c = modPowTrace.result;
          firstBlockTrace = {
            operation: 'encrypt',
            mode,
            blockIndex: 1,
            totalBlocks,
            rawInputText: options.rawBytes ? `(Hex ${chunk.length}B)` : MathLib.bytesToUtf8(chunk),
            rawBytesHex: MathLib.bytesToHex(chunk),
            paddedHex: MathLib.bytesToHex(padded.em),
            segments: padded.segments,
            psHex: padded.psHex,
            inputInt: m,
            exponentLabel: 'e',
            exponent: e,
            modulus: n,
            outputInt: c,
            outputHex: MathLib.bigIntToHex(c, kBytes),
            modPowTrace
          };
        } else {
          c = MathLib.modPow(m, e, n);
        }
        blocks.push({ index: i + 1, m, c, cBytes: MathLib.bigIntToBytes(c, kBytes) });
      }
    } else if (mode === 'oaep-sha256') {
      const allBytes = options.rawBytes instanceof Uint8Array
        ? options.rawBytes
        : MathLib.utf8ToBytes(String(plaintext));
      const maxChunk = kBytes - 2 * HashLib.HASH_LEN - 2;
      if (maxChunk < 1) {
        throw new Error(`OAEP SHA-256 membutuhkan kunci minimal 536 bit (disarankan 1024-bit). Kunci saat ini ${keypair.bits}-bit.`);
      }
      const totalBlocks = Math.max(1, Math.ceil(allBytes.length / maxChunk));
      for (let i = 0; i < totalBlocks; i++) {
        const chunk = allBytes.subarray(i * maxChunk, Math.min((i + 1) * maxChunk, allBytes.length));
        const padded = oaepPad(chunk, kBytes, label, i === 0 ? fixedSeed : null);
        const m = MathLib.bytesToBigInt(padded.em);
        let c;
        if (i === 0) {
          const modPowTrace = MathLib.modPowWithTrace(m, e, n);
          c = modPowTrace.result;
          firstBlockTrace = {
            operation: 'encrypt',
            mode,
            blockIndex: 1,
            totalBlocks,
            rawInputText: options.rawBytes ? `(Hex ${chunk.length}B)` : MathLib.bytesToUtf8(chunk),
            rawBytesHex: MathLib.bytesToHex(chunk),
            paddedHex: MathLib.bytesToHex(padded.em),
            segments: padded.segments,
            oaepDetail: padded.oaepDetail,
            inputInt: m,
            exponentLabel: 'e',
            exponent: e,
            modulus: n,
            outputInt: c,
            outputHex: MathLib.bigIntToHex(c, kBytes),
            modPowTrace
          };
        } else {
          c = MathLib.modPow(m, e, n);
        }
        blocks.push({ index: i + 1, m, c, cBytes: MathLib.bigIntToBytes(c, kBytes) });
      }
    } else {
      throw new Error(`Mode enkripsi tidak dikenal: ${mode}`);
    }

    const allCipherBytes = concatBytes(...blocks.map((b) => b.cBytes));
    return {
      mode,
      blockCount: blocks.length,
      kBytes,
      blocks,
      cipherBytes: allCipherBytes,
      cipherHex: MathLib.bytesToHex(allCipherBytes),
      cipherBase64: MathLib.bytesToBase64(allCipherBytes),
      cipherDecimals: blocks.map((b) => b.c.toString()).join(' '),
      firstBlockTrace
    };
  }

  // ==================== DECRYPTION ====================

  function computeCrtTrace(keypair, c) {
    if (!keypair.p || !keypair.q || keypair.dp === null || keypair.dq === null || keypair.qInv === null) {
      return null;
    }
    const { p, q, dp, dq, qInv } = keypair;
    const m1 = MathLib.modPow(c % p, dp, p);
    const m2 = MathLib.modPow(c % q, dq, q);
    const h = MathLib.mod(qInv * (m1 - m2), p);
    const mCrt = m2 + h * q;
    return { p, q, dp, dq, qInv, m1, m2, h, mCrt };
  }

  /**
   * Dekripsi RSA lengkap mendukung input cipherteks dalam Hex, Base64, atau Decimal blok
   * Menghasilkan plainteks asli + Step-by-Step Trace blok ke-1 (+ verifikasi CRT bila p,q tersedia)
   */
  function decrypt(keypair, ciphertextInput, options = {}) {
    if (keypair.d === null || keypair.d === undefined) {
      throw new Error('Eksponen privat d tidak tersedia pada kunci ini.');
    }
    const mode = options.mode || 'pkcs1-v15';
    const inputFormat = options.inputFormat || 'hex'; // 'hex' | 'base64' | 'decimal'
    const label = options.label || '';
    const { n, d, kBytes } = keypair;

    // Parse blok cipherteks menjadi array BigInt
    let cipherInts = [];
    if (inputFormat === 'decimal') {
      const tokens = String(ciphertextInput).trim().split(/[\s,;]+/).filter(Boolean);
      if (tokens.length === 0) throw new Error('Cipherteks desimal tidak boleh kosong.');
      cipherInts = tokens.map((tok) => MathLib.parseBigIntInput(tok, 'auto'));
    } else {
      const bytes = inputFormat === 'base64'
        ? MathLib.base64ToBytes(String(ciphertextInput))
        : MathLib.hexToBytes(String(ciphertextInput));

      if (bytes.length === 0) throw new Error('Cipherteks tidak boleh kosong.');

      if (mode === 'textbook-int' && bytes.length <= kBytes) {
        cipherInts = [MathLib.bytesToBigInt(bytes)];
      } else {
        if (bytes.length % kBytes !== 0) {
          throw new Error(`Panjang byte cipherteks (${bytes.length} byte) bukan kelipatan ukuran modulus (${kBytes} byte). Pastikan kunci dan format input sesuai.`);
        }
        const count = bytes.length / kBytes;
        for (let i = 0; i < count; i++) {
          cipherInts.push(MathLib.bytesToBigInt(bytes.subarray(i * kBytes, (i + 1) * kBytes)));
        }
      }
    }

    const plainChunks = [];
    const decryptedInts = [];
    let firstBlockTrace = null;

    for (let i = 0; i < cipherInts.length; i++) {
      const c = cipherInts[i];
      if (c < 0n || c >= n) {
        throw new Error(`Blok cipher #${i + 1}: nilai c harus memenuhi 0 ≤ c < n.`);
      }

      let m;
      let modPowTrace = null;
      let crtTrace = null;

      if (i === 0) {
        modPowTrace = MathLib.modPowWithTrace(c, d, n);
        m = modPowTrace.result;
        crtTrace = computeCrtTrace(keypair, c);
      } else {
        // Gunakan CRT untuk kecepatan pada blok lanjut jika tersedia
        if (keypair.p && keypair.q && keypair.qInv !== null) {
          const m1 = MathLib.modPow(c % keypair.p, keypair.dp, keypair.p);
          const m2 = MathLib.modPow(c % keypair.q, keypair.dq, keypair.q);
          const h = MathLib.mod(keypair.qInv * (m1 - m2), keypair.p);
          m = m2 + h * keypair.q;
        } else {
          m = MathLib.modPow(c, d, n);
        }
      }

      decryptedInts.push(m);

      if (mode === 'textbook-int') {
        const mBytes = MathLib.bigIntToBytes(m, Math.max(1, MathLib.byteLength(m)));
        plainChunks.push(mBytes);
        if (i === 0) {
          firstBlockTrace = {
            operation: 'decrypt',
            mode,
            blockIndex: 1,
            totalBlocks: cipherInts.length,
            inputInt: c,
            exponentLabel: 'd',
            exponent: d,
            modulus: n,
            outputInt: m,
            outputHex: MathLib.bigIntToHex(m),
            paddedHex: MathLib.bigIntToHex(m, kBytes),
            segments: [
              { name: 'M₁ (Integer)', role: 'Hasil c^d mod n (tanpa unpadding)', offset: 0, length: mBytes.length, hex: MathLib.bytesToHex(mBytes), kind: 'payload' }
            ],
            modPowTrace,
            crtTrace
          };
        }
      } else if (mode === 'textbook-utf8') {
        const rawBytes = MathLib.bigIntToBytes(m, Math.max(1, MathLib.byteLength(m)));
        plainChunks.push(rawBytes);
        if (i === 0) {
          firstBlockTrace = {
            operation: 'decrypt',
            mode,
            blockIndex: 1,
            totalBlocks: cipherInts.length,
            inputInt: c,
            exponentLabel: 'd',
            exponent: d,
            modulus: n,
            outputInt: m,
            outputHex: MathLib.bytesToHex(rawBytes),
            paddedHex: MathLib.bytesToHex(rawBytes),
            recoveredText: MathLib.bytesToUtf8(rawBytes),
            segments: [
              { name: `UTF-8 Blok #1 (${rawBytes.length}B)`, role: 'I2OSP(c^d mod n) → UTF-8', offset: 0, length: rawBytes.length, hex: MathLib.bytesToHex(rawBytes), kind: 'payload' }
            ],
            modPowTrace,
            crtTrace
          };
        }
      } else if (mode === 'pkcs1-v15') {
        const em = MathLib.bigIntToBytes(m, kBytes);
        const unpadded = pkcs1v15Unpad(em);
        plainChunks.push(unpadded.msgBytes);
        if (i === 0) {
          firstBlockTrace = {
            operation: 'decrypt',
            mode,
            blockIndex: 1,
            totalBlocks: cipherInts.length,
            inputInt: c,
            exponentLabel: 'd',
            exponent: d,
            modulus: n,
            outputInt: m,
            paddedHex: MathLib.bytesToHex(em),
            outputHex: MathLib.bytesToHex(unpadded.msgBytes),
            recoveredText: MathLib.bytesToUtf8(unpadded.msgBytes),
            segments: unpadded.segments,
            modPowTrace,
            crtTrace
          };
        }
      } else if (mode === 'oaep-sha256') {
        const em = MathLib.bigIntToBytes(m, kBytes);
        const unpadded = oaepUnpad(em, label);
        plainChunks.push(unpadded.msgBytes);
        if (i === 0) {
          firstBlockTrace = {
            operation: 'decrypt',
            mode,
            blockIndex: 1,
            totalBlocks: cipherInts.length,
            inputInt: c,
            exponentLabel: 'd',
            exponent: d,
            modulus: n,
            outputInt: m,
            paddedHex: MathLib.bytesToHex(em),
            outputHex: MathLib.bytesToHex(unpadded.msgBytes),
            recoveredText: MathLib.bytesToUtf8(unpadded.msgBytes),
            segments: unpadded.segments,
            oaepDetail: unpadded.oaepDetail,
            modPowTrace,
            crtTrace
          };
        }
      } else {
        throw new Error(`Mode dekripsi tidak dikenal: ${mode}`);
      }
    }

    const allPlainBytes = concatBytes(...plainChunks);
    return {
      mode,
      blockCount: cipherInts.length,
      plainBytes: allPlainBytes,
      plainHex: MathLib.bytesToHex(allPlainBytes),
      plainText: mode === 'textbook-int'
        ? decryptedInts.map((x) => x.toString()).join(' ')
        : MathLib.bytesToUtf8(allPlainBytes),
      plainDecimals: decryptedInts.map((x) => x.toString()).join(' '),
      decryptedInts,
      firstBlockTrace
    };
  }

  // ==================== RSA DIGITAL SIGNATURE ====================

  function buildEmsaPkcs1v15Sha256(msgBytes, kBytes) {
    const digest = HashLib.bytes(msgBytes);
    const t = concatBytes(SHA256_DIGEST_INFO_PREFIX, digest); // 19 + 32 = 51 bytes
    if (kBytes < t.length + 11) {
      throw new Error(`RSASSA-PKCS1-v1_5 SHA-256 membutuhkan modulus minimal ${t.length + 11} byte (≥ 512 bit). Kunci saat ini ${kBytes} byte.`);
    }
    const psLen = kBytes - t.length - 3;
    const ps = new Uint8Array(psLen);
    ps.fill(0xff);
    const em = concatBytes(new Uint8Array([0x00, 0x01]), ps, new Uint8Array([0x00]), t);
    return {
      digest,
      digestHex: MathLib.bytesToHex(digest),
      digestInfoHex: MathLib.bytesToHex(t),
      em,
      emHex: MathLib.bytesToHex(em),
      segments: [
        { name: '0x00', role: 'Leading Zero', offset: 0, length: 1, hex: '00', kind: 'header' },
        { name: 'BT (0x01)', role: 'Block Type 0x01 (Tanda Tangan Digital)', offset: 1, length: 1, hex: '01', kind: 'tag' },
        { name: `PS (${psLen}B)`, role: 'Padding deterministik 0xFF', offset: 2, length: psLen, hex: MathLib.bytesToHex(ps), kind: 'random' },
        { name: '0x00', role: 'Delimiter', offset: 2 + psLen, length: 1, hex: '00', kind: 'delim' },
        { name: 'ASN.1 Prefix (19B)', role: 'DER DigestInfo SHA-256 OID', offset: 3 + psLen, length: 19, hex: MathLib.bytesToHex(SHA256_DIGEST_INFO_PREFIX), kind: 'tag' },
        { name: 'SHA-256 (32B)', role: 'Digest pesan H(M)', offset: 22 + psLen, length: 32, hex: MathLib.bytesToHex(digest), kind: 'payload' }
      ]
    };
  }

  /**
   * Membuat RSA Digital Signature (RSASSA-PKCS1-v1_5 SHA-256 atau Educational Hash-mod-n)
   */
  function sign(keypair, message, options = {}) {
    if (keypair.d === null || keypair.d === undefined) {
      throw new Error('Kunci privat d diperlukan untuk menandatangani pesan.');
    }
    const caps = getPaddingCapabilities(keypair);
    const scheme = options.scheme || (caps['rsassa-pkcs1-v15'].supported ? 'rsassa-pkcs1-v15' : 'hash-mod-n');
    const msgBytes = message instanceof Uint8Array ? message : MathLib.utf8ToBytes(String(message));
    const { n, d, kBytes } = keypair;

    if (scheme === 'rsassa-pkcs1-v15') {
      const emsa = buildEmsaPkcs1v15Sha256(msgBytes, kBytes);
      const mInt = MathLib.bytesToBigInt(emsa.em);
      const modPowTrace = MathLib.modPowWithTrace(mInt, d, n);
      const sigInt = modPowTrace.result;
      const sigBytes = MathLib.bigIntToBytes(sigInt, kBytes);

      return {
        scheme,
        digestHex: emsa.digestHex,
        emHex: emsa.emHex,
        segments: emsa.segments,
        mInt,
        sigInt,
        sigHex: MathLib.bytesToHex(sigBytes),
        sigBase64: MathLib.bytesToBase64(sigBytes),
        modPowTrace
      };
    } else if (scheme === 'hash-mod-n') {
      const digest = HashLib.bytes(msgBytes);
      const digestHex = MathLib.bytesToHex(digest);
      const digestInt = MathLib.bytesToBigInt(digest);
      const hModN = digestInt % n;
      const modPowTrace = MathLib.modPowWithTrace(hModN, d, n);
      const sigInt = modPowTrace.result;
      const sigBytes = MathLib.bigIntToBytes(sigInt, kBytes);

      return {
        scheme,
        digestHex,
        digestInt,
        emHex: MathLib.bigIntToHex(hModN, kBytes),
        segments: [
          { name: 'SHA-256(M)', role: 'Digest 256-bit pesan asli', offset: 0, length: 32, hex: digestHex, kind: 'tag' },
          { name: 'H(M) mod n', role: 'Reduksi digest ke ruang modulus n (mode edukasi kunci kecil)', offset: 0, length: kBytes, hex: MathLib.bigIntToHex(hModN, kBytes), kind: 'payload' }
        ],
        mInt: hModN,
        sigInt,
        sigHex: MathLib.bytesToHex(sigBytes),
        sigBase64: MathLib.bytesToBase64(sigBytes),
        modPowTrace
      };
    }
    throw new Error(`Skema tanda tangan tidak dikenal: ${scheme}`);
  }

  /**
   * Memverifikasi RSA Digital Signature menggunakan kunci publik (n, e)
   */
  function verify(keypair, message, signatureInput, options = {}) {
    const caps = getPaddingCapabilities(keypair);
    const scheme = options.scheme || (caps['rsassa-pkcs1-v15'].supported ? 'rsassa-pkcs1-v15' : 'hash-mod-n');
    const inputFormat = options.inputFormat || 'hex';
    const msgBytes = message instanceof Uint8Array ? message : MathLib.utf8ToBytes(String(message));
    const { n, e, kBytes } = keypair;

    let sigInt;
    if (inputFormat === 'decimal') {
      sigInt = MathLib.parseBigIntInput(signatureInput, 'auto');
    } else {
      const sigBytes = inputFormat === 'base64'
        ? MathLib.base64ToBytes(String(signatureInput))
        : MathLib.hexToBytes(String(signatureInput));
      if (sigBytes.length === 0) throw new Error('Tanda tangan kosong.');
      if (scheme === 'rsassa-pkcs1-v15' && sigBytes.length !== kBytes) {
        return {
          valid: false,
          scheme,
          reason: `Panjang tanda tangan (${sigBytes.length} byte) tidak sama dengan ukuran modulus (${kBytes} byte).`,
          expectedDigestHex: HashLib.hex(msgBytes),
          recoveredDigestHex: null,
          expectedEmHex: null,
          recoveredEmHex: null,
          modPowTrace: null
        };
      }
      sigInt = MathLib.bytesToBigInt(sigBytes);
    }

    if (sigInt < 0n || sigInt >= n) {
      return {
        valid: false,
        scheme,
        reason: 'Nilai tanda tangan s berada di luar rentang [0, n - 1].',
        expectedDigestHex: HashLib.hex(msgBytes),
        recoveredDigestHex: null,
        expectedEmHex: null,
        recoveredEmHex: null,
        modPowTrace: null
      };
    }

    const modPowTrace = MathLib.modPowWithTrace(sigInt, e, n);
    const recoveredInt = modPowTrace.result;

    if (scheme === 'rsassa-pkcs1-v15') {
      const emsa = buildEmsaPkcs1v15Sha256(msgBytes, kBytes);
      const recoveredEm = MathLib.bigIntToBytes(recoveredInt, kBytes);
      const valid = bytesEqual(emsa.em, recoveredEm);
      const recoveredDigestHex = recoveredEm.length >= 32
        ? MathLib.bytesToHex(recoveredEm.subarray(recoveredEm.length - 32))
        : null;

      return {
        valid,
        scheme,
        reason: valid
          ? 'Tanda tangan VALID: s^e mod n identik dengan struktur EMSA-PKCS1-v1_5 (SHA-256) pesan.'
          : 'Tanda tangan TIDAK VALID: hasil dekripsi s^e mod n tidak cocok dengan digest pesan saat ini (pesan atau tanda tangan telah berubah).',
        expectedDigestHex: emsa.digestHex,
        recoveredDigestHex,
        expectedEmHex: emsa.emHex,
        recoveredEmHex: MathLib.bytesToHex(recoveredEm),
        sigInt,
        recoveredInt,
        modPowTrace
      };
    } else if (scheme === 'hash-mod-n') {
      const digest = HashLib.bytes(msgBytes);
      const digestHex = MathLib.bytesToHex(digest);
      const expectedMod = MathLib.bytesToBigInt(digest) % n;
      const valid = recoveredInt === expectedMod;

      return {
        valid,
        scheme,
        reason: valid
          ? 'Tanda tangan VALID: s^e mod n ≡ H(M) mod n.'
          : 'Tanda tangan TIDAK VALID: s^e mod n ≠ H(M) mod n.',
        expectedDigestHex: digestHex,
        recoveredDigestHex: null,
        expectedEmHex: MathLib.bigIntToHex(expectedMod, kBytes),
        recoveredEmHex: MathLib.bigIntToHex(recoveredInt, kBytes),
        expectedInt: expectedMod,
        sigInt,
        recoveredInt,
        modPowTrace
      };
    }
    throw new Error(`Skema verifikasi tidak dikenal: ${scheme}`);
  }

  const RSACore = {
    SHA256_DIGEST_INFO_PREFIX,
    buildKeyFromPrimes,
    buildKeyFromRaw,
    generateKeyPair,
    getPaddingCapabilities,
    pkcs1v15Pad,
    pkcs1v15Unpad,
    oaepPad,
    oaepUnpad,
    encrypt,
    decrypt,
    sign,
    verify
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = RSACore;
  } else {
    root.RSACore = RSACore;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
