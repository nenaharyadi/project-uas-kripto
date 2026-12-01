/**
 * test-vectors.js
*/
(function (root) {
  'use strict';

  const MathLib = (typeof module !== 'undefined' && module.exports)
    ? require('./crypto-math.js')
    : root.CryptoMath;

  const RSACore = (typeof module !== 'undefined' && module.exports)
    ? require('./rsa-core.js')
    : root.RSACore;

  // Kunci 1024-bit terverifikasi silang dengan RFC 8017 & OpenSSL
  const RFC_1024_KEY = {
    p: '0xdde3475d24485236aba95a3b6b8fef4802048d7bb6b50c823ca0790240ec6338c66845fe6d3a2ccfa711f6c866570ff9eea3bdb6e4f76c232737c725ac1d9f63',
    q: '0xd907e3999321bcb53f47dc85a339ff5b93b41e817dfb45e2f94bfb507defea7638d8414add2be54107ac735b157ffc255fa559f1352d562532851a35add2e323',
    e: '65537',
    expectedN: 'bc1c7dfa8bf1495816eb23c536cc2d4033ac99dbe05243ed35fd780d81c3a56a934320ef0049b11c8610180d51c81f480a84a3329c628fd7ba25af14a8739b8abdef94ebf2983ff98eff3cbb2e696b42d43b8afacdfa2cebd79c07c23038f23630f5ac7822f436ce8c2b051be3d73839a0d3a8e11b3e60066d2ee44672979389',
    expectedD: '1bbc5bbad86d703203d711c41f4b4594c4c9bb39d73e69f38cd55da12833eface21fb0b86ca370f0d2b786c457fd98d7276ddd1e363eb614c9c68aa5121d519e87a157fa278aad02e4e0887313bc91446d94204ae612249d5b33a71a746d8378c7947cf2064e170ec39a22d3638a3af67a9b21c474ec10fd18a2e3d9441e45fd'
  };

  const STANDARD_VECTORS = [
    {
      id: 'tv-textbook-classic',
      code: 'TV-01',
      title: 'Textbook RSA Klasik (p=61, q=53, e=17)',
      category: 'Enkripsi / Dekripsi Integer',
      source: 'Referensi Standar Akademik RSA (Rivest–Shamir–Adleman)',
      type: 'encrypt-decrypt',
      mode: 'textbook-int',
      params: { p: '61', q: '53', e: '17' },
      expectedKey: { n: '3233', phi: '3120', d: '2753' },
      plaintext: '65',
      expectedCipher: '2790',
      cipherFormat: 'decimal',
      description: 'Menguji pembangkitan n = 3233, φ(n) = 3120, invers d = 2753, enkripsi 65¹⁷ mod 3233 = 2790, dan dekripsi 2790²⁷⁵³ mod 3233 = 65.'
    },
    {
      id: 'tv-stallings',
      code: 'TV-02',
      title: 'William Stallings — Cryptography & Network Security',
      category: 'Enkripsi / Dekripsi Integer',
      source: 'Stallings, Cryptography and Network Security (Bab 9)',
      type: 'encrypt-decrypt',
      mode: 'textbook-int',
      params: { p: '17', q: '11', e: '7' },
      expectedKey: { n: '187', phi: '160', d: '23' },
      plaintext: '88',
      expectedCipher: '11',
      cipherFormat: 'decimal',
      description: 'Vektor klasik buku Stallings: p = 17, q = 11, e = 7 → d = 23. Pesan M = 88 menghasilkan C = 11 dan kembali ke M = 88.'
    },
    {
      id: 'tv-textbook-utf8',
      code: 'TV-03',
      title: 'Enkripsi Multi-Blok UTF-8 (Kunci 32-bit)',
      category: 'Enkripsi / Dekripsi Teks',
      source: 'Uji Pemecahan Blok & Round-Trip UTF-8',
      type: 'encrypt-decrypt',
      mode: 'textbook-utf8',
      params: { p: '65521', q: '65519', e: '65537' },
      expectedKey: { n: '4292870399', phi: '4292739360', d: '1475213633' },
      plaintext: 'RSA-KRIPTO',
      expectedCipher: '4e74eb1032e049d17ed2e6291337ee69',
      cipherFormat: 'hex',
      description: 'Menguji pemecahan string UTF-8 menjadi beberapa blok berurutan dengan modulus 32-bit (3 byte/blok) dan pemulihan karakter penuh.'
    },
    {
      id: 'tv-rfc8017-pkcs1v15',
      code: 'TV-04',
      title: 'RSAES-PKCS1-v1_5 1024-bit (Deterministik PS)',
      category: 'Padding RFC 8017',
      source: 'RFC 8017 Section 7.2 — Terverifikasi silang OpenSSL',
      type: 'encrypt-decrypt',
      mode: 'pkcs1-v15',
      params: { p: RFC_1024_KEY.p, q: RFC_1024_KEY.q, e: RFC_1024_KEY.e },
      expectedKey: { nHex: RFC_1024_KEY.expectedN, dHex: RFC_1024_KEY.expectedD },
      plaintext: 'Praktikum Kriptografi RSA 2026',
      fixedPS: 'a1b2c3d4e5f60718293a4b5c6d7e8f91a1b2c3d4e5f60718293a4b5c6d7e8f91a1b2c3d4e5f60718293a4b5c6d7e8f91a1b2c3d4e5f60718293a4b5c6d7e8f91a1b2c3d4e5f60718293a4b5c6d7e8f91a1b2c3d4e5f60718293a4b5c6d7e8f',
      expectedCipher: '9f324c3375dce77aaffb51a368efa77d076738473e7fd011d0160a8f9144f16744a3fba4328c3ac7d0f769a75ff573cdfd7f6189e004051be27f47460c409c73bb97e71daa7e8f73913b9ded44bb224e0486b4f0538e0bb89bf36803090e3734010fc791d41b02e20f714c14b993049aed7b869352db5138a68bf917ff1af18c',
      cipherFormat: 'hex',
      description: 'Menguji EME-PKCS1-v1_5 (0x00 || 0x02 || PS || 0x00 || M) pada kunci 1024-bit dengan padding PS tetap agar cipherteks deterministik & cocok byte-per-byte.'
    },
    {
      id: 'tv-rfc8017-oaep',
      code: 'TV-05',
      title: 'RSAES-OAEP SHA-256 1024-bit (Deterministik Seed)',
      category: 'Padding RFC 8017',
      source: 'RFC 8017 Section 7.1 (SHA-256 + MGF1) — Terverifikasi silang OpenSSL',
      type: 'encrypt-decrypt',
      mode: 'oaep-sha256',
      params: { p: RFC_1024_KEY.p, q: RFC_1024_KEY.q, e: RFC_1024_KEY.e },
      expectedKey: { nHex: RFC_1024_KEY.expectedN, dHex: RFC_1024_KEY.expectedD },
      plaintext: 'Praktikum Kriptografi RSA 2026',
      label: '',
      fixedSeed: '00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef',
      expectedCipher: '81516253c208b88825e05b7a695d8a6eff4bf4956a4fdc7b7e8c86fcedd39337e0306099bcb4645f711f2e48aba1906dc1b78d37634d0af75db5f504a62ee51c7b1c5ada159abdcc75e4b531793e9c9661616f43b3934d09a21f709b2ca63343a5fa5702ab6ee61324850e3e10f21af98b06b88643b8dfb0a4c77adac3506237',
      cipherFormat: 'hex',
      description: 'Menguji EME-OAEP dengan SHA-256 dan MGF1-SHA256 pada kunci 1024-bit menggunakan seed 32-byte tetap sehingga menghasilkan cipherteks identik dengan referensi RFC 8017.'
    },
    {
      id: 'tv-rsassa-pkcs1v15',
      code: 'TV-06',
      title: 'RSASSA-PKCS1-v1_5 SHA-256 Digital Signature (1024-bit)',
      category: 'Tanda Tangan Digital',
      source: 'RFC 8017 Section 8.2 — Identik dengan OpenSSL dgst -sha256 -sign',
      type: 'signature',
      scheme: 'rsassa-pkcs1-v15',
      params: { p: RFC_1024_KEY.p, q: RFC_1024_KEY.q, e: RFC_1024_KEY.e },
      expectedKey: { nHex: RFC_1024_KEY.expectedN, dHex: RFC_1024_KEY.expectedD },
      plaintext: 'Praktikum Kriptografi RSA 2026',
      expectedSignature: '00a89cb064443a749a0cc2992aea8d06f3c75c6ea55889284f40e12b086ca1ec2f0aac132681c6c54f6615d703f4c4613f7eaa435c9d5e6b308ba079f09f4ad1a30b698bd2c11259bb20785f3b24be5d5941f38df89a4faf58cb64504db57ef0ea683f00fa0830d4c01b3124f8e7104276f135cc96a01ebd3f63f162678c2eb2',
      description: 'Menguji penandatanganan digital RSA dengan ASN.1 DigestInfo SHA-256 pada kunci 1024-bit, verifikasi keabsahan, serta penolakan pesan yang diubah (tampered).'
    }
  ];

  function runVector(vector) {
    const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      const kp = RSACore.buildKeyFromPrimes(vector.params.p, vector.params.q, vector.params.e);

      // Verifikasi parameter kunci
      const keyChecks = [];
      if (vector.expectedKey) {
        if (vector.expectedKey.n) {
          keyChecks.push({ label: 'n', expected: vector.expectedKey.n, actual: kp.n.toString(), ok: kp.n.toString() === vector.expectedKey.n });
        }
        if (vector.expectedKey.phi) {
          keyChecks.push({ label: 'φ(n)', expected: vector.expectedKey.phi, actual: kp.phi.toString(), ok: kp.phi.toString() === vector.expectedKey.phi });
        }
        if (vector.expectedKey.d) {
          keyChecks.push({ label: 'd', expected: vector.expectedKey.d, actual: kp.d.toString(), ok: kp.d.toString() === vector.expectedKey.d });
        }
        if (vector.expectedKey.nHex) {
          const actualNHex = MathLib.bigIntToHex(kp.n, kp.kBytes);
          keyChecks.push({ label: 'n (hex)', expected: vector.expectedKey.nHex, actual: actualNHex, ok: actualNHex.toLowerCase() === vector.expectedKey.nHex.toLowerCase() });
        }
        if (vector.expectedKey.dHex) {
          const actualDHex = MathLib.bigIntToHex(kp.d, kp.kBytes);
          keyChecks.push({ label: 'd (hex)', expected: vector.expectedKey.dHex, actual: actualDHex, ok: actualDHex.toLowerCase() === vector.expectedKey.dHex.toLowerCase() });
        }
      }

      const keysOk = keyChecks.every((c) => c.ok);

      if (vector.type === 'encrypt-decrypt') {
        const enc = RSACore.encrypt(kp, vector.plaintext, {
          mode: vector.mode,
          label: vector.label || '',
          fixedPS: vector.fixedPS || null,
          fixedSeed: vector.fixedSeed || null
        });

        const actualCipher = vector.cipherFormat === 'decimal' ? enc.cipherDecimals : enc.cipherHex;
        const cipherMatch = vector.expectedCipher
          ? actualCipher.toLowerCase() === vector.expectedCipher.toLowerCase()
          : true;

        const dec = RSACore.decrypt(kp, actualCipher, {
          mode: vector.mode,
          inputFormat: vector.cipherFormat === 'decimal' ? 'decimal' : 'hex',
          label: vector.label || ''
        });

        const roundTripOk = dec.plainText === vector.plaintext;
        const crtOk = dec.firstBlockTrace && dec.firstBlockTrace.crtTrace
          ? dec.firstBlockTrace.crtTrace.mCrt === dec.firstBlockTrace.outputInt
          : true;

        const elapsedMs = Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2));
        return {
          id: vector.id,
          code: vector.code,
          title: vector.title,
          passed: keysOk && cipherMatch && roundTripOk && crtOk,
          keypair: kp,
          keyChecks,
          expectedOutput: vector.expectedCipher || '(Round-Trip Exact)',
          actualOutput: actualCipher,
          cipherMatch,
          decryptedText: dec.plainText,
          roundTripOk,
          crtOk,
          encResult: enc,
          decResult: dec,
          elapsedMs
        };
      } else if (vector.type === 'signature') {
        const sig = RSACore.sign(kp, vector.plaintext, { scheme: vector.scheme });
        const sigMatch = vector.expectedSignature
          ? sig.sigHex.toLowerCase() === vector.expectedSignature.toLowerCase()
          : true;
        const verValid = RSACore.verify(kp, vector.plaintext, sig.sigHex, { scheme: vector.scheme, inputFormat: 'hex' });
        const verTampered = RSACore.verify(kp, vector.plaintext + '!', sig.sigHex, { scheme: vector.scheme, inputFormat: 'hex' });

        const elapsedMs = Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2));
        return {
          id: vector.id,
          code: vector.code,
          title: vector.title,
          passed: keysOk && sigMatch && verValid.valid && !verTampered.valid,
          keypair: kp,
          keyChecks,
          expectedOutput: vector.expectedSignature,
          actualOutput: sig.sigHex,
          cipherMatch: sigMatch,
          roundTripOk: verValid.valid && !verTampered.valid,
          sigResult: sig,
          verifyValid: verValid,
          verifyTampered: verTampered,
          elapsedMs
        };
      }

      throw new Error(`Tipe vektor tidak didukung: ${vector.type}`);
    } catch (err) {
      const elapsedMs = Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2));
      return {
        id: vector.id,
        code: vector.code,
        title: vector.title,
        passed: false,
        error: err.message,
        elapsedMs
      };
    }
  }

  function runAllVectors() {
    return STANDARD_VECTORS.map(runVector);
  }

  /**
   * Runner untuk Test Vector Kustom (mis. dari Panduan Project Bagian 4)
   */
  function runCustomVector({ p, q, e, n, d, mode, plaintext, expectedCipher, cipherFormat, fixedPS, fixedSeed, label }) {
    const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const kp = (p && q)
      ? RSACore.buildKeyFromPrimes(p, q, e)
      : RSACore.buildKeyFromRaw(n, e, d);

    const enc = RSACore.encrypt(kp, plaintext, {
      mode: mode || 'textbook-int',
      fixedPS: fixedPS || null,
      fixedSeed: fixedSeed || null,
      label: label || ''
    });

    const fmt = cipherFormat || (mode === 'textbook-int' ? 'decimal' : 'hex');
    const actualCipher = fmt === 'decimal' ? enc.cipherDecimals : enc.cipherHex;
    const expectedClean = String(expectedCipher || '').trim().replace(/\s+/g, fmt === 'decimal' ? ' ' : '').replace(/^0x/i, '');
    const actualClean = actualCipher.trim().replace(/\s+/g, fmt === 'decimal' ? ' ' : '');
    const hasExpected = expectedClean.length > 0;
    const cipherMatch = hasExpected ? (actualClean.toLowerCase() === expectedClean.toLowerCase()) : true;

    let dec = null;
    let roundTripOk = null;
    if (kp.d !== null) {
      dec = RSACore.decrypt(kp, actualCipher, {
        mode: mode || 'textbook-int',
        inputFormat: fmt === 'decimal' ? 'decimal' : 'hex',
        label: label || ''
      });
      roundTripOk = dec.plainText === String(plaintext).trim();
    }

    const elapsedMs = Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2));
    return {
      passed: cipherMatch && (roundTripOk !== false),
      hasExpected,
      cipherMatch,
      roundTripOk,
      keypair: kp,
      expectedOutput: expectedClean || '(Tidak diisi — hanya uji round-trip)',
      actualOutput: actualClean,
      decryptedText: dec ? dec.plainText : '(d tidak tersedia)',
      encResult: enc,
      decResult: dec,
      elapsedMs
    };
  }

  const TestVectors = {
    RFC_1024_KEY,
    STANDARD_VECTORS,
    runVector,
    runAllVectors,
    runCustomVector
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = TestVectors;
  } else {
    root.TestVectors = TestVectors;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
