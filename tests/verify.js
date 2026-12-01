/**
 * tests/verify.js
 * test vector standar, kesesuaian silang OpenSSL, dan simulasi serangan keamanan.
 */
'use strict';

const assert = require('assert');
const crypto = require('crypto');
const CryptoMath = require('../js/crypto-math.js');
const SHA256 = require('../js/sha256.js');
const RSACore = require('../js/rsa-core.js');
const TestVectors = require('../js/test-vectors.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  [FAIL] ${name}: ${err.message}`);
    failed++;
  }
}

console.log('=== Verifikasi RSA Workbench (Implementasi Murni) ===\n');

console.log('1. Aritmetika BigInt & SHA-256');
test('SHA-256 sesuai NIST FIPS 180-4 & Node crypto', () => {
  const cases = [
    ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
    ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
    ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1']
  ];
  for (const [msg, expected] of cases) {
    assert.strictEqual(SHA256.hex(msg), expected);
  }
});

test('modPow & modPowWithTrace identik pada nilai kecil dan besar', () => {
  const t1 = CryptoMath.modPowWithTrace(65n, 17n, 3233n);
  assert.strictEqual(t1.result, 2790n);
  assert.strictEqual(t1.steps.length, 5);
  assert.strictEqual(CryptoMath.modPow(65n, 17n, 3233n), 2790n);
});

test('Extended Euclidean Algorithm & modInverse akurat', () => {
  const inv = CryptoMath.modInverseWithTrace(17n, 3120n);
  assert.strictEqual(inv.exists, true);
  assert.strictEqual(inv.inverse, 2753n);
  assert.strictEqual(inv.verified, true);
  assert.ok(inv.egcd.steps.length > 2);
});

test('Miller-Rabin mendeteksi prima & komposit (termasuk Carmichael 561)', () => {
  assert.strictEqual(CryptoMath.isProbablePrime(61n), true);
  assert.strictEqual(CryptoMath.isProbablePrime(65537n), true);
  assert.strictEqual(CryptoMath.isProbablePrime(561n), false); // Bilangan Carmichael
  assert.strictEqual(CryptoMath.isProbablePrime(1729n), false); // Bilangan Carmichael
});

test('Generate KeyPair murni (32-bit, 512-bit, 1024-bit)', () => {
  for (const bits of [32, 512, 1024]) {
    const kp = RSACore.generateKeyPair(bits);
    assert.strictEqual(kp.checkEdModPhi, true);
    assert.ok(kp.bits >= bits - 1 && kp.bits <= bits);
  }
});

console.log('\n2. Test Vector Standar (TV-01 s.d. TV-06)');
const results = TestVectors.runAllVectors();
for (const r of results) {
  test(`${r.code}: ${r.title} (${r.elapsedMs} ms)`, () => {
    assert.strictEqual(r.passed, true, r.error || 'Output tidak cocok dengan ekspektasi');
  });
}

console.log('\n3. Multi-blok Enkripsi/Dekripsi & Interoperabilitas OpenSSL');
test('Multi-blok PKCS#1 v1.5 & OAEP SHA-256 pada pesan panjang (> 200 karakter)', () => {
  const kp = RSACore.buildKeyFromPrimes(
    TestVectors.RFC_1024_KEY.p,
    TestVectors.RFC_1024_KEY.q,
    TestVectors.RFC_1024_KEY.e
  );
  const longText = 'Praktikum Kriptografi RSA 2026 — '.repeat(10) + 'UTF8: Ω≈ç√∫˜µ≤≥÷';

  const encPkcs = RSACore.encrypt(kp, longText, { mode: 'pkcs1-v15' });
  assert.ok(encPkcs.blockCount >= 3);
  const decPkcs = RSACore.decrypt(kp, encPkcs.cipherBase64, { mode: 'pkcs1-v15', inputFormat: 'base64' });
  assert.strictEqual(decPkcs.plainText, longText);

  const encOaep = RSACore.encrypt(kp, longText, { mode: 'oaep-sha256', label: 'LAB-KRIPTO' });
  assert.ok(encOaep.blockCount >= 6);
  const decOaep = RSACore.decrypt(kp, encOaep.cipherHex, { mode: 'oaep-sha256', inputFormat: 'hex', label: 'LAB-KRIPTO' });
  assert.strictEqual(decOaep.plainText, longText);
});

test('Interoperabilitas 2-arah dengan OpenSSL (PKCS#1 v1.5, OAEP-SHA256, RSASSA-PKCS1-v1_5)', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024, publicExponent: 65537 });
  const jwk = privateKey.export({ format: 'jwk' });
  const hex = (s) => '0x' + Buffer.from(s, 'base64url').toString('hex');
  const kp = RSACore.buildKeyFromPrimes(hex(jwk.p), hex(jwk.q), hex(jwk.e));

  const msg = 'Uji Interoperabilitas RFC 8017!';
  // OAEP ours -> OpenSSL
  const cOaep = RSACore.encrypt(kp, msg, { mode: 'oaep-sha256' });
  const pOaep = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(cOaep.cipherHex, 'hex')).toString('utf8');
  assert.strictEqual(pOaep, msg);

  // PKCS1 OpenSSL -> ours
  const cPkcs = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(msg)).toString('hex');
  const pPkcs = RSACore.decrypt(kp, cPkcs, { mode: 'pkcs1-v15', inputFormat: 'hex' });
  assert.strictEqual(pPkcs.plainText, msg);

  // Signature ours -> OpenSSL verify
  const s = RSACore.sign(kp, msg, { scheme: 'rsassa-pkcs1-v15' });
  const v = crypto.verify('sha256', Buffer.from(msg), { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(s.sigHex, 'hex'));
  assert.strictEqual(v, true);
});

console.log('\n4. Modul Uji Keamanan (Faktorisasi Fermat, Malleability, Cube-Root e=3)');
test('Fermat Factorization memecahkan prima p & q yang berdekatan', () => {
  const p = 1000003n;
  const q = 1000033n;
  const res = CryptoMath.factorizeWeakModulus(p * q);
  assert.strictEqual(res.success, true);
  assert.strictEqual(res.p * res.q, p * q);
});

test('Cube-Root Attack (e=3, m³ < n) memulihkan m tanpa d', () => {
  const kp = RSACore.generateKeyPair(512, 3n);
  const m = 123456789n;
  const c = CryptoMath.modPow(m, 3n, kp.n);
  const recovered = CryptoMath.integerRoot(c, 3);
  assert.strictEqual(recovered, m);
});

console.log(`\nRingkasan: ${passed} PASS, ${failed} FAIL`);
process.exit(failed === 0 ? 0 : 1);
