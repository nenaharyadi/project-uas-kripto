// crypto-math.js: Implementasi murni aritmetika bilangan bulat presisi besar (BigInt) untuk RSA dan tanpa library kriptografi instan, hanya menggunakan native BigInt dan CSPRNG sistem.
(function (root) {
  ("use strict");

  const SMALL_PRIMES = [
    2n,
    3n,
    5n,
    7n,
    11n,
    13n,
    17n,
    19n,
    23n,
    29n,
    31n,
    37n,
    41n,
    43n,
    47n,
    53n,
    59n,
    61n,
    67n,
    71n,
    73n,
    79n,
    83n,
    89n,
    97n,
    101n,
    103n,
    107n,
    109n,
    113n,
    127n,
    131n,
    137n,
    139n,
    149n,
    151n,
    157n,
    163n,
    167n,
    173n,
    179n,
    181n,
    191n,
    193n,
    197n,
    199n,
    211n,
    223n,
    227n,
    229n,
    233n,
    239n,
    241n,
    251n,
    257n,
    263n,
    269n,
    271n,
    277n,
    281n,
    283n,
    293n,
    307n,
    311n,
    313n,
    317n,
    331n,
    337n,
    347n,
    349n,
    353n,
    359n,
    367n,
    373n,
    379n,
    383n,
    389n,
    397n,
    401n,
    409n,
    419n,
    421n,
    431n,
    433n,
    439n,
    443n,
    449n,
    457n,
    461n,
    463n,
    467n,
    479n,
    487n,
    491n,
    499n,
    503n,
    509n,
    521n,
    523n,
    541n,
  ];

  const DETERMINISTIC_BASES_64 = [
    2n,
    3n,
    5n,
    7n,
    11n,
    13n,
    17n,
    19n,
    23n,
    29n,
    31n,
    37n,
  ];

  function getCSPRNG() {
    if (
      typeof globalThis !== "undefined" &&
      globalThis.crypto &&
      typeof globalThis.crypto.getRandomValues === "function"
    ) {
      return (arr) => globalThis.crypto.getRandomValues(arr);
    }
    if (typeof require === "function") {
      const nodeCrypto = require("crypto");
      return (arr) => nodeCrypto.randomFillSync(arr);
    }
    throw new Error("CSPRNG sistem tidak tersedia pada lingkungan ini.");
  }

  function randomBytes(length) {
    const out = new Uint8Array(length);
    if (length === 0) return out;
    const fill = getCSPRNG();
    // Batas maksimal WebCrypto getRandomValues adalah 65.536 byte (64 KB) per pemanggilan
    for (let offset = 0; offset < length; offset += 65536) {
      const chunk = out.subarray(offset, Math.min(offset + 65536, length));
      fill(chunk);
    }
    return out;
  }

  function randomNonZeroBytes(length) {
    const out = new Uint8Array(length);
    let idx = 0;
    while (idx < length) {
      const buf = randomBytes(Math.max(16, length - idx));
      for (let i = 0; i < buf.length && idx < length; i++) {
        if (buf[i] !== 0) {
          out[idx++] = buf[i];
        }
      }
    }
    return out;
  }

  function bitLength(n) {
    if (n < 0n) n = -n;
    if (n === 0n) return 0;
    return n.toString(2).length;
  }

  function byteLength(n) {
    const bits = bitLength(n);
    return bits === 0 ? 1 : Math.ceil(bits / 8);
  }

  function mod(a, m) {
    const r = a % m;
    return r >= 0n ? r : r + m;
  }

  // RFC 8017 4.2 OS2IP: Mengonversi array byte (Big-Endian) menjadi bilangan bulat BigInt
  function bytesToBigInt(bytes) {
    let val = 0n;
    for (let i = 0; i < bytes.length; i++) {
      val = (val << 8n) | BigInt(bytes[i]);
    }
    return val;
  }

  // RFC 8017 4.1 I2OSP: Mengonversi bilangan bulat BigInt menjadi array byte (Big-Endian) berpanjang tetap
  function bigIntToBytes(x, xLen) {
    if (x < 0n) {
      throw new Error("I2OSP: bilangan bulat tidak boleh negatif.");
    }
    const minLen = x === 0n ? 1 : Math.ceil(bitLength(x) / 8);
    const len = typeof xLen === "number" ? xLen : minLen;
    if (minLen > len) {
      throw new Error(
        `I2OSP: bilangan bulat terlalu besar untuk panjang ${len} byte (butuh ${minLen} byte).`,
      );
    }
    const out = new Uint8Array(len);
    let tmp = x;
    for (let i = len - 1; i >= 0; i--) {
      out[i] = Number(tmp & 0xffn);
      tmp >>= 8n;
    }
    return out;
  }

  function bytesToHex(bytes, separator = "") {
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
      hex.push(bytes[i].toString(16).padStart(2, "0"));
    }
    return hex.join(separator);
  }

  function hexToBytes(hexStr) {
    const clean = hexStr.replace(/^0x/i, "").replace(/[\s:_-]+/g, "");
    if (clean.length === 0) return new Uint8Array(0);
    if (!/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("Format heksadesimal tidak valid.");
    }
    const padded = clean.length % 2 === 1 ? "0" + clean : clean;
    const out = new Uint8Array(padded.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    if (typeof Buffer !== "undefined") {
      return Buffer.from(bytes).toString("base64");
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const clean = b64.replace(/\s+/g, "");
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(clean, "base64"));
    }
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBytes(str) {
    return new TextEncoder().encode(str);
  }

  function bytesToUtf8(bytes) {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function bigIntToHex(n, padBytes) {
    let h = n.toString(16);
    if (typeof padBytes === "number" && padBytes > 0) {
      h = h.padStart(padBytes * 2, "0");
    } else if (h.length % 2 === 1) {
      h = "0" + h;
    }
    return h;
  }

  function parseBigIntInput(raw, radixHint = "auto") {
    if (typeof raw === "bigint") return raw;
    const str = String(raw || "")
      .trim()
      .replace(/[\s,_]+/g, "");
    if (!str) throw new Error("Input bilangan kosong.");
    if (radixHint === "hex") {
      const clean = str.replace(/^0x/i, "");
      if (!/^[0-9a-fA-F]+$/.test(clean))
        throw new Error("Nilai heksadesimal tidak valid.");
      return BigInt("0x" + clean);
    }
    if (/^0x[0-9a-fA-F]+$/i.test(str)) {
      return BigInt(str);
    }
    if (/^[0-9]+$/.test(str)) {
      return BigInt(str);
    }
    if (radixHint === "auto" && /^[0-9a-fA-F]+$/i.test(str)) {
      return BigInt("0x" + str);
    }
    throw new Error(
      `Tidak dapat mem-parsing bilangan bulat: "${str.slice(0, 32)}"`,
    );
  }

  // Eksponensiasi modular cepat (Binary Square-and-Multiply). Menghitung (base^exp) mod modulus
  function modPow(base, exp, modulus) {
    if (modulus <= 0n) throw new Error("Modulus harus lebih besar dari 0.");
    if (modulus === 1n) return 0n;
    if (exp < 0n)
      throw new Error("Eksponen negatif tidak didukung langsung oleh modPow.");
    let result = 1n;
    let b = mod(base, modulus);
    let e = exp;
    while (e > 0n) {
      if ((e & 1n) === 1n) {
        result = (result * b) % modulus;
      }
      b = (b * b) % modulus;
      e >>= 1n;
    }
    return result;
  }

  // Eksponensiasi modular Left-to-Right Binary Square-and-Multiply dengan Trace Lengkap. Ideal untuk ditampilkan pada Step-by-Step Trace blok ke-1.
  function modPowWithTrace(base, exp, modulus) {
    if (modulus <= 0n) throw new Error("Modulus harus lebih besar dari 0.");
    if (modulus === 1n) {
      return {
        result: 0n,
        baseMod: 0n,
        expBits: "0",
        bitCount: 1,
        steps: [],
      };
    }
    if (exp < 0n) throw new Error("Eksponen tidak boleh negatif.");

    const baseMod = mod(base, modulus);
    const expBits = exp.toString(2);
    const bitCount = expBits.length;
    const steps = [];

    if (exp === 0n) {
      return {
        result: 1n,
        baseMod,
        expBits: "0",
        bitCount: 1,
        steps: [
          {
            step: 1,
            bitIndex: 0,
            bit: 0,
            accBefore: 1n,
            afterSquare: 1n,
            didMultiply: false,
            accAfter: 1n,
          },
        ],
      };
    }

    let acc = 1n;
    for (let i = 0; i < bitCount; i++) {
      const bit = expBits[i] === "1" ? 1 : 0;
      const accBefore = acc;
      const afterSquare = (accBefore * accBefore) % modulus;
      let accAfter = afterSquare;
      let didMultiply = false;
      if (bit === 1) {
        accAfter = (afterSquare * baseMod) % modulus;
        didMultiply = true;
      }
      steps.push({
        step: i + 1,
        bitIndex: bitCount - 1 - i,
        bit,
        accBefore,
        afterSquare,
        didMultiply,
        accAfter,
      });
      acc = accAfter;
    }

    return {
      result: acc,
      baseMod,
      expBits,
      bitCount,
      steps,
    };
  }

  // Algoritma Euclidean untuk GCD dengan langkah trace
  function gcdWithTrace(a, b) {
    let x = a < 0n ? -a : a;
    let y = b < 0n ? -b : b;
    const steps = [];
    let step = 0;
    while (y !== 0n) {
      step++;
      const q = x / y;
      const r = x % y;
      steps.push({ step, a: x, b: y, q, r });
      x = y;
      y = r;
    }
    return { gcd: x, steps };
  }

  function gcd(a, b) {
    let x = a < 0n ? -a : a;
    let y = b < 0n ? -b : b;
    while (y !== 0n) {
      const t = x % y;
      x = y;
      y = t;
    }
    return x;
  }

  function lcm(a, b) {
    if (a === 0n || b === 0n) return 0n;
    const g = gcd(a, b);
    const absA = a < 0n ? -a : a;
    const absB = b < 0n ? -b : b;
    return (absA / g) * absB;
  }

  // Extended Euclidean Algorithm dengan tabel iterasi lengkap (q, r, s, t). Mencari x, y sehingga a*x + b*y = gcd(a, b)
  function extendedGcdWithTrace(a, b) {
    let oldR = a,
      r = b;
    let oldS = 1n,
      s = 0n;
    let oldT = 0n,
      t = 1n;

    const steps = [
      { step: 0, q: null, r: oldR, s: oldS, t: oldT },
      { step: 1, q: null, r: r, s: s, t: t },
    ];

    let iter = 1;
    while (r !== 0n) {
      const q = oldR / r;
      const nextR = oldR - q * r;
      const nextS = oldS - q * s;
      const nextT = oldT - q * t;

      oldR = r;
      r = nextR;
      oldS = s;
      s = nextS;
      oldT = t;
      t = nextT;

      iter++;
      steps.push({ step: iter, q, r, s, t });
    }

    return {
      gcd: oldR,
      x: oldS,
      y: oldT,
      steps,
    };
  }

  // Menghitung invers modular d = e^-1 mod phi dengan trace Extended Euclidean Algorithm
  function modInverseWithTrace(e, phi) {
    if (phi <= 0n) throw new Error("Modulus phi(n) harus positif.");
    const eNorm = mod(e, phi);
    const egcd = extendedGcdWithTrace(eNorm, phi);
    if (egcd.gcd !== 1n) {
      return {
        exists: false,
        gcd: egcd.gcd,
        inverse: null,
        egcd,
      };
    }
    const inverse = mod(egcd.x, phi);
    return {
      exists: true,
      gcd: 1n,
      inverse,
      verified: mod(eNorm * inverse, phi) === 1n,
      egcd,
    };
  }

  function randomBigIntRange(min, max) {
    if (min > max) throw new Error("randomBigIntRange: min > max");
    const range = max - min + 1n;
    if (range === 1n) return min;
    const bits = bitLength(range - 1n);
    const bytes = Math.ceil(bits / 8);
    const mask = (1n << BigInt(bits)) - 1n;

    while (true) {
      const buf = randomBytes(bytes);
      const val = bytesToBigInt(buf) & mask;
      if (val < range) {
        return min + val;
      }
    }
  }

  // Uji Primalitas Miller-Rabin dari nol dengan catatan witness (trace)
  function isProbablePrimeWithTrace(n, rounds = 16) {
    if (n < 2n) {
      return {
        isPrime: false,
        method: "trivial",
        reason: "Bilangan < 2 bukan prima.",
        witnesses: [],
      };
    }
    for (const p of SMALL_PRIMES) {
      if (n === p) {
        return {
          isPrime: true,
          method: "small-prime-table",
          reason: `${n} termasuk tabel prima kecil.`,
          witnesses: [],
        };
      }
      if (n % p === 0n) {
        return {
          isPrime: false,
          method: "trial-division",
          reason: `Habis dibagi faktor prima kecil ${p}.`,
          divisor: p,
          witnesses: [],
        };
      }
    }

    // Tulis n - 1 = d * 2^r dengan d ganjil
    let d = n - 1n;
    let r = 0;
    while ((d & 1n) === 0n) {
      d >>= 1n;
      r++;
    }

    const witnesses = [];
    const useDeterministic = n < 1n << 64n;
    const testBases = [];

    if (useDeterministic) {
      for (const base of DETERMINISTIC_BASES_64) {
        if (base < n - 1n) testBases.push(base);
      }
    } else {
      // Gunakan beberapa basis prima kecil dahulu, lalu acak CSPRNG
      const fixedCount = Math.min(6, rounds);
      for (let i = 0; i < fixedCount; i++) {
        testBases.push(DETERMINISTIC_BASES_64[i]);
      }
      for (let i = fixedCount; i < rounds; i++) {
        testBases.push(randomBigIntRange(2n, n - 2n));
      }
    }

    for (const a of testBases) {
      let x = modPow(a, d, n);
      const witnessEntry = { a, x0: x, squarings: [], passed: false };

      if (x === 1n || x === n - 1n) {
        witnessEntry.passed = true;
        witnesses.push(witnessEntry);
        continue;
      }

      let foundMinusOne = false;
      for (let j = 1; j < r; j++) {
        x = (x * x) % n;
        witnessEntry.squarings.push(x);
        if (x === n - 1n) {
          foundMinusOne = true;
          break;
        }
        if (x === 1n) {
          break;
        }
      }

      if (!foundMinusOne) {
        witnessEntry.passed = false;
        witnesses.push(witnessEntry);
        return {
          isPrime: false,
          method: "miller-rabin",
          reason: `Komposit: saksi a = ${a} gagal memenuhi syarat Miller-Rabin.`,
          d,
          r,
          witnesses,
        };
      }

      witnessEntry.passed = true;
      witnesses.push(witnessEntry);
    }

    return {
      isPrime: true,
      method: useDeterministic ? "miller-rabin-deterministic" : "miller-rabin",
      reason: `Lolos ${witnesses.length} putaran uji Miller-Rabin (n - 1 = d × 2^${r}).`,
      d,
      r,
      witnesses,
    };
  }

  function isProbablePrime(n, rounds = 16) {
    return isProbablePrimeWithTrace(n, rounds).isPrime;
  }

  // Membangkitkan kandidat bilangan bulat ganjil dengan panjang tepat `bits` bit. Mengatur 2 MSB teratas (bits-1 dan bits-2) menjadi 1 agar hasil kali p*q memiliki panjang tepat 2*bits.

  function randomOddCandidate(bits, setTwoTopBits = true) {
    if (bits < 4) throw new Error("Ukuran bit minimal adalah 4 bit.");
    const byteLen = Math.ceil(bits / 8);
    const buf = randomBytes(byteLen);
    const excessBits = byteLen * 8 - bits;
    if (excessBits > 0) {
      buf[0] &= 0xff >>> excessBits;
    }
    let val = bytesToBigInt(buf);
    // Pastikan bit MSB = 1
    val |= 1n << BigInt(bits - 1);
    if (setTwoTopBits && bits >= 6) {
      // Pastikan p*q memiliki panjang bit tepat 2*bits
      val |= 1n << BigInt(bits - 2);
    }
    // Pastikan ganjil
    val |= 1n;
    return val;
  }

  // Pembangkit Bilangan Prima murni menggunakan CSPRNG + Sieve kecil + Miller-Rabin
  function generatePrime(bits, rounds = 16) {
    const startTime =
      typeof performance !== "undefined" ? performance.now() : Date.now();
    let attempts = 0;

    while (true) {
      attempts++;
      let candidate = randomOddCandidate(bits, bits >= 8);
      // Quick small-prime filter before full Miller-Rabin
      let divisible = false;
      for (const p of SMALL_PRIMES) {
        if (candidate === p) {
          divisible = false;
          break;
        }
        if (candidate % p === 0n) {
          divisible = true;
          break;
        }
      }
      if (divisible) continue;

      const check = isProbablePrimeWithTrace(candidate, rounds);
      if (check.isPrime) {
        const endTime =
          typeof performance !== "undefined" ? performance.now() : Date.now();
        return {
          prime: candidate,
          bits: bitLength(candidate),
          attempts,
          elapsedMs: Number((endTime - startTime).toFixed(2)),
          trace: check,
        };
      }
    }
  }

  // Akar kuadrat bulat (floor(sqrt(n))) menggunakan metode Newton pada BigInt
  function isqrt(n) {
    if (n < 0n)
      throw new Error("isqrt: bilangan negatif tidak memiliki akar real.");
    if (n < 2n) return n;
    const shift = BigInt((bitLength(n) + 1) >> 1);
    let x0 = 1n << shift;
    let x1 = (x0 + n / x0) >> 1n;
    while (x1 < x0) {
      x0 = x1;
      x1 = (x0 + n / x0) >> 1n;
    }
    return x0;
  }

  // Akar bulat ke-k (floor(n^(1/k))) menggunakan metode Newton pada BigInt. Digunakan untuk demonstrasi serangan e=3 (Cube-Root Attack) pada Uji Keamanan
  function integerRoot(n, k) {
    if (n < 0n) throw new Error("integerRoot: n harus non-negatif.");
    if (k <= 0) throw new Error("integerRoot: k harus >= 1.");
    if (n < 2n || k === 1) return n;
    const bk = BigInt(k);
    const bkMinus1 = bk - 1n;
    let x = 1n << BigInt(Math.ceil(bitLength(n) / k));
    while (true) {
      const next = (bkMinus1 * x + n / x ** bkMinus1) / bk;
      if (next >= x) return x;
      x = next;
    }
  }

  // Faktorisasi Trial Division + Fermat untuk Lab Uji Keamanan (menunjukkan bahaya n kecil atau |p-q| dekat)
  function factorizeWeakModulus(n, maxIterations = 250000) {
    const start =
      typeof performance !== "undefined" ? performance.now() : Date.now();
    if (n < 4n)
      return {
        success: false,
        method: "trivial",
        iterations: 0,
        elapsedMs: 0,
        reason: "n terlalu kecil.",
      };

    if (n % 2n === 0n) {
      const elapsed =
        (typeof performance !== "undefined" ? performance.now() : Date.now()) -
        start;
      return {
        success: true,
        p: 2n,
        q: n / 2n,
        method: "Trial Division (Genap)",
        iterations: 1,
        elapsedMs: Number(elapsed.toFixed(2)),
      };
    }

    // 1. Coba Fermat terlebih dahulu untuk beberapa iterasi (sangat cepat jika |p-q| berdekatan)
    const fermatBudget = Math.min(40000, maxIterations);
    let a = isqrt(n);
    if (a * a < n) a += 1n;
    let b2 = a * a - n;
    for (let i = 1; i <= fermatBudget; i++) {
      const b = isqrt(b2);
      if (b * b === b2) {
        const p = a - b;
        const q = a + b;
        if (p > 1n && q > 1n && p * q === n) {
          const elapsed =
            (typeof performance !== "undefined"
              ? performance.now()
              : Date.now()) - start;
          return {
            success: true,
            p,
            q,
            method: "Fermat Factorization (a² - b² = n)",
            iterations: i,
            elapsedMs: Number(elapsed.toFixed(2)),
          };
        }
      }
      a += 1n;
      b2 = a * a - n;
    }

    // 2. Trial Division ganjil untuk n kecil/menengah
    const limit = isqrt(n);
    let iterations = 0;
    for (let d = 3n; d <= limit && iterations < maxIterations; d += 2n) {
      iterations++;
      if (n % d === 0n) {
        const elapsed =
          (typeof performance !== "undefined"
            ? performance.now()
            : Date.now()) - start;
        return {
          success: true,
          p: d,
          q: n / d,
          method: "Trial Division",
          iterations,
          elapsedMs: Number(elapsed.toFixed(2)),
        };
      }
    }

    const elapsed =
      (typeof performance !== "undefined" ? performance.now() : Date.now()) -
      start;
    return {
      success: false,
      method: "Fermat + Trial Division",
      iterations: fermatBudget + iterations,
      elapsedMs: Number(elapsed.toFixed(2)),
      reason: `Tidak ditemukan faktor dalam ${fermatBudget + iterations} iterasi (modulus terlalu besar / prima cukup berjauhan untuk serangan sederhana ini).`,
    };
  }

  const CryptoMath = {
    SMALL_PRIMES,
    randomBytes,
    randomNonZeroBytes,
    bitLength,
    byteLength,
    mod,
    bytesToBigInt,
    bigIntToBytes,
    bytesToHex,
    hexToBytes,
    bytesToBase64,
    base64ToBytes,
    utf8ToBytes,
    bytesToUtf8,
    bigIntToHex,
    parseBigIntInput,
    modPow,
    modPowWithTrace,
    gcd,
    lcm,
    gcdWithTrace,
    extendedGcdWithTrace,
    modInverseWithTrace,
    randomBigIntRange,
    isProbablePrime,
    isProbablePrimeWithTrace,
    generatePrime,
    isqrt,
    integerRoot,
    factorizeWeakModulus,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = CryptoMath;
  } else {
    root.CryptoMath = CryptoMath;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
