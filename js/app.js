/**
 * app.js
 */
(function () {
  "use strict";

  const MathLib = window.CryptoMath;
  const HashLib = window.SHA256;
  const RSACore = window.RSACore;
  const TestVectors = window.TestVectors;

  const state = {
    keyInputMode: "primes",
    keyRadix: "auto",
    keypair: null,
    keyLabel: "",

    cipherMode: "textbook-int",
    encOutputFmt: "decimal",
    decInputFmt: "decimal",
    lastEncrypt: null,
    lastDecrypt: null,

    sigOutFmt: "hex",
    verInFmt: "hex",
    lastSign: null,
    lastSignOriginalMsg: "",

    traceSource: "encrypt",
    activeStepIdx: 0,
  };

  const PRESETS = {
    classic: {
      label: "Klasik (61, 53, 17)",
      p: "61",
      q: "53",
      e: "17",
      suggestedMode: "textbook-int",
      suggestedPlaintext: "65",
    },
    stallings: {
      label: "Stallings (17, 11, 7)",
      p: "17",
      q: "11",
      e: "7",
      suggestedMode: "textbook-int",
      suggestedPlaintext: "88",
    },
    utf32: {
      label: "32-bit UTF-8",
      p: "65521",
      q: "65519",
      e: "65537",
      suggestedMode: "textbook-utf8",
      suggestedPlaintext: "RSA-KRIPTO",
    },
    rfc1024: {
      label: "RFC 1024-bit",
      p: TestVectors.RFC_1024_KEY.p,
      q: TestVectors.RFC_1024_KEY.q,
      e: TestVectors.RFC_1024_KEY.e,
      suggestedMode: "oaep-sha256",
      suggestedPlaintext: "Praktikum Kriptografi RSA 2026",
    },
  };

  const $ = (id) => document.getElementById(id);

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBigInt(val, radixMode = "auto", maxChars = 0) {
    if (val === null || val === undefined) return "—";
    let s;
    if (radixMode === "hex") {
      s = "0x" + MathLib.bigIntToHex(val);
    } else if (radixMode === "dec") {
      s = val.toString(10);
    } else {
      s =
        MathLib.bitLength(val) <= 64
          ? val.toString(10)
          : "0x" + MathLib.bigIntToHex(val);
    }
    if (maxChars > 0 && s.length > maxChars) {
      const half = Math.floor((maxChars - 3) / 2);
      return `${s.slice(0, half)}...${s.slice(-half)}`;
    }
    return s;
  }

  function truncateStr(s, max = 64) {
    const str = String(s || "");
    if (str.length <= max) return str;
    const half = Math.floor((max - 3) / 2);
    return `${str.slice(0, half)}...${str.slice(-half)}`;
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
  }

  async function copyText(text, label = "Teks") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} disalin.`);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(`${label} disalin.`);
    }
  }

  function enterWorkbench(presetKey = null) {
    const welcomeEl = $("welcomeScreen");
    const appEl = $("appShell");
    if (presetKey) {
      loadPreset(presetKey, true);
    }
    welcomeEl.classList.add("leaving");
    setTimeout(() => {
      welcomeEl.classList.add("hidden");
      welcomeEl.classList.remove("leaving");
      appEl.classList.remove("hidden");
    }, 420);
  }

  function showWelcomeScreen() {
    $("appShell").classList.add("hidden");
    $("welcomeScreen").classList.remove("hidden");
  }

  function switchTab(tabId) {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `tab-${tabId}`);
    });
  }

  // ==================== TAB 1: KUNCI ====================
  function updateLivePrimeValidation() {
    const pStr = $("inputP").value.trim();
    const qStr = $("inputQ").value.trim();
    const eStr = $("inputE").value.trim();
    let pVal = null;
    let qVal = null;

    const setStatus = (id, text, cls) => {
      const el = $(id);
      el.textContent = text;
      el.className = "status-text mono" + (cls ? " " + cls : "");
    };

    try {
      pVal = MathLib.parseBigIntInput(pStr, "auto");
      const chk = MathLib.isProbablePrimeWithTrace(pVal, 8);
      if (chk.isPrime) {
        setStatus(
          "livePStatus",
          `Prima (${MathLib.bitLength(pVal)}-bit)`,
          "ok",
        );
      } else {
        setStatus("livePStatus", "Bukan prima", "bad");
        pVal = null;
      }
    } catch {
      setStatus("livePStatus", pStr ? "Format salah" : "", pStr ? "bad" : "");
    }

    try {
      qVal = MathLib.parseBigIntInput(qStr, "auto");
      const chk = MathLib.isProbablePrimeWithTrace(qVal, 8);
      if (chk.isPrime) {
        if (pVal !== null && pVal === qVal) {
          setStatus("liveQStatus", "p tidak boleh = q", "bad");
          qVal = null;
        } else {
          setStatus(
            "liveQStatus",
            `Prima (${MathLib.bitLength(qVal)}-bit)`,
            "ok",
          );
        }
      } else {
        setStatus("liveQStatus", "Bukan prima", "bad");
        qVal = null;
      }
    } catch {
      setStatus("liveQStatus", qStr ? "Format salah" : "", qStr ? "bad" : "");
    }

    if (pVal && qVal && eStr) {
      try {
        const eVal = MathLib.parseBigIntInput(eStr, "auto");
        const phi = (pVal - 1n) * (qVal - 1n);
        if (eVal <= 1n || eVal >= phi) {
          setStatus("liveEStatus", "Harus 1 < e < φ(n)", "bad");
        } else {
          const g = MathLib.gcd(eVal, phi);
          setStatus(
            "liveEStatus",
            g === 1n ? "Valid (gcd = 1)" : `gcd = ${g} ≠ 1`,
            g === 1n ? "ok" : "bad",
          );
        }
      } catch {
        setStatus("liveEStatus", "Format salah", "bad");
      }
    } else {
      setStatus("liveEStatus", "", "");
    }
  }

  function applyKeyPair(keypair, label = "Kunci Aktif") {
    state.keypair = keypair;
    state.keyLabel = label;

    if (keypair.source === "primes") {
      $("inputP").value =
        keypair.bits <= 64
          ? keypair.p.toString()
          : "0x" + MathLib.bigIntToHex(keypair.p);
      $("inputQ").value =
        keypair.bits <= 64
          ? keypair.q.toString()
          : "0x" + MathLib.bigIntToHex(keypair.q);
      $("inputE").value = keypair.e.toString();
      updateLivePrimeValidation();
    } else {
      $("inputRawN").value =
        keypair.bits <= 64
          ? keypair.n.toString()
          : "0x" + MathLib.bigIntToHex(keypair.n);
      $("inputRawE").value = keypair.e.toString();
      $("inputRawD").value =
        keypair.d !== null
          ? keypair.bits <= 64
            ? keypair.d.toString()
            : "0x" + MathLib.bigIntToHex(keypair.d)
          : "";
    }

    $("keyErrorBox").classList.add("hidden");
    $("globalKeyLabel").textContent = `${label} · ${keypair.bits}-bit`;
    renderKeySummary();
    syncCipherCapabilities();
    syncSignatureCapabilities();
  }

  function renderKeySummary() {
    const kp = state.keypair;
    if (!kp) return;
    const r = state.keyRadix;

    $("outKeyBits").textContent = `${kp.bits} bit`;
    $("outKeyBytes").textContent = `${kp.kBytes} byte`;
    $("outKeyVerify").textContent =
      kp.checkEdModPhi === true
        ? "1 (Valid)"
        : kp.d === null
          ? "Publik saja"
          : "Gagal";

    $("outN").textContent = formatBigInt(kp.n, r);
    $("outE").textContent = formatBigInt(kp.e, r);
    $("outPhi").textContent =
      kp.phi !== null
        ? formatBigInt(kp.phi, r)
        : "(Mode input langsung n, e, d)";
    $("outD").textContent =
      kp.d !== null ? formatBigInt(kp.d, r) : "(Kunci publik saja)";

    if (kp.dp !== null && kp.dq !== null && kp.qInv !== null) {
      $("outCrt").textContent =
        `dp=${formatBigInt(kp.dp, r, 24)}, dq=${formatBigInt(kp.dq, r, 24)}, qInv=${formatBigInt(kp.qInv, r, 24)}`;
    } else {
      $("outCrt").textContent = "Memerlukan p dan q.";
    }

    const tbody = $("eeaTable").querySelector("tbody");
    if (kp.trace) {
      const steps = kp.trace.invTrace.egcd.steps;
      tbody.innerHTML = steps
        .map(
          (row) => `
        <tr>
          <td>${row.step}</td>
          <td>${row.q === null ? "—" : escHtml(truncateStr(row.q.toString(), 20))}</td>
          <td>${escHtml(truncateStr(row.r.toString(), 24))}</td>
          <td>${escHtml(truncateStr(row.s.toString(), 24))}</td>
          <td>${escHtml(truncateStr(row.t.toString(), 24))}</td>
        </tr>
      `,
        )
        .join("");
    } else {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Trace EEA hanya tersedia jika kunci dihitung dari prima p dan q.</td></tr>`;
    }
  }

  function loadPreset(presetKey, autoRun = true) {
    const preset = PRESETS[presetKey];
    if (!preset) return;
    state.keyInputMode = "primes";
    updateKeyModeUI();
    const kp = RSACore.buildKeyFromPrimes(preset.p, preset.q, preset.e);
    applyKeyPair(kp, preset.label);
    setCipherMode(preset.suggestedMode);
    $("plaintextInput").value = preset.suggestedPlaintext;
    updatePlaintextStats();
    if (autoRun) {
      runEncryption(true);
      if (state.lastEncrypt) {
        sendCipherToDecrypt(false);
        runDecryption(true);
      }
    }
  }

  function updateKeyModeUI() {
    document.querySelectorAll("#keyInputModeSwitch .btn-seg").forEach((b) => {
      b.classList.toggle("active", b.dataset.keymode === state.keyInputMode);
    });
    $("primesInputForm").classList.toggle(
      "hidden",
      state.keyInputMode !== "primes",
    );
    $("rawInputForm").classList.toggle("hidden", state.keyInputMode !== "raw");
  }

  // ==================== TAB 2: ENKRIPSI, DEKRIPSI & TRACE ====================
  function setCipherMode(mode) {
    state.cipherMode = mode;
    document.querySelectorAll("#cipherModeBar .mode-radio").forEach((el) => {
      const active = el.dataset.mode === mode;
      el.classList.toggle("active", active);
      const radio = el.querySelector("input");
      if (radio) radio.checked = active;
    });

    const isInt = mode === "textbook-int";
    $("plaintextLabel").textContent = isInt
      ? "Plainteks Integer (desimal / 0xHex)"
      : "Plainteks Teks UTF-8";
    $("encAdvancedBox").classList.toggle(
      "hidden",
      mode !== "pkcs1-v15" && mode !== "oaep-sha256",
    );
    $("oaepLabelField").classList.toggle("hidden", mode !== "oaep-sha256");
    $("fixedSeedField").classList.toggle("hidden", mode !== "oaep-sha256");
    $("fixedPsField").classList.toggle("hidden", mode !== "pkcs1-v15");

    setEncOutputFormat(isInt ? "decimal" : "hex");
    setDecInputFormat(isInt ? "decimal" : "hex");
    syncCipherCapabilities();
    updatePlaintextStats();
  }

  function syncCipherCapabilities() {
    if (!state.keypair) return;
    const caps = RSACore.getPaddingCapabilities(state.keypair);
    const curCap = caps[state.cipherMode];
    const warnEl = $("modeCompatAlert");
    if (curCap && !curCap.supported) {
      warnEl.textContent = `${curCap.reason} Gunakan tombol "RFC 1024-bit" di kanan atas atau pilih mode Textbook.`;
      warnEl.classList.remove("hidden");
      $("encCapBadge").textContent = "Kunci terlalu kecil";
    } else {
      warnEl.classList.add("hidden");
      $("encCapBadge").textContent =
        state.cipherMode === "textbook-int"
          ? `0 ≤ m < n (${state.keypair.bits}-bit)`
          : `Maks ${curCap.maxBlockBytes} byte/blok`;
    }
  }

  function updatePlaintextStats() {
    const val = $("plaintextInput").value;
    if (state.cipherMode === "textbook-int") {
      const tokens = val
        .trim()
        .split(/[\s,;]+/)
        .filter(Boolean);
      $("plaintextStats").textContent = `${tokens.length} bilangan`;
    } else {
      const len = MathLib.utf8ToBytes(val).length;
      $("plaintextStats").textContent = `${val.length} karakter (${len} byte)`;
    }
  }

  function setEncOutputFormat(fmt) {
    state.encOutputFmt = fmt;
    document
      .querySelectorAll("#encOutputFormatSwitch .btn-seg")
      .forEach((b) => {
        b.classList.toggle("active", b.dataset.fmt === fmt);
      });
    renderCipherOutput();
  }

  function setDecInputFormat(fmt) {
    state.decInputFmt = fmt;
    document.querySelectorAll("#decInputFormatSwitch .btn-seg").forEach((b) => {
      b.classList.toggle("active", b.dataset.fmt === fmt);
    });
    $("decFormatHint").textContent = `Format: ${fmt.toUpperCase()}`;
  }

  function renderCipherOutput() {
    if (!state.lastEncrypt) return;
    const enc = state.lastEncrypt;
    if (state.encOutputFmt === "hex") $("cipherOutput").value = enc.cipherHex;
    else if (state.encOutputFmt === "base64")
      $("cipherOutput").value = enc.cipherBase64;
    else $("cipherOutput").value = enc.cipherDecimals;
    $("encBlockCount").textContent = `(${enc.blockCount} blok)`;
  }

  function runEncryption(silent = false) {
    const errBox = $("encErrorBox");
    errBox.classList.add("hidden");
    try {
      const result = RSACore.encrypt(state.keypair, $("plaintextInput").value, {
        mode: state.cipherMode,
        label: $("oaepLabelInput").value || "",
        fixedPS: $("fixedPsInput").value.trim() || null,
        fixedSeed: $("fixedSeedInput").value.trim() || null,
      });
      state.lastEncrypt = result;
      state.traceSource = "encrypt";
      state.activeStepIdx = 0;
      renderCipherOutput();
      renderTracePanel();
      if (!silent) showToast(`Enkripsi selesai (${result.blockCount} blok).`);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  }

  function sendCipherToDecrypt(notify = true) {
    if (!state.lastEncrypt) return;
    setDecInputFormat(state.encOutputFmt);
    $("cipherInput").value = $("cipherOutput").value;
    if (notify) showToast("Cipherteks disalin ke input dekripsi.");
  }

  function runDecryption(silent = false) {
    const errBox = $("decErrorBox");
    errBox.classList.add("hidden");
    try {
      const result = RSACore.decrypt(
        state.keypair,
        $("cipherInput").value.trim(),
        {
          mode: state.cipherMode,
          inputFormat: state.decInputFmt,
          label: $("oaepLabelInput").value || "",
        },
      );
      state.lastDecrypt = result;
      state.traceSource = "decrypt";
      state.activeStepIdx = 0;
      $("plainOutput").value = result.plainText;

      const orig =
        state.cipherMode === "textbook-int"
          ? $("plaintextInput")
              .value.trim()
              .split(/[\s,;]+/)
              .filter(Boolean)
              .map((x) => MathLib.parseBigIntInput(x).toString())
              .join(" ")
          : $("plaintextInput").value;
      const badge = $("roundTripBadge");
      if (orig && result.plainText === orig) {
        badge.textContent = "Identik (OK)";
        badge.className = "status-pill mono valid";
      } else {
        badge.textContent = `Terdekripsi (${result.blockCount} blok)`;
        badge.className = "status-pill mono";
      }

      const crtStrip = $("decCrtStrip");
      const crt = result.firstBlockTrace && result.firstBlockTrace.crtTrace;
      if (crt) {
        crtStrip.textContent =
          crt.mCrt === result.firstBlockTrace.outputInt
            ? "Verifikasi CRT: m_CRT ≡ c^d mod n (Cocok)"
            : "Verifikasi CRT: Tidak cocok";
        crtStrip.classList.remove("hidden");
      } else {
        crtStrip.classList.add("hidden");
      }

      renderTracePanel();
      if (!silent) showToast("Dekripsi selesai.");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
      $("roundTripBadge").textContent = "Gagal";
      $("roundTripBadge").className = "status-pill mono invalid";
    }
  }

  // ==================== BYTE MAP & TRACE BLOK #1 ====================
  function renderByteMap(containerId, detailId, segments) {
    const box = $(containerId);
    const detail = detailId ? $(detailId) : null;
    if (!segments || segments.length === 0) {
      box.innerHTML = "";
      if (detail) detail.classList.add("hidden");
      return;
    }

    box.innerHTML = segments
      .map(
        (seg, idx) => `
      <button type="button" class="byte-seg ${idx === 0 ? "selected" : ""}" data-seg-idx="${idx}">
        <div><strong>${escHtml(seg.name)}</strong></div>
        <div class="byte-seg-hex">${escHtml(seg.hex || "(kosong)")}</div>
      </button>
    `,
      )
      .join("");

    const showSegDetail = (idx) => {
      if (!detail) return;
      const seg = segments[idx];
      if (!seg) return;
      box
        .querySelectorAll(".byte-seg")
        .forEach((el, i) => el.classList.toggle("selected", i === idx));
      detail.innerHTML = `<strong>${escHtml(seg.name)}</strong>: ${escHtml(seg.role)} (${seg.length} byte)<br>${escHtml(seg.hex ? seg.hex.match(/.{1,2}/g).join(" ") : "(0 byte)")}`;
      detail.classList.remove("hidden");
    };

    box.querySelectorAll(".byte-seg").forEach((btn) => {
      const idx = Number(btn.dataset.segIdx);
      btn.addEventListener("click", () => showSegDetail(idx));
    });
    showSegDetail(0);
  }

  function getActiveTraceContext() {
    if (
      state.traceSource === "encrypt" &&
      state.lastEncrypt &&
      state.lastEncrypt.firstBlockTrace
    ) {
      const t = state.lastEncrypt.firstBlockTrace;
      return {
        formulaHtml: `<strong>Enkripsi Blok #1 (${t.mode}):</strong> C₁ = M₁<sup>e</sup> mod n<br>M₁ = ${escHtml(formatBigInt(t.inputInt, "auto", 48))}<br>e  = ${escHtml(t.exponent.toString())} (${t.modPowTrace.bitCount} bit)<br>C₁ = <strong>${escHtml(formatBigInt(t.outputInt, "auto", 64))}</strong>`,
        segments: t.segments,
        crtTrace: null,
        modPowTrace: t.modPowTrace,
        modulus: t.modulus,
      };
    }
    if (
      state.traceSource === "decrypt" &&
      state.lastDecrypt &&
      state.lastDecrypt.firstBlockTrace
    ) {
      const t = state.lastDecrypt.firstBlockTrace;
      return {
        formulaHtml: `<strong>Dekripsi Blok #1 (${t.mode}):</strong> M₁ = C₁<sup>d</sup> mod n<br>C₁ = ${escHtml(formatBigInt(t.inputInt, "auto", 48))}<br>d  = ${escHtml(formatBigInt(t.exponent, "auto", 48))} (${t.modPowTrace.bitCount} bit)<br>M₁ = <strong>${escHtml(formatBigInt(t.outputInt, "auto", 64))}</strong>`,
        segments: t.segments,
        crtTrace: t.crtTrace || null,
        modPowTrace: t.modPowTrace,
        modulus: t.modulus,
      };
    }
    return null;
  }

  function renderTracePanel() {
    document.querySelectorAll("#traceSourceSwitch .btn-seg").forEach((b) => {
      b.classList.toggle("active", b.dataset.trace === state.traceSource);
    });

    const ctx = getActiveTraceContext();
    if (!ctx) return;

    $("traceEquationBanner").innerHTML = ctx.formulaHtml;
    renderByteMap("traceByteMap", "traceByteDetail", ctx.segments);

    const steps = ctx.modPowTrace.steps;
    if (state.activeStepIdx >= steps.length)
      state.activeStepIdx = steps.length - 1;
    if (state.activeStepIdx < 0) state.activeStepIdx = 0;

    $("stepperBitSummary").textContent =
      `${steps.length} bit (${steps.filter((s) => s.bit === 1).length} bit bernilai 1)`;
    updateStepperView(ctx);

    const crtBlock = $("traceCrtBlock");
    if (ctx.crtTrace) {
      const c = ctx.crtTrace;
      $("traceCrtGrid").innerHTML = `
        <div><strong>m₁ = c<sup>dp</sup> mod p:</strong> ${escHtml(formatBigInt(c.m1, "auto", 42))}</div>
        <div><strong>m₂ = c<sup>dq</sup> mod q:</strong> ${escHtml(formatBigInt(c.m2, "auto", 42))}</div>
        <div><strong>h = qInv·(m₁ - m₂) mod p:</strong> ${escHtml(formatBigInt(c.h, "auto", 42))}</div>
        <div><strong>m_CRT = m₂ + h·q:</strong> ${escHtml(formatBigInt(c.mCrt, "auto", 42))}</div>
      `;
      crtBlock.classList.remove("hidden");
    } else {
      crtBlock.classList.add("hidden");
    }
  }

  function updateStepperView(ctx) {
    const steps = ctx.modPowTrace.steps;
    const idx = state.activeStepIdx;
    const st = steps[idx];
    if (!st) return;

    const ribbon = $("bitRibbon");
    const maxRibbon = Math.min(steps.length, 64);
    let ribbonHtml = "";
    for (let i = 0; i < maxRibbon; i++) {
      const s = steps[i];
      ribbonHtml += `<button type="button" class="bit-chip ${s.bit === 1 ? "bit-one" : ""} ${i === idx ? "active" : ""}" data-step-idx="${i}">${s.bit}</button>`;
    }
    if (steps.length > 64) {
      ribbonHtml += `<span class="hint"> ...(+${steps.length - 64} bit)</span>`;
    }
    ribbon.innerHTML = ribbonHtml;
    ribbon.querySelectorAll(".bit-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.activeStepIdx = Number(chip.dataset.stepIdx);
        updateStepperView(ctx);
      });
    });

    const isSmall = MathLib.bitLength(ctx.modulus) <= 64;
    const fmt = (v) => (isSmall ? v.toString(10) : formatBigInt(v, "hex", 40));

    $("activeStepCard").innerHTML = `
      <div><strong>Step ${st.step}/${steps.length}</strong> (Bit 2<sup>${st.bitIndex}</sup> = ${st.bit})</div>
      <div class="mt-4">1. Square: (${escHtml(fmt(st.accBefore))})² mod n = <strong>${escHtml(fmt(st.afterSquare))}</strong></div>
      <div>2. Multiply: ${st.didMultiply ? `(${escHtml(fmt(st.afterSquare))} × base) mod n = <strong>${escHtml(fmt(st.accAfter))}</strong>` : `Bit 0 (dilewati) → <strong>${escHtml(fmt(st.accAfter))}</strong>`}</div>
    `;

    const showAll = $("traceShowAllRows").checked;
    const displaySteps =
      showAll || steps.length <= 32 ? steps : steps.slice(0, 24);
    $("traceTableInfo").textContent =
      `Menampilkan ${displaySteps.length} dari ${steps.length} iterasi bit.`;

    const tbody = $("modPowTable").querySelector("tbody");
    tbody.innerHTML = displaySteps
      .map(
        (row, i) => `
      <tr class="clickable-row ${i === idx ? "active-row" : ""}" data-row-idx="${i}">
        <td>${row.step}</td>
        <td>2<sup>${row.bitIndex}</sup></td>
        <td>${row.bit}</td>
        <td>${escHtml(fmt(row.accBefore))}</td>
        <td>${escHtml(fmt(row.afterSquare))}</td>
        <td>${row.didMultiply ? "× base" : "—"}</td>
        <td><strong>${escHtml(fmt(row.accAfter))}</strong></td>
      </tr>
    `,
      )
      .join("");

    tbody.querySelectorAll("tr.clickable-row").forEach((tr) => {
      tr.addEventListener("click", () => {
        state.activeStepIdx = Number(tr.dataset.rowIdx);
        updateStepperView(ctx);
      });
    });
  }

  // ==================== TAB 3: SIGNATURE ====================
  function syncSignatureCapabilities() {
    if (!state.keypair) return;
    const caps = RSACore.getPaddingCapabilities(state.keypair);
    const select = $("sigSchemeSelect");
    const pkcsOpt = select.querySelector('option[value="rsassa-pkcs1-v15"]');
    if (!caps["rsassa-pkcs1-v15"].supported) {
      pkcsOpt.textContent = "RSASSA-PKCS1-v1_5 (Butuh kunci ≥ 512-bit)";
      select.value = "hash-mod-n";
    } else {
      pkcsOpt.textContent = "RSASSA-PKCS1-v1_5 (SHA-256)";
      select.value = "rsassa-pkcs1-v15";
    }
    updateLiveSigDigest();
  }

  function updateLiveSigDigest() {
    $("liveSigDigest").textContent = HashLib.hex($("sigMessageInput").value);
  }

  function renderSigOutput() {
    if (!state.lastSign) return;
    $("sigOutput").value =
      state.sigOutFmt === "base64"
        ? state.lastSign.sigBase64
        : state.lastSign.sigHex;
  }

  function runSign(silent = false) {
    const errEl = $("sigSignError");
    errEl.classList.add("hidden");
    try {
      const msg = $("sigMessageInput").value;
      const scheme = $("sigSchemeSelect").value;
      const res = RSACore.sign(state.keypair, msg, { scheme });
      state.lastSign = res;
      state.lastSignOriginalMsg = msg;
      renderSigOutput();
      renderByteMap("sigByteMap", "sigByteDetail", res.segments);
      if (!silent) showToast("Signature dibuat.");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  }

  function sendSigToVerify(notify = true) {
    if (!state.lastSign) return;
    $("verMessageInput").value = state.lastSignOriginalMsg;
    state.verInFmt = state.sigOutFmt;
    document.querySelectorAll("#verInFmtSwitch .btn-seg").forEach((b) => {
      b.classList.toggle("active", b.dataset.fmt === state.verInFmt);
    });
    $("verSigInput").value = $("sigOutput").value;
    if (notify) showToast("Data disalin ke panel verifikasi.");
  }

  function renderDigestDiffHtml(expected, recovered) {
    if (!recovered)
      return `<span class="diff-mismatch">(Struktur tanda tangan tidak valid)</span>`;
    let out = "";
    const len = Math.max(expected.length, recovered.length);
    for (let i = 0; i < len; i++) {
      const a = expected[i] || "";
      const b = recovered[i] || "";
      out +=
        a === b
          ? escHtml(b)
          : `<span class="diff-mismatch">${escHtml(b || "?")}</span>`;
    }
    return out;
  }

  function runVerify(silent = false) {
    try {
      const msg = $("verMessageInput").value;
      const sigStr = $("verSigInput").value.trim();
      const scheme = $("sigSchemeSelect").value;
      const res = RSACore.verify(state.keypair, msg, sigStr, {
        scheme,
        inputFormat: state.verInFmt,
      });

      const stamp = $("verifyStamp");
      stamp.textContent = res.valid ? "VALID" : "TIDAK VALID";
      stamp.className = "status-pill mono " + (res.valid ? "valid" : "invalid");

      const box = $("verifyResultBox");
      box.className = "verify-panel " + (res.valid ? "is-valid" : "is-invalid");
      box.classList.remove("hidden");

      $("verifyReasonText").textContent = res.reason;
      if (scheme === "rsassa-pkcs1-v15") {
        $("verExpectedDigest").textContent = res.expectedDigestHex;
        $("verRecoveredDigest").innerHTML = renderDigestDiffHtml(
          res.expectedDigestHex,
          res.recoveredDigestHex,
        );
      } else {
        $("verExpectedDigest").textContent = res.expectedEmHex;
        $("verRecoveredDigest").innerHTML = renderDigestDiffHtml(
          res.expectedEmHex,
          res.recoveredEmHex,
        );
      }
      if (!silent)
        showToast(res.valid ? "Signature valid." : "Signature tidak cocok.");
    } catch (err) {
      $("verifyStamp").textContent = "GALAT";
      $("verifyStamp").className = "status-pill mono invalid";
      $("verifyResultBox").className = "verify-panel is-invalid";
      $("verifyResultBox").classList.remove("hidden");
      $("verifyReasonText").textContent = err.message;
    }
  }

  // ==================== TAB 4: TEST VECTORS & SECURITY ====================
  function runAndRenderAllVectors(notify = false) {
    const results = TestVectors.runAllVectors();
    const passCount = results.filter((r) => r.passed).length;
    $("tvScoreBig").textContent = `${passCount} / ${results.length} PASS`;

    $("vectorList").innerHTML = TestVectors.STANDARD_VECTORS.map((vec, idx) => {
      const res = results[idx];
      return `
        <div class="vector-item">
          <div class="vector-head">
            <div>
              <strong>${escHtml(vec.code)} &mdash; ${escHtml(vec.title)}</strong>
              <div class="hint">${escHtml(vec.source)}</div>
            </div>
            <span class="status-pill mono ${res.passed ? "valid" : "invalid"}">${res.passed ? "PASS" : "FAIL"}</span>
          </div>
          <div class="vector-io mono">
            <div>Input: ${escHtml(vec.plaintext)}</div>
            <div>Ekspektasi: ${escHtml(truncateStr(res.expectedOutput, 52))}</div>
            <div>Aktual: ${escHtml(truncateStr(res.actualOutput, 52))}</div>
          </div>
          <button type="button" class="btn btn-xs" data-load-vec="${escHtml(vec.id)}">Muat ke Enkripsi/Signature</button>
        </div>
      `;
    }).join("");

    $("vectorList")
      .querySelectorAll("[data-load-vec]")
      .forEach((btn) => {
        btn.addEventListener("click", () =>
          loadVectorIntoWorkbench(btn.dataset.loadVec),
        );
      });

    if (notify) showToast(`Test vector: ${passCount}/${results.length} PASS.`);
  }

  function loadVectorIntoWorkbench(vecId) {
    const vec = TestVectors.STANDARD_VECTORS.find((v) => v.id === vecId);
    if (!vec) return;
    const kp = RSACore.buildKeyFromPrimes(
      vec.params.p,
      vec.params.q,
      vec.params.e,
    );
    applyKeyPair(kp, `${vec.code}`);

    if (vec.type === "signature") {
      $("sigMessageInput").value = vec.plaintext;
      updateLiveSigDigest();
      $("sigSchemeSelect").value = vec.scheme;
      runSign(true);
      sendSigToVerify(false);
      runVerify(true);
      switchTab("signature");
    } else {
      setCipherMode(vec.mode);
      $("plaintextInput").value = vec.plaintext;
      $("oaepLabelInput").value = vec.label || "";
      $("fixedPsInput").value = vec.fixedPS || "";
      $("fixedSeedInput").value = vec.fixedSeed || "";
      updatePlaintextStats();
      runEncryption(true);
      sendCipherToDecrypt(false);
      runDecryption(true);
      switchTab("cipher");
    }
  }

  function runCustomVectorTest() {
    const out = $("customVectorResult");
    out.classList.remove("hidden");
    try {
      const mode = $("cvMode").value;
      const detParam = $("cvDetParam").value.trim();
      const res = TestVectors.runCustomVector({
        p: $("cvP").value.trim(),
        q: $("cvQ").value.trim(),
        e: $("cvE").value.trim(),
        mode,
        plaintext: $("cvPlaintext").value,
        expectedCipher: $("cvExpected").value,
        cipherFormat: $("cvFormat").value,
        fixedPS: mode === "pkcs1-v15" && detParam ? detParam : null,
        fixedSeed: mode === "oaep-sha256" && detParam ? detParam : null,
      });

      out.innerHTML = `
        <div class="verify-panel ${res.passed ? "is-valid" : "is-invalid"} mono small">
          <div><strong>Status:</strong> ${res.passed ? "PASS (Identik)" : "FAIL (Tidak cocok)"}</div>
          <div class="mt-4"><strong>Ekspektasi:</strong> ${escHtml(res.expectedOutput)}</div>
          <div><strong>Aktual:</strong> ${escHtml(res.actualOutput)}</div>
          <div><strong>Dekripsi:</strong> ${escHtml(res.decryptedText)}</div>
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div class="msg msg-error">${escHtml(err.message)}</div>`;
    }
  }

  function runFactorizationLab() {
    const box = $("factorResultBox");
    box.classList.remove("hidden");
    try {
      const n = MathLib.parseBigIntInput($("atkNInput").value, "auto");
      const e = MathLib.parseBigIntInput($("atkEInput").value, "auto");
      const res = MathLib.factorizeWeakModulus(n, 250000);
      if (res.success) {
        const phi = (res.p - 1n) * (res.q - 1n);
        const inv = MathLib.modInverseWithTrace(e, phi);
        box.innerHTML = `
          <div class="mono">
            <strong style="color:var(--red)">Berhasil difaktorkan (${res.method})</strong>
            <div>p = ${escHtml(res.p.toString())}</div>
            <div>q = ${escHtml(res.q.toString())}</div>
            <div>d terpulihkan = ${inv.exists ? escHtml(inv.inverse.toString()) : "—"}</div>
          </div>
        `;
      } else {
        box.innerHTML = `<div style="color:var(--green)"><strong>Aman:</strong> ${escHtml(res.reason)}</div>`;
      }
    } catch (err) {
      box.innerHTML = `<div style="color:var(--red)">${escHtml(err.message)}</div>`;
    }
  }

  function runMalleabilityLab() {
    const box = $("malleabilityResultBox");
    box.classList.remove("hidden");
    try {
      const m1 = BigInt(parseInt($("malM1").value, 10) || 12);
      const m2 = BigInt(parseInt($("malM2").value, 10) || 5);
      const kp =
        state.keypair && state.keypair.n > m1 * m2 && state.keypair.d !== null
          ? state.keypair
          : RSACore.buildKeyFromPrimes("61", "53", "17");

      const c1 = MathLib.modPow(m1, kp.e, kp.n);
      const c2 = MathLib.modPow(m2, kp.e, kp.n);
      const cModified = (c1 * c2) % kp.n;
      const mDecrypted = MathLib.modPow(cModified, kp.d, kp.n);

      const kpOaep =
        state.keypair && state.keypair.bits >= 536
          ? state.keypair
          : RSACore.buildKeyFromPrimes(
              TestVectors.RFC_1024_KEY.p,
              TestVectors.RFC_1024_KEY.q,
              TestVectors.RFC_1024_KEY.e,
            );
      const oaep1 = RSACore.encrypt(kpOaep, "TEST", {
        mode: "oaep-sha256",
      }).cipherHex;
      const oaep2 = RSACore.encrypt(kpOaep, "TEST", {
        mode: "oaep-sha256",
      }).cipherHex;

      box.innerHTML = `
        <div class="mono">
          <strong style="color:var(--red)">Textbook Malleable:</strong>
          <div>D(E(${m1})·E(${m2})) = ${escHtml(mDecrypted.toString())} (= ${m1}×${m2})</div>
          <strong style="color:var(--green);display:block;margin-top:6px">OAEP Probabilistik:</strong>
          <div>Cipher 1 == Cipher 2? ${oaep1 === oaep2 ? "Ya" : "Tidak (berbeda karena seed acak)"}</div>
        </div>
      `;
    } catch (err) {
      box.innerHTML = `<div style="color:var(--red)">${escHtml(err.message)}</div>`;
    }
  }

  function runCubeRootLab() {
    const box = $("cubeRootResultBox");
    box.classList.remove("hidden");
    try {
      const m = MathLib.parseBigIntInput($("cubeMsgInput").value, "auto");
      const kp = RSACore.generateKeyPair(512, 3n);
      const c = MathLib.modPow(m, 3n, kp.n);
      const recovered = MathLib.integerRoot(c, 3);
      const cracked = recovered === m;

      box.innerHTML = `
        <div class="mono">
          <strong style="color:${cracked ? "var(--red)" : "var(--green)"}">${cracked ? "Terpecahkan tanpa d!" : "Aman (m³ ≥ n)"}</strong>
          <div>c = m³ mod n = ${escHtml(truncateStr(c.toString(), 28))}</div>
          <div>∛c = ${escHtml(recovered.toString())}</div>
        </div>
      `;
    } catch (err) {
      box.innerHTML = `<div style="color:var(--red)">${escHtml(err.message)}</div>`;
    }
  }

  // ==================== EVENTS & INIT ====================
  function bindEvents() {
    $("enterAppBtn").addEventListener("click", () => enterWorkbench("classic"));
    $("enterRfcBtn").addEventListener("click", () => enterWorkbench("rfc1024"));
    $("backToWelcomeBtn").addEventListener("click", showWelcomeScreen);

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    $("globalKeyStatus").addEventListener("click", () => switchTab("keys"));
    $("quickClassicBtn").addEventListener("click", () =>
      loadPreset("classic", true),
    );
    $("quickRfcBtn").addEventListener("click", () =>
      loadPreset("rfc1024", true),
    );

    $("generateKeyBtn").addEventListener("click", () => {
      const bits = Number($("genBitsSelect").value);
      const prefE = BigInt($("genESelect").value);
      $("genMetaInfo").textContent = "Menghitung...";
      setTimeout(() => {
        try {
          const kp = RSACore.generateKeyPair(bits, prefE);
          state.keyInputMode = "primes";
          updateKeyModeUI();
          applyKeyPair(kp, `Generated ${kp.bits}-bit`);
          $("genMetaInfo").textContent =
            `Selesai (${kp.generationMeta.elapsedMs} ms)`;
          showToast(`Kunci ${kp.bits}-bit berhasil dibuat.`);
        } catch (err) {
          $("genMetaInfo").textContent = err.message;
        }
      }, 20);
    });

    document.querySelectorAll("#keyInputModeSwitch .btn-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.keyInputMode = btn.dataset.keymode;
        updateKeyModeUI();
      });
    });

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => loadPreset(btn.dataset.preset, true));
    });

    let valTimer = null;
    ["inputP", "inputQ", "inputE"].forEach((id) => {
      $(id).addEventListener("input", () => {
        clearTimeout(valTimer);
        valTimer = setTimeout(updateLivePrimeValidation, 150);
      });
    });

    $("applyKeyBtn").addEventListener("click", () => {
      const errBox = $("keyErrorBox");
      errBox.classList.add("hidden");
      try {
        const kp =
          state.keyInputMode === "primes"
            ? RSACore.buildKeyFromPrimes(
                $("inputP").value,
                $("inputQ").value,
                $("inputE").value,
              )
            : RSACore.buildKeyFromRaw(
                $("inputRawN").value,
                $("inputRawE").value,
                $("inputRawD").value,
              );
        applyKeyPair(kp, `Manual (${kp.bits}-bit)`);
        showToast("Kunci diaktifkan.");
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    $("exportKeyBtn").addEventListener("click", () => {
      if (!state.keypair) return;
      const kp = state.keypair;
      copyText(
        JSON.stringify(
          {
            n: "0x" + MathLib.bigIntToHex(kp.n),
            e: kp.e.toString(),
            d: kp.d !== null ? "0x" + MathLib.bigIntToHex(kp.d) : null,
          },
          null,
          2,
        ),
        "JSON Kunci",
      );
    });

    document.querySelectorAll("#keyRadixSwitch .btn-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.keyRadix = btn.dataset.radix;
        document
          .querySelectorAll("#keyRadixSwitch .btn-seg")
          .forEach((b) => b.classList.toggle("active", b === btn));
        renderKeySummary();
      });
    });

    document.querySelectorAll(".link-btn[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = $(btn.dataset.copyTarget);
        if (target) copyText(target.textContent, "Parameter");
      });
    });

    // Tab 2
    document.querySelectorAll("#cipherModeBar .mode-radio").forEach((el) => {
      el.addEventListener("click", () => setCipherMode(el.dataset.mode));
    });
    $("plaintextInput").addEventListener("input", updatePlaintextStats);
    $("encryptBtn").addEventListener("click", () => runEncryption(false));
    $("sendToDecryptBtn").addEventListener("click", () =>
      sendCipherToDecrypt(true),
    );
    $("decryptBtn").addEventListener("click", () => runDecryption(false));

    document
      .querySelectorAll("#encOutputFormatSwitch .btn-seg")
      .forEach((b) => {
        b.addEventListener("click", () => setEncOutputFormat(b.dataset.fmt));
      });
    document.querySelectorAll("#decInputFormatSwitch .btn-seg").forEach((b) => {
      b.addEventListener("click", () => setDecInputFormat(b.dataset.fmt));
    });
    $("copyCipherBtn").addEventListener("click", () =>
      copyText($("cipherOutput").value, "Cipherteks"),
    );
    $("copyPlainOutBtn").addEventListener("click", () =>
      copyText($("plainOutput").value, "Plainteks"),
    );

    document.querySelectorAll("#traceSourceSwitch .btn-seg").forEach((b) => {
      b.addEventListener("click", () => {
        state.traceSource = b.dataset.trace;
        state.activeStepIdx = 0;
        renderTracePanel();
      });
    });

    $("stepPrevBtn").addEventListener("click", () => {
      const ctx = getActiveTraceContext();
      if (!ctx) return;
      state.activeStepIdx = Math.max(0, state.activeStepIdx - 1);
      updateStepperView(ctx);
    });
    $("stepNextBtn").addEventListener("click", () => {
      const ctx = getActiveTraceContext();
      if (!ctx) return;
      state.activeStepIdx = Math.min(
        ctx.modPowTrace.steps.length - 1,
        state.activeStepIdx + 1,
      );
      updateStepperView(ctx);
    });
    $("traceShowAllRows").addEventListener("change", () => {
      const ctx = getActiveTraceContext();
      if (ctx) updateStepperView(ctx);
    });

    // Tab 3
    $("sigMessageInput").addEventListener("input", updateLiveSigDigest);
    $("signBtn").addEventListener("click", () => runSign(false));
    $("sendSigToVerifyBtn").addEventListener("click", () =>
      sendSigToVerify(true),
    );
    document.querySelectorAll("#sigOutFmtSwitch .btn-seg").forEach((b) => {
      b.addEventListener("click", () => {
        state.sigOutFmt = b.dataset.fmt;
        document
          .querySelectorAll("#sigOutFmtSwitch .btn-seg")
          .forEach((x) => x.classList.toggle("active", x === b));
        renderSigOutput();
      });
    });
    document.querySelectorAll("#verInFmtSwitch .btn-seg").forEach((b) => {
      b.addEventListener("click", () => {
        state.verInFmt = b.dataset.fmt;
        document
          .querySelectorAll("#verInFmtSwitch .btn-seg")
          .forEach((x) => x.classList.toggle("active", x === b));
      });
    });
    $("copySigBtn").addEventListener("click", () =>
      copyText($("sigOutput").value, "Signature"),
    );
    $("verifyBtn").addEventListener("click", () => runVerify(false));
    $("tamperMsgBtn").addEventListener("click", () => {
      const cur = $("verMessageInput").value;
      if (!cur) return;
      $("verMessageInput").value =
        cur.slice(0, -1) + (cur.slice(-1) === "!" ? "?" : "!");
      runVerify(false);
    });
    $("restoreTamperBtn").addEventListener("click", () => {
      if (state.lastSignOriginalMsg) {
        $("verMessageInput").value = state.lastSignOriginalMsg;
        runVerify(false);
      }
    });

    // Tab 4
    $("runAllVectorsBtn").addEventListener("click", () =>
      runAndRenderAllVectors(true),
    );
    $("runCustomVectorBtn").addEventListener("click", runCustomVectorTest);
    document.querySelectorAll("[data-attack-n]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const val = btn.dataset.attackN;
        if (val === "active" && state.keypair) {
          $("atkNInput").value =
            state.keypair.bits <= 64
              ? state.keypair.n.toString()
              : "0x" + MathLib.bigIntToHex(state.keypair.n);
          $("atkEInput").value = state.keypair.e.toString();
        } else {
          $("atkNInput").value = val;
          $("atkEInput").value = btn.dataset.attackE || "65537";
        }
      });
    });
    $("runFactorBtn").addEventListener("click", runFactorizationLab);
    $("runMalleabilityBtn").addEventListener("click", runMalleabilityLab);
    $("runCubeRootBtn").addEventListener("click", runCubeRootLab);
  }

  function init() {
    bindEvents();
    loadPreset("classic", true);
    updateLiveSigDigest();
    runSign(true);
    sendSigToVerify(false);
    runVerify(true);
    runAndRenderAllVectors(false);
  }

  document.addEventListener("DOMContentLoaded", init);
})();