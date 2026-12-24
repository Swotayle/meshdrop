(() => {
  // ------------------------------------------------ pure-JS SHA-256 & UUID (non-secure HTTP safe)
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256Bytes(bytes) {
    const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const len = src.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000);
    const bitLenLo = (len * 8) >>> 0;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(src, 0);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));

    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, h0, false); outView.setUint32(4, h1, false);
    outView.setUint32(8, h2, false); outView.setUint32(12, h3, false);
    outView.setUint32(16, h4, false); outView.setUint32(20, h5, false);
    outView.setUint32(24, h6, false); outView.setUint32(28, h7, false);
    return out;
  }

  function uuidV4() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant
    const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  // ------------------------------------------------ on-screen debug box (<pre> + DBG toggle)
  (() => {
    const debugEnabled = new URLSearchParams(location.search).get("debug") === "1";
    const pre = document.createElement("pre");
    pre.id = "debug-log";
    pre.style.cssText = [
      `display:${debugEnabled ? "block" : "none"}`,
      "position:fixed",
      "left:0",
      "right:0",
      "bottom:0",
      "max-height:30vh",
      "overflow-y:auto",
      "margin:0",
      "padding:6px 48px 6px 8px",
      "background:rgba(15,15,20,0.92)",
      "color:#e5e7eb",
      "font:11px/1.35 monospace",
      "white-space:pre-wrap",
      "word-break:break-word",
      "border-top:1px solid #374151",
      "z-index:99998",
    ].join(";");

    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "debug-toggle";
    btn.textContent = "DBG";
    btn.style.cssText = [
      "position:fixed",
      "right:6px",
      "bottom:6px",
      "padding:2px 6px",
      "font:10px/1.2 monospace",
      "background:#1f2937",
      "color:#93c5fd",
      "border:1px solid #4b5563",
      "border-radius:4px",
      "z-index:99999",
    ].join(";");
    btn.addEventListener("click", () => {
      pre.style.display = pre.style.display === "block" ? "none" : "block";
    });

    document.body.appendChild(pre);
    document.body.appendChild(btn);

    const fmt = (a) => {
      if (a instanceof Error) return a.stack || a.message || String(a);
      if (typeof a === "object" && a !== null) {
        try { return JSON.stringify(a); } catch { return String(a); }
      }
      return String(a);
    };

    const appendLine = (level, args) => {
      const ts = new Date().toTimeString().slice(0, 8);
      pre.textContent += `[${ts}] [${level}] ${args.map(fmt).join(" ")}\n`;
      pre.scrollTop = pre.scrollHeight;
    };

    for (const level of ["log", "warn", "error"]) {
      const orig = console[level].bind(console);
      console[level] = (...args) => {
        orig(...args);
        appendLine(level.toUpperCase(), args);
      };
    }

    window.addEventListener("error", (ev) => {
      appendLine("UNCAUGHT", [ev.message, ev.filename ? `${ev.filename}:${ev.lineno}:${ev.colno}` : "", ev.error].filter(Boolean));
    });

    window.addEventListener("unhandledrejection", (ev) => {
      appendLine("REJECT", [ev.reason]);
    });

    appendLine("CTX", [
      `isSecureContext=${window.isSecureContext}`,
      `crypto.subtle=${!!(window.crypto && window.crypto.subtle)}`,
      `crypto.randomUUID=${!!(window.crypto && typeof window.crypto.randomUUID === "function")}`,
      `location.host=${location.host}`,
    ]);

    try {
      const digest = sha256Bytes(new TextEncoder().encode("abc"));
      const hex = [...digest].map((x) => x.toString(16).padStart(2, "0")).join("");
      const ok = hex === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
      appendLine("SHA-SELFTEST", [ok ? "PASS" : `FAIL(${hex})`]);
    } catch (e) {
      appendLine("SHA-SELFTEST", ["ERROR", e]);
    }
  })();

  const status = document.getElementById("status");
  const manualCard = document.getElementById("manual-card");
  const form = document.getElementById("manual-form");
  const codeInput = document.getElementById("code-input");
  const nameInput = document.getElementById("name-input");

  let pendingToken = null; // set when arriving via QR (#token)
  let pairedDeviceId = null; // set after redeem 201

  const ERROR_TR = {
    token_used: "Bu token zaten kullanılmış. PC'de yeni QR üret.",
    token_expired: "Token süresi dolmuş. PC'de QR'ı yenile.",
    revoked: "Eşleşme iptal edilmiş.",
    rate_limited: "Çok fazla deneme. 1 dakika bekle.",
    invalid_code: "Kod geçersiz.",
    invalid_json: "İstek hatalı.",
    missing_fields: "Cihaz adı gerekli.",
  };

  function showStatus(cls, text) {
    status.className = `pair-status ${cls}`;
    status.textContent = text;
  }

  function showManual() {
    manualCard.hidden = false;
  }

  // ------------------------------------------------ identity

  // device_id: uuid v4 via crypto.getRandomValues (crypto.randomUUID NOT
  // available on plain http origins). Stored in localStorage.
  function deviceId() {
    const KEY = "meshdrop_device_id";
    let id = localStorage.getItem(KEY);
    if (!id) {
      id = uuidV4();
      localStorage.setItem(KEY, id);
    }
    return id;
  }

  function savedName() {
    return localStorage.getItem("meshdrop_device_name") || "";
  }

  // ------------------------------------------------ redeem

  async function redeem(body) {
    const r = await fetch("/api/pair/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (r.status === 201) {
      localStorage.setItem("meshdrop_device_name", body.name);
      pairedDeviceId = data.device_id || body.device_id;
      showStatus("ok", `Eşleşti: ${data.name}`);
      console.log("[M2] redeem ok, pairedDeviceId:", pairedDeviceId);
      return true;
    }
    showStatus("error", ERROR_TR[data.error] || `Hata: ${r.status}`);
    return false;
  }

  // ------------------------------------------------ M2 Noise handshake (telefon tarafı)
  // app.js'teki akışın telefon kopyası: key_exchange → sas_confirm → SAS → echo.

  const PHASE_INIT = "init";
  const PHASE_KEY_EXCHANGE = "key_exchange";
  const PHASE_SAS_PENDING = "sas_pending";
  const PHASE_TOFU_PENDING = "tofu_pending";
  const PHASE_CONFIRMED = "confirmed";
  const PHASE_SECURE = "secure";

  let ws = null;
  let sodium;
  let sodiumFailed = false;

  const readyPromise = (async () => {
    if (!window.sodium) {
      throw new Error("libsodium yüklenmedi: core+wrappers sırası");
    }
    await window.sodium.ready;
    sodium = window.sodium;
    return sodium;
  })();

  readyPromise
    .then(() => {
      console.log("[M2.2] libsodium hazır (window.sodium.ready tamam)");
    })
    .catch((err) => {
      sodiumFailed = true;
      console.error("[M2.2] libsodium yüklenemedi:", err);
      showStatus("error", "KİPTOGRAFİ HATASI: " + err.message);
    });

  const noiseState = {
    phase: PHASE_INIT,
    clientEphPriv: null,
    clientEphPub: null,
    clientStaticPriv: null,
    clientStaticPub: null,
    serverEphPub: null,
    sasCode: null,
    sendKey: null, // phone encrypts with this
    recvKey: null, // phone decrypts with this
    sasConfirmReceived: false,
    handshakeCompleteReceived: false,
    sendNonceCounter: 0,
    recvNonceCounter: 0,
  };
  let echoStarted = false;
  let reconnectAttempts = 0;
  let reconnectTimer = null;
  let lastPairResumeAt = 0;

  function schedulePairReconnect() {
    if (reconnectTimer) return;
    const base = Math.min(1000 * Math.pow(2, reconnectAttempts), 15000);
    const delay = base + Math.floor(Math.random() * 500);
    reconnectAttempts += 1;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectWs();
    }, delay);
  }

  function resetNoiseState() {
    echoStarted = false;
    noiseState.phase = PHASE_INIT;
    noiseState.serverEphPub = null;
    noiseState.sasCode = null;
    noiseState.sendKey = null;
    noiseState.recvKey = null;
    noiseState.sasConfirmReceived = false;
    noiseState.handshakeCompleteReceived = false;
    noiseState.sendNonceCounter = 0;
    noiseState.recvNonceCounter = 0;
  }

  function connectWs() {
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${location.host}/ws`;
    console.log("[M2] connectWs WS URL:", wsUrl);
    showStatus("pending", "Sunucuya bağlanılıyor…");

    try {
      ws = new WebSocket(wsUrl);
    } catch (e) {
      showStatus("error", "WebSocket açılamadı: " + e.message);
      if (pairedDeviceId) schedulePairReconnect();
      return;
    }

    ws.onopen = () => {
      echoStarted = false;
      reconnectAttempts = 0;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      console.log("[SEQ] onopen");
      console.log("[M2] ws open, sending hello", pairedDeviceId || deviceId());
      ws.send(JSON.stringify({
        type: "hello",
        device_id: pairedDeviceId || deviceId(),
        name: savedName() || "Telefon",
      }));
      console.log("[SEQ] hello-sent");
      showStatus("pending", "Sunucuya bağlanıldı, eşleşme onayı bekleniyor…");
      loadDevices();
      // Bağlantı geri geldiğinde beklemedeki batch öğelerini ve ws kapalı
      // iken birikmiş çerçeveleri tekrar dene.
      pairResumeAfterReconnect();
    };

    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }

      if (msg.type === "presence") {
        const onlineList = Array.isArray(msg.online) ? msg.online : [];
        const onlineSet = new Set(onlineList);
        const rawDevices = Array.isArray(msg.devices) ? msg.devices : [];
        console.log(
          "[pair][presence]",
          `online=${onlineList.length}`,
          `devices=${rawDevices.length}`,
          rawDevices.map((d) => ({
            id: d && (d.id || d.device_id),
            name: d && d.name,
            online: d && d.online,
            status: d && d.status,
          }))
        );
        const devices = rawDevices.map((d) => {
          const id = d && (d.id || d.device_id);
          const isOnline = typeof d.online === "boolean"
            ? d.online
            : (d.status === "online" || onlineSet.has(id));
          return { ...d, id, online: isOnline };
        });
        renderDevices(devices);
        const hasPending = (activeTransfer && activeTransfer.direction === "send" &&
          (activeTransfer.state === "offering" || activeTransfer.state === "transferring")) ||
          pairBatchQueue.some((i) => i.status === "sending" || i.status === "queued") ||
          Array.from(pairIncomingTransfers.values()).some((e) => e && e.accepted && e.transfer && e.transfer.state === "transferring");
        if (hasPending) {
          const targetOnline = (activeTransfer && sendTargetDeviceId && onlineSet.has(sendTargetDeviceId)) ||
            pairBatchQueue.some((i) => (i.status === "sending" || i.status === "queued") && onlineSet.has(i.peerId)) ||
            Array.from(pairIncomingTransfers.values()).some((e) => e && e.accepted && onlineSet.has(e.peerId));
          if (targetOnline) {
            pairResumeAfterReconnect();
          }
        }
      } else if (msg.type === "welcome") {
        // Hello tamam — handshake'i başlat (pair_ok beklemeye gerek yok).
        startNoiseHandshake();
      } else if (msg.type === "key_exchange_response") {
        handleKeyExchangeResponse(msg);
      } else if (msg.type === "sas_confirm") {
        try {
          handleSasConfirm(msg);
        } catch (err) {
          console.error("[M2] handleSasConfirm error:", err);
        }
      } else if (msg.type === "tofu_mismatch") {
        handleTofuMismatch(msg);
      } else if (msg.type === "handshake_complete") {
        handleHandshakeComplete(msg);
      } else if (msg.type === "echo_response") {
        handleEchoResponse(msg);
      } else if (msg.type === "offer") {
        handleIncomingOffer(msg);
      } else if (msg.type === "accept") {
        handleOutgoingAccept(msg);
      } else if (msg.type === "reject") {
        handleOutgoingReject(msg);
      } else if (msg.type === "chunk") {
        handleIncomingChunk(msg);
      } else if (msg.type === "complete") {
        handleIncomingComplete(msg);
      } else if (msg.type === "abort") {
        handleIncomingAbort(msg);
      } else if (msg.type === "file_ack") {
        handleOutgoingFileAck(msg);
      } else if (msg.type === "file_resume") {
        handleIncomingFileResume(msg);
      } else if (msg.type === "file_resume_info") {
        handleOutgoingFileResumeInfo(msg);
      } else if (msg.type === "error") {
        if (msg.error === "target_offline") {
          const hasActive = (activeTransfer && activeTransfer.direction === "send" &&
            (activeTransfer.state === "offering" || activeTransfer.state === "transferring")) ||
            pairBatchQueue.some((i) => i.status === "sending");
          if (hasActive) {
            console.warn("[M3] /pair target_offline: aktarım beklemede tutuldu", msg.transfer_id || "");
            showStatus("pending", "Hedef cihaz geçici olarak çevrimdışı, bağlanması bekleniyor…");
          } else {
            showStatus("error", "Hedef cihaz çevrimdışı.");
          }
        } else {
          showStatus("error", "Sunucu hatası: " + (msg.error || "?"));
        }
      }
    };

    ws.onerror = (ev) => {
      console.error("[M2] ws error:", ev);
      if (noiseState.phase === PHASE_INIT) {
        showStatus("error", "WebSocket bağlantısı hatası. Sunucuya ulaşılamıyor.");
      }
    };

    ws.onclose = (ev) => {
      console.warn("[M2] ws closed:", ev.code, ev.reason);
      // Bağlantı kopması sonucu aktif gönderim transferini TAMAMEN İPTAL ETME.
      // resetSendUi activeTransfer'ı sıfırlar ve ilerleme çubuğunu temizler; bunu
      // bağlantı kopmasında yapmama, yeniden bağlanıldığında kaldığı yerden devam edilsin.
      for (const entry of pairIncomingTransfers.values()) {
        clearPairEntryStallTimer(entry);
      }
      if (noiseState.phase === PHASE_INIT || !pairedDeviceId) {
        showStatus("error", `Bağlantı kapandı (${ev.code}), eşleşme tamamlanamadı.`);
      } else if (activeTransfer && activeTransfer.direction === "send") {
        showStatus("pending", "Bağlantı koptu, aktarım beklemede: " + (activeTransfer.file_name || "dosya"));
      } else {
        showStatus("pending", `Bağlantı koptu (${ev.code}), yeniden bağlanılıyor…`);
      }
      if (pairedDeviceId) {
        schedulePairReconnect();
      }
    };
  }

  async function startNoiseHandshake() {
    try {
      await readyPromise;
    } catch (e) {
      return; // hata zaten showStatus ile gösterildi
    }

    resetNoiseState();
    noiseState.phase = PHASE_INIT;

    // Ephemeral + static X25519: 32 random bytes + scalarmult_base (Python ile aynı)
    const ephPriv = sodium.randombytes_buf(32);
    noiseState.clientEphPriv = ephPriv;
    noiseState.clientEphPub = sodium.crypto_scalarmult_base(ephPriv);

    const staticPriv = sodium.randombytes_buf(32);
    noiseState.clientStaticPriv = staticPriv;
    noiseState.clientStaticPub = sodium.crypto_scalarmult_base(staticPriv);

    if (!ws || ws.readyState !== WebSocket.OPEN) {
      showStatus("error", "WS açık değil, handshake başlatılamadı.");
      return;
    }
    ws.send(JSON.stringify({
      type: "key_exchange",
      client_eph_pub: sodium.to_base64(noiseState.clientEphPub, sodium.base64_variants.ORIGINAL),
    }));

    noiseState.phase = PHASE_KEY_EXCHANGE;
    showStatus("pending", "Anahtar alışverişi…");
  }

  function handleKeyExchangeResponse(msg) {
    noiseState.serverEphPub = sodium.from_base64(
      msg.server_eph_pub,
      sodium.base64_variants.ORIGINAL
    );

    if (!ws || ws.readyState !== WebSocket.OPEN) {
      showStatus("error", "WS açık değil, sas_confirm gönderilemedi.");
      return;
    }
    ws.send(JSON.stringify({
      type: "sas_confirm",
      client_static_pub: sodium.to_base64(noiseState.clientStaticPub, sodium.base64_variants.ORIGINAL),
    }));

    noiseState.phase = PHASE_SAS_PENDING;
    showStatus("pending", "Güvenlik kodu bekleniyor…");
  }

  function deriveSplitKeys(serverStaticPubB64) {
    const enc = new TextEncoder();
    const protocolName = enc.encode("Noise_XX_25519_ChaChaPoly_SHA256");

    if (!noiseState.clientEphPub || !noiseState.serverEphPub || !noiseState.clientStaticPub) {
      throw new Error("Missing required public keys for transcript");
    }
    if (!serverStaticPubB64) {
      throw new Error("Server did not send server_static_pub");
    }

    const serverStaticPub = sodium.from_base64(serverStaticPubB64, sodium.base64_variants.ORIGINAL);

    const transcript = new Uint8Array(protocolName.length + 32 + 32 + 32 + 32);
    transcript.set(protocolName, 0);
    transcript.set(noiseState.clientEphPub, protocolName.length);
    transcript.set(noiseState.serverEphPub, protocolName.length + 32);
    transcript.set(serverStaticPub, protocolName.length + 64);
    transcript.set(noiseState.clientStaticPub, protocolName.length + 96);

    const transcriptHash = sha256Bytes(transcript);

    const sendTag = enc.encode("send");
    const recvTag = enc.encode("recv");

    const sendInput = new Uint8Array(transcriptHash.length + sendTag.length);
    sendInput.set(transcriptHash, 0);
    sendInput.set(sendTag, transcriptHash.length);
    noiseState.sendKey = sha256Bytes(sendInput);

    const recvInput = new Uint8Array(transcriptHash.length + recvTag.length);
    recvInput.set(transcriptHash, 0);
    recvInput.set(recvTag, transcriptHash.length);
    noiseState.recvKey = sha256Bytes(recvInput);
    console.log("[SEQ] split-set sendKey=set recvKey=set");

    const hex = (u8) => [...u8].map((x) => x.toString(16).padStart(2, "0")).join("");
    console.log(
      "[SPLIT-TX]",
      "ck=none",
      `h=${hex(transcriptHash)}`,
      `sendInput=${hex(sendInput)}`,
      `recvInput=${hex(recvInput)}`,
      `sendKey=${hex(noiseState.sendKey)}`,
      `recvKey=${hex(noiseState.recvKey)}`
    );
  }

  function handleSasConfirm(msg) {
    noiseState.sasConfirmReceived = true;
    noiseState.sasCode = msg.code;

    try {
      deriveSplitKeys(msg.server_static_pub);
    } catch (e) {
      console.error("[M2] failed to derive keys:", e);
      showStatus("error", "Key türetme hatası: " + e.message);
      return;
    }

    showSasDialog(msg.code);
  }

  function showSasDialog(code) {
    const confirmed = confirm(
      `Güvenlik kodu: ${code}\n\n` +
      `Bu kod diğer cihazda da aynı olmalı.\n` +
      `Eşleşmeyi onaylıyor musun?`
    );

    if (confirmed) {
      confirmHandshake(pairedDeviceId || deviceId(), code, false);
    } else {
      if (ws) ws.close(4002, "sas_rejected");
      showStatus("error", "Eşleşme reddedildi (SAS).");
    }
  }

  async function confirmHandshake(deviceId_, code, acceptTofuChange) {
    const payload = {
      device_id: deviceId_ || "",
      sas_code: code || "",
      accept_tofu_change: Boolean(acceptTofuChange),
    };
    try {
      const r = await fetch("/api/pair/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        console.error(
          "[M2] confirm failed:",
          err,
          "payload_keys:",
          Object.keys(payload),
          "has_device_id:",
          Boolean(payload.device_id),
          "has_sas_code:",
          Boolean(payload.sas_code)
        );
        showStatus("error", "Handshake onaylanamadı: " + (err.error || r.status));
      }
    } catch (e) {
      console.error("[M2] confirm error:", e, "payload_keys:", Object.keys(payload));
      showStatus("error", "Handshake onaylama hatası: " + e.message);
    }
  }

  function handleTofuMismatch(msg) {
    noiseState.phase = PHASE_TOFU_PENDING;
    if (msg.code) {
      noiseState.sasCode = msg.code;
    }

    const accepted = confirm(
      `BU CİHAZ DAHA ÖNCE FARKLI BİR KEY İLE EŞLEŞMİŞ.\n\n` +
      `Eski key: ${(msg.old_key || "").substring(0, 16)}...\n` +
      `Yeni key: ${(msg.new_key || "").substring(0, 16)}...\n\n` +
      `Key değişikliğini kabul ediyor musun?\n` +
      `(Hayır = bağlantı reddedilecek)`
    );

    if (accepted) {
      try {
        deriveSplitKeys(msg.server_static_pub);
      } catch (e) {
        console.error("[M2] failed to derive keys (TOFU):", e);
        showStatus("error", "Key türetme hatası: " + e.message);
        return;
      }
      confirmHandshake(pairedDeviceId || deviceId(), noiseState.sasCode, true);
    } else {
      if (ws) ws.close(4002, "tofu_rejected");
      showStatus("error", "Key değişikliği reddedildi (TOFU).");
    }
  }

  function tryStartEcho() {
    const ready = Boolean(
      !echoStarted &&
      noiseState.sendKey &&
      noiseState.recvKey &&
      noiseState.phase === PHASE_CONFIRMED
    );
    console.log(
      `[SEQ] echo-try ready=${ready} echoStarted=${echoStarted} phase=${noiseState.phase} sendKey=${noiseState.sendKey ? "set" : "null"} recvKey=${noiseState.recvKey ? "set" : "null"}`
    );
    if (!ready) {
      if (!noiseState.sendKey || !noiseState.recvKey) {
        console.error(
          `[M2] handshake_complete before split keys: phase=${noiseState.phase} sas_confirm=${noiseState.sasConfirmReceived} handshake_complete=${noiseState.handshakeCompleteReceived} sendKey=${noiseState.sendKey ? "set" : "null"} recvKey=${noiseState.recvKey ? "set" : "null"}`
        );
        showStatus("error", "Şifreli test başlatılamadı: split key henüz türetilmedi.");
      }
      return;
    }
    echoStarted = true;
    showStatus("ok", "Eşleşme doğrulandı. Şifreli test başlıyor…");
    startEchoTest().catch((e) => {
      console.error("[M2] startEchoTest error:", e);
      showStatus("error", "Echo başlatma hatası: " + (e.message || e));
    });
  }

  function handleHandshakeComplete(msg) {
    noiseState.phase = PHASE_CONFIRMED;
    noiseState.handshakeCompleteReceived = true;
    console.log(`[SEQ] confirm-ack phase=${noiseState.phase} sas_confirm=${noiseState.sasConfirmReceived}`);
    tryStartEcho();
  }

  function makeNonce(counter) {
    // 12-byte nonce: 4 zero bytes + 8-byte little-endian counter (matches server/crypto.py)
    const nonce = new Uint8Array(12);
    const view = new DataView(nonce.buffer);
    const low = counter >>> 0;
    const high = Math.floor(counter / 0x100000000) >>> 0;
    view.setUint32(4, low, true);
    view.setUint32(8, high, true);
    return nonce;
  }

  async function startEchoTest() {
    if (!noiseState.sendKey || !noiseState.recvKey) {
      console.error(
        `[M2] sendKey not set, cannot encrypt echo: phase=${noiseState.phase} sas_confirm=${noiseState.sasConfirmReceived} handshake_complete=${noiseState.handshakeCompleteReceived} sendKey=${noiseState.sendKey ? "set" : "null"} recvKey=${noiseState.recvKey ? "set" : "null"}`
      );
      return;
    }

    const plaintext = new TextEncoder().encode("MeshDrop M2 echo test!");
    const nonce = makeNonce(noiseState.sendNonceCounter);
    const expectedNonceLen = sodium.crypto_aead_chacha20poly1305_ietf_NPUBBYTES;

    let ciphertext;
    try {
      if (!(nonce instanceof Uint8Array) || nonce.byteLength !== expectedNonceLen) {
        throw new TypeError(
          `invalid nonce (type=${Object.prototype.toString.call(nonce)}, byteLength=${nonce && nonce.byteLength}, expected=${expectedNonceLen})`
        );
      }
      // libsodium.js signature: (message, additional_data, secret_nonce, public_nonce, key)
      ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(
        plaintext,
        null,
        null,
        nonce,
        noiseState.sendKey
      );
      const toHex = (u8, max) =>
        [...u8.slice(0, max === undefined ? u8.length : max)]
          .map((x) => x.toString(16).padStart(2, "0"))
          .join("");
      console.log(
        "[AEAD-TX]",
        `n=${noiseState.sendNonceCounter}`,
        `key=${toHex(noiseState.sendKey, 8)}`,
        `nonce=${toHex(nonce)}`,
        `ad=`,
        `ct=${toHex(ciphertext, 16)}`
      );
    } catch (e) {
      console.error(
        `[M2] echo encrypt failed: type=${Object.prototype.toString.call(nonce)}, byteLength=${nonce && nonce.byteLength}`,
        e
      );
      showStatus("error", "Echo şifreleme hatası: " + (e.message || e));
      return;
    }

    if (!ws || ws.readyState !== WebSocket.OPEN) {
      console.error("[M2] WS not open, cannot send echo");
      return;
    }
    ws.send(JSON.stringify({
      type: "echo",
      ciphertext: sodium.to_base64(ciphertext, sodium.base64_variants.ORIGINAL),
    }));

    noiseState.sendNonceCounter += 1;
    noiseState.phase = PHASE_SECURE;
  }

  function handleEchoResponse(msg) {
    if (!noiseState.recvKey) {
      console.error("[M2] recvKey not set, cannot decrypt echo");
      return;
    }

    const nonce = makeNonce(noiseState.recvNonceCounter);
    const expectedNonceLen = sodium.crypto_aead_chacha20poly1305_ietf_NPUBBYTES;

    try {
      if (!(nonce instanceof Uint8Array) || nonce.byteLength !== expectedNonceLen) {
        throw new TypeError(
          `invalid nonce (type=${Object.prototype.toString.call(nonce)}, byteLength=${nonce && nonce.byteLength}, expected=${expectedNonceLen})`
        );
      }
      const ciphertext = sodium.from_base64(msg.ciphertext, sodium.base64_variants.ORIGINAL);

      // libsodium.js signature: (secret_nonce, ciphertext, additional_data, public_nonce, key)
      const decrypted = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(
        null,
        ciphertext,
        null,
        nonce,
        noiseState.recvKey
      );

      noiseState.recvNonceCounter += 1;

      const text = new TextDecoder().decode(decrypted);
      console.log("[M2] echo decrypted:", text);
      showStatus("ok", "Şifreli echo başarılı! Mesaj: " + text);
    } catch (e) {
      console.error(
        `[M2] echo decrypt failed: type=${Object.prototype.toString.call(nonce)}, byteLength=${nonce && nonce.byteLength}`,
        e
      );
      showStatus("error", "Echo çözme hatası: " + (e.message || e));
    }
  }

  // ------------------------------------------------ M3 incoming file transfer (/pair)

  let activeTransfer = null;
  let incomingCard = null;

  function ensureIncomingCard() {
    if (incomingCard) return incomingCard;
    const card = document.createElement("section");
    card.id = "pair-incoming-card";
    card.className = "card";
    card.innerHTML = [
      '<h2>Gelen Dosya</h2>',
      '<div id="pair-transfer-info" class="muted"></div>',
      '<div id="pair-transfer-progress-wrap" class="transfer-progress-wrap" style="display:none;">',
      '  <div class="transfer-progress-bar">',
      '    <div id="pair-transfer-progress-fill" class="transfer-progress-fill" style="width:0%;"></div>',
      '  </div>',
      '  <span id="pair-transfer-pct" class="transfer-pct">0%</span>',
      '</div>',
      '<div id="pair-transfer-progress" class="muted" style="margin:6px 0;"></div>',
      '<div id="pair-transfer-result" class="muted" style="margin:6px 0;word-break:break-all;"></div>',
      '<div id="pair-transfer-actions" class="transfer-actions" style="display:flex;gap:8px;margin-top:8px;">',
      '  <button id="pair-transfer-accept" class="btn" type="button">Kabul Et</button>',
      '  <button id="pair-transfer-reject" class="btn danger" type="button">Reddet</button>',
      '</div>',
    ].join("");
    const anchor = document.querySelector(".container") || document.body;
    // Place right below #status so the fixed-bottom debug box never covers the buttons on mobile.
    if (status && status.parentNode === anchor) {
      anchor.insertBefore(card, status.nextSibling);
    } else {
      anchor.appendChild(card);
    }
    incomingCard = card;
    return card;
  }

  function hideIncomingCard() {
    if (incomingCard) incomingCard.style.display = "none";
  }

  async function sendTransferFrame(frame, targetDeviceId) {
    const f = { ...frame };
    if (targetDeviceId) f.to_device_id = targetDeviceId;
    f.from_device_id = pairedDeviceId || deviceId();
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const errMsg = "WebSocket bağlantısı açık değil (readyState=" + (ws ? ws.readyState : "null") + "). çerçeve beklemeye alındı: " + (f && f.type);
      console.warn("[M3] /pair sendTransferFrame queued:", errMsg, f && f.type === "offer" ? { transfer_id: f.transfer_id, from: f.from_device_id, to: f.to_device_id } : "");
      // Hata fırlatma / transfer sıfırlama yapma. Çerçeveyi beklemeye al, ws açık olduğunda gönder.
      return pairEnqueueSendWait(f, targetDeviceId);
    }
    try {
      ws.send(JSON.stringify(f));
      if (f.type === "offer") {
        console.log("[M3] /pair sent offer:", {
          transfer_id: f.transfer_id || "",
          from_device_id: f.from_device_id || "",
          to_device_id: f.to_device_id || "",
          file_name: f.file_name || "",
        });
      } else {
        console.log("[M3] /pair sent:", f.type, f.transfer_id || "");
      }
      return true;
    } catch (e) {
      console.error("[M3] /pair sendTransferFrame send error:", e);
      return pairEnqueueSendWait(f, targetDeviceId);
    }
  }

  const M4_SUPPORTS = ["ack", "resume"];
  const M4_WINDOW = 32;
  const M4_BUFFERED_THRESHOLD = 4 * 1024 * 1024;

  function peerSupportsM4(msg) {
    return Array.isArray(msg && msg.supports) &&
      msg.supports.includes("ack") &&
      msg.supports.includes("resume");
  }

  function isQuotaOrStorageError(err) {
    const name = (err && err.name) || "";
    const msg = (err && err.message) ? err.message : String(err || "");
    return name === "QuotaExceededError" || /quota|storage|read|indexeddb/i.test(msg);
  }

  function selectReceiveSink() {
    const T = window.Transfer;
    if (!T) return undefined;
    try {
      if (typeof T.IndexedDbSink === "function" && typeof indexedDB !== "undefined") {
        return new T.IndexedDbSink();
      }
      if (typeof T.PartialFileSink === "function" && typeof window.showSaveFilePicker === "function") {
        return new T.PartialFileSink();
      }
      if (typeof T.MemorySink === "function") {
        return new T.MemorySink();
      }
    } catch (e) {
      console.warn("[M4] sink selection fallback:", e);
    }
    return undefined;
  }

  function cleanupTransferSink(t) {
    if (!t || !t._sink || typeof t._sink.clear !== "function") return;
    try {
      const r = t._sink.clear();
      if (r && typeof r.then === "function") r.catch(() => {});
    } catch {}
  }

  const pairIncomingTransfers = new Map();
  let pairAutoAcceptSession = false;

  function initPairIncomingBulkControls() {
    const acceptAllBtn = document.getElementById("pair-btn-accept-all");
    if (acceptAllBtn && !acceptAllBtn.dataset.bound) {
      acceptAllBtn.dataset.bound = "1";
      acceptAllBtn.addEventListener("click", acceptAllPairIncoming);
    }
    const autoCb = document.getElementById("pair-auto-accept-session");
    if (autoCb && !autoCb.dataset.bound) {
      autoCb.dataset.bound = "1";
      autoCb.addEventListener("change", () => {
        pairAutoAcceptSession = !!autoCb.checked;
        if (pairAutoAcceptSession) acceptAllPairIncoming();
        updatePairIncomingBulkBar();
      });
    }
  }

  function updatePairIncomingBulkBar() {
    const card = document.getElementById("pair-incoming-bulk-card");
    const acceptAllBtn = document.getElementById("pair-btn-accept-all");
    const autoCb = document.getElementById("pair-auto-accept-session");
    if (autoCb) autoCb.checked = pairAutoAcceptSession;
    let pendingCount = 0;
    for (const entry of pairIncomingTransfers.values()) {
      if (!entry.accepted && !entry.userRejected) pendingCount += 1;
    }
    if (acceptAllBtn) {
      acceptAllBtn.style.display = pendingCount > 0 ? "inline-block" : "none";
      acceptAllBtn.disabled = pendingCount === 0;
      acceptAllBtn.textContent = pendingCount > 1 ? `Tümünü Kabul Et (${pendingCount})` : "Tümünü Kabul Et";
    }
    if (card) {
      card.style.display = pairIncomingTransfers.size > 0 ? "block" : "none";
    }
  }

  function updatePairIncomingEntryProgress(entry, loaded, total) {
    if (!entry) return;
    if (loaded > 0) clearPairEntryStallTimer(entry);
    const pct = total && isFinite(total) && total > 0 ? Math.round((loaded / total) * 100) : 0;
    if (entry.progWrapEl) entry.progWrapEl.style.display = "flex";
    if (entry.progFillEl) entry.progFillEl.style.width = `${pct}%`;
    if (entry.pctEl) entry.pctEl.textContent = `${pct}%`;
    if (entry.statusEl) entry.statusEl.textContent = total ? `${pct}% (${loaded}/${total})` : "";
  }

  function removePairIncomingEntryLater(transferId, delayMs) {
    setTimeout(() => {
      const entry = pairIncomingTransfers.get(transferId);
      if (!entry) return;
      if (entry.cardEl && entry.cardEl.parentNode) {
        entry.cardEl.parentNode.removeChild(entry.cardEl);
      }
      pairIncomingTransfers.delete(transferId);
      updatePairIncomingBulkBar();
    }, delayMs);
  }

  function clearPairEntryStallTimer(entry) {
    if (entry && entry._stallTimer) {
      clearTimeout(entry._stallTimer);
      entry._stallTimer = null;
    }
  }

  function acceptPairIncomingEntry(entry) {
    if (!entry || entry.accepted || entry.userRejected || !entry.transfer) return false;
    try {
      const sentFrame = entry.transfer.accept();
      if (!sentFrame) {
        entry.statusEl.textContent = "Hata: aktarım hazır değil (durum: " + entry.transfer.state + ").";
        return false;
      }
      entry.accepted = true;
      entry.acceptBtn.disabled = true;
      entry.acceptBtn.style.display = "none";
      entry.rejectBtn.disabled = true;
      entry.rejectBtn.style.display = "none";
      entry.statusEl.textContent = sentFrame.pending
        ? "Hazırlanıyor…"
        : (!ws || ws.readyState !== WebSocket.OPEN)
          ? "Kabul bağlantı açılınca gönderilecek…"
          : "Kabul gönderildi, bekleniyor…";
      updatePairIncomingEntryProgress(entry, 0, entry.transfer.chunk_count || 1);
      clearPairEntryStallTimer(entry);
      entry._stallTimer = setTimeout(() => {
        if (entry.transfer && entry.transfer._received === 0 && !entry.userRejected &&
            (entry.transfer.state === "transferring" || entry.transfer.state === "receiving" || entry.transfer.state === "idle")) {
          cleanupTransferSink(entry.transfer);
          entry.statusEl.textContent = "Hata: zaman aşımı — karşı taraftan veri gelmedi.";
          entry.actionsEl.style.display = "none";
          if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
          removePairIncomingEntryLater(entry.transfer_id, 5000);
        }
      }, 30000);
      console.log("[M3] /pair accept clicked:", sentFrame && sentFrame.transfer_id, sentFrame.pending ? "(pending sink)" : "");
      updatePairIncomingBulkBar();
      return true;
    } catch (e) {
      entry.accepted = false;
      entry.acceptBtn.disabled = false;
      entry.acceptBtn.style.display = "inline-block";
      entry.rejectBtn.disabled = false;
      entry.rejectBtn.style.display = "inline-block";
      console.error("[M3] /pair accept error:", e);
      showStatus("error", "Kabul gönderilemedi: " + (e.message || e));
      return false;
    }
  }

  function acceptAllPairIncoming() {
    for (const entry of pairIncomingTransfers.values()) {
      if (!entry.accepted && !entry.userRejected) {
        acceptPairIncomingEntry(entry);
      }
    }
    updatePairIncomingBulkBar();
  }

  function handleIncomingOffer(msg) {
    if (typeof window.Transfer !== "function") {
      showStatus("error", "Transfer modülü yüklenemedi.");
      console.error("[M3] window.Transfer not available on /pair");
      return;
    }
    const transferId = msg.transfer_id;
    if (!transferId) return;
    if (pairIncomingTransfers.has(transferId)) {
      const entry = pairIncomingTransfers.get(transferId);
      const t = entry && entry.transfer;
      // Yeniden gönderilen accept yalnızca önceki kullanıcı onayı varsa yolla.
      if (entry && entry.accepted && t && t.state === window.Transfer.STATE_TRANSFERRING) {
        sendTransferFrame({
          type: "accept",
          transfer_id: t.transfer_id,
          supports: t._supportsAck ? ["ack", "resume"] : [],
          ts: Date.now(),
        }, entry.peerId || msg.from_device_id);
      }
      return;
    }

    initPairIncomingBulkControls();
    const list = document.getElementById("pair-incoming-list");
    const useM4 = peerSupportsM4(msg);
    const peerId = msg.from_device_id;
    const fileName = msg.file_name || "dosya";
    const fileSize = msg.file_size || 0;
    const kb = fileSize < 1024 ? `${fileSize} B` : `${(fileSize / 1024).toFixed(1)} KB`;

    const cardEl = document.createElement("div");
    cardEl.className = "incoming-item";
    cardEl.dataset.transferId = transferId;
    cardEl.style.border = "1px solid var(--border)";
    cardEl.style.borderRadius = "10px";
    cardEl.style.padding = "10px 12px";
    cardEl.style.display = "flex";
    cardEl.style.flexDirection = "column";
    cardEl.style.gap = "6px";

    const infoEl = document.createElement("div");
    infoEl.className = "muted";
    infoEl.textContent = `${fileName} (${kb}) — kabul ediyor musun?`;
    cardEl.appendChild(infoEl);

    const actionsEl = document.createElement("div");
    actionsEl.className = "transfer-actions";
    const acceptBtn = document.createElement("button");
    acceptBtn.type = "button";
    acceptBtn.className = "btn small";
    acceptBtn.textContent = "Kabul Et";
    const rejectBtn = document.createElement("button");
    rejectBtn.type = "button";
    rejectBtn.className = "btn small danger";
    rejectBtn.textContent = "Reddet";
    actionsEl.appendChild(acceptBtn);
    actionsEl.appendChild(rejectBtn);
    cardEl.appendChild(actionsEl);

    const progWrapEl = document.createElement("div");
    progWrapEl.className = "transfer-progress-wrap";
    progWrapEl.style.display = "none";
    const progTrack = document.createElement("div");
    progTrack.className = "transfer-progress-bar";
    progTrack.style.position = "relative";
    const progFillEl = document.createElement("div");
    progFillEl.className = "transfer-progress-fill";
    progTrack.appendChild(progFillEl);
    const pctEl = document.createElement("span");
    pctEl.className = "transfer-pct";
    pctEl.textContent = "0%";
    progWrapEl.appendChild(progTrack);
    progWrapEl.appendChild(pctEl);
    cardEl.appendChild(progWrapEl);

    const statusEl = document.createElement("div");
    statusEl.className = "muted";
    statusEl.style.fontSize = "0.82rem";
    statusEl.textContent = "Onay bekleniyor…";
    cardEl.appendChild(statusEl);

    const resultEl = document.createElement("div");
    resultEl.className = "muted";
    resultEl.style.fontSize = "0.82rem";
    cardEl.appendChild(resultEl);

    const entry = {
      transfer_id: transferId,
      peerId,
      file_name: fileName,
      file_size: fileSize,
      accepted: false,
      userRejected: false,
      transfer: null,
      cardEl,
      infoEl,
      actionsEl,
      acceptBtn,
      rejectBtn,
      progWrapEl,
      progFillEl,
      pctEl,
      statusEl,
      resultEl,
    };

    try {
      const transfer = new window.Transfer({
        onSend: (m) => sendTransferFrame(m, peerId),
        onProgress: (loaded, total) => updatePairIncomingEntryProgress(entry, loaded, total),
        sink: selectReceiveSink(),
        supportsAck: useM4,
        window: M4_WINDOW,
        bufferedAmountThreshold: M4_BUFFERED_THRESHOLD,
        getBufferedAmount: () => (ws ? ws.bufferedAmount : 0),
        onComplete: (result) => {
          if (activeTransfer === entry.transfer) activeTransfer = null;
          if (result && result.invalid) {
            cleanupTransferSink(entry.transfer);
            entry.statusEl.textContent = "Hata: " + (result.reason || "geçersiz dosya");
            entry.resultEl.textContent = "SHA-256 doğrulanamadı (.invalid) — dosya indirilmedi.";
            entry.actionsEl.style.display = "none";
            if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
            showStatus("error", "Dosya doğrulaması başarısız: " + (result.reason || "invalid"));
            removePairIncomingEntryLater(entry.transfer_id, 5000);
            return;
          }
          const mime = entry.transfer ? entry.transfer.mime_type : "application/octet-stream";
          const blob = new Blob([result.data], { type: mime });
          const url = URL.createObjectURL(blob);
          const doneKb = result.file_size < 1024 ? `${result.file_size} B` : `${(result.file_size / 1024).toFixed(1)} KB`;
          const shaText = result.sha256 ? `${result.sha256.slice(0, 16)}… (doğrulandı)` : "doğrulandı";

          entry.infoEl.textContent = `Tamamlandı: ${result.file_name} (${doneKb})`;
          entry.statusEl.textContent = "100% — İndirildi";
          updatePairIncomingEntryProgress(entry, 1, 1);
          entry.actionsEl.style.display = "none";
          entry.resultEl.textContent = `SHA-256: ${shaText} `;
          const dl = document.createElement("a");
          dl.href = url;
          dl.download = result.file_name;
          dl.textContent = "Tekrar İndir";
          dl.style.color = "#60a5fa";
          entry.resultEl.appendChild(dl);

          try {
            const a = document.createElement("a");
            a.href = url;
            a.download = result.file_name;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
          } catch (e) {
            console.error("[M3] auto-download failed:", e);
          }
          setTimeout(() => URL.revokeObjectURL(url), 10000);
          cleanupTransferSink(entry.transfer);
          console.log("[M3] /pair download complete:", result.file_name, result.file_size, result.sha256);
          showStatus("ok", `Dosya alındı: ${result.file_name} (${doneKb})`);
          removePairIncomingEntryLater(entry.transfer_id, 6000);
        },
        onError: (err) => {
          if (entry.userRejected) return;
          const errText = err && err.message ? err.message : String(err);
          if (isQuotaOrStorageError(err) && entry.transfer && entry.transfer.transfer_id) {
            sendTransferFrame({ type: "abort", transfer_id: entry.transfer.transfer_id, reason: errText }, peerId);
          }
          cleanupTransferSink(entry.transfer);
          if (activeTransfer === entry.transfer) activeTransfer = null;
          entry.statusEl.textContent = "Hata: " + errText;
          entry.actionsEl.style.display = "none";
          if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
          console.error("[M3] /pair transfer error:", errText);
          showStatus("error", "Transfer hatası: " + errText);
          removePairIncomingEntryLater(entry.transfer_id, 5000);
        },
      });
      transfer._peerId = peerId;
      transfer.onOffer(msg);
      entry.transfer = transfer;
      pairIncomingTransfers.set(transferId, entry);
      if (!activeTransfer) activeTransfer = transfer;
    } catch (e) {
      console.error("[M3] /pair handleIncomingOffer failed:", e);
      showStatus("error", "Transfer başlatılamadı: " + (e.message || e));
      return;
    }

    if (list) list.appendChild(cardEl);
    showStatus("pending", `Gelen dosya: ${fileName}`);
    updatePairIncomingBulkBar();

    acceptBtn.onclick = () => acceptPairIncomingEntry(entry);
    rejectBtn.onclick = () => {
      entry.userRejected = true;
      try {
        if (entry.transfer) {
          cleanupTransferSink(entry.transfer);
          entry.transfer.reject("user_rejected");
        }
      } catch (e) {
        console.error("[M3] /pair reject error:", e);
      }
      if (activeTransfer === entry.transfer) activeTransfer = null;
      entry.statusEl.textContent = "Reddedildi.";
      entry.actionsEl.style.display = "none";
      showStatus("pending", "Dosya reddedildi: " + fileName);
      updatePairIncomingBulkBar();
      removePairIncomingEntryLater(transferId, 1500);
    };

    if (pairAutoAcceptSession) {
      acceptPairIncomingEntry(entry);
    }
  }

  function findPairBatchItemByTransferId(tid) {
    if (!tid) return null;
    return pairBatchQueue.find((i) => i.transfer_id === tid) || null;
  }

  function handleIncomingChunk(msg) {
    const entry = msg.transfer_id ? pairIncomingTransfers.get(msg.transfer_id) : null;
    if (entry && entry.transfer && entry.transfer.direction === "recv") {
      const res = entry.transfer.onChunk(msg);
      if (res && res.ok && entry.transfer._supportsAck) {
        sendTransferFrame(
          { type: "file_ack", transfer_id: entry.transfer.transfer_id, index: msg.index, ts: Date.now() },
          entry.peerId || msg.from_device_id
        );
      }
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    if (msg.transfer_id && activeTransfer.transfer_id !== msg.transfer_id) return;
    const res = activeTransfer.onChunk(msg);
    if (res && res.ok && activeTransfer && activeTransfer._supportsAck) {
      sendTransferFrame(
        { type: "file_ack", transfer_id: activeTransfer.transfer_id, index: msg.index, ts: Date.now() },
        activeTransfer._peerId || msg.from_device_id
      );
    }
  }

  function handleIncomingComplete(msg) {
    const entry = msg.transfer_id ? pairIncomingTransfers.get(msg.transfer_id) : null;
    if (entry && entry.transfer && entry.transfer.direction === "recv") {
      entry.transfer.onComplete(msg);
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    activeTransfer.onComplete(msg);
  }

  function handleIncomingAbort(msg) {
    const batchItem = findPairBatchItemByTransferId(msg.transfer_id);
    if (batchItem) {
      pairFailBatchItem(batchItem, msg.reason || "peer aborted");
      showStatus("error", "Transfer iptal edildi: " + (msg.reason || "peer aborted"));
      return;
    }
    const entry = msg.transfer_id ? pairIncomingTransfers.get(msg.transfer_id) : null;
    if (entry && entry.transfer) {
      const reason = msg.reason || "peer aborted";
      cleanupTransferSink(entry.transfer);
      if (activeTransfer === entry.transfer) activeTransfer = null;
      entry.statusEl.textContent = "İptal edildi: " + reason;
      entry.actionsEl.style.display = "none";
      if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
      removePairIncomingEntryLater(entry.transfer_id, 4000);
      showStatus("error", "Transfer iptal edildi: " + reason);
      return;
    }
    if (!activeTransfer) return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const reason = msg.reason || "peer aborted";
    cleanupTransferSink(activeTransfer);
    if (activeTransfer.direction === "send") {
      resetSendUi("Transfer iptal edildi: " + reason);
    } else {
      hideIncomingCard();
      activeTransfer = null;
    }
    showStatus("error", "Transfer iptal edildi: " + reason);
  }

  function handleOutgoingFileAck(msg) {
    const batchItem = findPairBatchItemByTransferId(msg.transfer_id);
    if (batchItem && batchItem.transfer) {
      if (typeof batchItem.transfer.onFileAck === "function") {
        batchItem.transfer.onFileAck(msg);
      }
      pairBatchRender();
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    if (typeof activeTransfer.onFileAck === "function") {
      activeTransfer.onFileAck(msg);
    }
    if (!sendPumpActive && activeTransfer && activeTransfer.state === "transferring") {
      pumpSendChunks();
    }
  }

  function handleIncomingFileResume(msg) {
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const info = typeof activeTransfer.sendFileResumeInfo === "function"
      ? activeTransfer.sendFileResumeInfo()
      : null;
    if (info) {
      sendTransferFrame(info, activeTransfer._peerId || msg.from_device_id);
      return;
    }
    // Async sink bitmap fallback
    if (activeTransfer._sink && typeof activeTransfer._sink.bitmap === "function") {
      Promise.resolve(activeTransfer._sink.bitmap()).then((bitmap) => {
        if (!activeTransfer || activeTransfer.transfer_id !== msg.transfer_id) return;
        const missing = [];
        const total = activeTransfer.chunk_count || (bitmap ? bitmap.length : 0);
        for (let i = 0; i < total; i++) {
          if (!bitmap || !bitmap[i]) missing.push(i);
        }
        sendTransferFrame(
          { type: "file_resume_info", transfer_id: msg.transfer_id, missing, ts: Date.now() },
          activeTransfer._peerId || msg.from_device_id
        );
      }).catch(() => {});
    }
  }

  function handleOutgoingFileResumeInfo(msg) {
    const batchItem = findPairBatchItemByTransferId(msg.transfer_id);
    if (batchItem && batchItem.transfer) {
      if (typeof batchItem.transfer.onFileResumeInfo === "function") {
        batchItem.transfer.onFileResumeInfo(msg);
      }
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    if (typeof activeTransfer.onFileResumeInfo === "function") {
      activeTransfer.onFileResumeInfo(msg);
    }
  }

  // ------------------------------------------------ M3/M4 outgoing file transfer (/pair)

  const OFFER_TIMEOUT_MS = 30000;
  const pairFileInput = document.getElementById("pair-file-input");
  const pairSendTarget = document.getElementById("pair-send-target");
  const pairSendBtn = document.getElementById("pair-btn-send");
  const pairCancelBtn = document.getElementById("pair-btn-cancel");
  const pairSendProgWrap = document.getElementById("pair-send-progress-wrap");
  const pairSendProgFill = document.getElementById("pair-send-progress-fill");
  const pairSendPct = document.getElementById("pair-send-pct");
  const pairSendInfo = document.getElementById("pair-send-info");

  let sendOfferTimer = null;
  let sendTargetDeviceId = null;
  let sendPumpActive = false;

  // M5: /pair batch transfer queue (concurrency=2); her dosya kendi transfer_id +
  // normalize edilmiş rel_path'iyle offer'lanır.
  const PAIR_BATCH_CONCURRENCY = 2;
  let pairBatchQueue = [];
  let pairBatchRunning = 0;
  let pairBatchStopped = false;

// Gönderim çerçevelerinin ws kapalı iken düşmemesi için bekleme kuyruğu.
// sendTransferFrame (readyState !== OPEN) çerçeveyi buraya yazar; ws.onopen'de
// pairFlushSendWaitQueue ile sırayla tekrar gönderilir. _nextIndex/_ackedUpTo
// transfer nesnesi içinde korunur, chunk kaybolmaz.
let pairSendWaitQueue = [];  // {frame, targetDeviceId, resolve}

function pairEnqueueSendWait(frame, targetDeviceId) {
  return new Promise((resolve) => {
    pairSendWaitQueue.push({ frame, targetDeviceId, resolve });
  });
}

function pairFlushSendWaitQueue() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  let entry;
  while ((entry = pairSendWaitQueue.shift()) !== undefined) {
    if (entry.frame && entry.frame.type === "offer") {
      // Offer çerçevesi zaten pairResumeAfterReconnect tarafından yeniden gönderilir;
      // kuyrukta kalıp çift götelemeyeceği için buradan atılır.
      entry.resolve(false);
      continue;
    }
    const f = { ...entry.frame };
    if (entry.targetDeviceId) f.to_device_id = entry.targetDeviceId;
    f.from_device_id = pairedDeviceId || deviceId();
    try {
      ws.send(JSON.stringify(f));
      console.log("[pair] wait-queue flushed:", f.type, f.transfer_id || "");
      entry.resolve(true);
    } catch (e) {
      // Hala gönderilemezse baştaki sıraya geri al ve durdur.
      pairSendWaitQueue.unshift(entry);
      entry.resolve(false);
      break;
    }
  }
}

  function pairUuidv4() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function pairNormalizeRelPath(file) {
    const rp = (file && file.webkitRelativePath) || "";
    const cleaned = rp.replace(/^\/+/, "").replace(/\/+$/, "");
    return cleaned || file.name;
  }

  function pairSleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

  function pairFailBatchItem(item, message) {
    if (item.status === "completed" || item.status === "failed" || item.status === "cancelled") return;
    item.status = "failed";
    item.error = message || "gönderim hatası";
    console.warn("[M5][pair] batch failed:", item.file ? item.file.name : item.rel_path, item.transfer_id, item.error);
    pairBatchRunning = Math.max(0, pairBatchRunning - 1);
    cleanupTransferSink(item.transfer);
    item.transfer = null;
    pairBatchRender();
    pairBatchPump();
  }

  function pairFinishBatchItem(item, status) {
    if (item.status === "completed" || item.status === "failed" || item.status === "cancelled") return;
    item.status = status;
    if (status === "completed") item.progress = 100;
    pairBatchRunning = Math.max(0, pairBatchRunning - 1);
    cleanupTransferSink(item.transfer);
    item.transfer = null;
    pairBatchRender();
    pairBatchPump();
  }

  function pairResetSendProgress() {
    if (pairSendProgWrap) pairSendProgWrap.style.display = "none";
    if (pairSendProgFill) pairSendProgFill.style.width = "0%";
    if (pairSendPct) pairSendPct.textContent = "0%";
  }

  async function pairPumpItem(transfer, item) {
    let offerStartedAt = Date.now();
    while (item.status === "sending" && !item.cancelled) {
      if (transfer.state === "completed" || transfer.state === "aborted" || transfer.state === "failed" || transfer.state === "invalid") {
        break;
      }
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        // Bağlantı kopmuşsa öğeyi başarısız ilme; yeniden bağlanılmasını bekle.
        // Offline sürede 45 sn offer zaman aşımı sayacını ilerletme.
        await pairSleep(250);
        offerStartedAt += 250;
        continue;
      }
      if (transfer.state === "offering") {
        if (Date.now() - offerStartedAt > 45000) {
          pairFailBatchItem(item, "Zaman aşımı: alıcıdan onay gelmedi.");
          return;
        }
        await pairSleep(25);
        continue;
      }
      const inFlight = transfer._nextIndex - transfer._ackedUpTo - 1;
      if (transfer._supportsAck && (inFlight >= M4_WINDOW || ws.bufferedAmount >= M4_BUFFERED_THRESHOLD)) {
        await pairSleep(25);
        continue;
      }
      const frame = await Promise.resolve(transfer.sendNextChunk());
      if (frame === null) {
        if (transfer.state === "completed") {
          pairFinishBatchItem(item, "completed");
          return;
        }
        if (transfer.state === "offering" || transfer.state === "transferring") {
          await pairSleep(25);
          continue;
        }
        break;
      }
      await pairSleep(0);
    }
    if (item.status === "sending") {
      if (transfer.state === "completed") {
        pairFinishBatchItem(item, "completed");
      } else {
        pairFailBatchItem(item, `transfer durumu: ${transfer.state}`);
      }
    }
  }

  async function pairStartBatchItem(item) {
    console.log("[pair] pairStartBatchItem: start", item.file && item.file.name, "peerId=", item.peerId, "running=", pairBatchRunning, "wsReadyState=", ws ? ws.readyState : "null");
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      // Bağlantı yoksa öğeyi başarısız ilme; yeniden bağlanılmasını bekle.
      // pairBatchRunning'ı geri al ve öğeyi "queued" olarak bırak; ws açıldığında
      // pairResumeAfterReconnect → pairBatchPump tekrar dener.
      console.warn("[pair] pairStartBatchItem: ws not open -> deferring item", item.id, "readyState=", ws ? ws.readyState : "null");
      pairBatchRunning = Math.max(0, pairBatchRunning - 1);
      pairBatchRender();
      return;
    }
    item.status = "sending";
    pairBatchRender();
    let transfer = null;
    try {
      transfer = new window.Transfer({
        onSend: (m) => {
          const out = (m && m.type === "offer") ? { ...m, supports: M4_SUPPORTS } : m;
          console.log("[pair] pairStartBatchItem onSend: type=", out.type, "tid=", out.transfer_id, "to=", item.peerId);
          return sendTransferFrame(out, item.peerId);
        },
        onProgress: (loaded, total) => {
          item.progress = total ? Math.round((loaded / total) * 100) : 0;
          pairBatchRender();
        },
        supportsAck: true,
        window: M4_WINDOW,
        bufferedAmountThreshold: M4_BUFFERED_THRESHOLD,
        getBufferedAmount: () => (ws ? ws.bufferedAmount : 0),
        onComplete: () => pairFinishBatchItem(item, "completed"),
        onError: (err) => pairFailBatchItem(item, err && err.message ? err.message : String(err)),
      });
      item.transfer = transfer;
      transfer._peerId = item.peerId;
      console.log("[pair] pairStartBatchItem: before sendOffer, state=", transfer.state, "file=", item.file && item.file.name, "size=", item.file && item.file.size);
      const offer = await Promise.resolve(
        transfer.sendOffer({
          data: item.file,
          name: item.file.name,
          mimeType: item.file.type || "application/octet-stream",
          rel_path: item.rel_path,
        })
      );
      console.log("[pair] pairStartBatchItem: after sendOffer, offer=", offer && offer.transfer_id, "state=", transfer.state);
      item.transfer_id = offer && offer.transfer_id ? offer.transfer_id : null;
      await pairPumpItem(transfer, item);
      if (item.status === "sending") {
        if (transfer.state === "completed") {
          pairFinishBatchItem(item, "completed");
        } else {
          pairFailBatchItem(item, `transfer durumu: ${transfer.state}`);
        }
      }
    } catch (e) {
      console.error("[pair] pairStartBatchItem: error for", item.file && item.file.name, ":", e);
      pairFailBatchItem(item, e && e.message ? e.message : String(e));
    }
  }

  function pairBatchPump() {
    console.log("[pair] pairBatchPump: entry running=", pairBatchRunning, "limit=", PAIR_BATCH_CONCURRENCY, "stopped=", pairBatchStopped, "queueLen=", pairBatchQueue.length);
    if (pairBatchStopped) {
      console.warn("[pair] pairBatchPump: stopped -> early return");
      return;
    }
    while (pairBatchRunning < PAIR_BATCH_CONCURRENCY) {
      const item = pairBatchQueue.find((i) => i.status === "queued" && !i.cancelled);
      if (!item) {
        console.log("[pair] pairBatchPump: no queued item -> break");
        break;
      }
      console.log("[pair] pairBatchPump: starting item", item.id, item.file && item.file.name, "peerId=", item.peerId);
      pairBatchRunning += 1;
      pairStartBatchItem(item);
    }
    pairBatchRender();
  }

  function pairBatchRender() {
    const info = document.getElementById("pair-send-info");
    const activeItems = pairBatchQueue.filter((i) => i.status === "queued" || i.status === "sending");
    const sendingItems = pairBatchQueue.filter((i) => i.status === "sending");
    const failedItems = pairBatchQueue.filter((i) => i.status === "failed");
    const completed = pairBatchQueue.filter((i) => i.status === "completed").length;
    if (info) {
      if (pairBatchQueue.length === 0) {
        info.textContent = "";
      } else {
        const perFile = sendingItems.map((i) => `${i.file ? i.file.name : i.rel_path}: ${i.progress || 0}%`).join(" · ");
        const errSummary = failedItems.length > 0
          ? ` · ${failedItems.length} hata (${failedItems.map((i) => `${i.file ? i.file.name : i.rel_path}: ${i.error || "?"}`).join("; ")})`
          : "";
        const summary = `Kuyruk: ${activeItems.length} aktif, ${completed} tamamlandı${errSummary}`;
        info.textContent = perFile ? `${summary} — ${perFile}` : summary;
      }
    }
    // Aktif gönderim(ler)in ilerleme çubuğunu ve yüzde metnini görünür tut.
    if (pairSendProgWrap) {
      pairSendProgWrap.style.display = sendingItems.length > 0 ? "flex" : "none";
    }
    if (sendingItems.length > 0 && pairSendProgFill && pairSendPct) {
      const avg = Math.round(
        sendingItems.reduce((sum, i) => sum + (i.progress || 0), 0) / sendingItems.length
      );
      pairSendProgFill.style.width = `${avg}%`;
      pairSendPct.textContent = `${avg}%`;
    }
  }

// Bağlantı kopması sonrası yeniden bağlanıldığında, "sending" durumunda kalan batch
  // öğelerinin offer'ını tekrar gönderir ve kuyruk pombasını tetikler ki aktarım
  // kaldığı yerden devam edebilir (Transfer durumu ve _nextIndex/_ackedUpTo korunur).
  function pairResumeAfterReconnect() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const now = Date.now();
    if (now - lastPairResumeAt < 800) {
      pairFlushSendWaitQueue();
      return;
    }
    lastPairResumeAt = now;

    // Beklemedeki (ws kapalı iken birikmiş) çerçeveleri önce sırayla gönder.
    pairFlushSendWaitQueue();

    let anySending = false;
    // 1) Tekli/aktif gönderim transferi (direction === "send")
    if (activeTransfer && activeTransfer.direction === "send") {
      const t = activeTransfer;
      if (t.state === "offering" || t.state === "transferring") {
        anySending = true;
        try {
          const offer = {
            type: "offer",
            transfer_id: t.transfer_id,
            file_name: t.file_name,
            rel_path: t.rel_path || t.file_name,
            file_size: t.file_size,
            chunk_count: t.chunk_count || 0,
            sha256: t.sha256 || null,
            mime_type: t.mime_type || "application/octet-stream",
            ts: t.ts || Date.now(),
            supports: M4_SUPPORTS,
          };
          const f = { ...offer, to_device_id: sendTargetDeviceId, from_device_id: pairedDeviceId || deviceId() };
          ws.send(JSON.stringify(f));
        } catch (e) {
          console.warn("[pair] resume single offer failed:", e);
        }
        if (t.state === "transferring" && !sendPumpActive) {
          pumpSendChunks();
        }
      }
    }

    // 2) Batch gönderim öğeleri
    for (const item of pairBatchQueue) {
      if (item.status === "sending" && item.transfer && item.peerId) {
        anySending = true;
        try {
          const offer = {
            type: "offer",
            transfer_id: item.transfer.transfer_id,
            file_name: item.transfer.file_name || item.file.name,
            rel_path: item.transfer.rel_path || item.rel_path,
            file_size: item.transfer.file_size || item.file.size,
            chunk_count: item.transfer.chunk_count || 0,
            sha256: item.transfer.sha256 || null,
            mime_type: item.transfer.mime_type || item.file.type || "application/octet-stream",
            ts: item.transfer.ts || Date.now(),
            supports: M4_SUPPORTS,
          };
          if (ws.readyState === WebSocket.OPEN) {
            const f = { ...offer, to_device_id: item.peerId, from_device_id: pairedDeviceId || deviceId() };
            ws.send(JSON.stringify(f));
            console.log("[pair] resume re-sent offer:", item.transfer.transfer_id);
          }
        } catch (e) {
          console.warn("[pair] resume re-send offer failed:", e);
        }
      }
    }

    // 3) Gelen aktarımlar: eksik parça varsa file_resume iste ve stall timer'ı yenile.
    for (const entry of pairIncomingTransfers.values()) {
      const t = entry && entry.transfer;
      if (!t || t.direction !== "recv") continue;
      if (entry.accepted && t.state === "transferring" && t._received < t.chunk_count) {
        try {
          sendTransferFrame({ type: "file_resume", transfer_id: t.transfer_id, ts: Date.now() }, entry.peerId);
        } catch {}
        clearPairEntryStallTimer(entry);
        entry._stallTimer = setTimeout(() => {
          if (entry.transfer && entry.transfer._received === 0 && !entry.userRejected &&
              (entry.transfer.state === "transferring" || entry.transfer.state === "receiving" || entry.transfer.state === "idle")) {
            cleanupTransferSink(entry.transfer);
            entry.statusEl.textContent = "Hata: zaman aşımı — karşı taraftan veri gelmedi.";
            entry.actionsEl.style.display = "none";
            if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
            removePairIncomingEntryLater(entry.transfer_id, 5000);
          }
        }, 30000);
      }
    }

    pairBatchPump();
    if (anySending && pairSendProgWrap) pairSendProgWrap.style.display = "flex";
  }

  function pairCancelBatchItem(id) {
    const idx = pairBatchQueue.findIndex((i) => i.id === id);
    if (idx === -1) return;
    const item = pairBatchQueue[idx];
    item.cancelled = true;
    if (item.transfer) {
      try { item.transfer.abort("user_cancelled"); } catch {}
      cleanupTransferSink(item.transfer);
      item.transfer = null;
    }
    if (item.status === "queued" || item.status === "sending") {
      item.status = "cancelled";
      pairBatchRunning = Math.max(0, pairBatchRunning - 1);
    }
    if (item.transfer_id && ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(JSON.stringify({
          type: "abort",
          transfer_id: item.transfer_id,
          reason: "user_cancelled",
          ts: Date.now(),
          to_device_id: item.peerId,
        }));
      } catch {}
    }
    pairBatchRender();
    pairBatchPump();
  }

  function pairCancelAllBatch() {
    pairBatchStopped = true;
    for (const item of pairBatchQueue) {
      if (item.status === "queued" || item.status === "sending") pairCancelBatchItem(item.id);
    }
    setTimeout(() => { pairBatchStopped = false; pairBatchPump(); }, 300);
  }

  function pairSendFilesFromPair(fileList, targetId) {
    console.log("[pair] pairSendFilesFromPair start: files=", fileList && fileList.length, "targetId=", targetId, "wsReadyState=", ws ? ws.readyState : "null");
    if (!targetId) {
      console.warn("[pair] pairSendFilesFromPair: no targetId -> early return");
      setSendInfo("Önce bir hedef cihaz seç.");
      return;
    }
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      console.warn("[pair] pairSendFilesFromPair: ws not open -> early return, readyState=", ws ? ws.readyState : "null");
      setSendInfo("WebSocket bağlantısı açık değil.");
      showStatus("error", "WebSocket bağlantısı açık değil.");
      return;
    }
    const files = Array.from(fileList || []);
    if (files.length === 0) {
      setSendInfo("Önce bir dosya veya klasör seç.");
      return;
    }
    for (const file of files) {
      pairBatchQueue.push({
        id: pairUuidv4(),
        file: file,
        rel_path: pairNormalizeRelPath(file),
        status: "queued",
        transfer_id: null,
        progress: 0,
        error: null,
        transfer: null,
        peerId: targetId,
        cancelled: false,
      });
      console.log("[pair] pairSendFilesFromPair: queued:", file.name, "peerId=", targetId, "queueLen=", pairBatchQueue.length);
    }
    // Önceki tamamlanmış/başarısız/iptal kuyruk özetini temizle, yeni seçimle başla.
    pairBatchQueue = pairBatchQueue.filter((i) => i.status === "queued" || i.status === "sending");
    console.log("[pair] pairSendFilesFromPair: after filter queueLen=", pairBatchQueue.length, "calling pairBatchPump");
    pairBatchPump();
    console.log("[pair] pairSendFilesFromPair: after pairBatchPump running=", pairBatchRunning);
    pairBatchRender();
    // Dosya bilgisini input değeri sıfırlanmadan önce göster.
    updatePairFileInfo();
    try { pairFileInput.value = ""; } catch {}
  }

  function clearSendOfferTimer() {
    if (sendOfferTimer) {
      clearTimeout(sendOfferTimer);
      sendOfferTimer = null;
    }
  }

  function setSendInfo(text) {
    if (pairSendInfo) pairSendInfo.textContent = text || "";
  }

  function setSendProgress(loaded, total) {
    if (!pairSendProgWrap) return;
    pairSendProgWrap.style.display = "flex";
    const pct = total && isFinite(total) && total > 0 ? Math.round((loaded / total) * 100) : 0;
    if (pairSendProgFill) pairSendProgFill.style.width = `${pct}%`;
    if (pairSendPct) pairSendPct.textContent = `${pct}%`;
  }

  function updatePairFileInfo() {
    if (!pairFileInput || !document.getElementById("pair-file-info")) return;
    const files = pairFileInput.files && pairFileInput.files.length ? Array.from(pairFileInput.files) : [];
    requestAnimationFrame(() => {
      const info = document.getElementById("pair-file-info");
      if (files.length === 0) {
        info.textContent = "Dosya seçilmedi";
        return;
      }
      const total = files.reduce((sum, f) => sum + f.size, 0);
      const kb = (total / 1024).toFixed(1);
      info.textContent = files.length + " dosya seçildi" + (files.length > 1 ? " (" + kb + " KB toplam)" : " (" + kb + " KB)");
    });
  }

  function resetSendUi(message) {
    clearSendOfferTimer();
    sendPumpActive = false;
    sendTargetDeviceId = null;
    if (activeTransfer && activeTransfer.direction === "send") {
      activeTransfer = null;
    }
    if (pairSendBtn) pairSendBtn.disabled = false;
    if (pairCancelBtn) pairCancelBtn.style.display = "none";
    if (pairSendProgWrap) pairSendProgWrap.style.display = "none";
    if (pairSendProgFill) pairSendProgFill.style.width = "0%";
    if (pairSendPct) pairSendPct.textContent = "0%";
    if (message !== undefined) setSendInfo(message);
  }

  function handleOutgoingAccept(msg) {
    const batchItem = findPairBatchItemByTransferId(msg.transfer_id);
    if (batchItem && batchItem.transfer) {
      const useM4 = peerSupportsM4(msg);
      batchItem.transfer._supportsAck = useM4;
      if (!useM4) batchItem.transfer._window = Infinity;
      batchItem.transfer.state = (window.Transfer && window.Transfer.STATE_TRANSFERRING) || "transferring";
      pairBatchRender();
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    clearSendOfferTimer();
    const useM4 = peerSupportsM4(msg);
    activeTransfer._supportsAck = useM4;
    if (!useM4) {
      // Fall back to M3 behavior when peer doesn't advertise ack/resume.
      activeTransfer._window = Infinity;
    }
    activeTransfer.state = (window.Transfer && window.Transfer.STATE_TRANSFERRING) || "transferring";
    setSendInfo(`${activeTransfer.file_name} gönderiliyor…`);
    setSendProgress(0, activeTransfer.chunk_count || 1);
    pumpSendChunks();
  }

  function handleOutgoingReject(msg) {
    const batchItem = findPairBatchItemByTransferId(msg.transfer_id);
    if (batchItem) {
      const name = batchItem.file ? batchItem.file.name : batchItem.rel_path;
      const reason = msg.reason || "alıcı reddetti";
      pairFailBatchItem(batchItem, reason);
      showStatus("pending", `Dosya reddedildi: ${name}`);
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const name = activeTransfer.file_name;
    const reason = msg.reason || "alıcı reddetti";
    resetSendUi(`Reddedildi: ${name} (${reason})`);
    showStatus("pending", `Dosya reddedildi: ${name}`);
  }

  async function pumpSendChunks() {
    if (sendPumpActive) return;
    sendPumpActive = true;
    const t = activeTransfer;
    try {
      while (sendPumpActive && activeTransfer === t && t && t.direction === "send") {
        if (t.state === "completed" || t.state === "aborted" || t.state === "failed" || t.state === "invalid") {
          break;
        }
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          // Geçici bağlantı kopmasında tekli gönderimi öldürme, yeniden bağlanmayı bekle.
          await pairSleep(250);
          continue;
        }
        const inFlight = t._nextIndex - t._ackedUpTo - 1;
        if (t._supportsAck && (inFlight >= M4_WINDOW || ws.bufferedAmount >= M4_BUFFERED_THRESHOLD)) {
          await new Promise((resolve) => setTimeout(resolve, 25));
          continue;
        }
        const frame = await Promise.resolve(t.sendNextChunk());
        if (frame === null) {
          if (t.state === "completed") {
            const kb = t.file_size < 1024 ? `${t.file_size} B` : `${(t.file_size / 1024).toFixed(1)} KB`;
            resetSendUi(`Gönderildi: ${t.file_name} (${kb})`);
            showStatus("ok", `Dosya gönderildi: ${t.file_name} (${kb})`);
            break;
          }
          if (t.state === "transferring") {
            await new Promise((resolve) => setTimeout(resolve, 25));
            continue;
          }
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
    } catch (e) {
      const errText = e && e.message ? e.message : String(e);
      console.error("[M4] /pair send chunk error:", errText);
      if (isQuotaOrStorageError(e) && t && t.transfer_id) {
        sendTransferFrame({ type: "abort", transfer_id: t.transfer_id, reason: errText }, sendTargetDeviceId);
      }
      resetSendUi("Gönderim hatası: " + errText);
      showStatus("error", "Gönderim hatası: " + errText);
    } finally {
      sendPumpActive = false;
    }
  }

  async function sendFileFromPair(file, targetId) {
    if (typeof window.Transfer !== "function") {
      setSendInfo("Transfer modülü yüklenemedi.");
      showStatus("error", "Transfer modülü yüklenemedi.");
      return;
    }
    if (activeTransfer) {
      setSendInfo("Devam eden bir transfer var, önce onu tamamla veya iptal et.");
      return;
    }
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const errMsg = "WebSocket bağlantısı açık değil (readyState=" + (ws ? ws.readyState : "null") + ").";
      setSendInfo(errMsg);
      showStatus("error", errMsg);
      return;
    }
    if (!targetId) {
      setSendInfo("Önce bir hedef cihaz seç.");
      return;
    }
    if (pairSendBtn) pairSendBtn.disabled = true;
    if (pairCancelBtn) pairCancelBtn.style.display = "inline-block";
    const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
    setSendInfo(`${file.name} (${sizeMb} MB) okunuyor ve SHA-256 hesaplanıyor…`);

    sendTargetDeviceId = targetId;
    const fileName = file.name;
    const fileSize = file.size;
    try {
      // Yield once so status renders before streaming SHA-256 starts.
      await new Promise((resolve) => setTimeout(resolve, 0));
      activeTransfer = new window.Transfer({
        onSend: (m) => {
          const out = (m && m.type === "offer") ? { ...m, supports: M4_SUPPORTS } : m;
          return sendTransferFrame(out, targetId);
        },
        onProgress: (loaded, total) => setSendProgress(loaded, total),
        supportsAck: true,
        window: M4_WINDOW,
        bufferedAmountThreshold: M4_BUFFERED_THRESHOLD,
        getBufferedAmount: () => (ws ? ws.bufferedAmount : 0),
        onComplete: (result) => {
          const kb = result.file_size < 1024 ? `${result.file_size} B` : `${(result.file_size / 1024).toFixed(1)} KB`;
          resetSendUi(`Gönderildi: ${result.file_name} (${kb})`);
          showStatus("ok", `Dosya gönderildi: ${result.file_name} (${kb})`);
        },
        onError: (err) => {
          const errText = err && err.message ? err.message : String(err);
          resetSendUi("Transfer hatası: " + errText);
          showStatus("error", "Transfer hatası: " + errText);
        },
      });
      activeTransfer._peerId = targetId;
      // Pass File/Blob directly for streaming (Promise) or Uint8Array (sync), handled uniformly via await.
      const offer = await Promise.resolve(activeTransfer.sendOffer({
        data: file,
        name: fileName,
        mimeType: file.type || "application/octet-stream",
      }));
      if (!offer) {
        resetSendUi("Dosya teklifi oluşturulamadı.");
        return;
      }
      setSendInfo(`${fileName} (${fileSize < 1024 ? fileSize + " B" : (fileSize / 1024).toFixed(1) + " KB"}) için alıcı onayı bekleniyor…`);
      clearSendOfferTimer();
      sendOfferTimer = setTimeout(() => {
        if (activeTransfer && activeTransfer.direction === "send" && activeTransfer.state === "offering") {
          try { activeTransfer.abort("offer_timeout"); } catch {}
          resetSendUi("Alıcıdan yanıt gelmedi (zaman aşımı).");
          showStatus("error", "Alıcıdan onay gelmedi (zaman aşımı).");
        }
      }, OFFER_TIMEOUT_MS);
    } catch (e) {
      const errText = e && e.message ? e.message : String(e);
      console.error("[M4] /pair sendOffer error:", errText);
      if (activeTransfer && activeTransfer.transfer_id && isQuotaOrStorageError(e)) {
        sendTransferFrame({ type: "abort", transfer_id: activeTransfer.transfer_id, reason: errText }, targetId);
      }
      resetSendUi("Gönderim başlatılamadı: " + errText);
      showStatus("error", "Gönderim başlatılamadı: " + errText);
    }
  }

  if (pairSendBtn) {
    pairSendBtn.addEventListener("click", () => {
      const targetId = pairSendTarget ? pairSendTarget.value : "";
      if (!targetId) {
        setSendInfo("Önce bir hedef cihaz seç.");
        showStatus("error", "Önce bir hedef cihaz seç.");
        pairResetSendProgress();
        return;
      }
      pairSendFilesFromPair(pairFileInput && pairFileInput.files, targetId);
    });
  }

  if (pairCancelBtn) {
    pairCancelBtn.addEventListener("click", () => {
      if (activeTransfer && activeTransfer.direction === "send") {
        try {
          activeTransfer.abort("user_cancelled");
        } catch (e) {
          console.warn("[M3] /pair abort error:", e);
        }
      }
      resetSendUi("Gönderim iptal edildi.");
      showStatus("pending", "Dosya gönderimi iptal edildi.");
    });
  }

  // ------------------------------------------------ Cihazlar listesi (/pair)

  const deviceListEl = document.getElementById("device-list");

  function fmtTime(ts) {
    if (!ts) return "—";
    return new Date(ts * 1000).toLocaleTimeString();
  }

  function cleanDeviceName(raw, id) {
    const s = (raw || "").trim();
    if (s.length >= 2 && /[\p{L}\p{N}]/u.test(s)) return s;
    return id ? `Telefon-${String(id).slice(0, 6)}` : "Telefon";
  }

  function syncSendTarget(devices) {
    if (!pairSendTarget) return;
    const selfId = (pairedDeviceId || deviceId() || "").trim();
    const prev = pairSendTarget.value;
    const allWithId = (devices || []).filter((d) => d && (d.id || d.device_id));
    const filtered = allWithId
      .map((d) => ({
        ...d,
        id: d.id || d.device_id,
        online: typeof d.online === "boolean" ? d.online : d.status === "online",
      }))
      .filter((d) => !selfId || d.id !== selfId);
    // Çevrimiçi olanları öne al; self filtrelemesi tüm cihazları düşürürse ham listeye düşme, net bilgi ver.
    const candidates = filtered.slice().sort((a, b) => Number(!!b.online) - Number(!!a.online));
    pairSendTarget.innerHTML = "";
    if (candidates.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = allWithId.length > 0 ? "Başka cihaz yok" : "Çevrimiçi cihaz yok";
      pairSendTarget.appendChild(opt);
      return;
    }
    let chosen = "";
    let chosenOnline = false;
    let preferredPc = "";
    let firstOnline = "";
    for (const d of candidates) {
      const displayName = cleanDeviceName(d.name, d.id);
      const opt = document.createElement("option");
      opt.value = d.id;
      opt.textContent = `${displayName} (${d.online ? "çevrimiçi" : "çevrimdışı"})`;
      pairSendTarget.appendChild(opt);
      if (d.id === prev) {
        chosen = d.id;
        chosenOnline = !!d.online;
      }
      if (d.online) {
        if (!firstOnline) firstOnline = d.id;
        if (!preferredPc && /pc/i.test(displayName)) preferredPc = d.id;
      }
    }
    pairSendTarget.value = (chosenOnline ? chosen : "") || preferredPc || firstOnline || chosen || candidates[0].id;
  }

  function renderDevices(devices) {
    syncSendTarget(devices);
    if (!deviceListEl) return;
    deviceListEl.innerHTML = "";
    if (!devices || devices.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "Henüz cihaz yok.";
      deviceListEl.appendChild(li);
      return;
    }
    for (const d of devices) {
      const id = d.id || d.device_id;
      const isOnline = typeof d.online === "boolean" ? d.online : d.status === "online";
      const displayName = cleanDeviceName(d.name, id);
      const li = document.createElement("li");
      li.className = "device-item";

      const dot = document.createElement("span");
      dot.className = `dot ${isOnline ? "online" : "offline"}`;

      const info = document.createElement("div");
      info.className = "device-info";
      const nameEl = document.createElement("div");
      nameEl.className = "device-name";
      nameEl.textContent = displayName;
      const meta = document.createElement("div");
      meta.className = "device-meta";
      const pairedText = d.paired_at ? ` · eşleşti: ${fmtTime(d.paired_at)}` : "";
      meta.textContent = `${isOnline ? "çevrimiçi" : "çevrimdışı"}${pairedText}`;
      info.appendChild(nameEl);
      info.appendChild(meta);

      if (d.paired_at) {
        const btn = document.createElement("button");
        btn.className = "btn small danger";
        btn.type = "button";
        btn.textContent = "Kaldır";
        btn.addEventListener("click", () => removeDevice(id, displayName));
        li.appendChild(dot);
        li.appendChild(info);
        li.appendChild(btn);
      } else {
        li.appendChild(dot);
        li.appendChild(info);
      }
      deviceListEl.appendChild(li);
    }
  }

  async function loadDevices() {
    if (!deviceListEl) return;
    try {
      const r = await fetch("/api/devices");
      if (!r.ok) {
        console.warn("[pair][devices] HTTP", r.status);
        return;
      }
      const data = await r.json();
      const onlineSet = new Set(Array.isArray(data.online) ? data.online : []);
      const rawDevices = Array.isArray(data.devices) ? data.devices : [];
      console.log(
        "[pair][devices]",
        `count=${rawDevices.length}`,
        `online=${onlineSet.size}`,
        rawDevices.map((d) => ({
          id: d && (d.id || d.device_id),
          name: d && d.name,
          online: d && d.online,
          status: d && d.status,
        }))
      );
      const devices = rawDevices.map((d) => {
        const id = d && (d.id || d.device_id);
        const isOnline = typeof d.online === "boolean"
          ? d.online
          : (d.status === "online" || onlineSet.has(id));
        return { ...d, id, online: isOnline };
      });
      renderDevices(devices);
    } catch (e) {
      console.warn("[pair] loadDevices failed:", e);
    }
  }

  async function removeDevice(id, name) {
    if (!confirm(`"${name}" cihazı kaldırılsın mı?`)) return;
    try {
      await fetch(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
    } catch (e) {
      console.warn("[pair] removeDevice failed:", e);
    }
    loadDevices();
  }

  // ------------------------------------------------ flow

  async function main() {
    const token = location.hash.replace(/^#/, "").trim();
    const codeGroup = document.getElementById("code-group");
    const pairCardDesc = document.getElementById("pair-card-desc");
    nameInput.value = cleanDeviceName(savedName(), "").replace(/^Telefon$/, "");
    loadDevices();

    codeInput.disabled = false;
    codeInput.required = false;
    if (codeGroup) {
      codeGroup.hidden = false;
      codeGroup.style.display = "flex";
    }

    if (token) {
      pendingToken = token;
      if (pairCardDesc) pairCardDesc.textContent = "QR token bulundu. Cihaz adını girip Eşleş'e bas ya da 6 haneli kod gir.";
      showStatus("pending", "QR token bulundu. Cihaz adını girip 'Eşleş'e bas.");
    } else {
      pendingToken = null;
      if (pairCardDesc) pairCardDesc.textContent = "PC ekranındaki 6 haneli kodu ve cihaz adını gir.";
      showStatus("pending", "Kodu gir.");
    }
    showManual();
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const code = codeInput.value.trim();
    const rawName = nameInput.value.trim();
    if (!rawName || rawName.length < 2) {
      showStatus("error", "Lütfen geçerli bir cihaz adı gir (en az 2 karakter).");
      nameInput.focus();
      return;
    }
    const name = cleanDeviceName(rawName, deviceId());
    const useCode = code.length > 0 || !pendingToken;
    if (useCode && !/^\d{6}$/.test(code)) {
      showStatus("error", "Lütfen 6 haneli kodu eksiksiz gir.");
      codeInput.focus();
      return;
    }

    const body = useCode
      ? { code, device_id: deviceId(), name }
      : { token: pendingToken, device_id: deviceId(), name };

    showStatus("pending", pendingToken ? "Eşleşiyor…" : "Kod doğrulanıyor…");
    try {
      const ok = await redeem(body);
      if (!ok) return;
      // Eşleşme tamam — Noise handshake'e geç (WS + SAS + echo).
      connectWs();
    } catch (e) {
      console.error("[M2] redeem/connectWs error:", e);
      showStatus("error", "Sunucuya ulaşılamadı: " + (e.message || e));
    }
  });

  if (pairFileInput) {
    pairFileInput.addEventListener("change", updatePairFileInfo);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") return;
    if (!pairedDeviceId) return;
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      connectWs();
    } else if (ws.readyState === WebSocket.OPEN) {
      pairResumeAfterReconnect();
    }
  });

  main().catch((err) => {
    console.error("[M2] main error:", err);
  });
})();
