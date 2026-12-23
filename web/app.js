(() => {
  const badge = document.getElementById("badge");
  const qrBox = document.getElementById("qr");
  const pairCode = document.getElementById("pair-code");
  const pairTimer = document.getElementById("pair-timer");
  const btnRefresh = document.getElementById("btn-refresh");
  const deviceList = document.getElementById("device-list");
  const serverUrl = document.getElementById("server-url");

  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const WS_URL = `${proto}//${location.host}/ws`;
  serverUrl.textContent = WS_URL;

  let ws = null;
  let reconnectAttempts = 0;
  let reconnectTimer = null;
  let countdownTimer = null;
  let expiresAt = 0;
  let offerTimer = null;
  const OFFER_TIMEOUT_MS = 30000;

  // M2 Noise handshake state — M2.1: canonical phases + split keys
  const PHASE_INIT = "init";
  const PHASE_KEY_EXCHANGE = "key_exchange";
  const PHASE_SAS_PENDING = "sas_pending";
  const PHASE_TOFU_PENDING = "tofu_pending";
  const PHASE_CONFIRMED = "confirmed";
  const PHASE_SECURE = "secure";

  let noiseState = {
    phase: PHASE_INIT,
    clientEphPriv: null,
    clientEphPub: null,
    clientStaticPriv: null,
    clientStaticPub: null,
    serverEphPub: null,
    sasCode: null,
    deviceId: null,
    sendKey: null,  // Client encrypts with this
    recvKey: null,  // Client decrypts with this
    sendNonceCounter: 0,
    recvNonceCounter: 0,
  };

  // M2.2: libsodium yüklemesi artık index.html'de (core → wrappers → app, klasik <script>).
  // Dynamic injection YOK. Tek gate: window.sodium + sodium.ready.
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

  // Sessiz hata YOK: yüklenemezse görünür UI hatası + kalıcı uyarı.
  readyPromise
    .then(() => {
      console.log("[M2.2] libsodium hazır (window.sodium.ready tamam)");
    })
    .catch((err) => {
      sodiumFailed = true;
      console.error("[M2.2] libsodium yüklenemedi:", err);
      const banner = document.createElement("div");
      banner.className = "badge disconnected";
      banner.setAttribute("role", "alert");
      banner.textContent = "KİPTOGRAFİ HATASI: " + err.message +
        " — vendor/libsodium.js + vendor/sodium-browser.js classic <script> sırasını kontrol et.";
      document.querySelector(".badge-wrap").appendChild(banner);
    });

  // ---------------------------------------------- UI helpers

  function setBadge(state, text) {
    badge.className = `badge ${state}`;
    badge.textContent = text;
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString();
  }

  function renderDevices(devices) {
    deviceList.innerHTML = "";
    if (!devices || devices.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "Henüz cihaz yok. QR'ı telefonla okut.";
      deviceList.appendChild(li);
      return;
    }
    for (const d of devices) {
      const s = (d.name || "").trim();
      const displayName = s.length >= 2 ? s : (d.id ? `Telefon-${String(d.id).slice(0, 6)}` : "Telefon");
      const li = document.createElement("li");
      li.className = "device-item";

      const dot = document.createElement("span");
      dot.className = `dot ${d.online ? "online" : "offline"}`;

      const info = document.createElement("div");
      info.className = "device-info";
      const nameEl = document.createElement("div");
      nameEl.className = "device-name";
      nameEl.textContent = displayName;
      const meta = document.createElement("div");
      meta.className = "device-meta";
      meta.textContent = `${d.online ? "çevrimiçi" : "çevrimdışı"} · eşleşti: ${fmtTime(d.paired_at)}`;
      info.appendChild(nameEl);
      info.appendChild(meta);

      const btn = document.createElement("button");
      btn.className = "btn small danger";
      btn.type = "button";
      btn.textContent = "Kaldır";
      btn.addEventListener("click", () => removeDevice(d.id, displayName));

      li.appendChild(dot);
      li.appendChild(info);
      li.appendChild(btn);
      deviceList.appendChild(li);
    }
    // M3.0b: hedef cihaz seçiciyi doldur (mevcut seçimi koru)
    const targetSelect = document.getElementById("target-device");
    if (targetSelect) {
      const prev = targetSelect.value;
      targetSelect.innerHTML = '<option value="">— hedef cihaz seçin —</option>';
      for (const d of devices) {
        const s = (d.name || "").trim();
        const displayName = s.length >= 2 ? s : (d.id ? `Telefon-${String(d.id).slice(0, 6)}` : "Telefon");
        const opt = document.createElement("option");
        opt.value = d.id;
        opt.textContent = displayName + (d.online ? " (çevrimiçi)" : " (çevrimdışı)");
        targetSelect.appendChild(opt);
      }
      if (prev && devices.some((d) => d.id === prev)) {
        targetSelect.value = prev;
      }
    }
  }

  // ---------------------------------------------- pairing

  async function refreshPairing() {
    try {
      const r = await fetch("/api/pair/new", { method: "POST" });
      const data = await r.json();
      expiresAt = data.expires_at;
      pairCode.textContent = data.code;
      renderQR(data.url);
      startCountdown();
    } catch (e) {
      pairTimer.textContent = "eşleşme oluşturulamadı";
    }
  }

  function renderQR(url) {
    qrBox.innerHTML = "";
    try {
      // qrcode-generator vendored: qrcode(typeNumber, errorCorrectionLevel)
      const qr = qrcode(0, "M");
      qr.addData(url);
      qr.make();
      qrBox.innerHTML = qr.createSvgTag({ scalable: true, margin: 2 });
      const svg = qrBox.querySelector("svg");
      if (svg) {
        svg.setAttribute("width", "220");
        svg.setAttribute("height", "220");
      }
    } catch (e) {
      qrBox.textContent = "QR üretilemedi";
    }
  }

  function startCountdown() {
    clearInterval(countdownTimer);
    countdownTimer = setInterval(() => {
      const left = Math.max(0, Math.round(expiresAt - Date.now() / 1000));
      const m = Math.floor(left / 60);
      const s = left % 60;
      pairTimer.textContent = left > 0
        ? `son kullanma: ${m}:${String(s).padStart(2, "0")}`
        : "süresi doldu — Yenile'ye bas";
      if (left === 0) clearInterval(countdownTimer);
    }, 500);
  }

  btnRefresh.addEventListener("click", refreshPairing);

  // ---------------------------------------------- devices

  async function loadDevices() {
    try {
      const r = await fetch("/api/devices");
      const data = await r.json();
      renderDevices(data.devices);
    } catch (e) {
      /* sunucu yoksa liste eski kalır */
    }
  }

  async function removeDevice(id, name) {
    if (!confirm(`"${name}" kaldırılsın mı?`)) return;
    try {
      const r = await fetch(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (!r.ok && r.status !== 404) {
        alert("Kaldırılamadı: " + r.status);
      }
    } catch (e) {
      alert("Kaldırılamadı: ağ hatası");
    }
    loadDevices();
  }

  // ---------------------------------------------- WebSocket

  function scheduleReconnect() {
    const base = Math.min(1000 * Math.pow(2, reconnectAttempts), 15000);
    const jitter = Math.random() * 500;
    const delay = Math.round(base + jitter);
    reconnectAttempts += 1;
    reconnectTimer = setTimeout(connect, delay);
  }

  function connect() {
    clearTimeout(reconnectTimer);
    setBadge("connecting", "BAĞLANIYOR…");

    try {
      ws = new WebSocket(WS_URL);
    } catch (e) {
      setBadge("disconnected", "DISCONNECTED");
      scheduleReconnect();
      return;
    }

    ws.onopen = () => {
      reconnectAttempts = 0;
      setBadge("connected", "CONNECTED");
      // PC panel joins as an observer with its own identity.
      ws.send(JSON.stringify({
        type: "hello",
        device_id: pcIdentity(),
        name: "PC Panel",
      }));
      loadDevices();
    };

    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }

      if (msg.type === "presence") {
        const onlineSet = new Set(Array.isArray(msg.online) ? msg.online : []);
        const devices = (msg.devices || []).map((d) => ({
          ...d,
          online: typeof d.online === "boolean" ? d.online : onlineSet.has(d.id),
        }));
        renderDevices(devices);
      } else if (msg.type === "pair_ok") {
        // A phone paired; refresh list and countdown state.
        loadDevices();
        // Start Noise handshake after pairing
        startNoiseHandshake(msg.device_id);
      } else if (msg.type === "key_exchange_response") {
        handleKeyExchangeResponse(msg);
      } else if (msg.type === "sas_confirm") {
        handleSasConfirm(msg);
      } else if (msg.type === "tofu_mismatch") {
        handleTofuMismatch(msg);
      } else if (msg.type === "handshake_complete") {
        handleHandshakeComplete(msg);
      } else if (msg.type === "echo_response") {
        handleEchoResponse(msg);
      } else if (msg.type === "offer") {
        handleIncomingOffer(msg);
      } else if (msg.type === "accept") {
        handleTransferAccept(msg);
      } else if (msg.type === "reject") {
        handleTransferReject(msg);
      } else if (msg.type === "chunk") {
        handleTransferChunk(msg);
      } else if (msg.type === "complete") {
        handleTransferComplete(msg);
      } else if (msg.type === "abort") {
        handleTransferAbort(msg);
      } else if (msg.type === "error") {
        if (msg.error === "target_offline") {
          onTransferError(new Error("Hedef cihaz çevrimdışı (target_offline)."));
        } else {
          console.error("[M3] server error:", msg.error);
        }
      }
    };

    ws.onerror = (ev) => {
      console.error("[ws] bağlantı hatası:", WS_URL, ev);
    };

    ws.onclose = (ev) => {
      console.warn("[ws] bağlantı kapandı:", WS_URL, ev.code, ev.reason || "");
      setBadge("disconnected", "DISCONNECTED");
      clearOfferTimer();
      if (activeTransfer) {
        onTransferError(new Error(`WebSocket bağlantısı kapandı (kod=${ev.code}).`));
      }
      scheduleReconnect();
    };
  }

  // PC panel identity: stable per browser (localStorage), NOT a paired phone.
  function pcIdentity() {
    const KEY = "meshdrop_pc_id";
    let id = localStorage.getItem(KEY);
    if (!id) {
      const b = crypto.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40; // version 4
      b[8] = (b[8] & 0x3f) | 0x80; // variant
      const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
      id = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
      localStorage.setItem(KEY, id);
    }
    return id;
  }

  // ---------------------------------------------- M2 Noise handshake

  async function startNoiseHandshake(deviceId) {
    console.log("[M2] starting Noise handshake for", deviceId);

    // M2.1: libsodium hazır olmadan kripto kullanma
    await readyPromise;

    noiseState.deviceId = deviceId;
    noiseState.phase = PHASE_INIT;
    // M2.1: reconnect = new session — reset all per-session state
    noiseState.serverEphPub = null;
    noiseState.sasCode = null;
    noiseState.sendKey = null;
    noiseState.recvKey = null;
    noiseState.sendNonceCounter = 0;
    noiseState.recvNonceCounter = 0;

    // Generate client ephemeral keypair (X25519: 32 random bytes + scalarmult_base)
    const ephPriv = sodium.randombytes_buf(32);
    noiseState.clientEphPriv = ephPriv;
    noiseState.clientEphPub = sodium.crypto_scalarmult_base(ephPriv);

    // Generate client static keypair (X25519: 32 random bytes + scalarmult_base)
    const staticPriv = sodium.randombytes_buf(32);
    noiseState.clientStaticPriv = staticPriv;
    noiseState.clientStaticPub = sodium.crypto_scalarmult_base(staticPriv);

    // Send key_exchange message
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      console.error("[M2] WS not open, cannot start handshake");
      return;
    }
    ws.send(JSON.stringify({
      type: "key_exchange",
      client_eph_pub: sodium.to_base64(noiseState.clientEphPub, sodium.base64_variants.ORIGINAL),
    }));

    noiseState.phase = PHASE_KEY_EXCHANGE;
  }

  function handleKeyExchangeResponse(msg) {
    console.log("[M2] received key_exchange_response");
    noiseState.serverEphPub = sodium.from_base64(
      msg.server_eph_pub,
      sodium.base64_variants.ORIGINAL
    );

    // Now send sas_confirm with client static pubkey
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      console.error("[M2] WS not open, cannot send sas_confirm");
      return;
    }
    ws.send(JSON.stringify({
      type: "sas_confirm",
      client_static_pub: sodium.to_base64(noiseState.clientStaticPub, sodium.base64_variants.ORIGINAL),
    }));

    noiseState.phase = PHASE_SAS_PENDING;
  }

  function handleSasConfirm(msg) {
    console.log("[M2] received sas_confirm, code:", msg.code);
    noiseState.sasCode = msg.code;

    // M2.1: derive sendKey/recvKey from transcript hash
    // Client sendKey = SHA256(transcript_hash + "send") → server decrypts with this
    // Client recvKey = SHA256(transcript_hash + "recv") → server encrypts with this
    // Direction: client send → server recv, server send → client recv
    try {
      // Build transcript: PROTOCOL_NAME + client_eph_pub + server_eph_pub + server_static_pub + client_static_pub
      const protocolName = new TextEncoder().encode("Noise_XX_25519_ChaChaPoly_SHA256");

      // Verify we have all required pubkeys
      if (!noiseState.clientEphPub || !noiseState.serverEphPub || !noiseState.clientStaticPub) {
        throw new Error("Missing required public keys for transcript");
      }
      if (!msg.server_static_pub) {
        throw new Error("Server did not send server_static_pub");
      }

      const serverStaticPub = sodium.from_base64(msg.server_static_pub, sodium.base64_variants.ORIGINAL);

      const transcript = new Uint8Array(
        protocolName.length + 32 + 32 + 32 + 32
      );
      transcript.set(protocolName, 0);
      transcript.set(noiseState.clientEphPub, protocolName.length);
      transcript.set(noiseState.serverEphPub, protocolName.length + 32);
      transcript.set(serverStaticPub, protocolName.length + 64);
      transcript.set(noiseState.clientStaticPub, protocolName.length + 96);

      const transcriptHash = window.sha256Bytes(transcript);

      // Derive split keys (client perspective: send = SHA256(hash+"send"), recv = SHA256(hash+"recv"))
      const sendTag = new TextEncoder().encode("send");
      const recvTag = new TextEncoder().encode("recv");

      const sendInput = new Uint8Array(transcriptHash.length + sendTag.length);
      sendInput.set(transcriptHash, 0);
      sendInput.set(sendTag, transcriptHash.length);
      noiseState.sendKey = window.sha256Bytes(sendInput);

      const recvInput = new Uint8Array(transcriptHash.length + recvTag.length);
      recvInput.set(transcriptHash, 0);
      recvInput.set(recvTag, transcriptHash.length);
      noiseState.recvKey = window.sha256Bytes(recvInput);

      console.log("[M2] derived sendKey/recvKey from transcript");
    } catch (e) {
      console.error("[M2] failed to derive keys:", e);
      alert("Key türetme hatası: " + e.message);
      return;
    }

    // Show SAS code to user for confirmation
    showSasDialog(msg.code, noiseState.deviceId);
  }

  function showSasDialog(code, deviceId) {
    const confirmed = confirm(
      `Güvenlik kodu: ${code}\n\n` +
      `Bu kod diğer cihazda da aynı olmalı.\n` +
      `Eşleşmeyi onaylıyor musun?`
    );

    if (confirmed) {
      confirmHandshake(deviceId, code, false);
    } else {
      // User rejected — close connection
      ws.close(4002, "sas_rejected");
    }
  }

  async function confirmHandshake(deviceId, code, acceptTofuChange) {
    try {
      const r = await fetch("/api/pair/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          device_id: deviceId,
          sas_code: code,
          accept_tofu_change: acceptTofuChange,
        }),
      });

      if (!r.ok) {
        const err = await r.json();
        console.error("[M2] confirm failed:", err);
        alert("Handshake onaylanamadı: " + (err.error || r.status));
      }
    } catch (e) {
      console.error("[M2] confirm error:", e);
      alert("Handshake onaylama hatası: " + e.message);
    }
  }

  function handleTofuMismatch(msg) {
    console.log("[M2] TOFU mismatch detected");
    noiseState.phase = PHASE_TOFU_PENDING;

    const accepted = confirm(
      `BU CİHAZ DAHA ÖNCE FARKLI BİR KEY İLE EŞLEŞMİŞ.\n\n` +
      `Eski key: ${msg.old_key.substring(0, 16)}...\n` +
      `Yeni key: ${msg.new_key.substring(0, 16)}...\n\n` +
      `Key değişikliğini kabul ediyor musun?\n` +
      `(Hayır = bağlantı reddedilecek)`
    );

    if (accepted) {
      // Re-send sas_confirm with accept_tofu_change flag via POST
      confirmHandshake(noiseState.deviceId, noiseState.sasCode, true);
    } else {
      ws.close(4002, "tofu_rejected");
    }
  }

  function handleHandshakeComplete(msg) {
    console.log("[M2] handshake complete for", msg.device_id);
    noiseState.phase = PHASE_CONFIRMED;

    // Start encrypted echo test
    startEchoTest();
  }

  async function startEchoTest() {
    console.log("[M2] starting echo test");

    // M2.1: encrypt with sendKey, use sendNonceCounter
    if (!noiseState.sendKey) {
      console.error("[M2] sendKey not set, cannot encrypt echo");
      return;
    }

    const plaintext = new TextEncoder().encode("MeshDrop M2 echo test!");
    // M2.1: 12-byte nonce: 4 zero bytes + 8-byte LE counter
    const nonce = new Uint8Array(12);
    // Write counter as little-endian 8 bytes at offset 4
    for (let i = 0; i < 8; i++) {
      nonce[4 + i] = (noiseState.sendNonceCounter >> (i * 8)) & 0xff;
    }

    const ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(
      plaintext,
      null, // no additional data
      null, // secret_nonce (unused in IETF variant)
      nonce,
      noiseState.sendKey
    );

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
    console.log("[M2] received echo_response");

    // M2.1: decrypt with recvKey, use recvNonceCounter
    if (!noiseState.recvKey) {
      console.error("[M2] recvKey not set, cannot decrypt echo");
      return;
    }

    try {
      const ciphertext = sodium.from_base64(msg.ciphertext, sodium.base64_variants.ORIGINAL);
      // M2.1: 12-byte nonce: 4 zero bytes + 8-byte LE counter
      const nonce = new Uint8Array(12);
      // Write counter as little-endian 8 bytes at offset 4
      for (let i = 0; i < 8; i++) {
        nonce[4 + i] = (noiseState.recvNonceCounter >> (i * 8)) & 0xff;
      }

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
      alert("Echo testi başarılı! Mesaj: " + text);
    } catch (e) {
      console.error("[M2] echo decrypt failed:", e);
      alert("Echo çözme hatası: " + e.message);
    }
  }

  // ---------------------------------------------- init

  // ---------------------------------------------- M3.0b File transfer

  let activeTransfer = null;

  function sendTransferFrame(frame, targetDeviceId) {
    const f = { ...frame };
    if (targetDeviceId) f.to_device_id = targetDeviceId;
    f.from_device_id = pcIdentity();
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const err = new Error("WebSocket bağlantısı açık değil (readyState=" + (ws ? ws.readyState : "null") + ").");
      onTransferError(err);
      return false;
    }
    ws.send(JSON.stringify(f));
    return true;
  }

  function updateProgress(loaded, total) {
    const bar = document.getElementById("transfer-progress");
    const pct = document.getElementById("transfer-pct");
    if (!bar || !pct) return;
    const pctVal = total ? Math.round((loaded / total) * 100) : 0;
    bar.style.width = pctVal + "%";
    pct.textContent = pctVal + "%";
  }

  function setTransferInfo(text) {
    const info = document.getElementById("transfer-info");
    if (info) info.textContent = text;
  }

  function showIncomingTransfer(show) {
    const panel = document.getElementById("incoming-transfer");
    if (!panel) return;
    panel.style.display = show ? "block" : "none";
  }

  function showTransferCard(show) {
    const card = document.getElementById("transfer-card");
    if (!card) return;
    // Keep transfer card accessible so users can send files without DevTools.
    card.style.display = "block";
    if (!show) showIncomingTransfer(false);
  }

  function handleIncomingOffer(msg) {
    try {
      activeTransfer = new Transfer({
        onSend: (m) => sendTransferFrame(m, msg.from_device_id),
        onProgress: (loaded, total) => updateProgress(loaded, total),
        onComplete: (result) => onTransferComplete(result),
        onError: (err) => onTransferError(err),
      });
      activeTransfer.onOffer(msg);
    } catch (e) {
      console.error("[M3] handleIncomingOffer failed:", e);
      onTransferError(e);
      return;
    }

    const detail = document.getElementById("transfer-info-detail");
    const acceptBtn = document.getElementById("transfer-accept");
    const rejectBtn = document.getElementById("transfer-reject");
    const label = msg.file_name + " (" + Math.round(msg.file_size / 1024) + " KB) — kabul ediyor musunuz?";
    if (detail) detail.textContent = label;
    setTransferInfo(label);
    showTransferCard(true);
    showIncomingTransfer(true);
    if (acceptBtn) {
      acceptBtn.disabled = false;
      acceptBtn.onclick = () => {
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          onTransferError(new Error("WebSocket bağlantısı açık değil."));
          return;
        }
        try {
          activeTransfer.accept();
          acceptBtn.disabled = true;
          if (rejectBtn) rejectBtn.disabled = true;
          setTransferInfo(msg.file_name + " alınıyor...");
        } catch (e) {
          console.error("[M3] accept failed:", e);
          onTransferError(e);
        }
      };
    }
    if (rejectBtn) {
      rejectBtn.disabled = false;
      rejectBtn.onclick = () => {
        try {
          if (activeTransfer && ws && ws.readyState === WebSocket.OPEN) {
            activeTransfer.reject("user_rejected");
          }
        } catch (e) {
          console.error("[M3] reject failed:", e);
        }
        showIncomingTransfer(false);
        setTransferInfo("Transfer reddedildi: " + msg.file_name);
        activeTransfer = null;
      };
    }
  }

  function handleTransferAccept(msg) {
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    clearOfferTimer();
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      onTransferError(new Error("WebSocket bağlantısı açık değil, parçalar gönderilemedi."));
      return;
    }
    activeTransfer.state = Transfer.STATE_TRANSFERRING;
    setTransferInfo(activeTransfer.file_name + " aktarılıyor...");
    activeTransfer.sendAll();
  }

  function handleTransferReject(msg) {
    if (!activeTransfer) return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    clearOfferTimer();
    onTransferError(new Error(msg.reason || "reddedildi"));
  }

  function handleTransferChunk(msg) {
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    activeTransfer.onChunk(msg);
  }

  function handleTransferComplete(msg) {
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const result = activeTransfer.onComplete(msg);
    if (result) onTransferComplete(result);
  }

  function handleTransferAbort(msg) {
    if (!activeTransfer) return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    onTransferError(new Error(msg.reason || "peer aborted"));
  }

  function resetTransferUi() {
    updateProgress(0, 1);
    const sendBtn = document.getElementById("btn-send-file");
    const acceptBtn = document.getElementById("transfer-accept");
    const rejectBtn = document.getElementById("transfer-reject");
    if (sendBtn) sendBtn.disabled = false;
    if (acceptBtn) acceptBtn.disabled = false;
    if (rejectBtn) rejectBtn.disabled = false;
  }

  function clearOfferTimer() {
    if (offerTimer) {
      clearTimeout(offerTimer);
      offerTimer = null;
    }
  }

  function onTransferComplete(result) {
    clearOfferTimer();
    showIncomingTransfer(false);
    resetTransferUi();
    const mime = activeTransfer ? activeTransfer.mime_type : "application/octet-stream";
    if (activeTransfer && activeTransfer.direction === "recv") {
      const blob = new Blob([result.data], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = result.file_name;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }
    setTransferInfo("Transfer tamamlandı: " + result.file_name);
    alert("Transfer tamamlandı: " + result.file_name);
    activeTransfer = null;
  }

  function onTransferError(err) {
    clearOfferTimer();
    showIncomingTransfer(false);
    resetTransferUi();
    const msg = err && err.message ? err.message : String(err);
    setTransferInfo("Transfer hatası: " + msg);
    alert("Transfer hatası: " + msg);
    activeTransfer = null;
  }

  async function sendFile(file, targetDeviceId) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const err = new Error("WebSocket bağlantısı açık değil. Önce bağlantının kurulmasını bekleyin.");
      onTransferError(err);
      return;
    }
    const sendBtn = document.getElementById("btn-send-file");
    try {
      clearOfferTimer();
      if (sendBtn) sendBtn.disabled = true;
      updateProgress(0, 1);
      showTransferCard(true);
      setTransferInfo(file.name + " gönderiliyor (alıcı onayı bekleniyor)...");

      const ab = await file.arrayBuffer();
      const bytes = new Uint8Array(ab);
      const fileObj = {
        data: bytes,
        name: file.name,
        mimeType: file.type || "application/octet-stream",
      };
      activeTransfer = new Transfer({
        onSend: (m) => sendTransferFrame(m, targetDeviceId),
        onProgress: (loaded, total) => updateProgress(loaded, total),
        onComplete: (result) => onTransferComplete(result),
        onError: (err) => onTransferError(err),
      });
      const sentTransferId = activeTransfer.sendOffer(fileObj);
      if (activeTransfer && sentTransferId) {
        offerTimer = setTimeout(() => {
          if (
            activeTransfer &&
            activeTransfer.direction === "send" &&
            activeTransfer.state === Transfer.STATE_OFFERING
          ) {
            onTransferError(
              new Error("Alıcıdan yanıt alınamadı (30 sn zaman aşımı). Hedef cihazın ana sayfada (/) açık ve bağlı olduğundan emin olun.")
            );
          }
        }, OFFER_TIMEOUT_MS);
      }
    } catch (e) {
      console.error("[M3] sendFile failed:", e);
      onTransferError(e);
    }
  }

  // M3.0b: dosya gönder butonu
  const fileInput = document.getElementById("file-input");
  const btnSendFile = document.getElementById("btn-send-file");
  if (btnSendFile) {
    btnSendFile.addEventListener("click", async () => {
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        onTransferError(new Error("WebSocket bağlantısı açık değil."));
        return;
      }
      if (!fileInput || !fileInput.files.length) {
        alert("Bir dosya seçin.");
        return;
      }
      const targetSelect = document.getElementById("target-device");
      const targetId = targetSelect ? targetSelect.value : "";
      if (!targetId) {
        alert("Bir hedef cihaz seçin.");
        return;
      }
      try {
        await sendFile(fileInput.files[0], targetId);
      } catch (e) {
        console.error("[M3] btn-send-file error:", e);
        onTransferError(e);
      }
    });
  }

  refreshPairing();
  loadDevices();
  connect();
})();