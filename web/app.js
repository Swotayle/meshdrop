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
  let lastResumeAt = 0;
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
      // Bağlantı geri geldiğinde beklemedeki çerçeveleri ve aktif aktarımları
      // kaldığı parçasından devam ettir.
      resumeStalledTransfers();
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
        // Hedef cihaz yeniden çevrimiçi olduysa bekleyen aktarımları devam ettir.
        const hasPending = (activeTransfer && (activeTransfer.state === "offering" || activeTransfer.state === "transferring")) ||
          batchQueue.some((i) => i.status === "sending" || i.status === "queued") ||
          Array.from(incomingTransfers.values()).some((e) => e && e.accepted && e.transfer && e.transfer.state === "transferring");
        if (hasPending) {
          const targetOnline = (activeTransfer && activeTransfer._peerId && onlineSet.has(activeTransfer._peerId)) ||
            batchQueue.some((i) => (i.status === "sending" || i.status === "queued") && onlineSet.has(i.peerId)) ||
            Array.from(incomingTransfers.values()).some((e) => e && e.accepted && onlineSet.has(e.peerId));
          if (targetOnline) {
            resumeStalledTransfers();
          }
        }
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
      } else if (msg.type === "file_ack") {
        handleTransferFileAck(msg);
      } else if (msg.type === "file_resume") {
        handleTransferFileResume(msg);
      } else if (msg.type === "file_resume_info") {
        handleTransferFileResumeInfo(msg);
      } else if (msg.type === "error") {
        if (msg.error === "target_offline") {
          const hasActive = (activeTransfer && (activeTransfer.state === "offering" || activeTransfer.state === "transferring")) ||
            batchQueue.some((i) => i.status === "sending");
          if (hasActive) {
            console.warn("[M3] target_offline: aktarım beklemede tutuldu", msg.transfer_id || "");
            setTransferInfo("Hedef cihaz geçici olarak çevrimdışı, bağlanması bekleniyor…");
          } else {
            onTransferError(new Error("Hedef cihaz çevrimdışı (target_offline)."));
          }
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
      setBadge("disconnected", "BAĞLANTI KOPTU, yeniden bağlanılıyor…");
      clearOfferTimer();
      // Aktif aktarımları bağlantı kopması sonucu TAMAMEN İPTAL ETME.
      // Sink'leri temizleme, activeTransfer'ı sıfırlama (onTransferError çağırma).
      // Yalnızca beklemeye al; yeniden bağlanıldığı zaman kaldığı parçadan devam eder.
      if (activeTransfer) {
        setTransferInfo("Bağlantı koptu, aktarım beklemede: " + (activeTransfer.file_name || "dosya"));
      }
      // Gelen aktarımların donma zamanlayıcılarını durdur (yeniden bağlanınca sıfırlanacak).
      for (const entry of incomingTransfers.values()) {
        clearEntryStallTimer(entry);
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

  // ---------------------------------------------- M5 batch transfer queue
  const BATCH_CONCURRENCY = 2;
  let batchQueue = [];   // {id, file, rel_path, status, transfer_id, progress, error, transfer, peerId, cancelled}
  let batchRunning = 0;
  let batchStopped = false;

  function uuidv4() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

  function normalizeRelPath(file) {
    const rp = (file && file.webkitRelativePath) || "";
    const cleaned = rp.replace(/^\/+/, "").replace(/\/+$/, "");
    return cleaned || file.name;
  }

  function batchItemIndex(id) {
    return batchQueue.findIndex((i) => i.id === id);
  }

  function renderBatchQueue() {
    const wrap = document.getElementById("batch-queue");
    const list = document.getElementById("batch-queue-list");
    if (!wrap || !list) return;
    const active = batchQueue.filter((i) => i.status === "queued" || i.status === "sending");
    const done = batchQueue.filter((i) => i.status === "completed");
    if (batchQueue.length === 0) {
      wrap.style.display = "none";
      list.innerHTML = "";
      return;
    }
    wrap.style.display = "";
    list.innerHTML = "";
    const renderItem = (i) => {
      const li = document.createElement("li");
      li.className = "batch-item";
      li.dataset.id = i.id;

      const name = document.createElement("div");
      name.className = "batch-name";
      name.textContent = i.rel_path;
      li.appendChild(name);

      const wrapP = document.createElement("div");
      wrapP.className = "batch-progress-wrap";
      const bar = document.createElement("div");
      bar.className = "batch-progress-bar";
      const fill = document.createElement("div");
      fill.className = "batch-progress-fill";
      fill.style.width = i.progress + "%";
      bar.appendChild(fill);
      const pct = document.createElement("span");
      pct.className = "batch-pct";
      pct.textContent = i.progress + "%";
      wrapP.appendChild(bar);
      wrapP.appendChild(pct);
      li.appendChild(wrapP);

      const status = document.createElement("span");
      status.className = "batch-status muted";
      status.textContent = {
        queued: "kuyruqda",
        sending: "gönderiliyor",
        completed: "tamamlandı",
        failed: "hata: " + (i.error || ""),
        cancelled: "iptal edildi",
      }[i.status] || i.status;
      li.appendChild(status);

      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn small danger";
      cancel.textContent = "İptal";
      cancel.addEventListener("click", () => cancelBatchItem(i.id));
      if (i.status !== "queued" && i.status !== "sending") cancel.style.display = "none";
      li.appendChild(cancel);

      list.appendChild(li);
    };
    for (const i of [...active, ...done]) renderItem(i);
  }

  function enqueueFiles(fileList, targetDeviceId) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;
    for (const file of files) {
      batchQueue.push({
        id: uuidv4(),
        file: file,
        rel_path: normalizeRelPath(file),
        status: "queued",
        transfer_id: null,
        progress: 0,
        error: null,
        transfer: null,
        peerId: targetDeviceId,
        cancelled: false,
      });
    }
    renderBatchQueue();
    pumpBatch();
  }

  function pumpBatch() {
    if (batchStopped) return;
    while (batchRunning < BATCH_CONCURRENCY) {
      const item = batchQueue.find((i) => i.status === "queued" && !i.cancelled);
      if (!item) break;
      batchRunning += 1;
      startBatchItem(item); // fire-and-forget; decrements batchRunning on done
    }
    renderBatchQueue();
  }

  async function startBatchItem(item) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      failBatchItem(item, "WebSocket bağlantısı açık değil.");
      return;
    }
    item.status = "sending";
    renderBatchQueue();
    let transfer = null;
    try {
      transfer = new Transfer({
        onSend: (m) => {
          const out = (m && m.type === "offer") ? { ...m, supports: M4_SUPPORTS } : m;
          return sendTransferFrame(out, item.peerId);
        },
        onProgress: (loaded, total) => {
          item.progress = total ? Math.round((loaded / total) * 100) : 0;
          renderBatchQueue();
        },
        supportsAck: true,
        window: M4_WINDOW,
        bufferedAmountThreshold: M4_BUFFERED_THRESHOLD,
        getBufferedAmount: () => (ws ? ws.bufferedAmount : 0),
        onComplete: (result) => {
          finishBatchItem(item, "completed");
        },
        onError: (err) => {
          failBatchItem(item, err && err.message ? err.message : String(err));
        },
      });
      item.transfer = transfer;
      transfer._peerId = item.peerId;
      const offer = await Promise.resolve(
        transfer.sendOffer({
          data: item.file,
          name: item.file.name,
          mimeType: item.file.type || "application/octet-stream",
          rel_path: item.rel_path,
        })
      );
      item.transfer_id = offer && offer.transfer_id ? offer.transfer_id : null;
      await pumpItem(transfer, item);
      if (item.status === "sending") {
        // Pump ended without explicit complete/fail (e.g. interrupted).
        finishBatchItem(item, transfer.state === "completed" ? "completed" : "failed");
      }
    } catch (e) {
      failBatchItem(item, e && e.message ? e.message : String(e));
    }
  }

  async function pumpItem(transfer, item) {
    let offerStartedAt = Date.now();
    while (item.status === "sending" && !item.cancelled) {
      if (transfer.state === "completed" || transfer.state === "aborted" || transfer.state === "failed" || transfer.state === "invalid") {
        break;
      }
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        // Bağlantı kopmuşsa gönderimi hemen başarısız İLME, yeniden bağlanılmasını bekle.
        // Offline sürede 45 sn offer zaman aşımı sayacını ilerletme.
        await sleep(250);
        offerStartedAt += 250;
        continue;
      }
      if (transfer.state === "offering") {
        if (Date.now() - offerStartedAt > 45000) {
          failBatchItem(item, "Zaman aşımı: alıcıdan onay gelmedi.");
          return;
        }
        await sleep(25);
        continue;
      }
      const inFlight = transfer._nextIndex - transfer._ackedUpTo - 1;
      if (transfer._supportsAck && (inFlight >= M4_WINDOW || ws.bufferedAmount >= M4_BUFFERED_THRESHOLD)) {
        await sleep(25);
        continue;
      }
      const frame = await Promise.resolve(transfer.sendNextChunk());
      if (frame === null) {
        if (transfer.state === "completed") {
          finishBatchItem(item, "completed");
          return;
        }
        if (transfer.state === "offering" || transfer.state === "transferring") {
          await sleep(25);
          continue;
        }
        break;
      }
      await sleep(0);
    }
    if (item.status === "sending") {
      finishBatchItem(item, transfer.state === "completed" ? "completed" : "failed");
    }
  }

  function finishBatchItem(item, status) {
    if (item.status === "completed" || item.status === "failed" || item.status === "cancelled") return;
    item.status = status;
    if (status === "completed") item.progress = 100;
    batchRunning = Math.max(0, batchRunning - 1);
    cleanupTransferSink(item.transfer);
    item.transfer = null;
    renderBatchQueue();
    pumpBatch();
  }

  function failBatchItem(item, message) {
    if (item.status === "completed" || item.status === "failed" || item.status === "cancelled") return;
    item.status = "failed";
    item.error = message || "gönderim hatası";
    batchRunning = Math.max(0, batchRunning - 1);
    cleanupTransferSink(item.transfer);
    item.transfer = null;
    renderBatchQueue();
    pumpBatch();
  }

  function cancelBatchItem(id) {
    const idx = batchItemIndex(id);
    if (idx === -1) return;
    const item = batchQueue[idx];
    item.cancelled = true;
    if (item.transfer) {
      try { item.transfer.abort("user_cancelled"); } catch {}
      cleanupTransferSink(item.transfer);
      item.transfer = null;
    }
    if (item.status === "queued" || item.status === "sending") {
      item.status = "cancelled";
      batchRunning = Math.max(0, batchRunning - 1);
    }
    // send abort frame to peer if we had an offer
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
    renderBatchQueue();
    pumpBatch();
  }

  function cancelAllBatch() {
    batchStopped = true;
    for (const item of batchQueue) {
      if (item.status === "queued" || item.status === "sending") {
        cancelBatchItem(item.id);
      }
    }
    // allow a fresh batch after current cancels settle
    setTimeout(() => { batchStopped = false; pumpBatch(); }, 300);
  }

  function resetBatchQueue() {
    batchQueue = [];
    batchRunning = 0;
    batchStopped = false;
    renderBatchQueue();
  }

  async function sendTransferFrame(frame, targetDeviceId) {
    const f = { ...frame };
    if (targetDeviceId) f.to_device_id = targetDeviceId;
    f.from_device_id = pcIdentity();
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const errMsg = "WebSocket bağlantısı açık değil (readyState=" + (ws ? ws.readyState : "null") + "). çerçeve beklemeye alındı: " + (f && f.type);
      console.warn("[M3] /app sendTransferFrame queued:", errMsg);
      // Transfer'i sıfırlama / onTransferError çaşma. Çerçeveyi beklemeye al,
      // ws açık olduğunda appFlushSendWaitQueue ile gönder.
      return appEnqueueSendWait(f, targetDeviceId);
    }
    try {
      ws.send(JSON.stringify(f));
      return true;
    } catch (e) {
      console.error("[M3] /app sendTransferFrame send error:", e);
      return appEnqueueSendWait(f, targetDeviceId);
    }
  }

// Bir transfer'ın offer çerçevesini yeniden gönder (WS kopması sonrası senkronizasyon için).
// Transfer nesnesinin kendi durumunu bozmadan sadece oferta çerçevesini yollar.
function sendOfferFrame(transfer, targetDeviceId) {
  if (!transfer || !transfer.transfer_id) return false;
  const offer = {
    type: "offer",
    transfer_id: transfer.transfer_id,
    file_name: transfer.file_name || "dosya",
    rel_path: transfer.rel_path || transfer.file_name || "dosya",
    file_size: transfer.file_size || 0,
    chunk_count: transfer.chunk_count || 0,
    sha256: transfer.sha256 || null,
    mime_type: transfer.mime_type || "application/octet-stream",
    ts: transfer.ts || Date.now(),
    supports: transfer._supportsAck ? ["ack", "resume"] : [],
  };
  return sendTransferFrame(offer, targetDeviceId);
}

// Bağlantı kesildiği zaman beklemeye alınan aktif aktarımları, yeniden bağlanıldığında
// kaldığı parçadan devam ettirir. M4 ACK/onay penceresi zaten gitmeyen parçaları takip eder;
// burada yalnızca sunucu/istemci tarafını yeniden senkronize etmek için offer/accept'i tekrar yollar.
function resumeStalledTransfers() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  const now = Date.now();
  if (now - lastResumeAt < 800) {
    appFlushSendWaitQueue();
    return;
  }
  lastResumeAt = now;

  // ws kapalı iken birikmiş (düşürülmeyen) çerçeveleri önce sırayla gönder.
  appFlushSendWaitQueue();

  // 1) Tekli/aktif gönderim transferi (direction === "send")
  if (activeTransfer && activeTransfer.direction === "send") {
    const t = activeTransfer;
    if (t.state === "offering" || t.state === "transferring") {
      // Gönderici hâlâ onay beliyorsa veya parçalar devam ediyorsa offer'ı tekrar yalıyor.
      // Alıcı tarafındaki transfer zaten haritada ve offer'ı sıfırlamıyor (duplicate guard),
      // ancak offer'ı tekrar alıp accept'i yeniden gönderebilir.
      sendOfferFrame(t, t._peerId);
      if (t.state === "transferring" && !sendPumpActive) {
        pumpSendChunks();
      }
    }
  }

  // 2) Batch kuyruğundaki "sending" öğeleri: pombaları (pumpItem) zaten ws açık olunca
  // devam eder; sadece offer'ı tekrar göndererek alıcıyı uyandır.
  for (const item of batchQueue) {
    if (item.status === "sending" && item.transfer && item.peerId) {
      sendOfferFrame(item.transfer, item.peerId);
      // pumpItem zaten döngüde ws açıkça bekliyor; burada tekrar çağırmaya gerek yok.
    }
  }

  // 3) Gelen aktarımlar: eksik parça varsa alıcı tarafından file_resume ile devam istemesi.
  for (const entry of incomingTransfers.values()) {
    const t = entry && entry.transfer;
    if (!t || t.direction !== "recv") continue;
    if (entry.accepted && t.state === "transferring" && t._received < t.chunk_count) {
      // Eksik parça listesini iste (M4 resume). Göndericinin onFileResumeInfo'dan devam eder.
      try {
        sendTransferFrame({ type: "file_resume", transfer_id: t.transfer_id, ts: Date.now() }, entry.peerId);
      } catch {}
      // Donma zamanlayıcısını yeniden başlat.
      clearEntryStallTimer(entry);
      entry._stallTimer = setTimeout(() => {
        if (entry.transfer && entry.transfer._received === 0 && !entry.userRejected &&
            (entry.transfer.state === "transferring" || entry.transfer.state === "receiving" || entry.transfer.state === "idle")) {
          onIncomingEntryError(entry, new Error("Zaman aşımı: karşı taraftan veri gelmedi."));
        }
      }, 30000);
    }
  }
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

  function showTransferCard(show) {
    const card = document.getElementById("transfer-card");
    if (!card) return;
    // Keep transfer card accessible so users can send files without DevTools.
    card.style.display = "block";
    if (!show) setTransferPanelIdle();
  }

  // Tekil UI durumları. Her durumda yalnızca ilgili kontroller görünür,
  // tekil ilerleme çubuğu ve tekil durum metni kullanılır.
  function setTransferPanelIdle() {
    const sendSection = document.getElementById("send-section");
    const incomingPanel = document.getElementById("incoming-panel");
    const progressWrap = document.getElementById("transfer-progress-wrap");
    const acceptBtn = document.getElementById("transfer-accept");
    const rejectBtn = document.getElementById("transfer-reject");
    const cancelBtn = document.getElementById("transfer-cancel");
    const sendActions = document.getElementById("send-actions");
    if (sendSection) sendSection.style.display = "";
    if (incomingPanel) incomingPanel.style.display = "none";
    if (sendActions) sendActions.style.display = "flex";
    if (acceptBtn) { acceptBtn.style.display = "inline-block"; acceptBtn.disabled = false; }
    if (rejectBtn) { rejectBtn.style.display = "inline-block"; rejectBtn.disabled = false; }
    if (cancelBtn) cancelBtn.style.display = "none";
    if (progressWrap) progressWrap.style.display = "none";
    updateProgress(0, 1);
  }

  function showIncomingPending() {
    const sendSection = document.getElementById("send-section");
    const incomingPanel = document.getElementById("incoming-panel");
    const progressWrap = document.getElementById("transfer-progress-wrap");
    const acceptBtn = document.getElementById("transfer-accept");
    const rejectBtn = document.getElementById("transfer-reject");
    const cancelBtn = document.getElementById("transfer-cancel");
    const sendActions = document.getElementById("send-actions");
    if (sendSection) sendSection.style.display = "none";      // gönder kontrolleri gizli
    if (incomingPanel) incomingPanel.style.display = "";      // gelen panel görünür
    if (sendActions) sendActions.style.display = "none";
    if (acceptBtn) { acceptBtn.style.display = "inline-block"; acceptBtn.disabled = false; }
    if (rejectBtn) { rejectBtn.style.display = "inline-block"; rejectBtn.disabled = false; }
    if (cancelBtn) cancelBtn.style.display = "none";          // iptal gizli (pending)
    if (progressWrap) progressWrap.style.display = "none";    // 0% çubuğu gizli (pending)
    updateProgress(0, 1);
  }

  function showIncomingReceiving() {
    const detail = document.getElementById("transfer-info-detail");
    const acceptBtn = document.getElementById("transfer-accept");
    const rejectBtn = document.getElementById("transfer-reject");
    const cancelBtn = document.getElementById("transfer-cancel");
    const progressWrap = document.getElementById("transfer-progress-wrap");
    if (detail) { detail.textContent = ""; detail.style.display = "none"; } // onay metni temizle/gizle
    if (acceptBtn) acceptBtn.style.display = "none";          // gizli, sadece disabled değil
    if (rejectBtn) rejectBtn.style.display = "none";
    if (cancelBtn) cancelBtn.style.display = "inline-block";  // yalnızca iptal görünür
    if (progressWrap) progressWrap.style.display = "flex";    // çubuğu göster
  }

  function showSending() {
    const sendSection = document.getElementById("send-section");
    const incomingPanel = document.getElementById("incoming-panel");
    const sendActions = document.getElementById("send-actions");
    const progressWrap = document.getElementById("transfer-progress-wrap");
    if (sendSection) sendSection.style.display = "none";      // gönder kontrolleri gizli
    if (incomingPanel) incomingPanel.style.display = "none";
    if (sendActions) sendActions.style.display = "none";
    if (progressWrap) progressWrap.style.display = "flex";    // aktif yükleme çubuğu
  }

  const M4_SUPPORTS = ["ack", "resume"];
  const M4_WINDOW = 32;
  const M4_BUFFERED_THRESHOLD = 4 * 1024 * 1024;
  let sendPumpActive = false;

// Gönderim çerçevelerinin ws kapalı iken düşmemesi için bekleme kuyruğu (/app).
// sendTransferFrame (readyState !== OPEN) çerçeveyi buraya yazar; ws.onopen'de
// appFlushSendWaitQueue ile sırayla tekrar gönderilir. _nextIndex/_ackedUpTo
// transfer nesnesi içinde korunur, chunk kaybolmaz.
let appSendWaitQueue = [];  // {frame, targetDeviceId, resolve}

function appEnqueueSendWait(frame, targetDeviceId) {
  return new Promise((resolve) => {
    appSendWaitQueue.push({ frame, targetDeviceId, resolve });
  });
}

function appFlushSendWaitQueue() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  let entry;
  while ((entry = appSendWaitQueue.shift()) !== undefined) {
    if (entry.frame && entry.frame.type === "offer") {
      // Offer çerçevesi zaten resumeStalledTransfers tarafından yeniden gönderilir;
      // kuyrukta kalıp çift götelemeyeceği için buradan atılır.
      entry.resolve(false);
      continue;
    }
    const f = { ...entry.frame };
    if (entry.targetDeviceId) f.to_device_id = entry.targetDeviceId;
    f.from_device_id = pcIdentity();
    try {
      ws.send(JSON.stringify(f));
      console.log("[app] wait-queue flushed:", f.type, f.transfer_id || "");
      entry.resolve(true);
    } catch (e) {
      appSendWaitQueue.unshift(entry);
      entry.resolve(false);
      break;
    }
  }
}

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
    if (typeof Transfer !== "function") return undefined;
    try {
      if (typeof Transfer.IndexedDbSink === "function" && typeof indexedDB !== "undefined") {
        return new Transfer.IndexedDbSink();
      }
      if (typeof Transfer.PartialFileSink === "function" && typeof window.showSaveFilePicker === "function") {
        return new Transfer.PartialFileSink();
      }
      if (typeof Transfer.MemorySink === "function") {
        return new Transfer.MemorySink();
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

  // Per-transfer_id incoming state map so concurrent offers never clobber each other.
  const incomingTransfers = new Map();

  function getOrCreateIncomingList() {
    const panel = document.getElementById("incoming-panel");
    if (!panel) return null;
    let list = document.getElementById("incoming-list");
    if (!list) {
      list = document.createElement("div");
      list.id = "incoming-list";
      list.style.display = "flex";
      list.style.flexDirection = "column";
      list.style.gap = "10px";
      list.style.width = "100%";
      panel.appendChild(list);
    }
    initIncomingBulkControls();
    return list;
  }

  let autoAcceptSession = false;

  function initIncomingBulkControls() {
    const acceptAllBtn = document.getElementById("btn-accept-all");
    if (acceptAllBtn && !acceptAllBtn.dataset.bound) {
      acceptAllBtn.dataset.bound = "1";
      acceptAllBtn.addEventListener("click", acceptAllIncoming);
    }
    const autoCb = document.getElementById("auto-accept-session");
    if (autoCb && !autoCb.dataset.bound) {
      autoCb.dataset.bound = "1";
      autoCb.addEventListener("change", () => {
        autoAcceptSession = !!autoCb.checked;
        if (autoAcceptSession) acceptAllIncoming();
        updateIncomingBulkBar();
      });
    }
  }

  function updateIncomingBulkBar() {
    const bar = document.getElementById("incoming-bulk-actions");
    const acceptAllBtn = document.getElementById("btn-accept-all");
    const autoCb = document.getElementById("auto-accept-session");
    if (autoCb) autoCb.checked = autoAcceptSession;
    let pendingCount = 0;
    for (const entry of incomingTransfers.values()) {
      if (!entry.accepted && !entry.userRejected) pendingCount += 1;
    }
    if (acceptAllBtn) {
      acceptAllBtn.style.display = pendingCount > 0 ? "inline-block" : "none";
      acceptAllBtn.disabled = pendingCount === 0;
      acceptAllBtn.textContent = pendingCount > 1 ? `Tümünü Kabul Et (${pendingCount})` : "Tümünü Kabul Et";
    }
    if (bar) {
      bar.style.display = incomingTransfers.size > 0 ? "flex" : "none";
    }
  }

  function clearEntryStallTimer(entry) {
    if (entry && entry._stallTimer) {
      clearTimeout(entry._stallTimer);
      entry._stallTimer = null;
    }
  }

  function acceptIncomingEntry(entry) {
    if (!entry || entry.accepted || entry.userRejected || !entry.transfer) return false;
    try {
      const acceptFrame = entry.transfer.accept();
      if (!acceptFrame) {
        const errMsg = "Aktarım hazır değil (durum: " + entry.transfer.state + ").";
        entry.statusEl.textContent = "Hata: " + errMsg;
        return false;
      }
      entry.accepted = true;
      entry.acceptBtn.style.display = "none";
      entry.rejectBtn.style.display = "none";
      entry.cancelBtn.style.display = "inline-block";
      const sizeLabel = entry.file_size < 1024 ? entry.file_size + " B" : Math.round(entry.file_size / 1024) + " KB";
      entry.titleEl.textContent = `${entry.file_name} (${sizeLabel})`;
      entry.statusEl.textContent = acceptFrame.pending
        ? "Hazırlanıyor…"
        : (!ws || ws.readyState !== WebSocket.OPEN)
          ? "Kabul bağlantı açılınca gönderilecek…"
          : "Alınıyor…";
      updateIncomingEntryProgress(entry, 0, entry.transfer.chunk_count || 1);
      clearEntryStallTimer(entry);
      entry._stallTimer = setTimeout(() => {
        if (entry.transfer && entry.transfer._received === 0 && !entry.userRejected &&
            (entry.transfer.state === "transferring" || entry.transfer.state === "receiving" || entry.transfer.state === "idle")) {
          onIncomingEntryError(entry, new Error("Zaman aşımı: karşı taraftan veri gelmedi."));
        }
      }, 30000);
      updateIncomingBulkBar();
      return true;
    } catch (e) {
      entry.accepted = false;
      console.error("[M3] accept failed:", e);
      onIncomingEntryError(entry, e);
      return false;
    }
  }

  function acceptAllIncoming() {
    for (const entry of incomingTransfers.values()) {
      if (!entry.accepted && !entry.userRejected) {
        acceptIncomingEntry(entry);
      }
    }
    updateIncomingBulkBar();
  }

  function hideLegacySingleIncomingControls() {
    const detail = document.getElementById("transfer-info-detail");
    const actions = document.getElementById("incoming-actions");
    if (detail) { detail.textContent = ""; detail.style.display = "none"; }
    if (actions) actions.style.display = "none";
  }

  function updateIncomingEntryProgress(entry, loaded, total) {
    if (!entry) return;
    if (loaded > 0) clearEntryStallTimer(entry);
    const pctVal = total && isFinite(total) && total > 0 ? Math.round((loaded / total) * 100) : 0;
    entry.progress = pctVal;
    if (entry.progWrapEl) entry.progWrapEl.style.display = "flex";
    if (entry.progFillEl) {
      entry.progFillEl.style.width = pctVal + "%";
    }
    if (entry.pctEl) entry.pctEl.textContent = pctVal + "%";
  }

  function removeIncomingEntryLater(transferId, delayMs) {
    setTimeout(() => {
      const entry = incomingTransfers.get(transferId);
      if (!entry) return;
      if (entry.cardEl && entry.cardEl.parentNode) {
        entry.cardEl.parentNode.removeChild(entry.cardEl);
      }
      incomingTransfers.delete(transferId);
      updateIncomingBulkBar();
      if (incomingTransfers.size === 0 && !activeTransfer) {
        setTransferPanelIdle();
      }
    }, delayMs);
  }

  function findBatchItemByTransferId(tid) {
    if (!tid) return null;
    return batchQueue.find((i) => i.transfer_id === tid) || null;
  }

  function handleIncomingOffer(msg) {
    const transferId = msg.transfer_id;
    console.log("[M3][pc] offer received:", {
      transfer_id: transferId || "",
      from_device_id: msg.from_device_id || "",
      to_device_id: msg.to_device_id || "",
      pc_device_id: pcIdentity(),
      file_name: msg.file_name || "",
    });
    if (!transferId) {
      console.warn("[M3][pc] offer skipped: missing transfer_id", msg);
      return;
    }
    // Duplicate offer for an already-tracked transfer_id must not reset its UI or state.
    if (incomingTransfers.has(transferId)) {
      console.log("[M3][pc] offer skipped: duplicate transfer_id", transferId);
      // Yalnızca daha önce kullanıcı tarafından kabul edilmiş aktarımın accept'ini
      // tekrarla. RECEIVING durumunda otomatik kabul etmek kullanıcı onayını atlar.
      const entry = incomingTransfers.get(transferId);
      const t = entry && entry.transfer;
      if (entry && entry.accepted && t && t.state === Transfer.STATE_TRANSFERRING) {
        try {
          sendTransferFrame({
            type: "accept",
            transfer_id: t.transfer_id,
            supports: t._supportsAck ? ["ack", "resume"] : [],
            ts: Date.now(),
          }, entry.peerId || msg.from_device_id);
        } catch {}
      }
      return;
    }

    const useM4 = peerSupportsM4(msg);
    const peerId = msg.from_device_id;
    const fileName = msg.file_name || "dosya";
    const fileSize = msg.file_size || 0;
    const sizeLabel = fileSize < 1024 ? fileSize + " B" : Math.round(fileSize / 1024) + " KB";

    const list = getOrCreateIncomingList();
    const cardEl = document.createElement("div");
    cardEl.className = "incoming-item";
    cardEl.dataset.transferId = transferId;
    cardEl.style.border = "1px solid var(--border)";
    cardEl.style.borderRadius = "10px";
    cardEl.style.padding = "10px 12px";
    cardEl.style.display = "flex";
    cardEl.style.flexDirection = "column";
    cardEl.style.gap = "6px";

    const titleEl = document.createElement("div");
    titleEl.className = "muted";
    titleEl.textContent = `${fileName} (${sizeLabel}) — kabul ediyor musunuz?`;
    cardEl.appendChild(titleEl);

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
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn small danger";
    cancelBtn.textContent = "İptal Et";
    cancelBtn.style.display = "none";
    actionsEl.appendChild(acceptBtn);
    actionsEl.appendChild(rejectBtn);
    actionsEl.appendChild(cancelBtn);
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
    const pctEl = document.createElement("div");
    pctEl.className = "transfer-pct";
    pctEl.textContent = "0%";
    progWrapEl.appendChild(progTrack);
    progWrapEl.appendChild(pctEl);
    cardEl.appendChild(progWrapEl);

    const statusEl = document.createElement("div");
    statusEl.className = "muted";
    statusEl.style.fontSize = "0.82rem";
    cardEl.appendChild(statusEl);

    const entry = {
      transfer_id: transferId,
      peerId,
      file_name: fileName,
      file_size: fileSize,
      progress: 0,
      accepted: false,
      userRejected: false,
      transfer: null,
      cardEl,
      titleEl,
      acceptBtn,
      rejectBtn,
      cancelBtn,
      progWrapEl,
      progFillEl,
      pctEl,
      statusEl,
    };

    try {
      const transfer = new Transfer({
        onSend: (m) => sendTransferFrame(m, peerId),
        onProgress: (loaded, total) => updateIncomingEntryProgress(entry, loaded, total),
        sink: selectReceiveSink(),
        supportsAck: useM4,
        window: M4_WINDOW,
        bufferedAmountThreshold: M4_BUFFERED_THRESHOLD,
        getBufferedAmount: () => (ws ? ws.bufferedAmount : 0),
        onComplete: (result) => onIncomingEntryComplete(entry, result),
        onError: (err) => onIncomingEntryError(entry, err),
      });
      transfer._peerId = peerId;
      transfer.onOffer(msg);
      entry.transfer = transfer;
      incomingTransfers.set(transferId, entry);
      if (!activeTransfer) activeTransfer = transfer;
    } catch (e) {
      console.error("[M3] handleIncomingOffer failed:", e);
      onTransferError(e);
      return;
    }

    hideLegacySingleIncomingControls();
    if (list) list.appendChild(cardEl);
    showTransferCard(true);
    const sendSection = document.getElementById("send-section");
    const incomingPanel = document.getElementById("incoming-panel");
    const sendActions = document.getElementById("send-actions");
    if (sendSection) sendSection.style.display = "none";
    if (sendActions) sendActions.style.display = "none";
    if (incomingPanel) incomingPanel.style.display = "";
    setTransferInfo(`${incomingTransfers.size} gelen dosya (${fileName})`);
    updateIncomingBulkBar();

    acceptBtn.onclick = () => acceptIncomingEntry(entry);

    rejectBtn.onclick = () => {
      entry.userRejected = true;
      try {
        if (entry.transfer && ws && ws.readyState === WebSocket.OPEN) {
          cleanupTransferSink(entry.transfer);
          entry.transfer.reject("user_rejected");
        }
      } catch (e) {
        console.error("[M3] reject failed:", e);
      }
      if (activeTransfer === entry.transfer) activeTransfer = null;
      statusEl.textContent = "Reddedildi.";
      acceptBtn.style.display = "none";
      rejectBtn.style.display = "none";
      updateIncomingBulkBar();
      removeIncomingEntryLater(transferId, 1500);
    };

    if (autoAcceptSession) {
      acceptIncomingEntry(entry);
    }

    cancelBtn.onclick = () => cancelIncomingTransfer(transferId);
  }

  function onIncomingEntryComplete(entry, result) {
    if (!entry) return;
    if (activeTransfer === entry.transfer) activeTransfer = null;
    if (result && result.invalid) {
      cleanupTransferSink(entry.transfer);
      entry.statusEl.textContent = "Geçersiz (.invalid): " + (result.reason || "SHA-256 uyuşmazlığı");
      entry.cancelBtn.style.display = "none";
      setTransferInfo("Dosya doğrulaması başarısız: " + entry.file_name);
      removeIncomingEntryLater(entry.transfer_id, 5000);
      return;
    }
    const mime = entry.transfer ? entry.transfer.mime_type : "application/octet-stream";
    if (result && result.data) {
      try {
        const blob = new Blob([result.data], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = result.file_name;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      } catch (e) {
        console.error("[M3] download failed:", e);
      }
    }
    cleanupTransferSink(entry.transfer);
    updateIncomingEntryProgress(entry, 1, 1);
    entry.cancelBtn.style.display = "none";
    entry.statusEl.textContent = `Tamamlandı: ${result.file_name}`;
    setTransferInfo("Transfer tamamlandı: " + result.file_name);
    removeIncomingEntryLater(entry.transfer_id, 4000);
  }

  function onIncomingEntryError(entry, err) {
    if (!entry || entry.userRejected) return;
    const msg = err && err.message ? err.message : String(err);
    if (isQuotaOrStorageError(err) && entry.transfer && entry.transfer.transfer_id) {
      sendTransferFrame({ type: "abort", transfer_id: entry.transfer.transfer_id, reason: msg }, entry.peerId);
    }
    cleanupTransferSink(entry.transfer);
    if (activeTransfer === entry.transfer) activeTransfer = null;
    entry.acceptBtn.style.display = "none";
    entry.rejectBtn.style.display = "none";
    entry.cancelBtn.style.display = "none";
    if (entry.progWrapEl) entry.progWrapEl.style.display = "none";
    entry.statusEl.textContent = "Hata: " + msg;
    setTransferInfo("Transfer hatası: " + msg);
    removeIncomingEntryLater(entry.transfer_id, 4000);
  }

  function cancelIncomingTransfer(transferId) {
    const entry = transferId ? incomingTransfers.get(transferId) : null;
    const t = entry ? entry.transfer : (activeTransfer && activeTransfer.direction === "recv" ? activeTransfer : null);
    if (!t) return;
    const peerId = entry ? entry.peerId : t._peerId;
    const tid = t.transfer_id;
    try {
      if (ws && ws.readyState === WebSocket.OPEN && tid) {
        ws.send(JSON.stringify({
          type: "abort",
          transfer_id: tid,
          reason: "user_cancelled",
          ts: Date.now(),
          to_device_id: peerId,
        }));
      }
    } catch (e) {
      console.error("[M3] cancel incoming abort send failed:", e);
    }
    cleanupTransferSink(t);
    if (activeTransfer === t) activeTransfer = null;
    if (entry) {
      entry.userRejected = true;
      entry.cancelBtn.style.display = "none";
      entry.statusEl.textContent = "İptal edildi.";
      removeIncomingEntryLater(tid, 1500);
    } else {
      setTransferPanelIdle();
    }
    setTransferInfo("Gelen dosya aktarımı iptal edildi.");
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
          // Bağlantı kopmuşsa hemen hata verme, yeniden bağlanılmasını bekle.
          // sendPumpActive true kalır; ws açıldığında döngü kaldığı yerden devam eder.
          await new Promise((resolve) => setTimeout(resolve, 250));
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
            onTransferComplete({
              transfer_id: t.transfer_id,
              file_name: t.file_name,
              file_size: t.file_size,
              invalid: false,
            });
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
      if (isQuotaOrStorageError(e) && t && t.transfer_id) {
        sendTransferFrame({ type: "abort", transfer_id: t.transfer_id, reason: e.message || String(e) }, t._peerId);
      }
      onTransferError(e);
    } finally {
      sendPumpActive = false;
    }
  }

  function handleTransferAccept(msg) {
    const batchItem = findBatchItemByTransferId(msg.transfer_id);
    if (batchItem && batchItem.transfer) {
      const useM4 = peerSupportsM4(msg);
      batchItem.transfer._supportsAck = useM4;
      if (!useM4) batchItem.transfer._window = Infinity;
      batchItem.transfer.state = Transfer.STATE_TRANSFERRING;
      renderBatchQueue();
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "send") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    clearOfferTimer();
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      onTransferError(new Error("WebSocket bağlantısı açık değil, parçalar gönderilemedi."));
      return;
    }
    const useM4 = peerSupportsM4(msg);
    activeTransfer._supportsAck = useM4;
    if (!useM4) {
      activeTransfer._window = Infinity;
    }
    activeTransfer.state = Transfer.STATE_TRANSFERRING;
    setTransferInfo(activeTransfer.file_name + " aktarılıyor...");
    pumpSendChunks();
  }

  function handleTransferReject(msg) {
    const batchItem = findBatchItemByTransferId(msg.transfer_id);
    if (batchItem) {
      failBatchItem(batchItem, msg.reason || "reddedildi");
      return;
    }
    if (!activeTransfer) return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    clearOfferTimer();
    onTransferError(new Error(msg.reason || "reddedildi"));
  }

  function handleTransferChunk(msg) {
    const entry = incomingTransfers.get(msg.transfer_id);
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
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const res = activeTransfer.onChunk(msg);
    if (res && res.ok && activeTransfer && activeTransfer._supportsAck) {
      sendTransferFrame(
        { type: "file_ack", transfer_id: activeTransfer.transfer_id, index: msg.index, ts: Date.now() },
        activeTransfer._peerId || msg.from_device_id
      );
    }
  }

  function handleTransferComplete(msg) {
    const entry = incomingTransfers.get(msg.transfer_id);
    if (entry && entry.transfer && entry.transfer.direction === "recv") {
      const result = entry.transfer.onComplete(msg);
      if (result) onIncomingEntryComplete(entry, result);
      return;
    }
    if (!activeTransfer || activeTransfer.direction !== "recv") return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    const result = activeTransfer.onComplete(msg);
    if (result) onTransferComplete(result);
  }

  function handleTransferAbort(msg) {
    const batchItem = findBatchItemByTransferId(msg.transfer_id);
    if (batchItem) {
      failBatchItem(batchItem, msg.reason || "peer aborted");
      return;
    }
    const entry = incomingTransfers.get(msg.transfer_id);
    if (entry) {
      onIncomingEntryError(entry, new Error(msg.reason || "peer aborted"));
      return;
    }
    if (!activeTransfer) return;
    if (activeTransfer.transfer_id !== msg.transfer_id) return;
    onTransferError(new Error(msg.reason || "peer aborted"));
  }

  function handleTransferFileAck(msg) {
    const batchItem = findBatchItemByTransferId(msg.transfer_id);
    if (batchItem && batchItem.transfer) {
      if (typeof batchItem.transfer.onFileAck === "function") {
        batchItem.transfer.onFileAck(msg);
      }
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

  function handleTransferFileResume(msg) {
    const entry = incomingTransfers.get(msg.transfer_id);
    const t = (entry && entry.transfer) || (activeTransfer && activeTransfer.transfer_id === msg.transfer_id ? activeTransfer : null);
    if (!t || t.direction !== "recv") return;
    const peerId = (entry && entry.peerId) || t._peerId || msg.from_device_id;
    const info = typeof t.sendFileResumeInfo === "function" ? t.sendFileResumeInfo() : null;
    if (info) {
      sendTransferFrame(info, peerId);
      return;
    }
    if (t._sink && typeof t._sink.bitmap === "function") {
      Promise.resolve(t._sink.bitmap()).then((bitmap) => {
        if (t.transfer_id !== msg.transfer_id) return;
        const missing = [];
        const total = t.chunk_count || (bitmap ? bitmap.length : 0);
        for (let i = 0; i < total; i++) {
          if (!bitmap || !bitmap[i]) missing.push(i);
        }
        sendTransferFrame(
          { type: "file_resume_info", transfer_id: msg.transfer_id, missing, ts: Date.now() },
          peerId
        );
      }).catch(() => {});
    }
  }

  function handleTransferFileResumeInfo(msg) {
    const batchItem = findBatchItemByTransferId(msg.transfer_id);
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

  function resetTransferUi() {
    sendPumpActive = false;
    if (incomingTransfers.size === 0) {
      setTransferPanelIdle();
    }
    updateProgress(0, 1);
  }

  function clearOfferTimer() {
    if (offerTimer) {
      clearTimeout(offerTimer);
      offerTimer = null;
    }
  }

  function onTransferComplete(result) {
    clearOfferTimer();
    resetTransferUi();
    if (result && result.invalid) {
      cleanupTransferSink(activeTransfer);
      setTransferInfo("Transfer geçersiz (.invalid): " + (result.reason || "SHA-256 uyuşmazlığı"));
      alert("Dosya doğrulaması başarısız: " + (result.reason || "SHA-256 uyuşmazlığı"));
      activeTransfer = null;
      return;
    }
    const mime = activeTransfer ? activeTransfer.mime_type : "application/octet-stream";
    if (activeTransfer && activeTransfer.direction === "recv" && result.data) {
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
    cleanupTransferSink(activeTransfer);
    setTransferInfo("Transfer tamamlandı: " + result.file_name);
    alert("Transfer tamamlandı: " + result.file_name);
    activeTransfer = null;
  }

  function onTransferError(err) {
    clearOfferTimer();
    const prev = activeTransfer;
    const msg = err && err.message ? err.message : String(err);
    if (isQuotaOrStorageError(err) && prev && prev.transfer_id) {
      sendTransferFrame({ type: "abort", transfer_id: prev.transfer_id, reason: msg }, prev._peerId);
    }
    cleanupTransferSink(prev);
    resetTransferUi();
    setTransferInfo("Transfer hatası: " + msg);
    alert("Transfer hatası: " + msg);
    activeTransfer = null;
  }

  // M5: tekli veya çoklu dosya/klasör gönderim giriş noktası. Her dosya kendi
  // transfer_id'si ve normalize edilmiş rel_path'iyle batch kuyruğa alınır;
  // en fazla BATCH_CONCURRENCY (2) eşzamanlı gönderilir.
  async function sendFiles(fileList, targetDeviceId) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      const err = new Error("WebSocket bağlantısı açık değil. Önce bağlantının kurulmasını bekleyin.");
      onTransferError(err);
      return;
    }
    // Önceki tamamlanmış/başarısız/iptal kuyruk özetini temizle, yeni seçimle başla.
    batchQueue = batchQueue.filter((i) => i.status === "queued" || i.status === "sending");
    renderBatchQueue();
    showTransferCard(true);
    resetTransferUi();
    enqueueFiles(fileList, targetDeviceId);
    setTransferInfo(batchQueue.length + " dosya kuyruğa alındı (en fazla " + BATCH_CONCURRENCY + " eşzamanlı).");
  }

  // M3.0b: dosya gönder butonu
  const fileInput = document.getElementById("file-input");
  const fileSelectLabel = document.querySelector('label[for="file-input"]');
  const targetSelect = document.getElementById("target-device");
  const progressWrap = document.getElementById("transfer-progress-wrap");
  const sendFileInfo = document.getElementById("send-file-info");
  const btnSendFiles = document.getElementById("btn-send-files");
  const btnCancelAll = document.getElementById("btn-cancel-all");

  function updateSendFileInfo() {
    if (!sendFileInfo || !fileInput) return;
    const files = fileInput.files && fileInput.files.length ? Array.from(fileInput.files) : [];
    requestAnimationFrame(() => {
      if (files.length === 0) {
        sendFileInfo.textContent = "Dosya seçilmedi";
        return;
      }
      const total = files.reduce((sum, f) => sum + f.size, 0);
      const kb = (total / 1024).toFixed(1);
      sendFileInfo.textContent =
        files.length + " dosya seçildi" + (files.length > 1 ? " (" + kb + " KB toplam)" : " (" + kb + " KB)");
    });
  }

  if (btnSendFiles) {
    btnSendFiles.addEventListener("click", () => {
      if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
        setTransferInfo("Önce en az bir dosya veya klasör seçin.");
        return;
      }
      const targetId = targetSelect ? targetSelect.value : "";
      sendFiles(fileInput.files, targetId);
      updateSendFileInfo();
      // Reset input so the same selection can be re-chosen later.
      try { fileInput.value = ""; } catch {}
    });
  }

  if (btnCancelAll) {
    btnCancelAll.addEventListener("click", () => {
      cancelAllBatch();
      setTransferInfo("Tüm kuyruk iptal edildi.");
    });
  }

  if (fileInput) {
    fileInput.addEventListener("change", updateSendFileInfo);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") return;
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      connect();
    } else if (ws.readyState === WebSocket.OPEN) {
      resumeStalledTransfers();
    }
  });

  refreshPairing();
  loadDevices();
  connect();
})();
