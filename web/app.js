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
      const li = document.createElement("li");
      li.className = "device-item";

      const dot = document.createElement("span");
      dot.className = `dot ${d.online ? "online" : "offline"}`;

      const info = document.createElement("div");
      info.className = "device-info";
      const nameEl = document.createElement("div");
      nameEl.className = "device-name";
      nameEl.textContent = d.name;
      const meta = document.createElement("div");
      meta.className = "device-meta";
      meta.textContent = `${d.online ? "çevrimiçi" : "çevrimdışı"} · eşleşti: ${fmtTime(d.paired_at)}`;
      info.appendChild(nameEl);
      info.appendChild(meta);

      const btn = document.createElement("button");
      btn.className = "btn small danger";
      btn.type = "button";
      btn.textContent = "Kaldır";
      btn.addEventListener("click", () => removeDevice(d.id, d.name));

      li.appendChild(dot);
      li.appendChild(info);
      li.appendChild(btn);
      deviceList.appendChild(li);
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
        renderDevices(msg.devices);
      } else if (msg.type === "pair_ok") {
        // A phone paired; refresh list and countdown state.
        loadDevices();
      }
    };

    ws.onerror = () => { /* onclose will fire right after */ };

    ws.onclose = () => {
      setBadge("disconnected", "DISCONNECTED");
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

  // ---------------------------------------------- init

  refreshPairing();
  loadDevices();
  connect();
})();