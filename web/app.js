(() => {
  const badge = document.getElementById("badge");
  const info = document.getElementById("info");
  const serverUrl = document.getElementById("server-url");

  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const WS_URL = `${proto}//${location.host}/ws`;
  serverUrl.textContent = WS_URL;

  let ws = null;
  let reconnectAttempts = 0;
  let reconnectTimer = null;

  function setBadge(state, text) {
    badge.className = `badge ${state}`;
    badge.textContent = text;
  }

  function scheduleReconnect() {
    // Exponential backoff with jitter, capped at 15s
    const base = Math.min(1000 * Math.pow(2, reconnectAttempts), 15000);
    const jitter = Math.random() * 500;
    const delay = Math.round(base + jitter);
    reconnectAttempts += 1;
    info.textContent = `yeniden bağlanılıyor… (${reconnectAttempts}. deneme, ${delay} ms sonra)`;
    reconnectTimer = setTimeout(connect, delay);
  }

  function connect() {
    clearTimeout(reconnectTimer);
    setBadge("connecting", "BAĞLANIYOR…");
    info.textContent = WS_URL;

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
      info.textContent = "";
    };

    ws.onmessage = (ev) => {
      // Echo responses from server; no visible action needed in M0.
    };

    ws.onerror = () => {
      // onclose will fire right after; badge handled there.
    };

    ws.onclose = () => {
      setBadge("disconnected", "DISCONNECTED");
      scheduleReconnect();
    };
  }

  connect();
})();