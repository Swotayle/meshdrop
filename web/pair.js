(() => {
  const status = document.getElementById("status");
  const manualCard = document.getElementById("manual-card");
  const form = document.getElementById("manual-form");
  const codeInput = document.getElementById("code-input");
  const nameInput = document.getElementById("name-input");

  let pendingToken = null; // set when arriving via QR (#token)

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
      const b = crypto.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40; // version 4
      b[8] = (b[8] & 0x3f) | 0x80; // variant
      const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
      id = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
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
      showStatus("ok", `Eşleşti: ${data.name}`);
      return true;
    }
    showStatus("error", ERROR_TR[data.error] || `Hata: ${r.status}`);
    return false;
  }

  // ------------------------------------------------ flow

  async function main() {
    const token = location.hash.replace(/^#/, "").trim();
    nameInput.value = savedName();

    if (token) {
      showStatus("pending", "QR token bulundu. Cihaz adını girip 'Eşleş'e bas.");
      // Ask for the name first (QR alone carries no identity);
      // redeem happens on submit with both token and name.
      pendingToken = token;
      codeInput.disabled = true;
      codeInput.placeholder = "QR ile — kod gerekmiyor";
      showManual();
      return;
    }

    // No token: manual 6-digit code path.
    showStatus("pending", "Kodu gir.");
    showManual();
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const code = codeInput.value.trim();
    const name = nameInput.value.trim();
    if (!name) return;
    if (!pendingToken && code.length !== 6) return;

    const body = pendingToken
      ? { token: pendingToken, device_id: deviceId(), name }
      : { code, device_id: deviceId(), name };

    showStatus("pending", pendingToken ? "Eşleşiyor…" : "Kod doğrulanıyor…");
    try {
      const ok = await redeem(body);
      if (ok) return;
      // 410/429/400 -> user can fix name or try again
      if (pendingToken) showManual();
    } catch (e) {
      showStatus("error", "Sunucuya ulaşılamadı.");
    }
  });

  main();
})();