# MeshDrop — Plan

## M0 — İskelet (BU OTURUM)

| Kapsam DAHİL | Kapsam DIŞI (yasak) |
|---|---|
| FastAPI + WebSocket hub, 0.0.0.0:8765 | Noise_XX / şifreleme |
| `/health` endpoint | Dosya chunk transferi |
| Statik web mount (vanilla HTML/CSS/JS) | IndexedDB |
| Mobil web istemcisi: durum rozeti + reconnect | WebRTC |
| LAN IP banner (sunucu açılışta) | Service Worker / PWA install |
| `start.bat` tek komut launcher | QR üretimi / okuma |
| `scripts/firewall.ps1` (onaylı, idempotent) | mDNS / zeroconf keşif |
| Bağımlılık: sadece fastapi + uvicorn[standard] | libsodium, ekstra paketler |

Not: LAN IP'de düz `http://` ile PWA install ve getUserMedia çalışmaz; M0'da installable PWA zorunlu değil. Keşif yok — telefon tarayıcısına manuel `http://<pc_ip>:8765` yazılır.

## Sonraki milestone'lar (tek satır)

- **M1** — mDNS/zeroconf keşif + QR ile bağlantı + TLS/mkcert
- **M2** — Noise_XX el sıkışması ve şifreli kanal
- **M3** — dosya chunk transferi (IndexedDB kuyruk)
- **M4** — WebRTC veri kanalı ile doğrudan peer transfer
- **M5** — çoklu cihaz mesh routing, PWA install

## M0 Doğrulama checklist

- [ ] `.\start.bat` tek komutla sunucuyu kaldırır
- [ ] `Invoke-RestMethod http://127.0.0.1:8765/health` → `"status":"ok"`
- [ ] Telefon: `http://<pc_ip>:8765` → rozet CONNECTED, sunucu log'unda bağlantı
- [ ] WS koparma: sunucuyu kapat/aç → client reconnect olup CONNECTED'a döner
- [ ] `firewall.ps1` Public profilde uyarır, onaysız değişiklik yapmaz