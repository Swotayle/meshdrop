# MeshDrop SPEC — M1 + M2

Bu doküman M1 ve M2 milestones'larının protokol ve durum tanımlarını içerir.

## M2 Handshake Phase Enum (Canonical)

Tüm implementasyonlar (server/main.py, web/app.js) bu sabitleri kullanır:

- `init`: Başlangıç durumu
- `key_exchange`: Client ephemeral gönderdi, server ephemeral aldı
- `sas_pending`: SAS hesaplandı, kullanıcı onayı bekleniyor
- `tofu_pending`: TOFU uyuşmazlığı, kullanıcı kararı bekleniyor
- `confirmed`: SAS onaylandı, public key pin'lendi
- `secure`: Echo testi başarılı, şifreli iletişim hazır

Echo testi sadece `confirmed` veya `secure` fazında kabul edilir.

## HTTP API

| Method | Path | Açıklama | Yanıtlar |
|--------|------|----------|----------|
| GET | `/health` | Sunucu durumu | 200: `{status:"ok", milestone:"M1", lan_ip, port}` |
| GET | `/favicon.ico` | Tarayıcı favicon isteği (404'ü önlemek için) | 200: SVG image |
| POST | `/api/pair/new` | Yeni eşleşme token+kod üret | 200: `{token, code, ttl_seconds, expires_at, url}` |
| POST | `/api/pair/redeem` | Telefon token veya kod ile eşleşir | 201: `{status:"paired", device_id, name, devices}`<br>400: `{error:"missing_fields"\|"invalid_code"\|"invalid_json"}`<br>410: `{error:"token_used"\|"token_expired"\|"revoked"}`<br>429: `{error:"rate_limited"}` |
| GET | `/api/devices` | Eşleşmiş cihaz listesi + online durumu | 200: `{devices:[{id,name,paired_at,last_seen,online}]}` |
| DELETE | `/api/devices/{device_id}` | Cihazı kaldır + tüm pairing'leri iptal et | 200: `{status:"deleted", device_id}`<br>404: `{error:"not_found"}` |

## WebSocket protokol (`/ws`)

### Client → Server

| Tip | Alanlar | Açıklama |
|-----|---------|----------|
| `hello` | `device_id`, `name` | Cihaz tanıtımı, hub'a kayıt |
| `ping` | — | Keepalive |
| `bye` | — | Bağlantıyı kapat (opsiyonel) |

### Server → Client

| Tip | Alanlar | Açıklama |
|-----|---------|----------|
| `welcome` | `device_id` | Hello'ya verilen onay |
| `pong` | — | Ping'e cevap |
| `presence` | `online: string[]`, `devices: Device[]` | Tüm cihazların güncel listesi + online durumu |
| `pair_ok` | `device_id`, `name` | Bu cihaz için eşleşme başarılı (redeem sonrası) |
| `removed` | `device_id`, `reason` | Cihaz silindi, WebSocket kapanacak |
| `error` | `error` | Hata mesajı |

### Connection State Machine

```
[CONNECT] → [HELLO_SENT] → [REGISTERED] → [ACTIVE]
                ↓               ↓
            [ERROR]         [REMOVED] (sunucu DELETE ile kick eder)
                ↓               ↓
            [CLOSE]           [CLOSE]
```

**Notlar:**
- Her WebSocket bağlantısı `hub.add()` ile kaydedilir, `device_id` ilk hello'da atanır.
- `finally` bloğunda `hub.remove()` + presence broadcast ile offline durumu yayılır.
- `kick_device(device_id)` sunucu tarafında `removed` frame gönderir ve close kodu 4001 ile socket'i kapatır.

## Pairing state machine

```
[INIT] --create_pairing()--> [PENDING]
                               ↓
              redeem(token|code) ↓
                               ↓
                          [PAIRED] (device_id set)
                               ↓
              DELETE /api/devices/{id}
                               ↓
                        [REVOKED] (pairing_for_device iptal)
```

**Durumlar:**
- `PENDING`: `pairings` tablosunda `used=0, revoked=0`, `expires_at > now`.
- `PAIRED`: `used=1`, `device_id` set, `pair_ok` frame gönderildi.
- `EXPIRED`: `used=0, revoked=0` ama `expires_at < now` → redeem 410 `token_expired`.
- `REVOKED`: `revoked=1` → redeem 410 `revoked`.

**TTL:** Varsayılan 180 saniye (`PAIR_TTL_SECONDS` env değişkeni ile override edilebilir).

## Rate limiting

- **Scope:** Sadece `code` ile redeem denemeleri (token path'i rate-limit dışı).
- **Algoritma:** Sliding window per IP, `collections.deque`.
- **Limit:** 5 deneme / 60 saniye → 429 `rate_limited`.
- **Reset:** Başarılı redeem sonrası `clear_attempts(ip)` ile sıfırlanır.

## Database schema (sqlite3 stdlib)

```sql
CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  paired_at REAL NOT NULL,
  last_seen REAL
);

CREATE TABLE pairings (
  token TEXT PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  expires_at REAL NOT NULL,
  used INTEGER DEFAULT 0,
  revoked INTEGER DEFAULT 0,
  device_id TEXT
);
```

**Notlar:**
- WAL mode, `threading.Lock` ile thread-safe.
- `upsert_device()` ON CONFLICT ile `name` günceller.
- `revoke_pairings_for_device(device_id)` tüm eşleşmiş pairing'leri iptal eder.

## Identity & storage

- **device_id:** `crypto.getRandomValues(new Uint8Array(16))` ile uuid v4 formatında (crypto.randomUUID http'de yok).
- **localStorage keys:**
  - `meshdrop_device_id` (telefon)
  - `meshdrop_pc_id` (PC panel)
  - `meshdrop_device_name` (telefon, kalıcı isim)
- **Name:** İlk redeem'de girilir, localStorage'da saklanır, sonraki denemelerde otomatik doldurulur.

## M4 — Akışlı aktarım, ACK/geri-basınç, devam et (resume), transcode

### M4.1 Akışlı okuma + artımlı SHA-256

- Gönderen `file.arrayBuffer()` ile tüm dosyayı RAM'e almaz; `File.slice(64 KB)` döngüsü (veya `file.stream()`) kullanır.
- Gönderen tüm dosyanın SHA-256'sını artımlı (`Sha256.update` / `digest`) hesaplar.
- Alıcı gelen parçaları RAM'de biriktirmez: mobil IndexedDB (chunk store + received bitmap), PC `downloads/.partial/<transfer_id>` akışlı yazma.
- Alıcı gelen parçalarla artımlı SHA-256 doğrular; `complete`'te SHA-256 eşleşmezse dosya `.invalid` işaretlenir ve indirilmez.
- IndexedDB/disk hata (`QuotaExceededError` dahil) olduğu zaman ilerleme + butonlar sıfırlanır, `abort` gönderilir, görünür hata gösterilir (sessiz yutma yok).

### M4.2 ACK / geri-basınç / resume / retry

Yeni frame'ler (mevcut `offer`/`chunk`/`complete`/`abort` bozulmaz):

| Tip | Alanlar | Açıklama |
|-----|---------|----------|
| `file_ack` | `transfer_id`, `index` | Alıcı, `index` aténdeki parçaları aldığını bildirir. |
| `file_resume` | `transfer_id`, `received:[range]` | Kopma sonrası yeniden bağlanan alıcı, aldığı parçaların bitmapsını gönderir. |
| `file_resume_info` | `transfer_id`, `next_index`\|`missing` | Gönderen, devam edilecek ilk eksik parça veya eksik indeksleri bildirir. |

- Geriye dönük uyum: `hello`/`offer'da capability bayrağı `supports:["ack","resume"]`. Karşı taraf desteklemiyorsa M3 davranışına düşülür.
- Pencere: in-flight <= 8 **ve** `ws.bufferedAmount < 1 MB`; aşınca gönderim durur, ack ile ilerler.
- Resume: `transfer_id` + received bitmap kalıcı. Kopmada yeniden bağlanınca alıcı `file_resume` gönderir, eksikler devam eder.
  - Resume **yeni Noise oturumu** üzerinde yapılır; eski anahtar/nonce asla kullanılmaz, oturum içi sayaç monotonic kalır.
- Retry: geçici hatalarda sınırlı deneme + backoff; kalıcı hatada `abort` + temizlik.
- `.partial` ve IndexedDB kayıtları iptal/reddet/zaman aşımında temizlenir.
- Dosya adı sanitize + path traversal guard + boyut cap korunur.

### M4.3 Opsiyonel HEVC -> H.264 kanca (varsayılan KAPALI)

- Ayrı modül: `server/transcode.py`. Aktarım çekirdeğine dokunmaz; SHA-256 doğrulaması başarılı olduktan sonra post-process olarak çağrılır.
- Guard: `MESHDROP_TRANSCODE_HEVC=1` **ve** `shutil.which("ffmpeg")` **ve** `shutil.which("ffprobe")`; yoksa sessizce atlanır.
- `ffprobe` ile yalnızca `.mp4` + HEVC akışı tespit edilirse dönüştürülür; orijinal asla ezilmez, ayrı çıktı (`<stem>.h264.mp4`) üretilir. `subprocess` timeout + executor/thread ile event loop bloklanmaz.
- Transcode hatası transferi başarısız yapmaz; kısa yapısal log.

### Dosya yapısı (M4 eklentisi)

```
server/
  main.py      # FastAPI app, routes, WS hub (+ M4 frame handler'ları)
  db.py        # sqlite3 registry
  pairing.py   # token/code üretimi, rate limit
  hub.py       # in-memory Connection registry, broadcast (+ bufferedAmount)
  transcode.py # Opsiyonel HEVC -> H.264 post-process kanca (M4.3)
web/
  index.html   # PC panel
  app.js       # QR + countdown + device list (+ akışlı transfer, ack/resume)
  pair.html    # /pair sayfası
  pair.js      # token/code redeem (+ akışlı transfer, ack/resume)
  style.css    # ortak stiller
  transfer.js  # Akışlı gönderici/alıcı, IndexedDB/.partial, ACK penceresi, resume
  sha256.js    # Artımlı SHA-256
  vendor/qrcode.js  # qrcode-generator v1.4.4 (MIT)
docs/
  SPEC.md      # bu dosya
  THREAT_MODEL.md
  PLAN.md
tests/
  verify_m1.py # DoD doğrulama script'i
  test_m3_*    # M3 transfer/files/sha256 testleri
  test_m4_*    # M4 ack/resume/temp/transcode testleri
```