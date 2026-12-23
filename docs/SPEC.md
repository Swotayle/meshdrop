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

## Dosya yapısı

```
server/
  main.py      # FastAPI app, routes, WS hub
  db.py        # sqlite3 registry
  pairing.py   # token/code üretimi, rate limit
  hub.py       # in-memory Connection registry, broadcast
web/
  index.html   # PC panel
  app.js       # QR + countdown + device list
  pair.html    # /pair sayfası
  pair.js      # token/code redeem
  style.css    # ortak stiller
  vendor/qrcode.js  # qrcode-generator v1.4.4 (MIT)
docs/
  SPEC.md      # bu dosya
  THREAT_MODEL.md
  PLAN.md
tests/
  verify_m1.py # DoD doğrulama script'i
```