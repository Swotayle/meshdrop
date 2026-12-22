# MeshDrop

LAN üzerinden cihazlar arası mesh dosya paylaşımı. **M0 iskelet aşamasında.**

## Quickstart (M0)

### 1. Sunucuyu başlat

```bat
.\start.bat
```

İlk çalıştırmada `venv/` oluşturulur, bağımlılıklar kurulur, ardından sunucu `0.0.0.0:8765`'te kalkar. Konsolda LAN IP ve telefon URL'si yazdırılır.

Manuel alternatif:

```bat
python -m venv venv
venv\Scripts\pip install -r requirements.txt
venv\Scripts\python -m uvicorn server.main:app --host 0.0.0.0 --port 8765
```

### 2. PC'de sağlık kontrolü

```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

Beklenen: `{"status":"ok","milestone":"M0","lan_ip":"...","port":8765}`

### 3. Telefonda aç

Telefonun tarayıcısında sunucu konsolunda yazan adresi aç:

```
http://<pc_ip>:8765
```

> **Not:** Mobil tarayıcı adresi bazen `https://` olarak açmayı dener; o durumda
> elle `http://` ile yaz (M1'de TLS yok, düz HTTP kullanılır).

Rozet **CONNECTED** olmalı. Bağlantı koparsa istemci otomatik yeniden bağlanır (backoff'lu).

### 4. Firewall (gerekirse)

Telefon erişemiyorsa PowerShell'i **yönetici olarak** aç:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\firewall.ps1
```

Script ağ profilini yazdırır; Public ise uyarır ve onayınla ilerler (profil değiştirme ya da sadece kural ekleme).

## Yapı

```
server/main.py    FastAPI app: /health, /ws, statik mount
web/              vanilla HTML/CSS/JS mobil istemci
scripts/          firewall.ps1
docs/PLAN.md      milestone planı
```

## Plan

Ayrıntı için [docs/PLAN.md](docs/PLAN.md). M1+: mDNS keşif, Noise_XX şifreleme, dosya transferi, WebRTC, mesh routing.