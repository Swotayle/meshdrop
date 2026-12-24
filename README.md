# MeshDrop

### Yerel ağda telefon ve bilgisayar arasında dosya paylaşımı

MeshDrop, aynı yerel ağdaki cihazlar arasında tarayıcı üzerinden dosya aktarmak için geliştirilmiş hafif bir paylaşım uygulamasıdır. Bilgisayarda çalışan FastAPI sunucusu, PC paneli ile telefon arayüzünü WebSocket üzerinden buluşturur.

## Ekran görüntüleri

<p align="center">
  <img src="docs/screenshots/meshdrop-transfer-progress.png" width="350" alt="MeshDrop'ta gelen video aktarımının ilerlemesi" />
  <img src="docs/screenshots/meshdrop-connected.png" width="350" alt="MeshDrop PC panelinin bağlı durumu ve cihaz seçimi" />
</p>

Görüntülerdeki eşleşme QR/kodları süreliydi ve artık geçersizdir. Cihaz adı, video adı ve yerel IP paylaşım öncesinde gizlenmiştir.

## Özellikler

- QR kodu veya süreli altı haneli kodla cihaz eşleştirme.
- Eşleşme akışında Noise XX el sıkışması, karşılaştırılabilir güvenlik kodu (SAS) ve TOFU anahtar sabitleme.
- Gelen aktarım için açık **Kabul Et / Reddet** adımı.
- Dosya ve klasörleri toplu gönderme; klasör yapısını koruyan göreli yollar.
- Parçalı aktarım, SHA-256 bütünlük kontrolü, ACK penceresi ve bağlantı geri geldiğinde devam etme.
- PC ve mobil tarayıcı için ayrı arayüzler; bağlantı kopmalarında otomatik yeniden bağlanma.

## Hızlı başlangıç

### Windows

Proje klasöründe sunucuyu başlat:

```bat
.\start.bat
```

İlk çalıştırmada betik sanal ortamı ve `requirements.txt` içindeki paketleri hazırlar, ardından sunucuyu `8765` portunda başlatır.

### Cihazları bağlama

1. Bilgisayarda `http://127.0.0.1:8765` adresini aç.
2. Telefonu aynı yerel ağa bağla ve sunucu konsolunda gösterilen PC adresini telefon tarayıcısında aç: `http://<PC-LAN-IP>:8765`.
3. PC panelindeki QR kodunu okut veya süreli eşleşme kodunu gir.
4. Hedef cihazı seçip dosya ya da klasör gönder. Alıcı ekranda gelen aktarımı kabul edebilir veya reddedebilir.

Windows Güvenlik Duvarı bağlantıyı engelliyorsa, ağ profilini kontrol ederek isteğe bağlı kural betiğini çalıştırabilirsin:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\firewall.ps1
```

## Proje yapısı

| Yol | İçerik |
|---|---|
| `server/` | FastAPI uygulaması, WebSocket hub'ı, eşleştirme ve aktarım yardımcıları |
| `web/` | PC paneli, telefon arayüzü ve tarayıcıdaki aktarım kodu |
| `protocol/` | Protokol test vektörleri |
| `tests/` | Protokol, aktarım ve sunucu testleri |
| `docs/` | Teknik özellikler, plan ve tehdit modeli |

## Testler

```powershell
.\venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider --ignore=tests\ws_reset_test.py
```

## Güvenlik notu

Eşleşme QR kodu ve kodu erişim bilgisi gibi değerlendir; etkin kodları veya QR görüntülerini herkese açık yerde paylaşma. Eşleştirme ekranındaki güvenlik kodunu iki cihazda karşılaştır. Ayrıntılar için [tehdit modeline](docs/THREAT_MODEL.md) ve [protokol açıklamasına](docs/SPEC.md) bak.
