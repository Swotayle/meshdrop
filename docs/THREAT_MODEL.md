# MeshDrop THREAT MODEL — M1

Bu doküman M1 milestones'ının güvenlik risklerini ve mitigasyonlarını açıklar.

## Threat: LAN sniffing (packet capture)

**Risk:** MeshDrop M1'de düz HTTP/WS kullanılır (TLS yok). LAN üzerindeki bir saldırgan:
- `POST /api/pair/redeem` body'sindeki `token` veya `code` değerini görebilir.
- `GET /api/devices` yanıtındaki cihaz isimlerini ve ID'lerini okuyabilir.
- WebSocket `presence` frame'lerindeki `device_id` listesini dinleyebilir.

**Etki:** Saldırgan, geçerli bir token/kod ile kendi cihazını eşleştirebilir (mitM2'de SAS ile kapatılacak).

**Mitigasyonlar (M1'de uygulandı):**
1. **Single-use token:** Her token sadece bir kez redeem edilebilir (`used=1` sonrası 410 `token_used`).
2. **TTL (180s varsayılan):** Token üretildikten sonra 3 dakika içinde kullanılmazsa expire olur (410 `token_expired`).
3. **Rate limit:** 6 haneli kod denemeleri per IP 5/60s ile sınırlı (429 `rate_limited`), brute-force'i yavaşlatır.
4. **List visibility:** Eşleşmiş cihazlar `GET /api/devices` ile görünür; kullanıcı "kaldır" ile anında iptal edebilir.
5. **Revoke:** `DELETE /api/devices/{id}` tüm pairing'leri iptal eder (`revoked=1`), WebSocket kick (code 4001).

**Kalan risk:** Token TTL içinde LAN'da sızdırılırsa, saldırgan tek seferlik pencerede eşleşebilir. Bu, M1'in kabul edilen bootstrap riskidir.

## Threat: MITM (Man-in-the-Middle)

**Risk:** Saldırgan, PC ile telefon arasındaki HTTP/WS trafiğine araya girip:
- Token'ı değiştirip kendi cihazını eşleştirebilir.
- `presence` frame'lerini sahte yayınlayabilir.

**Etki:** Cihaz kayıt bozulması, sahte cihaz görünürlüğü.

**Mitigasyonlar (M2'de eklenecek):**
1. **SAS (Short Authentication String):** Noise_XX protokolünde her iki cihaz da ekranda aynı 6 haneli kodu gösterir; kullanıcı bu kodu sesli/karşılaştırmalı doğrular. MITM bu kodu değiştiremez (E2E encryption).
2. **E2E encryption:** Dosya transferleri cihaz anahtarları ile şifrelenir (libsodium).

**M1'de:** SAS yok, bu risk açık. Kullanıcı yalnızca güvenilir LAN'larda (ev/ofis) kullanmalıdır.

## Threat: Brute-force code guessing

**Risk:** 6 haneli kod (10^6 = 1 milyon kombinasyon) saldırgan tarafından brute-forcedenebilir.

**Etki:** Yanlış cihaz eşleşmesi.

**Mitigasyonlar (M1'de uygulandı):**
1. **Rate limit:** 5 deneme / 60 saniye per IP → 429.
2. **TTL:** Kod 180 saniye içinde expire olur.
3. **Single-use:** Başarılı redeem sonrası kod kullanılamaz.

**Kalan risk:** Dağıtık saldırı (multiple IPs) rate-limit'i bypass edebilir. Bu, M1'in kabul edilen sınırlamasıdır.

## Threat: Device impersonation (static device_id)

**Risk:** Saldırgan, başka bir cihazın `device_id`'sini kopyalayıp kendi WS bağlantısında kullanabilir.

**Etki:** Sahte `presence` yayını, cihaz kimliğinin çalınması.

**Mitigasyonlar (M2'de eklenecek):**
1. **Key pair:** Her cihaz kendi private/public key pair'ini üretir; `device_id` public key'in hash'i olur.
2. **Challenge-response:** WS hello'da sunucu random challenge gönderir, cihaz private key ile imzalar.

**M1'de:** `device_id` sadece uuid v4 (rastgele), imza yok. Bu risk açık.

## Threat: Unauthorized device removal

**Risk:** LAN'daki saldırgan `DELETE /api/devices/{id}` API'sini çağırarak meşru cihazları silebilir.

**Etki:** Dosya transferi kesintisi, eşleşme iptali.

**Mitigasyonlar (M3+'ta eklenecek):**
1. **TLS (mkcert):** HTTPS ile API çağrılarını şifrele.
2. **Auth token:** DELETE endpoint'ine PC panel'den alınan bir secret token ekle.

**M1'de:** Auth yok, bu risk açık. Firewall kuralı (TCP 8765 LocalSubnet) LAN dış erişimi engeller.

## Threat: DB tampering (local file access)

**Risk:** Saldırgan, PC'de `meshdrop.db` dosyasına erişip cihaz kayıtlarını okuyabilir/değiştirebilir.

**Etki:** Gizlilik ihlali (cihaz isimleri), kayıt bozulması.

**Mitigasyonlar:**
1. **File permissions:** `meshdrop.db` sadece sunucu process'i tarafından okunabilir (OS-level).
2. **WAL mode:** SQLite Write-Ahead Logging ile concurrency güvenliği.

**Kalan risk:** Admin yetkisi olan saldırgan DB'yi okuyabilir. Bu, M1'in kabul edilen riskidir (local trust).

## Summary

| Threat | M1 durumu | M2'de kapanır mı? | M3+'ta kapanır mı? |
|--------|-----------|-------------------|---------------------|
| LAN sniffing | Açık (token sniffable) | Evet (SAS + E2E) | Evet (TLS) |
| MITM | Açık | Evet (SAS) | Evet (TLS) |
| Brute-force code | Rate-limited (5/60s) | Aynı | Aynı |
| Device impersonation | Açık | Evet (key pair) | Evet |
| Unauthorized removal | Açık | Aynı | Evet (TLS + auth) |
| DB tampering | OS-level korumalı | Aynı | Aynı |

## M1 kabul edilen riskler

1. **Token LAN'da sniffable:** TTL + single-use + rate-limit ile mitigate edildi ama tam kapalı değil.
2. **MITM possible:** SAS M2'de eklenecek.
3. **No auth on DELETE:** Firewall LocalSubnet kuralı ile sınırlı.

Bu riskler, M1'in amacı olan "LAN'da hızlı eşleşme" için kabul edilebilir. M2 (Noise_XX + SAS) ile E2E güvenlik sağlanacak.