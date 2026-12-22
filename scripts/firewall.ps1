#Requires -RunAsAdministrator
<#
.SYNOPSIS
    MeshDrop M0: Windows Defender Firewall kuralı — TCP 8765.
.DESCRIPTION
    - Admin değilse uyarıp çıkar.
    - Aktif profil(ad)s(ler)i yazdırır; Public varsa UYARI verir.
    - Kullanıcı onayı OLMADAN profil değiştirmez:
        (a) ağ profilini Private'a çevir
        (b) kuralı mevcut profile ekle
    - Kural idempotent: aynı DisplayName varsa güncelle, yoksa oluştur.
    - Kuraldan sonra Get-NetFirewallRule ile doğrular ve yazdırır.
#>

$RuleName = "MeshDrop TCP 8765"
$Port     = 8765

# --- Admin kontrolü (yedek; -RunAsAdministrator ensures it, ama script
# --- başka yollarla çağrılırsa diye burada da doğrula) ---
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Bu script YÖNETİCİ (admin) olarak çalıştırılmalı."
    Write-Host "Sağ tık -> 'Yönetici olarak çalıştır' veya elevated PowerShell'de:"
    Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\firewall.ps1"
    exit 1
}

# --- Aktif ağ profili(leri) ---
$profiles = Get-NetConnectionProfile
if (-not $profiles) {
    Write-Warning "Aktif ağ profili bulunamadı."
    exit 1
}

Write-Host "Aktif ağ profili(leri):"
$anyPublic = $false
foreach ($p in $profiles) {
    Write-Host ("  - {0}  (profil: {1})" -f $p.Name, $p.NetworkCategory)
    if ($p.NetworkCategory -eq "Public") { $anyPublic = $true }
}

if ($anyPublic) {
    Write-Warning "DİKKAT: Aktif ağ profili PUBLIC."
    Write-Warning "Public profilde dosya paylaşımı/giriş trafiği kısıtlıdır;"
    Write-Warning "telefonun PC'ye erişememesi olasıdır."
}

# --- Kullanıcı onayı ---
Write-Host ""
Write-Host "Ne yapmak istersin?"
Write-Host "  (a) Ağ profilini PRIVATE'a çevir (önerilen; hem kural hem keşif için)"
Write-Host "  (b) Ağ profilini değiştirme, TCP $Port kuralını MEVCUT profile ekle"
Write-Host "  (c) İptal"
$choice = Read-Host "Seçim [a/b/c]"

switch ($choice.ToLower()) {
    "a" {
        foreach ($p in $profiles) {
            Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private
            Write-Host "Profil '$($p.Name)' Private olarak ayarlandı."
        }
    }
    "b" {
        Write-Host "Profil değiştirilmedi; kural mevcut profile eklenecek."
    }
    default {
        Write-Host "İptal edildi. Hiçbir değişiklik yapılmadı."
        exit 0
    }
}

# --- Kural: idempotent oluştur/güncelle ---
$existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue

if ($existing) {
    # Mevcut kuralı istenen ayarlar ile güncelle
    Set-NetFirewallRule -DisplayName $RuleName `
        -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort $Port `
        -RemoteAddress LocalSubnet `
        -Profile Any
    Write-Host "Mevcut kural güncellendi: $RuleName"
} else {
    New-NetFirewallRule -DisplayName $RuleName `
        -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort $Port `
        -RemoteAddress LocalSubnet `
        -Profile Any | Out-Null
    Write-Host "Yeni kural oluşturuldu: $RuleName"
}

# --- Doğrula ---
$rule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($rule) {
    $filter = $rule | Get-NetFirewallPortFilter
    Write-Host ""
    Write-Host "Doğrulama:"
    Write-Host ("  DisplayName : {0}" -f $rule.DisplayName)
    Write-Host ("  Enabled     : {0}" -f $rule.Enabled)
    Write-Host ("  Action      : {0}" -f $rule.Action)
    Write-Host ("  Direction   : {0}" -f $rule.Direction)
    Write-Host ("  Profile     : {0}" -f $rule.Profile)
    Write-Host ("  Protocol    : {0}" -f $filter.Protocol)
    Write-Host ("  LocalPort   : {0}" -f $filter.LocalPort)
    Write-Host ("  RemoteAddr  : {0}" -f ($filter | Get-NetFirewallAddressFilter).RemoteAddress)
} else {
    Write-Error "Kural doğrulanamadı: '$RuleName' bulunamadı!"
    exit 1
}