<#
.SYNOPSIS
  Erstellt das WinPE-Bootmedium für das OS-Deployment mit EDGAR.

.DESCRIPTION
  Läuft auf einem Windows-Admin-PC mit installiertem Windows ADK und
  "Windows PE add-on for the ADK" (beides kostenlos von Microsoft), als
  Administrator. Ergebnis ist ein Ordner, der auf den Server nach
  <Medienverzeichnis>/winpe/<Name>/ kopiert wird:

    bootmgfw.efi  - von Microsoft signierter Boot-Manager (Secure Boot)
    BCD           - Startkonfiguration (lädt boot.wim per TFTP als RAM-Disk)
    boot.sdi      - RAM-Disk-Vorlage
    boot.wim      - WinPE mit PowerShell und dem Installationsskript

  Das Skript enthält keine Geheimnisse: In WinPE steht nur die Adresse des
  OSD-Dienstes; alles Weitere holt das Installationsskript über ein
  Installations-Token je Gerät.

.EXAMPLE
  .\prepare-winpe.ps1 -Name win11 -ServerUrl http://192.168.50.10:8090
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')] [string]$Name,
    [Parameter(Mandatory)] [ValidatePattern('^http://[A-Za-z0-9.\-]+(:\d+)?$')] [string]$ServerUrl,
    [string]$OutDir = (Join-Path $PSScriptRoot 'out'),
    [string]$WorkDir = (Join-Path $env:TEMP 'edgar-winpe'),
    # zusätzliche Sprachpakete für WinPE, z. B. de-de (Tastatur/Meldungen)
    [string]$Language = 'de-de'
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Bitte in einer PowerShell "Als Administrator ausführen" starten.'
}

$adk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Assessment and Deployment Kit'
$pe = Join-Path $adk 'Windows Preinstallation Environment\amd64'
$ocs = Join-Path $pe 'WinPE_OCs'
if (-not (Test-Path (Join-Path $pe 'en-us\winpe.wim'))) {
    throw "WinPE-Add-on nicht gefunden ($pe). Windows ADK und 'Windows PE add-on' installieren."
}

if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
$media = Join-Path $WorkDir 'media'
$mount = Join-Path $WorkDir 'mount'
New-Item -ItemType Directory -Force $media, $mount, (Join-Path $media 'sources') | Out-Null

Write-Host '1/5 WinPE-Grundsystem kopieren'
Copy-Item (Join-Path $pe 'en-us\winpe.wim') (Join-Path $media 'sources\boot.wim')
Copy-Item (Join-Path $pe 'Media\EFI') (Join-Path $media 'EFI') -Recurse
Copy-Item (Join-Path $pe 'Media\Boot') (Join-Path $media 'Boot') -Recurse

Write-Host '2/5 Komponenten hinzufügen (PowerShell, Speicherverwaltung, .NET)'
& dism.exe /Mount-Image /ImageFile:"$media\sources\boot.wim" /Index:1 /MountDir:"$mount" /Quiet
if ($LASTEXITCODE -ne 0) { throw "dism /Mount-Image: $LASTEXITCODE" }
try {
    foreach ($oc in 'WinPE-WMI', 'WinPE-NetFX', 'WinPE-Scripting', 'WinPE-PowerShell', 'WinPE-StorageWMI', 'WinPE-DismCmdlets', 'WinPE-SecureStartup', 'WinPE-EnhancedStorage') {
        & dism.exe /Image:"$mount" /Add-Package /PackagePath:"$ocs\$oc.cab" /Quiet
        if ($LASTEXITCODE -ne 0) { throw "Komponente $oc`: $LASTEXITCODE" }
        $lp = Join-Path $ocs "$Language\$($oc)_$Language.cab"
        if ($Language -and (Test-Path $lp)) { & dism.exe /Image:"$mount" /Add-Package /PackagePath:"$lp" /Quiet | Out-Null }
    }
    if ($Language -and (Test-Path (Join-Path $ocs "$Language\lp.cab"))) {
        & dism.exe /Image:"$mount" /Add-Package /PackagePath:"$ocs\$Language\lp.cab" /Quiet | Out-Null
        & dism.exe /Image:"$mount" /Set-AllIntl:$Language /Quiet | Out-Null
    }

    Write-Host '3/5 Installationsskript einbinden'
    $p = Join-Path $mount 'edgar'
    New-Item -ItemType Directory -Force $p | Out-Null
    Copy-Item (Join-Path $PSScriptRoot 'winpe\deploy.ps1') $p
    @{ serverUrl = $ServerUrl } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $p 'config.json')
    @"
@echo off
wpeinit
powercfg /s 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
powershell -NoProfile -ExecutionPolicy Bypass -File X:\edgar\deploy.ps1
"@ | Set-Content -Encoding ASCII (Join-Path $mount 'Windows\System32\startnet.cmd')

    & dism.exe /Unmount-Image /MountDir:"$mount" /Commit /Quiet
    if ($LASTEXITCODE -ne 0) { throw "dism /Unmount-Image: $LASTEXITCODE" }
} catch {
    & dism.exe /Unmount-Image /MountDir:"$mount" /Discard /Quiet | Out-Null
    throw
}

Write-Host '4/5 Startkonfiguration (BCD) für den Netzwerkstart erstellen'
$dest = Join-Path $OutDir $Name
if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
New-Item -ItemType Directory -Force $dest | Out-Null
$bcd = Join-Path $dest 'BCD'
$root = "\winpe\$Name"
function Invoke-Bcd { & bcdedit.exe /store $bcd @args; if ($LASTEXITCODE -ne 0) { throw "bcdedit $($args -join ' '): $LASTEXITCODE" } }
& bcdedit.exe /createstore $bcd | Out-Null
Invoke-Bcd /create '{ramdiskoptions}' /d 'EDGAR RAM-Disk' | Out-Null
Invoke-Bcd /set '{ramdiskoptions}' ramdisksdidevice boot | Out-Null
Invoke-Bcd /set '{ramdiskoptions}' ramdisksdipath "$root\boot.sdi" | Out-Null
Invoke-Bcd /set '{ramdiskoptions}' ramdisktftpblocksize 1456 | Out-Null
Invoke-Bcd /set '{ramdiskoptions}' ramdisktftpwindowsize 16 | Out-Null
$out = & bcdedit.exe /store $bcd /create /d 'EDGAR OS-Deployment' /application osloader
$guid = [regex]::Match(($out -join ' '), '\{[0-9a-fA-F-]{36}\}').Value
if (-not $guid) { throw "BCD-Eintrag nicht angelegt: $out" }
$dev = "ramdisk=[boot]$root\boot.wim,{ramdiskoptions}"
Invoke-Bcd /set $guid device $dev | Out-Null
Invoke-Bcd /set $guid osdevice $dev | Out-Null
Invoke-Bcd /set $guid path '\windows\system32\boot\winload.efi' | Out-Null
Invoke-Bcd /set $guid systemroot '\windows' | Out-Null
Invoke-Bcd /set $guid detecthal Yes | Out-Null
Invoke-Bcd /set $guid winpe Yes | Out-Null
Invoke-Bcd /create '{bootmgr}' /d 'EDGAR' | Out-Null
Invoke-Bcd /set '{bootmgr}' timeout 1 | Out-Null
Invoke-Bcd /set '{bootmgr}' displayorder $guid | Out-Null

Write-Host '5/5 Dateien zusammenstellen'
Copy-Item (Join-Path $media 'EFI\Boot\bootx64.efi') (Join-Path $dest 'bootmgfw.efi')
Copy-Item (Join-Path $media 'Boot\boot.sdi') (Join-Path $dest 'boot.sdi')
Copy-Item (Join-Path $media 'sources\boot.wim') (Join-Path $dest 'boot.wim')
$sig = Get-AuthenticodeSignature (Join-Path $dest 'bootmgfw.efi')
Remove-Item $WorkDir -Recurse -Force

Write-Host ''
Write-Host "Fertig: $dest" -ForegroundColor Green
Write-Host "Signatur bootmgfw.efi: $($sig.Status) ($($sig.SignerCertificate.Subject))"
Write-Host "Diesen Ordner auf den Server kopieren nach: <Medienverzeichnis>/winpe/$Name/"
