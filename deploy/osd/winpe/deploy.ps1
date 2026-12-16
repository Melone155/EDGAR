# EDGAR OS-Deployment - Installationsskript in WinPE.
# Holt den Auftrag für dieses Gerät, partitioniert die erste interne Festplatte
# (ALLE DATEN WERDEN GELÖSCHT), spielt das Windows-Image ein, fügt Treiber,
# Antwortdatei und Agent-Installation hinzu und startet neu.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cfg = Get-Content -Raw 'X:\edgar\config.json' | ConvertFrom-Json
$base = ([string]$cfg.serverUrl).TrimEnd('/')
$script:plan = $null

function Send-Progress([string]$Stage, [int]$Percent, [string]$Message) {
    Write-Host ('[{0,3}%] {1}' -f $Percent, $Message)
    if (-not $script:plan) { return }
    try {
        $body = @{ stage = $Stage; percent = $Percent; message = $Message } | ConvertTo-Json -Compress
        Invoke-RestMethod -Method Post -Uri $script:plan.progressUrl -ContentType 'application/json' -Body $body -TimeoutSec 20 | Out-Null
    } catch { Write-Host "  (Fortschritt nicht gemeldet: $($_.Exception.Message))" }
}

function Get-File([string]$Url, [string]$Dest, [int]$From, [int]$To, [string]$Label) {
    Add-Type -AssemblyName System.Net.Http
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromHours(8)
    try {
        $resp = $client.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) { throw "$Label`: HTTP $([int]$resp.StatusCode)" }
        $total = $resp.Content.Headers.ContentLength
        $in = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $out = [System.IO.File]::Create($Dest)
        try {
            $buf = New-Object byte[] (4MB)
            [long]$done = 0
            $last = -1
            while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                $out.Write($buf, 0, $n)
                $done += $n
                if ($total) {
                    $p = [int]($From + ($To - $From) * $done / $total)
                    if ($p -ne $last -and ($p % 5 -eq 0)) {
                        $last = $p
                        Send-Progress 'installing' $p ('{0}: {1:N0} von {2:N0} MB' -f $Label, ($done / 1MB), ($total / 1MB))
                    }
                }
            }
        } finally { $out.Close(); $in.Close() }
    } finally { $client.Dispose() }
}

function Invoke-Tool([string]$Exe, [string[]]$ArgList, [string]$What) {
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) { throw "$What fehlgeschlagen (Code $LASTEXITCODE)" }
}

Write-Host ''
Write-Host '=== EDGAR OS-Deployment ===' -ForegroundColor Cyan
Write-Host "Server: $base"

# Netzwerk abwarten (wpeinit/DHCP brauchen etwas Zeit)
$ok = $false
for ($i = 0; $i -lt 60 -and -not $ok; $i++) {
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/osd/health" -TimeoutSec 5 | Out-Null; $ok = $true } catch { Start-Sleep -Seconds 2 }
}
if (-not $ok) { Write-Host 'Server nicht erreichbar. Netzwerk/VLAN prüfen.' -ForegroundColor Red; Start-Sleep 3600; exit 1 }

try {
    $macs = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.MACAddress -and $_.PhysicalAdapter } | ForEach-Object { [string]$_.MACAddress })
    $cs = Get-CimInstance Win32_ComputerSystem
    $csp = Get-CimInstance Win32_ComputerSystemProduct
    $bios = Get-CimInstance Win32_BIOS
    $req = @{ macs = $macs; uuid = [string]$csp.UUID; manufacturer = [string]$cs.Manufacturer; model = [string]$cs.Model; serial = [string]$bios.SerialNumber } | ConvertTo-Json -Compress
    $script:plan = Invoke-RestMethod -Method Post -Uri "$base/osd/v1/winpe/plan" -ContentType 'application/json' -Body $req -TimeoutSec 30
} catch {
    Write-Host "Kein Installationsauftrag für dieses Gerät: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host 'In EDGAR unter OS-Deployment eine Zuweisung anlegen und neu starten.'
    Start-Sleep 3600
    exit 1
}
$plan = $script:plan
Write-Host "Auftrag: $($plan.hostname)" -ForegroundColor Green

try {
    # --- Festplatte: erste interne Festplatte (kein USB), GPT/UEFI ---
    Send-Progress 'installing' 10 'Festplatte wird vorbereitet'
    $disk = Get-Disk | Where-Object { $_.BusType -notin @('USB', 'SD', 'MMC', 'File Backed Virtual') -and $_.Size -ge 30GB } | Sort-Object Number | Select-Object -First 1
    if (-not $disk) { throw 'keine geeignete interne Festplatte (mindestens 30 GB) gefunden' }
    Send-Progress 'installing' 11 ('Festplatte {0}: {1} ({2:N0} GB)' -f $disk.Number, $disk.FriendlyName, ($disk.Size / 1GB))
    if ($disk.PartitionStyle -ne 'RAW') { Clear-Disk -Number $disk.Number -RemoveData -RemoveOEM -Confirm:$false }
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $efi = New-Partition -DiskNumber $disk.Number -Size 300MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
    Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel 'System' -Confirm:$false | Out-Null
    $efi | Set-Partition -NewDriveLetter S
    New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
    $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
    Format-Volume -Partition $win -FileSystem NTFS -NewFileSystemLabel 'Windows' -Confirm:$false | Out-Null
    $win | Set-Partition -NewDriveLetter W

    # --- Image laden und anwenden ---
    $img = "W:\$($plan.imageFile)"
    Get-File $plan.imageUrl $img 12 45 'Windows-Image wird geladen'
    Send-Progress 'installing' 46 "Image wird angewendet (Index $($plan.imageIndex)) - das dauert einige Minuten"
    Invoke-Tool 'dism.exe' @('/Apply-Image', "/ImageFile:$img", "/Index:$($plan.imageIndex)", '/ApplyDir:W:\', '/Quiet') 'Image anwenden'
    Remove-Item $img -Force
    Send-Progress 'installing' 75 'Image angewendet'

    # --- Treiber für dieses Modell ---
    if ($plan.driversUrl) {
        Send-Progress 'installing' 76 "Treiber werden geladen ($($plan.driversPath))"
        $zip = 'W:\edgar-drivers.zip'
        Get-File $plan.driversUrl $zip 76 79 'Treiber'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, 'W:\EDGAR\Drivers')
        Remove-Item $zip -Force
        Send-Progress 'installing' 80 'Treiber werden eingebunden'
        Invoke-Tool 'dism.exe' @('/Image:W:\', '/Add-Driver', '/Driver:W:\EDGAR\Drivers', '/Recurse', '/Quiet') 'Treiber einbinden'
        Remove-Item 'W:\EDGAR' -Recurse -Force
    }

    # --- Antwortdatei und Agent-Installation ---
    Send-Progress 'installing' 84 'Antwortdatei und Agent werden abgelegt'
    New-Item -ItemType Directory -Force 'W:\Windows\Panther', 'W:\Windows\Setup\Scripts' | Out-Null
    Invoke-WebRequest -UseBasicParsing -Uri $plan.unattendUrl -OutFile 'W:\Windows\Panther\unattend.xml' -TimeoutSec 60
    Invoke-WebRequest -UseBasicParsing -Uri $plan.setupCompleteUrl -OutFile 'W:\Windows\Setup\Scripts\SetupComplete.cmd' -TimeoutSec 60
    Get-File $plan.agentUrl 'W:\Windows\Setup\Scripts\edgar-agent.msi' 85 87 'Agent'

    # --- Startdateien ---
    Send-Progress 'installing' 88 'Startdateien werden geschrieben'
    Invoke-Tool 'bcdboot.exe' @('W:\Windows', '/s', 'S:', '/f', 'UEFI') 'bcdboot'

    Send-Progress 'finalizing' 90 'Windows eingespielt - Neustart, Einrichtung läuft'
    Start-Sleep -Seconds 5
    & wpeutil.exe reboot
} catch {
    $msg = $_.Exception.Message
    Send-Progress 'failed' 0 "Fehler: $msg"
    Write-Host ''
    Write-Host "FEHLER: $msg" -ForegroundColor Red
    Write-Host 'Die Installation wurde abgebrochen. Details in EDGAR unter OS-Deployment.'
    Start-Sleep 3600
    exit 1
}
