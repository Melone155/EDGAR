package security

// PowerShell-Skripte (Windows PowerShell 5.1). Parameter kommen ausschließlich
// über Umgebungsvariablen, nie per Textverkettung. Jedes Skript gibt genau
// ein JSON-Objekt aus; Fehler als {"error": "..."}.

const psPrelude = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
`

const collectScript = psPrelude + `
function D($d) { if ($d -and ([datetime]$d).Year -gt 1601) { ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' } }
$r = [ordered]@{ errors = @(); volumes = @() }
try {
  $s = Get-MpComputerStatus
  $p = Get-MpPreference
  $act = @{}
  foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $act[[string]$t.ThreatID] = $t }
  $th = @()
  $since = (Get-Date).AddDays(-30)
  foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $since } | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
    $t = $act[[string]$d.ThreatID]
    $name = [string]$d.ThreatID; $sev = 0; $active = $false
    if ($t) { $name = [string]$t.ThreatName; $sev = [int]$t.SeverityID; $active = [bool]$t.IsActive }
    $th += [ordered]@{ name = $name; sev = $sev; res = [string](@($d.Resources) | Select-Object -First 1); detected = (D $d.InitialDetectionTime); status = [int]$d.ThreatStatusID; active = $active }
  }
  $st = $p.ScanScheduleTime
  $time = ''
  if ($st -is [TimeSpan]) { $time = '{0:hh\:mm}' -f $st } elseif ($st) { $time = ([datetime]$st).ToString('HH:mm') }
  $r.defender = [ordered]@{
    enabled = [bool]$s.AMServiceEnabled; antivirus = [bool]$s.AntivirusEnabled; realTime = [bool]$s.RealTimeProtectionEnabled
    tamper = [bool]$s.IsTamperProtected; mode = [string]$s.AMRunningMode
    sigVer = [string]$s.AntivirusSignatureVersion; sigUpdated = (D $s.AntivirusSignatureLastUpdated); engine = [string]$s.AMEngineVersion
    quick = (D $s.QuickScanEndTime); full = (D $s.FullScanEndTime)
    exPath = @($p.ExclusionPath | Where-Object { $_ }); exExt = @($p.ExclusionExtension | Where-Object { $_ }); exProc = @($p.ExclusionProcess | Where-Object { $_ })
    day = [int]$p.ScanScheduleDay; time = $time; scanType = [int]$p.ScanParameters; threats = $th
  }
} catch { $r.errors += 'Defender: ' + $_.Exception.Message }
if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
  $r.errors += 'BitLocker ist auf diesem Gerät nicht verfügbar (Windows-Edition ohne BitLocker, oder die Funktion ist nicht installiert, z. B. bei Windows Server)'
} else { try {
  $fixed = @{}
  foreach ($l in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) { $fixed[[string]$l.DeviceID] = $true }
  foreach ($v in @(Get-BitLockerVolume)) {
    if (-not $fixed[[string]$v.MountPoint]) { continue }
    $r.volumes += [ordered]@{
      mount = [string]$v.MountPoint; type = [string]$v.VolumeType; status = [string]$v.VolumeStatus
      percent = [double]$v.EncryptionPercentage; protection = [string]$v.ProtectionStatus; method = [string]$v.EncryptionMethod
      protectors = @($v.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
      recovery = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [string]$_.KeyProtectorId })
    }
  }
} catch { $r.errors += 'BitLocker: ' + $_.Exception.Message } }
try {
  $t = Get-Tpm
  $r.tpm = [ordered]@{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady; version = '' }
  try {
    $w = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm
    if ($w) { $r.tpm.version = ([string]$w.SpecVersion).Split(',')[0].Trim() }
  } catch {}
} catch { $r.errors += 'TPM: ' + $_.Exception.Message }
ConvertTo-Json -InputObject $r -Depth 6 -Compress
`

// protectorsScript: Wiederherstellungskennwörter eines Laufwerks (nur zur Hinterlegung).
const protectorsScript = psPrelude + `
try {
  $v = Get-BitLockerVolume -MountPoint $env:EDGAR_BL_MOUNT
  $list = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [ordered]@{ id = [string]$_.KeyProtectorId; pw = [string]$_.RecoveryPassword } })
  ConvertTo-Json -InputObject $list -Compress
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const addRecoveryScript = psPrelude + `
try {
  $m = $env:EDGAR_BL_MOUNT
  $before = @((Get-BitLockerVolume -MountPoint $m).KeyProtector | ForEach-Object { [string]$_.KeyProtectorId })
  $null = Add-BitLockerKeyProtector -MountPoint $m -RecoveryPasswordProtector -WarningAction SilentlyContinue
  $new = @((Get-BitLockerVolume -MountPoint $m).KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' -and $before -notcontains [string]$_.KeyProtectorId })
  if ($new.Count -ne 1) { throw 'Neue Schutzvorrichtung nicht gefunden' }
  ConvertTo-Json -InputObject ([ordered]@{ id = [string]$new[0].KeyProtectorId; pw = [string]$new[0].RecoveryPassword }) -Compress
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const removeProtectorScript = psPrelude + `
try {
  $null = Remove-BitLockerKeyProtector -MountPoint $env:EDGAR_BL_MOUNT -KeyProtectorId $env:EDGAR_BL_ID -WarningAction SilentlyContinue
  '{}'
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

// enableScript: Wiederherstellungskennwort ist bereits angelegt und hinterlegt.
// PIN-Variante erlaubt per Richtlinie TPM+PIN (UseAdvancedStartup/UseTPMPIN).
const enableScript = psPrelude + `
try {
  $a = @{ MountPoint = $env:EDGAR_BL_MOUNT; EncryptionMethod = $env:EDGAR_BL_METHOD; SkipHardwareTest = $true; WarningAction = 'SilentlyContinue' }
  if ($env:EDGAR_BL_USEDONLY -eq '1') { $a.UsedSpaceOnly = $true }
  if ($env:EDGAR_BL_PIN) {
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    if (-not (Test-Path $k)) { $null = New-Item -Path $k -Force }
    Set-ItemProperty -Path $k -Name UseAdvancedStartup -Value 1 -Type DWord
    Set-ItemProperty -Path $k -Name UseTPMPIN -Value 2 -Type DWord
    $a.TpmAndPinProtector = $true
    $a.Pin = ConvertTo-SecureString $env:EDGAR_BL_PIN -AsPlainText -Force
  } else {
    $a.TpmProtector = $true
  }
  $null = Enable-BitLocker @a
  '{}'
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const suspendScript = psPrelude + `
try {
  $null = Suspend-BitLocker -MountPoint $env:EDGAR_BL_MOUNT -RebootCount ([int]$env:EDGAR_BL_REBOOTS)
  '{}'
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const resumeScript = psPrelude + `
try {
  $null = Resume-BitLocker -MountPoint $env:EDGAR_BL_MOUNT
  '{}'
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const defenderUpdateScript = psPrelude + `
try { Update-MpSignature; '{}' } catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const defenderScanScript = psPrelude + `
try { Start-MpScan -ScanType $env:EDGAR_SCAN_TYPE; '{}' } catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

const defenderConfigScript = psPrelude + `
try {
  $a = $env:EDGAR_SEC_ARGS | ConvertFrom-Json
  $l = @($a.addPaths | Where-Object { $_ }); if ($l.Count) { Add-MpPreference -ExclusionPath $l }
  $l = @($a.removePaths | Where-Object { $_ }); if ($l.Count) { Remove-MpPreference -ExclusionPath $l }
  $l = @($a.addExtensions | Where-Object { $_ }); if ($l.Count) { Add-MpPreference -ExclusionExtension $l }
  $l = @($a.removeExtensions | Where-Object { $_ }); if ($l.Count) { Remove-MpPreference -ExclusionExtension $l }
  $l = @($a.addProcesses | Where-Object { $_ }); if ($l.Count) { Add-MpPreference -ExclusionProcess $l }
  $l = @($a.removeProcesses | Where-Object { $_ }); if ($l.Count) { Remove-MpPreference -ExclusionProcess $l }
  if ($null -ne $a.scheduleDay) { Set-MpPreference -ScanScheduleDay ([int]$a.scheduleDay) }
  if ($a.scheduleTime) { Set-MpPreference -ScanScheduleTime $a.scheduleTime }
  if ($a.scheduleType -eq 'full') { Set-MpPreference -ScanParameters 2 } elseif ($a.scheduleType -eq 'quick') { Set-MpPreference -ScanParameters 1 }
  '{}'
} catch { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
`

// AllScripts für die Syntaxprüfung in Tests.
var AllScripts = map[string]string{
	"collect": collectScript, "protectors": protectorsScript, "addRecovery": addRecoveryScript, "removeProtector": removeProtectorScript,
	"enable": enableScript, "suspend": suspendScript, "resume": resumeScript,
	"defenderUpdate": defenderUpdateScript, "defenderScan": defenderScanScript, "defenderConfig": defenderConfigScript,
}
