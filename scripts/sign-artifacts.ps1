<#
.SYNOPSIS
  Signiert EXE- und MSI-Dateien (Authenticode, SHA-256, mit Zeitstempel wenn möglich).

.EXAMPLE
  # Lokal mit einem Zertifikat aus dem Benutzerspeicher (Fingerabdruck auch über EDGAR_CODESIGN_THUMBPRINT):
  .\scripts\sign-artifacts.ps1 -Files .\dist\edgar-agent-0.1.5-x64.msi -Thumbprint <Fingerabdruck>

.EXAMPLE
  # In der CI mit einer PFX-Datei aus einem Secret:
  .\scripts\sign-artifacts.ps1 -Files dist\edgar-agent.exe -PfxBase64 $env:PFX -PfxPassword $env:PW

.NOTES
  Bevorzugt signtool.exe (Windows SDK), sonst Set-AuthenticodeSignature.
  Hinweis: Eine EXE innerhalb eines MSI muss VOR dem Verpacken signiert werden.
  Ein nachträglich signiertes MSI enthält sonst eine unsignierte EXE.
#>
param(
    [Parameter(Mandatory)] [string[]] $Files,
    [string] $Thumbprint = $env:EDGAR_CODESIGN_THUMBPRINT,
    [string] $PfxBase64,
    [string] $PfxPassword,
    [string] $TimestampUrl = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
if (-not $PfxBase64 -and -not $Thumbprint) { throw "Kein Zertifikat angegeben: -Thumbprint, EDGAR_CODESIGN_THUMBPRINT oder -PfxBase64 setzen" }

$tmpPfx = $null
if ($PfxBase64) {
    $tmpPfx = Join-Path ([IO.Path]::GetTempPath()) ("sign-" + [guid]::NewGuid() + ".pfx")
    [IO.File]::WriteAllBytes($tmpPfx, [Convert]::FromBase64String($PfxBase64))
}

try {
    $signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName

    foreach ($f in $Files) {
        if (-not (Test-Path $f)) { throw "Datei nicht gefunden: $f" }
        Write-Host "Signiere $f"
        if ($signtool) {
            $base = @('sign', '/fd', 'SHA256', '/d', 'EDGAR Agent')
            $certArgs = if ($tmpPfx) { @('/f', $tmpPfx) + $(if ($PfxPassword) { @('/p', $PfxPassword) } else { @() }) } else { @('/sha1', $Thumbprint) }
            $tsArgs = @('/tr', $TimestampUrl, '/td', 'SHA256')
            & $signtool @($base + $certArgs + $tsArgs) $f
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Signatur mit Zeitstempel fehlgeschlagen, signiere ohne Zeitstempel"
                & $signtool @($base + $certArgs) $f
                if ($LASTEXITCODE -ne 0) { throw "signtool fehlgeschlagen für $f" }
            }
        } else {
            $cert = if ($tmpPfx) {
                New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($tmpPfx, $PfxPassword)
            } else {
                Get-Item "Cert:\CurrentUser\My\$Thumbprint"
            }
            $r = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampUrl -ErrorAction SilentlyContinue
            if (-not $r -or $r.Status -eq 'UnknownError' -and -not $r.SignerCertificate) {
                Write-Warning "Signatur mit Zeitstempel fehlgeschlagen, signiere ohne Zeitstempel"
                $r = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256
            }
            if (-not $r.SignerCertificate) { throw "Signieren fehlgeschlagen für ${f}: $($r.StatusMessage)" }
        }
        $s = Get-AuthenticodeSignature $f
        Write-Host ("  Signierer: {0}  Status: {1}  Zeitstempel: {2}" -f $s.SignerCertificate.Subject, $s.Status, [bool]$s.TimeStamperCertificate)
    }
} finally {
    if ($tmpPfx) { Remove-Item $tmpPfx -Force -ErrorAction SilentlyContinue }
}
