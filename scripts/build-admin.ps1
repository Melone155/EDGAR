# Baut den Admin-Client für Windows (x64) und macOS (Apple Silicon + Intel).
# Ergebnis in dist\admin-client\:
#   edgar-admin-windows-x64.exe
#   EDGAR-Admin-macos-arm64.zip / -amd64.zip  (enthält "EDGAR Admin.app")
# Optional: -Sign signiert die Windows-Datei mit dem Codesignatur-Zertifikat
# aus dem Benutzerspeicher (scripts\sign-artifacts.ps1).
param([string]$Version = "0.1.0-dev", [switch]$Sign)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'dist\admin-client'
New-Item -ItemType Directory -Force $out | Out-Null
$ld = "-s -w -X main.version=$Version"

Push-Location (Join-Path $root 'desktop')
try {
    Write-Host "== Windows x64"
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    go build -trimpath -ldflags "$ld -H windowsgui" -o (Join-Path $out 'edgar-admin-windows-x64.exe') ./admin
    if ($LASTEXITCODE) { throw "Build Windows fehlgeschlagen" }

    foreach ($arch in 'arm64', 'amd64') {
        Write-Host "== macOS $arch"
        $env:GOOS = 'darwin'; $env:GOARCH = $arch; $env:CGO_ENABLED = '0'
        $stage = Join-Path $env:TEMP "edgar-admin-$arch"
        Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
        $app = Join-Path $stage 'EDGAR Admin.app\Contents'
        New-Item -ItemType Directory -Force (Join-Path $app 'MacOS'), (Join-Path $app 'Resources') | Out-Null
        # purego: ohne C-Compiler baubar (auch hier unter Windows)
        go build -trimpath -tags purego -ldflags $ld -o (Join-Path $app 'MacOS\edgar-admin') ./admin
        if ($LASTEXITCODE) { throw "Build macOS $arch fehlgeschlagen" }
        $plist = (Get-Content -Raw -Encoding UTF8 (Join-Path $root 'desktop\admin\packaging\Info.plist')).Replace('{{VERSION}}', $Version)
        [IO.File]::WriteAllText((Join-Path $app 'Info.plist'), $plist, (New-Object Text.UTF8Encoding($false)))
        Copy-Item (Join-Path $root 'desktop\brand\icon.icns') (Join-Path $app 'Resources')
        $zip = Join-Path $out "EDGAR-Admin-macos-$arch.zip"
        Remove-Item $zip -ErrorAction SilentlyContinue
        # Windows kennt kein Ausführbar-Bit -> zipapp setzt die Unix-Rechte im ZIP
        Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
        go run ./tools/zipapp $zip $stage "EDGAR Admin.app"
        if ($LASTEXITCODE) { throw "ZIP macOS $arch fehlgeschlagen" }
        Remove-Item -Recurse -Force $stage
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

if ($Sign) {
    & (Join-Path $PSScriptRoot 'sign-artifacts.ps1') -Files (Join-Path $out 'edgar-admin-windows-x64.exe')
}
Get-ChildItem $out | ForEach-Object { "{0,-40} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB) }
