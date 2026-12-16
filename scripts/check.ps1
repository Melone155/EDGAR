# Lokale Prüfung (entspricht der CI-Pipeline, ohne Container-Bau).
# Aufruf im Projektwurzelverzeichnis:  powershell -File scripts\check.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$failed = @()

function Step($name, [scriptblock]$cmd) {
    Write-Host "`n== $name" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { $script:failed += $name; Write-Host "FEHLER: $name" -ForegroundColor Red }
}

if (Test-Path web/app/node_modules) {
    Step 'Weboberfläche: Typprüfung und Build' { Push-Location web/app; npm.cmd run build; $code = $LASTEXITCODE; Pop-Location; $global:LASTEXITCODE = $code }
} else {
    Write-Host "
== Weboberfläche nicht gebaut (in web/app einmal 'npm ci' ausführen)" -ForegroundColor Yellow
}
Step 'Formatierung' { $out = gofmt -l cmd internal web tools; if ($out) { $out; $global:LASTEXITCODE = 1 } else { $global:LASTEXITCODE = 0 } }
Step 'go vet' { go vet ./... }
Step 'Tests (Server)' { go test -count=1 ./... }
Step 'govulncheck' { go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./... }
Step 'JavaScript-Syntax' { node --check tests/ui/smoke.mjs; if ($LASTEXITCODE -eq 0) { node --check desktop/admin/launcher/app.js }; if ($LASTEXITCODE -eq 0) { node --check desktop/kiosk/frontend/app.js } }
Step 'Linux amd64: vet und Build (Server, Agent)' {
    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    go build -trimpath -o bin/edgar-server-linux-amd64 ./cmd/edgar-server
    if ($LASTEXITCODE -eq 0) { go vet ./cmd/edgar-agent ./internal/agent/... ./internal/server/agentapi }
    if ($LASTEXITCODE -eq 0) { go build -trimpath -o bin/edgar-agent-linux-amd64 ./cmd/edgar-agent }
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
}
if (Test-Path tests/ui/node_modules/jsdom) {
    Step 'UI-Gesamttest (Server + Agent + Oberfläche)' { $env:EDGAR_SMOKE = '1'; go test -count=1 -timeout 10m ./internal/smoke; Remove-Item Env:EDGAR_SMOKE }
} else {
    Write-Host "
== UI-Gesamttest übersprungen (in tests/ui einmal 'npm ci' ausführen)" -ForegroundColor Yellow
}
Push-Location desktop
Step 'Desktop (Admin-Client, Kiosk): Formatierung, vet, Tests, Build (Windows + macOS)' {
    $out = gofmt -l .; if ($out) { $out; $global:LASTEXITCODE = 1; return }
    go vet ./...; if ($LASTEXITCODE) { return }
    go test -count=1 ./...; if ($LASTEXITCODE) { return }
    go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...; if ($LASTEXITCODE) { return }
    $env:CGO_ENABLED = '0'
    go build -o NUL ./admin; if ($LASTEXITCODE) { Remove-Item Env:CGO_ENABLED; return }
    go build -o NUL ./kiosk; if ($LASTEXITCODE) { Remove-Item Env:CGO_ENABLED; return }
    $env:GOOS = 'darwin'; $env:GOARCH = 'arm64'
    go build -tags purego -o NUL ./admin; if ($LASTEXITCODE -eq 0) { go build -tags purego -o NUL ./kiosk }
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
}
Pop-Location

if (Test-Path .git) {
    Step 'SBOM (CycloneDX)' {
        New-Item -ItemType Directory -Force dist | Out-Null
        go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 app -json -licenses -output dist/sbom-edgar-server.cdx.json -main cmd/edgar-server .
    }
} else {
    Write-Host "`n== SBOM übersprungen (kein Git-Repository; läuft in der CI)" -ForegroundColor Yellow
}

if ($failed.Count) { Write-Host "`nFEHLGESCHLAGEN: $($failed -join ', ')" -ForegroundColor Red; exit 1 }
Write-Host "`nAlle Prüfungen bestanden." -ForegroundColor Green
