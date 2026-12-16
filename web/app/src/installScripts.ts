// Fertige Installationsskripte für Windows (PowerShell) und Linux (Bash).
// Sie laden das Paket vom Server, prüfen die SHA-256-Summe, installieren den
// Agenten und registrieren das Gerät. Ist es schon registriert, wird nur der
// Agent aktualisiert.
import type { AgentPackage } from "./api";

export interface ScriptInput { baseUrl: string; token: string; bootstrapB64: string }

const psq = (s: string) => `'${s.replaceAll("'", "''")}'`;
const shq = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;
export const packageUrl = (base: string, p: AgentPackage) => `${base}/api/v1/agent-packages/${encodeURIComponent(p.name)}`;

export function windowsScript(i: ScriptInput, p: AgentPackage): string {
  return `# EDGAR Agent ${p.version} installieren und registrieren (enthält ein Registrierungstoken: nicht weitergeben)
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $url = ${psq(packageUrl(i.baseUrl, p))}
  $sha256 = ${psq(p.sha256)}
  $bootstrap = ${psq(i.bootstrapB64)}
  $token = ${psq(i.token)}

  $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if (-not $PSCommandPath) { throw 'Bitte PowerShell als Administrator öffnen.' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -NoExit -ExecutionPolicy Bypass -File \`"$PSCommandPath\`""
    return
  }

  $exe = Join-Path $env:ProgramW6432 'EDGAR\\Agent\\edgar-agent.exe'
  function Test-EdgarEnrolled {
    if (-not (Test-Path $exe)) { return $false }
    $ErrorActionPreference = 'Continue'
    & $exe status 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
  }
  $installed = Test-Path $exe
  $enrolled = Test-EdgarEnrolled

  $dir = Join-Path $env:TEMP ('edgar-' + [guid]::NewGuid())
  New-Item -ItemType Directory $dir | Out-Null
  try {
    $msi = Join-Path $dir 'edgar-agent.msi'
    Write-Host 'Lade EDGAR Agent ${p.version} ...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $msi
    if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $sha256) { throw 'Prüfsumme falsch: Paket wird nicht installiert.' }

    Write-Host 'Installiere ...'
    $msiArgs = "/i \`"$msi\`" /qn /norestart"
    if (-not $installed) { $msiArgs += " BOOTSTRAP=$bootstrap ENROLLTOKEN=$token" }
    $code = (Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru).ExitCode
    if ($code -notin 0, 3010) { throw "Installation fehlgeschlagen (msiexec-Code $code)." }
  } finally {
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  }

  if ($installed -and -not $enrolled) {
    & $exe enroll --bootstrap-b64 $bootstrap --token $token
    if ($LASTEXITCODE -ne 0) { throw 'Registrierung fehlgeschlagen.' }
    Restart-Service EdgarAgent
  }
  for ($n = 0; $n -lt 30 -and -not (Test-EdgarEnrolled); $n++) { Start-Sleep 2 }
  if (-not (Test-EdgarEnrolled)) { throw 'Agent installiert, aber noch nicht registriert. Ist der Agent-Port des Servers erreichbar und das Token gültig?' }
  & $exe status
  Write-Host 'Fertig.' -ForegroundColor Green
}
`;
}

export function linuxScript(i: ScriptInput, pkgs: AgentPackage[]): string {
  const cases = pkgs.map((p) => `  ${p.arch}) url=${shq(packageUrl(i.baseUrl, p))}; sum=${p.sha256} ;;`).join("\n");
  return `#!/bin/bash
# EDGAR Agent installieren und registrieren (enthält ein Registrierungstoken: nicht weitergeben)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen." >&2; exit 1; }
case "$(dpkg --print-architecture)" in
${cases}
  *) echo "Für diese Architektur gibt es kein Paket." >&2; exit 1 ;;
esac
dir=$(mktemp -d); chmod 755 "$dir"; trap 'rm -rf "$dir"' EXIT
deb="$dir/edgar-agent.deb"
echo "Lade EDGAR Agent ..."
if command -v curl >/dev/null; then curl -fsSL -o "$deb" "$url"; else wget -qO "$deb" "$url"; fi
echo "$sum  $deb" | sha256sum -c --quiet || { echo "Prüfsumme falsch: Paket wird nicht installiert." >&2; exit 1; }

registered() { command -v edgar-agent >/dev/null && edgar-agent status >/dev/null 2>&1; }
new=0
if ! registered; then
  new=1
  install -d -m 700 /etc/edgar-agent
  (umask 077; printf '%s' ${shq(JSON.stringify({ bootstrap: i.bootstrapB64, token: i.token }))} > /etc/edgar-agent/enroll.json)
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y "$deb" </dev/null
if [ "$new" = 1 ]; then systemctl restart edgar-agent.service; fi
for _ in $(seq 30); do registered && break; sleep 2; done
registered || { echo "Agent installiert, aber noch nicht registriert. Ist der Agent-Port des Servers erreichbar und das Token gültig? Protokoll: journalctl -u edgar-agent" >&2; exit 1; }
edgar-agent status
echo "Fertig."
`;
}

// Zum Einfügen ins Terminal: als root bzw. über sudo, falls vorhanden.
export const linuxPaste = (script: string) => `$(command -v sudo) bash <<'EDGAR_ENDE'\n${script}EDGAR_ENDE`;
