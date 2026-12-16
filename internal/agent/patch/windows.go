//go:build windows

package patch

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// System: Windows Update Agent (COM) über die mitgelieferte Windows PowerShell.
type System struct{}

func NewSystem() Platform { return System{} }

const scanScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'EDGAR Agent'
  $searcher = $s.CreateUpdateSearcher()
  $source = 'Windows Update'
  $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
  $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
  if ($au -and $au.UseWUServer -eq 1 -and $pol.WUServer) { $source = 'WSUS ' + $pol.WUServer }
  else {
    $mu = (New-Object -ComObject Microsoft.Update.ServiceManager).Services | Where-Object { $_.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d' }
    if ($mu) { $searcher.ServerSelection = 3; $searcher.ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d'; $source = 'Microsoft Update' }
  }
  $r = $searcher.Search("IsInstalled=0 and IsHidden=0")
  $list = foreach ($u in $r.Updates) {
    [pscustomobject]@{
      id = $u.Identity.UpdateID; title = $u.Title; kb = [string]($u.KBArticleIDs | Select-Object -First 1)
      classes = @($u.Categories | Where-Object { $_.Type -eq 'UpdateClassification' } | ForEach-Object { $_.CategoryID })
      severity = [string]$u.MsrcSeverity; size = [int64]$u.MaxDownloadSize
      date = $u.LastDeploymentChangeTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); type = [int]$u.Type
    }
  }
  $reboot = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
  [pscustomobject]@{ source = $source; reboot = [bool]$reboot; updates = @($list) } | ConvertTo-Json -Depth 4 -Compress
} catch {
  [pscustomobject]@{ error = ('{0} (0x{1:X8})' -f $_.Exception.Message, $_.Exception.HResult) } | ConvertTo-Json -Compress
  exit 1
}
`

const installScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try {
  $ids = $env:EDGAR_UPDATE_IDS -split ','
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'EDGAR Agent'
  $searcher = $s.CreateUpdateSearcher()
  $mu = (New-Object -ComObject Microsoft.Update.ServiceManager).Services | Where-Object { $_.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d' }
  $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
  if ($mu -and -not ($au -and $au.UseWUServer -eq 1)) { $searcher.ServerSelection = 3; $searcher.ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d' }
  $r = $searcher.Search("IsInstalled=0 and IsHidden=0")
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) {
    if ($ids -contains $u.Identity.UpdateID) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
  }
  if ($coll.Count -eq 0) { [pscustomobject]@{ results = @(); reboot = $false } | ConvertTo-Json -Compress; exit 0 }
  $d = $s.CreateUpdateDownloader(); $d.Updates = $coll; [void]$d.Download()
  $i = $s.CreateUpdateInstaller(); $i.Updates = $coll; $ir = $i.Install()
  $res = for ($k = 0; $k -lt $coll.Count; $k++) {
    $x = $ir.GetUpdateResult($k)
    [pscustomobject]@{ id = $coll.Item($k).Identity.UpdateID; code = [int]$x.ResultCode; hresult = [int64]$x.HResult; reboot = [bool]$x.RebootRequired }
  }
  [pscustomobject]@{ results = @($res); reboot = [bool]$ir.RebootRequired } | ConvertTo-Json -Depth 3 -Compress
} catch {
  [pscustomobject]@{ error = ('{0} (0x{1:X8})' -f $_.Exception.Message, $_.Exception.HResult) } | ConvertTo-Json -Compress
  exit 1
}
`

func powershell(ctx context.Context, script string, env []string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sysDir, `WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.Bytes(), fmt.Errorf("Zeitlimit von %v überschritten", timeout)
	}
	if err != nil && out.Len() == 0 {
		return nil, fmt.Errorf("powershell: %v %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (System) Scan(ctx context.Context) (agentproto.UpdateScan, error) {
	out, err := powershell(ctx, scanScript, nil, 45*time.Minute)
	if err != nil {
		return agentproto.UpdateScan{}, err
	}
	var e struct {
		Error string `json:"error"`
	}
	if jsonError(out, &e) && e.Error != "" {
		return agentproto.UpdateScan{}, errors.New("Windows Update: " + e.Error)
	}
	return parseWUAScan(out)
}

func (System) Install(ctx context.Context, ids []string, logf func(string)) ([]agentproto.PatchResult, bool, error) {
	guids := make([]string, 0, len(ids))
	for _, id := range ids {
		g := strings.TrimPrefix(id, "windows:")
		if !guidRE.MatchString(g) {
			return nil, false, fmt.Errorf("ungültige Update-ID %q", id)
		}
		guids = append(guids, g)
	}
	logf("Download und Installation über Windows Update …")
	out, err := powershell(ctx, installScript, []string{"EDGAR_UPDATE_IDS=" + strings.Join(guids, ",")}, 4*time.Hour)
	if err != nil {
		return nil, false, err
	}
	return parseWUAInstall(out)
}

// ---- Richtlinie: Quelle (WSUS) und Steuerung ---------------------------------------

const (
	wuKey      = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	auKey      = wuKey + `\AU`
	managedVal = "EdgarAgentManaged" // Liste der Werte, die der Agent gesetzt hat
)

// Apply setzt nur Werte, die der Agent verwaltet, und entfernt nur solche,
// die er selbst gesetzt hat (per GPO gesetzte Werte bleiben unberührt).
func (System) Apply(p agentproto.UpdatePolicy) error {
	wu, _, err := registry.CreateKey(registry.LOCAL_MACHINE, wuKey, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer wu.Close()
	au, _, err := registry.CreateKey(registry.LOCAL_MACHINE, auKey, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer au.Close()
	managed, _, _ := wu.GetStringsValue(managedVal)
	owned := map[string]bool{}
	for _, m := range managed {
		owned[m] = true
	}
	var now []string
	setS := func(k registry.Key, path, name, v string) error {
		now = append(now, path+"|"+name)
		return k.SetStringValue(name, v)
	}
	setD := func(k registry.Key, path, name string, v uint32) error {
		now = append(now, path+"|"+name)
		return k.SetDWordValue(name, v)
	}
	var errs []error
	if p.WSUSServer != "" {
		errs = append(errs, setS(wu, "WU", "WUServer", p.WSUSServer), setS(wu, "WU", "WUStatusServer", p.WSUSServer), setD(au, "AU", "UseWUServer", 1))
	}
	if p.ControlWindowsUpdate {
		// Windows lädt/installiert nicht selbst; nur der Agent installiert Freigegebenes.
		errs = append(errs, setD(au, "AU", "NoAutoUpdate", 1))
	}
	keep := map[string]bool{}
	for _, n := range now {
		keep[n] = true
	}
	for name := range owned {
		if keep[name] {
			continue
		}
		path, val, _ := strings.Cut(name, "|")
		k := wu
		if path == "AU" {
			k = au
		}
		_ = k.DeleteValue(val)
	}
	if len(now) == 0 {
		_ = wu.DeleteValue(managedVal)
	} else {
		errs = append(errs, wu.SetStringsValue(managedVal, now))
	}
	return errors.Join(errs...)
}

func (System) Reboot(delay time.Duration, message string) error {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	sec := int(delay.Seconds())
	if sec > 315360000 {
		sec = 315360000
	}
	if len(message) > 500 {
		message = message[:500]
	}
	// /d p:2:17 = geplant, Betriebssystem: Sicherheitsupdate
	out, err := exec.Command(filepath.Join(sysDir, "shutdown.exe"), "/r", "/t", strconv.Itoa(sec), "/c", message, "/d", "p:2:17").CombinedOutput()
	if err != nil {
		return fmt.Errorf("shutdown: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
