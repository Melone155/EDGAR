//go:build windows

package patch

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestScriptsParse prüft die PowerShell-Skripte nur auf Syntax (ohne sie
// auszuführen – Windows Update wird dabei nicht angesprochen).
func TestScriptsParse(t *testing.T) {
	for name, script := range map[string]string{"Suche": scanScript, "Installation": installScript} {
		f, err := os.CreateTemp(t.TempDir(), "*.ps1")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("\ufeff" + script)
		f.Close()
		check := `$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + f.Name() + `',[ref]$null,[ref]$e); if ($e.Count) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
		out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check).CombinedOutput()
		if err != nil {
			t.Errorf("%s: Syntaxfehler: %v\n%s", name, err, strings.TrimSpace(string(out)))
		}
	}
}

// Updates ohne KB-Nummer (z. B. Treiber) dürfen die Suche nicht scheitern lassen.
// Das Suchergebnis ist nachgestellt, Windows Update wird nicht angesprochen.
func TestScanScriptWithoutKB(t *testing.T) {
	const search = `$r = $searcher.Search("IsInstalled=0 and IsHidden=0")`
	if !strings.Contains(scanScript, search) {
		t.Fatal("Suchaufruf nicht gefunden")
	}
	fake := `function U($id, $kb) { [pscustomobject]@{ Identity = @{ UpdateID = $id }; Title = 'Test'; KBArticleIDs = $kb; Categories = @(); MsrcSeverity = $null; MaxDownloadSize = 1; LastDeploymentChangeTime = Get-Date; Type = 1 } }
  $r = [pscustomobject]@{ Updates = @((U 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' @()), (U '11111111-2222-3333-4444-555555555555' @('5050001'))) }`
	out, err := powershell(t.Context(), strings.Replace(scanScript, search, fake, 1), nil, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := parseWUAScan(out)
	if err != nil || len(sc.Missing) != 2 || sc.Missing[0].KB != "" || sc.Missing[1].KB != "KB5050001" {
		t.Fatalf("%+v %v\n%s", sc, err, out)
	}
}
