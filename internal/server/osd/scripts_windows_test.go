//go:build windows

package osd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDeployScriptsParse prüft die PowerShell-Skripte für WinPE nur auf
// Syntax (ausgeführt wird nichts – kein ADK, kein bcdedit, kein diskpart).
func TestDeployScriptsParse(t *testing.T) {
	for _, rel := range []string{"../../../deploy/osd/prepare-winpe.ps1", "../../../deploy/osd/winpe/deploy.ps1"} {
		p, _ := filepath.Abs(rel)
		if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
		check := `$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + p + `',[ref]$null,[ref]$e); if ($e.Count) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
		out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check).CombinedOutput()
		if err != nil {
			t.Errorf("%s: Syntaxfehler: %v\n%s", rel, err, strings.TrimSpace(string(out)))
		}
	}
}
