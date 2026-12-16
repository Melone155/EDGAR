//go:build windows

package security

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestScriptsParse prüft die PowerShell-Skripte nur auf Syntax. Ausgeführt
// wird nichts (auf dem Produktionsserver keine BitLocker-/Defender-Aktionen).
func TestScriptsParse(t *testing.T) {
	for name, script := range AllScripts {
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
