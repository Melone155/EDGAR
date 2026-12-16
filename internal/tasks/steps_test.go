package tasks

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func p(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }

var sha = strings.Repeat("ab", 32)

// Typischer Ablauf: Datei laden -> PowerShell -> löschen.
func example() []Step {
	return []Step{
		{ID: "s1", Type: "file.download", Enabled: true, Params: p(map[string]any{"file": sha, "target": `C:\temp`})},
		{ID: "s2", Type: "script.powershell", Enabled: true, Params: p(map[string]any{"script": `Start-Process "C:\temp\Reader_de_install.exe"`, "exitCodeVar": "RC"})},
		{ID: "s3", Type: "file.delete", Enabled: true, IgnoreError: true, Params: p(map[string]any{"path": `C:\temp\Reader_de_install.exe`})},
	}
}

func TestValidateExample(t *testing.T) {
	steps := example()
	files, err := Validate(steps, []Platform{Windows})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0] != sha {
		t.Fatalf("Dateien: %v", files)
	}
	// Standardwerte wurden ergänzt
	var ps map[string]any
	json.Unmarshal(steps[1].Params, &ps)
	if ps["use64bit"] != true || ps["timeoutSec"] != float64(600) {
		t.Fatalf("Standardwerte fehlen: %v", ps)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string][]Step{
		"unbekannter Typ":   {{ID: "a", Type: "rm.rf", Enabled: true}},
		"Pflichtfeld":       {{ID: "a", Type: "file.delete", Enabled: true, Params: p(map[string]any{})}},
		"unbekannter Param": {{ID: "a", Type: "file.delete", Enabled: true, Params: p(map[string]any{"path": "x", "boese": 1})}},
		"falscher Typ":      {{ID: "a", Type: "file.delete", Enabled: true, Params: p(map[string]any{"path": 5})}},
		"Dateiverweis":      {{ID: "a", Type: "file.download", Enabled: true, Params: p(map[string]any{"file": "../../etc/passwd", "target": "x"})}},
		"Variablenname":     {{ID: "a", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "A B; rm"})}},
		"ProductCode":       {{ID: "a", Type: "msi.uninstall", Enabled: true, Params: p(map[string]any{"productCode": "kein-guid"})}},
		"doppelte ID":       {{ID: "a", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "X"})}, {ID: "a", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "Y"})}},
		"Then ohne if":      {{ID: "a", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "X"}), Then: []Step{{ID: "b", Type: "var.set"}}}},
		"Zahl zu groß":      {{ID: "a", Type: "reboot.request", Enabled: true, Params: p(map[string]any{"delaySec": 999999})}},
		"Auswahl ungültig":  {{ID: "a", Type: "service.control", Enabled: true, Params: p(map[string]any{"name": "x", "action": "explode"})}},
		"Plattform":         {{ID: "a", Type: "script.shell", Enabled: true, Params: p(map[string]any{"script": "ls"})}},
		"leer":              {},
		"exe ohne Ziel":     {{ID: "a", Type: "exe.run", Enabled: true, Params: p(map[string]any{"args": "/S"})}},
	}
	for name, steps := range cases {
		if _, err := Validate(steps, []Platform{Windows}); err == nil {
			t.Errorf("%s: akzeptiert", name)
		}
	}
}

func TestNestingAndLimits(t *testing.T) {
	ifStep := Step{ID: "c1", Type: "if", Enabled: true, Params: p(map[string]any{"condition": "file.exists", "arg": `C:\x`}),
		Then: []Step{{ID: "t1", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "A", "value": "1"})}},
		Else: []Step{{ID: "e1", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "A", "value": "2"})}}}
	if _, err := Validate([]Step{ifStep}, []Platform{Windows, Linux}); err != nil {
		t.Fatal(err)
	}
	// Zu viele Schritte
	var many []Step
	for i := 0; i <= MaxSteps; i++ {
		many = append(many, Step{ID: "x" + strings.Repeat("a", i%30) + string(rune('A'+i%26)) + string(rune('a'+i/26%26)), Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "A"})})
	}
	_, err := Validate(many, []Platform{Windows})
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Grenze nicht erkannt: %v", err)
	}
}

func TestDisabledStepMayBePlatformForeign(t *testing.T) {
	steps := []Step{
		{ID: "a", Type: "script.shell", Enabled: false, Params: p(map[string]any{"script": "ls"})},
		{ID: "b", Type: "var.set", Enabled: true, Params: p(map[string]any{"name": "X"})},
	}
	if _, err := Validate(steps, []Platform{Windows}); err != nil {
		t.Fatal(err)
	}
}
