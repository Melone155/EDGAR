package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestPromote(t *testing.T) {
	const root = `Software\EDGAR-Test\NotifyIconSettings`
	t.Cleanup(func() {
		for _, k := range []string{`\neu`, `\aus`, `\fremd`, ``} {
			_ = registry.DeleteKey(registry.CURRENT_USER, root+k)
		}
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\EDGAR-Test`)
	})
	exe := filepath.Join(os.Getenv("ProgramFiles"), `EDGAR\Agent\edgar-kiosk.exe`)
	add := func(name, path string) registry.Key {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, root+`\`+name, registry.ALL_ACCESS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { k.Close() })
		if err := k.SetStringValue("ExecutablePath", path); err != nil {
			t.Fatal(err)
		}
		return k
	}
	foreign := add("fremd", `C:\fremd.exe`)
	if promote(root, exe) {
		t.Fatal("ohne eigenen Eintrag gefunden")
	}
	// So speichert Windows Programme unter C:\Program Files
	fresh := add("neu", `{6D809377-6AF0-444B-8957-A3773F02200E}\EDGAR\Agent\edgar-kiosk.exe`)
	hidden := add("aus", exe)
	if err := hidden.SetDWordValue("IsPromoted", 0); err != nil {
		t.Fatal(err)
	}
	if !promote(root, exe) {
		t.Fatal("eigener Eintrag nicht gefunden")
	}
	if v, _, err := fresh.GetIntegerValue("IsPromoted"); err != nil || v != 1 {
		t.Errorf("neuer Eintrag: %d, %v", v, err)
	}
	if v, _, _ := hidden.GetIntegerValue("IsPromoted"); v != 0 {
		t.Error("Wahl des Benutzers überschrieben")
	}
	if _, _, err := foreign.GetIntegerValue("IsPromoted"); err != registry.ErrNotExist {
		t.Error("fremdes Programm geändert")
	}
}
