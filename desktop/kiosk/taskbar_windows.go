package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Hier merkt sich Windows 11 je Programm, ob das Symbol direkt in der Taskleiste steht.
const trayKey = `Control Panel\NotifyIconSettings`

// showInTaskbar stellt das Symbol direkt neben Netzwerk und Ton, statt es hinter
// dem Pfeil zu verstecken. Windows legt den Eintrag erst kurz nach dem Anzeigen
// an, daher mehrere Versuche. Ältere Windows-Versionen kennen den Eintrag nicht.
func showInTaskbar() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	for range 15 {
		time.Sleep(2 * time.Second)
		if promote(trayKey, exe) {
			return
		}
	}
}

// promote meldet, ob der Eintrag für exe gefunden wurde. Hat der Benutzer das
// Symbol selbst ein- oder ausgeblendet, bleibt seine Wahl bestehen.
func promote(root, exe string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, root, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	found := false
	for _, n := range names {
		e, err := registry.OpenKey(registry.CURRENT_USER, root+`\`+n, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		if p, _, err := e.GetStringValue("ExecutablePath"); err == nil && strings.EqualFold(expandKnownFolder(p), exe) {
			found = true
			if _, _, err := e.GetIntegerValue("IsPromoted"); err == registry.ErrNotExist {
				_ = e.SetDWordValue("IsPromoted", 1)
			}
		}
		e.Close()
	}
	return found
}

// expandKnownFolder löst Pfade der Form {GUID}\Ordner\Datei auf ({GUID} steht
// z. B. für "C:\Program Files").
func expandKnownFolder(p string) string {
	id, rest, ok := strings.Cut(p, `\`)
	if !ok || !strings.HasPrefix(id, "{") {
		return p
	}
	g, err := windows.GUIDFromString(id)
	if err != nil {
		return p
	}
	dir, err := windows.KnownFolderPath((*windows.KNOWNFOLDERID)(&g), 0)
	if err != nil {
		return p
	}
	return filepath.Join(dir, rest)
}
