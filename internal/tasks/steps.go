// Package tasks beschreibt Aufgaben (Ersatz für Client Commands): eine
// geordnete Liste von Schritten. Das Paket wird von Server (Validierung,
// Oberflächen-Metadaten) und Agent (Ausführung) gemeinsam genutzt.
package tasks

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Step ist ein Schritt einer Aufgabe.
type Step struct {
	ID          string          `json:"id"`          // stabil innerhalb einer Version (für Protokolle)
	Type        string          `json:"type"`        // siehe Registry
	Description string          `json:"description"` // freier Text für Menschen
	Enabled     bool            `json:"enabled"`
	IgnoreError bool            `json:"ignoreError"` // Fehler protokollieren, Aufgabe läuft weiter
	Params      json.RawMessage `json:"params"`
	// Nur bei Typ "if": verschachtelte Schritte
	Then []Step `json:"then,omitempty"`
	Else []Step `json:"else,omitempty"`
}

// Platform gibt an, wo ein Schritttyp ausführbar ist.
type Platform string

const (
	Windows Platform = "windows"
	Linux   Platform = "linux"
	Darwin  Platform = "darwin"
)

var allPlatforms = []Platform{Windows, Linux, Darwin}

// Field beschreibt einen Parameter für Validierung und Oberfläche.
type Field struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // text | textarea | code | bool | number | select | file | list
	Required bool     `json:"required,omitempty"`
	Options  []string `json:"options,omitempty"` // für select
	Default  any      `json:"default,omitempty"`
	Help     string   `json:"help,omitempty"`
	// Vars: Feld unterstützt ${VAR}-Ersetzung (Skriptfelder NICHT: dort
	// stehen Variablen als Umgebungsvariablen bereit).
	Vars bool `json:"vars,omitempty"`
	Max  int  `json:"max,omitempty"` // maximale Länge bzw. Zahl
}

// Type beschreibt einen Schritttyp.
type Type struct {
	Name      string     `json:"name"`
	Label     string     `json:"label"`
	Group     string     `json:"group"`
	Platforms []Platform `json:"platforms"`
	Fields    []Field    `json:"fields"`
	Container bool       `json:"container,omitempty"` // hat Then/Else
	// Agentless: auch auf agentlosen Linux-Geräten (SSH) ausführbar (siehe agentless.go).
	Agentless bool `json:"agentless,omitempty"`
}

// Bedingungsarten für "if".
var Conditions = []string{"file.exists", "dir.exists", "registry.exists", "software.installed", "os.is", "arch.is", "freespace.gte", "var.equals"}

var win = []Platform{Windows}

// Registry ist die vollständige Liste der Schritttypen (Version 1).
var Registry = []Type{
	{Name: "file.download", Label: "Datei aus Repository laden", Group: "Dateien", Platforms: allPlatforms, Fields: []Field{
		{Name: "file", Label: "Datei", Kind: "file", Required: true},
		{Name: "target", Label: "Zielordner", Kind: "text", Required: true, Vars: true, Max: 260, Help: "z. B. C:\\Windows\\Temp\\EDGAR"},
		{Name: "overwrite", Label: "Vorhandene Datei überschreiben", Kind: "bool", Default: true},
	}},
	{Name: "script.powershell", Label: "PowerShell-Skript ausführen", Group: "Skripte", Platforms: win, Fields: []Field{
		{Name: "script", Label: "Skript", Kind: "code", Required: true, Max: 200_000, Help: "Variablen stehen als $env:EDGAR_VAR_<NAME> bereit"},
		{Name: "runAs", Label: "Ausführen als", Kind: "select", Options: []string{"system", "user"}, Default: "system", Help: "user = angemeldeter Benutzer (z. B. für HKCU, Benutzerprofil); schlägt fehl, wenn niemand angemeldet ist"},
		{Name: "use64bit", Label: "64-Bit-PowerShell", Kind: "bool", Default: true},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 600, Max: 86400},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0"}},
		{Name: "exitCodeVar", Label: "Exit-Code in Variable", Kind: "text", Max: 64},
		{Name: "outputVar", Label: "Ausgabe in Variable", Kind: "text", Max: 64},
	}},
	{Name: "script.cmd", Label: "CMD-Batch ausführen", Group: "Skripte", Platforms: win, Fields: []Field{
		{Name: "script", Label: "Batch", Kind: "code", Required: true, Max: 200_000, Help: "Variablen stehen als %EDGAR_VAR_<NAME>% bereit"},
		{Name: "runAs", Label: "Ausführen als", Kind: "select", Options: []string{"system", "user"}, Default: "system", Help: "user = angemeldeter Benutzer (z. B. für HKCU, Benutzerprofil); schlägt fehl, wenn niemand angemeldet ist"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 600, Max: 86400},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0"}},
		{Name: "exitCodeVar", Label: "Exit-Code in Variable", Kind: "text", Max: 64},
		{Name: "outputVar", Label: "Ausgabe in Variable", Kind: "text", Max: 64},
	}},
	{Name: "script.shell", Label: "Shell-Skript ausführen", Group: "Skripte", Platforms: []Platform{Linux, Darwin}, Fields: []Field{
		{Name: "interpreter", Label: "Interpreter", Kind: "select", Options: []string{"/bin/sh", "/bin/bash", "/bin/zsh"}, Default: "/bin/sh"},
		{Name: "script", Label: "Skript", Kind: "code", Required: true, Max: 200_000, Help: "Variablen stehen als $EDGAR_VAR_<NAME> bereit"},
		{Name: "runAs", Label: "Ausführen als", Kind: "select", Options: []string{"system", "user"}, Default: "system", Help: "user = angemeldeter Benutzer der aktiven Sitzung (z. B. für Einstellungen im Benutzerprofil); schlägt fehl, wenn niemand angemeldet ist"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 600, Max: 86400},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0"}},
		{Name: "exitCodeVar", Label: "Exit-Code in Variable", Kind: "text", Max: 64},
		{Name: "outputVar", Label: "Ausgabe in Variable", Kind: "text", Max: 64},
	}},
	{Name: "msi.install", Label: "MSI installieren", Group: "Software", Platforms: win, Fields: []Field{
		{Name: "file", Label: "MSI-Datei", Kind: "file", Required: true},
		{Name: "properties", Label: "Eigenschaften", Kind: "text", Vars: true, Max: 4000, Help: "z. B. ALLUSERS=1 INSTALLDIR=\"C:\\Programme\\X\""},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0", "3010"}, Help: "3010 = Neustart erforderlich"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 3600, Max: 86400},
	}},
	{Name: "msi.uninstall", Label: "MSI deinstallieren", Group: "Software", Platforms: win, Fields: []Field{
		{Name: "productCode", Label: "ProductCode", Kind: "text", Required: true, Max: 38, Help: "{GUID}"},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0", "1605", "3010"}, Help: "1605 = nicht installiert"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 3600, Max: 86400},
	}},
	{Name: "apt.install", Label: "Pakete installieren (apt)", Group: "Software", Platforms: []Platform{Linux}, Fields: []Field{
		{Name: "packages", Label: "Pakete", Kind: "list", Required: true, Help: "Paketnamen, z. B. htop, libreoffice-calc; optional mit Version: paket=1.2-3"},
		{Name: "update", Label: "Paketlisten vorher aktualisieren (apt-get update)", Kind: "bool", Default: true},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 3600, Max: 86400},
	}},
	{Name: "apt.remove", Label: "Pakete entfernen (apt)", Group: "Software", Platforms: []Platform{Linux}, Fields: []Field{
		{Name: "packages", Label: "Pakete", Kind: "list", Required: true},
		{Name: "purge", Label: "Konfiguration ebenfalls entfernen (purge)", Kind: "bool"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 1800, Max: 86400},
	}},
	{Name: "deb.install", Label: ".deb-Paket installieren", Group: "Software", Platforms: []Platform{Linux}, Fields: []Field{
		{Name: "file", Label: ".deb-Datei", Kind: "file", Required: true, Help: "Abhängigkeiten werden über apt aus den konfigurierten Quellen nachinstalliert"},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 3600, Max: 86400},
	}},
	{Name: "exe.run", Label: "Programm ausführen", Group: "Software", Platforms: allPlatforms, Fields: []Field{
		{Name: "file", Label: "Programm aus Repository", Kind: "file", Help: "oder Pfad angeben"},
		{Name: "path", Label: "Pfad auf dem Gerät", Kind: "text", Vars: true, Max: 260},
		{Name: "args", Label: "Parameter", Kind: "text", Vars: true, Max: 4000},
		{Name: "runAs", Label: "Ausführen als", Kind: "select", Options: []string{"system", "user"}, Default: "system", Help: "user = angemeldeter Benutzer (z. B. für HKCU, Benutzerprofil); schlägt fehl, wenn niemand angemeldet ist"},
		{Name: "successCodes", Label: "Erfolgreiche Exit-Codes", Kind: "list", Default: []any{"0"}},
		{Name: "timeoutSec", Label: "Zeitlimit (Sekunden)", Kind: "number", Default: 3600, Max: 86400},
		{Name: "exitCodeVar", Label: "Exit-Code in Variable", Kind: "text", Max: 64},
	}},
	{Name: "registry.set", Label: "Registry-Wert setzen", Group: "System", Platforms: win, Fields: []Field{
		{Name: "key", Label: "Schlüssel", Kind: "text", Required: true, Vars: true, Max: 512, Help: "z. B. HKLM\\SOFTWARE\\Firma\\App"},
		{Name: "name", Label: "Name", Kind: "text", Vars: true, Max: 256, Help: "leer = Standardwert"},
		{Name: "valueType", Label: "Typ", Kind: "select", Options: []string{"REG_SZ", "REG_EXPAND_SZ", "REG_DWORD", "REG_QWORD", "REG_MULTI_SZ"}, Default: "REG_SZ"},
		{Name: "value", Label: "Wert", Kind: "text", Vars: true, Max: 4000},
		{Name: "view64", Label: "64-Bit-Ansicht", Kind: "bool", Default: true},
	}},
	{Name: "registry.delete", Label: "Registry-Wert/-Schlüssel löschen", Group: "System", Platforms: win, Fields: []Field{
		{Name: "key", Label: "Schlüssel", Kind: "text", Required: true, Vars: true, Max: 512},
		{Name: "name", Label: "Name", Kind: "text", Vars: true, Max: 256, Help: "leer = ganzen Schlüssel löschen"},
		{Name: "view64", Label: "64-Bit-Ansicht", Kind: "bool", Default: true},
	}},
	{Name: "file.delete", Label: "Datei/Ordner löschen", Group: "Dateien", Platforms: allPlatforms, Fields: []Field{
		{Name: "path", Label: "Pfad", Kind: "text", Required: true, Vars: true, Max: 260, Help: "Platzhalter * im Dateinamen erlaubt"},
		{Name: "recursive", Label: "Ordner mit Inhalt löschen", Kind: "bool"},
	}},
	{Name: "file.copy", Label: "Datei kopieren", Group: "Dateien", Platforms: allPlatforms, Fields: []Field{
		{Name: "source", Label: "Quelle", Kind: "text", Required: true, Vars: true, Max: 260},
		{Name: "target", Label: "Ziel", Kind: "text", Required: true, Vars: true, Max: 260},
		{Name: "overwrite", Label: "Überschreiben", Kind: "bool", Default: true},
	}},
	{Name: "service.control", Label: "Dienst steuern", Group: "System", Platforms: allPlatforms, Fields: []Field{
		{Name: "name", Label: "Dienstname", Kind: "text", Required: true, Vars: true, Max: 256},
		{Name: "action", Label: "Aktion", Kind: "select", Options: []string{"start", "stop", "restart", "none"}, Default: "restart"},
		{Name: "startType", Label: "Starttyp", Kind: "select", Options: []string{"", "auto", "manual", "disabled"}, Default: ""},
	}},
	{Name: "reboot.request", Label: "Neustart anfordern", Group: "System", Platforms: allPlatforms, Fields: []Field{
		{Name: "delaySec", Label: "Verzögerung (Sekunden)", Kind: "number", Default: 300, Max: 86400},
		{Name: "message", Label: "Meldung an angemeldete Benutzer", Kind: "text", Max: 500},
	}},
	{Name: "updates.scan", Label: "Updates suchen", Group: "Updates", Platforms: []Platform{Windows, Linux}, Fields: []Field{}},
	{Name: "updates.install", Label: "Freigegebene Updates installieren", Group: "Updates", Platforms: []Platform{Windows, Linux}, Fields: []Field{
		{Name: "securityOnly", Label: "Nur Sicherheits- und kritische Updates", Kind: "bool"},
		{Name: "reboot", Label: "Neustart", Kind: "select", Options: []string{"ring", "never", "now"}, Default: "ring",
			Help: "ring = wie im Update-Ring des Geräts festgelegt; never = nie (Neustart bleibt ausstehend); now = bei Bedarf in 5 Minuten mit Ankündigung"},
	}},
	{Name: "security.report", Label: "Sicherheitsstatus melden", Group: "Sicherheit", Platforms: []Platform{Windows, Linux}, Fields: []Field{}},
	{Name: "defender.update", Label: "Defender: Signaturen aktualisieren", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{}},
	{Name: "defender.scan", Label: "Defender: Überprüfung", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "scanType", Label: "Art", Kind: "select", Options: []string{"quick", "full"}, Default: "quick", Help: "quick = Schnellüberprüfung (Minuten), full = vollständig (kann Stunden dauern)"},
	}},
	{Name: "defender.settings", Label: "Defender: Einstellungen", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "addPaths", Label: "Ausschlüsse hinzufügen: Pfade", Kind: "list", Vars: true},
		{Name: "removePaths", Label: "Ausschlüsse entfernen: Pfade", Kind: "list", Vars: true},
		{Name: "addExtensions", Label: "Ausschlüsse hinzufügen: Dateiendungen", Kind: "list"},
		{Name: "removeExtensions", Label: "Ausschlüsse entfernen: Dateiendungen", Kind: "list"},
		{Name: "addProcesses", Label: "Ausschlüsse hinzufügen: Prozesse", Kind: "list", Vars: true},
		{Name: "removeProcesses", Label: "Ausschlüsse entfernen: Prozesse", Kind: "list", Vars: true},
		{Name: "scheduleDay", Label: "Geplante Überprüfung: Tag", Kind: "select", Options: []string{"keep", "daily", "mon", "tue", "wed", "thu", "fri", "sat", "sun", "never"}, Default: "keep", Help: "keep = unverändert"},
		{Name: "scheduleTime", Label: "Geplante Überprüfung: Uhrzeit (HH:MM)", Kind: "text", Max: 5},
		{Name: "scheduleType", Label: "Geplante Überprüfung: Art", Kind: "select", Options: []string{"keep", "quick", "full"}, Default: "keep"},
	}},
	{Name: "bitlocker.enable", Label: "BitLocker aktivieren", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "protector", Label: "Entsperren beim Start", Kind: "select", Options: []string{"tpm", "tpmpin"}, Default: "tpm", Help: "tpm = automatisch über das TPM; tpmpin = TPM und PIN – der angemeldete Benutzer legt die PIN in der Kiosk-App fest"},
		{Name: "method", Label: "Verfahren", Kind: "select", Options: []string{"XtsAes256", "XtsAes128"}, Default: "XtsAes256"},
		{Name: "usedSpaceOnly", Label: "Nur belegten Speicher verschlüsseln (schneller, für neue Geräte empfohlen)", Kind: "bool", Default: true},
		{Name: "drive", Label: "Laufwerk", Kind: "text", Max: 2, Help: "leer = Systemlaufwerk"},
	}},
	{Name: "bitlocker.rotate", Label: "BitLocker: Wiederherstellungsschlüssel erneuern", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "drive", Label: "Laufwerk", Kind: "text", Max: 2, Help: "leer = Systemlaufwerk"},
	}},
	{Name: "bitlocker.suspend", Label: "BitLocker anhalten", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "rebootCount", Label: "Für Neustarts", Kind: "number", Default: 1, Max: 15, Help: "0 = bis zum Fortsetzen (z. B. für BIOS-Updates 1)"},
		{Name: "drive", Label: "Laufwerk", Kind: "text", Max: 2, Help: "leer = Systemlaufwerk"},
	}},
	{Name: "bitlocker.resume", Label: "BitLocker fortsetzen", Group: "Sicherheit", Platforms: []Platform{Windows}, Fields: []Field{
		{Name: "drive", Label: "Laufwerk", Kind: "text", Max: 2, Help: "leer = Systemlaufwerk"},
	}}, {Name: "var.set", Label: "Variable setzen", Group: "Ablauf", Platforms: allPlatforms, Fields: []Field{
		{Name: "name", Label: "Name", Kind: "text", Required: true, Max: 64},
		{Name: "value", Label: "Wert", Kind: "text", Vars: true, Max: 4000},
	}},
	{Name: "if", Label: "Wenn … dann … sonst", Group: "Ablauf", Platforms: allPlatforms, Container: true, Fields: []Field{
		{Name: "condition", Label: "Bedingung", Kind: "select", Options: Conditions, Required: true},
		{Name: "negate", Label: "Bedingung umkehren (NICHT)", Kind: "bool"},
		{Name: "arg", Label: "Wert", Kind: "text", Vars: true, Max: 512, Help: "Pfad, Schlüssel, Softwarename, OS (windows/linux/darwin), Architektur (amd64/arm64), GB frei auf Systemlaufwerk oder NAME=WERT"},
	}},
}

var typeByName = func() map[string]*Type {
	m := map[string]*Type{}
	for i := range Registry {
		Registry[i].Agentless = agentlessTypes[Registry[i].Name]
		m[Registry[i].Name] = &Registry[i]
	}
	return m
}()

// Lookup liefert die Beschreibung eines Schritttyps.
func Lookup(name string) (*Type, bool) { t, ok := typeByName[name]; return t, ok }

// MaxSteps begrenzt die Anzahl Schritte (inkl. verschachtelter) je Aufgabe.
const MaxSteps = 200

var (
	varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	stepID  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	sha256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	guid    = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
)

// ValidationError nennt den betroffenen Schritt.
type ValidationError struct {
	Step string // Schritt-ID oder Position
	Msg  string
}

func (e *ValidationError) Error() string { return fmt.Sprintf("Schritt %s: %s", e.Step, e.Msg) }

// Validate prüft eine Schrittliste vollständig: bekannte Typen, Pflichtfelder,
// Feldtypen und -längen, Plattform-Verträglichkeit, Variablennamen, Datei-
// verweise (SHA-256). platforms: Zielplattformen der Aufgabe.
// Liefert die Liste der referenzierten Repository-Dateien.
func Validate(steps []Step, platforms []Platform) (files []string, err error) {
	if len(platforms) == 0 {
		return nil, errors.New("mindestens eine Plattform auswählen")
	}
	count := 0
	ids := map[string]bool{}
	seenFile := map[string]bool{}
	var walk func(list []Step, path string, depth int) error
	walk = func(list []Step, path string, depth int) error {
		if depth > 5 {
			return &ValidationError{Step: path, Msg: "zu tief verschachtelt (max. 5 Ebenen)"}
		}
		for i := range list {
			s := &list[i]
			pos := fmt.Sprintf("%s%d", path, i+1)
			count++
			if count > MaxSteps {
				return &ValidationError{Step: pos, Msg: fmt.Sprintf("zu viele Schritte (max. %d)", MaxSteps)}
			}
			if !stepID.MatchString(s.ID) || ids[s.ID] {
				return &ValidationError{Step: pos, Msg: "ID fehlt, ist ungültig oder doppelt"}
			}
			ids[s.ID] = true
			if len(s.Description) > 500 {
				return &ValidationError{Step: pos, Msg: "Beschreibung zu lang"}
			}
			t, ok := Lookup(s.Type)
			if !ok {
				return &ValidationError{Step: pos, Msg: "unbekannter Schritttyp " + s.Type}
			}
			for _, p := range platforms {
				if !hasPlatform(t.Platforms, p) && s.Enabled {
					return &ValidationError{Step: pos, Msg: fmt.Sprintf("„%s“ ist auf %s nicht verfügbar", t.Label, p)}
				}
			}
			params, f, err := validateParams(t, s.Params)
			if err != nil {
				return &ValidationError{Step: pos, Msg: err.Error()}
			}
			b, _ := json.Marshal(params) // normalisiert: nur bekannte Felder, Standardwerte gesetzt
			s.Params = b
			for _, sha := range f {
				if !seenFile[sha] {
					seenFile[sha] = true
					files = append(files, sha)
				}
			}
			if t.Container {
				if err := walk(s.Then, pos+".dann.", depth+1); err != nil {
					return err
				}
				if err := walk(s.Else, pos+".sonst.", depth+1); err != nil {
					return err
				}
			} else if len(s.Then) > 0 || len(s.Else) > 0 {
				return &ValidationError{Step: pos, Msg: "nur „Wenn“ darf verschachtelte Schritte enthalten"}
			}
		}
		return nil
	}
	if err := walk(steps, "", 0); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, errors.New("die Aufgabe enthält keine Schritte")
	}
	return files, nil
}

func hasPlatform(list []Platform, p Platform) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

// validateParams prüft die Parameter gegen die Felder und setzt Standardwerte.
func validateParams(t *Type, raw json.RawMessage) (map[string]any, []string, error) {
	in := map[string]any{}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, nil, errors.New("Parameter sind kein JSON-Objekt")
		}
	}
	known := map[string]bool{}
	out := map[string]any{}
	var files []string
	for _, f := range t.Fields {
		known[f.Name] = true
		v, present := in[f.Name]
		if !present || v == nil || v == "" {
			if f.Required {
				return nil, nil, fmt.Errorf("„%s“ ist Pflicht", f.Label)
			}
			if f.Default != nil {
				out[f.Name] = f.Default
			}
			continue
		}
		switch f.Kind {
		case "text", "textarea", "code", "select", "file":
			s, ok := v.(string)
			if !ok {
				return nil, nil, fmt.Errorf("„%s“ muss Text sein", f.Label)
			}
			if f.Max > 0 && len(s) > f.Max {
				return nil, nil, fmt.Errorf("„%s“ ist zu lang (max. %d Zeichen)", f.Label, f.Max)
			}
			if f.Kind == "select" && !contains(f.Options, s) {
				return nil, nil, fmt.Errorf("„%s“: ungültige Auswahl %q", f.Label, s)
			}
			if f.Kind == "file" {
				s = strings.ToLower(s)
				if !sha256.MatchString(s) {
					return nil, nil, fmt.Errorf("„%s“: ungültiger Dateiverweis", f.Label)
				}
				files = append(files, s)
			}
			if strings.HasSuffix(f.Name, "Var") || (t.Name == "var.set" && f.Name == "name") {
				if !varName.MatchString(s) {
					return nil, nil, fmt.Errorf("„%s“: Variablenname nur Buchstaben, Ziffern, _ (max. 64)", f.Label)
				}
			}
			if f.Name == "productCode" && !guid.MatchString(s) {
				return nil, nil, fmt.Errorf("„%s“ muss die Form {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} haben", f.Label)
			}
			out[f.Name] = s
		case "bool":
			b, ok := v.(bool)
			if !ok {
				return nil, nil, fmt.Errorf("„%s“ muss ja/nein sein", f.Label)
			}
			out[f.Name] = b
		case "number":
			n, ok := v.(float64)
			if !ok || n < 0 || n != float64(int64(n)) || (f.Max > 0 && n > float64(f.Max)) {
				return nil, nil, fmt.Errorf("„%s“ muss eine ganze Zahl zwischen 0 und %d sein", f.Label, f.Max)
			}
			out[f.Name] = int64(n)
		case "list":
			arr, ok := v.([]any)
			if !ok || len(arr) > 50 {
				return nil, nil, fmt.Errorf("„%s“ muss eine Liste sein", f.Label)
			}
			for _, x := range arr {
				if _, ok := x.(string); !ok {
					return nil, nil, fmt.Errorf("„%s“: Listeneinträge müssen Text sein", f.Label)
				}
			}
			out[f.Name] = arr
		}
	}
	for k := range in {
		if !known[k] {
			return nil, nil, fmt.Errorf("unbekannter Parameter %q", k)
		}
	}
	if t.Name == "exe.run" && out["file"] == nil && out["path"] == nil {
		return nil, nil, errors.New("Programm aus Repository oder Pfad angeben")
	}
	return out, files, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
