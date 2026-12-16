// Package patch ist das Update-Management im Agenten: Updates suchen
// (Windows Update Agent bzw. apt), melden, nur Freigegebenes im
// Wartungsfenster installieren, Neustart nach Vorgabe des Rings.
package patch

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Windows-Update-Klassifizierungen über feste Kategorie-IDs
// (sprachunabhängig – die Namen sind auf deutschem Windows übersetzt).
var wuaClass = map[string]string{
	"0fa1201d-4330-4fa8-8ae9-b877473b6441": agentproto.ClassSecurity,   // Security Updates
	"e6cf1350-c01b-414d-a61f-263d14d133b4": agentproto.ClassCritical,   // Critical Updates
	"e0789628-ce08-4437-be74-2495b842f43b": agentproto.ClassDefinition, // Definition Updates
	"ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": agentproto.ClassDriver,     // Drivers
	"b54e7d24-7add-428f-8b75-90a396fa584f": agentproto.ClassFeature,    // Feature Packs
	"68c5b0a3-d1a6-4553-ae49-01d3a7827828": agentproto.ClassFeature,    // Service Packs
	"3689bdc8-b205-4af4-8d4a-a63924c5e9d5": agentproto.ClassUpgrade,    // Upgrades
	"28bc880e-0592-4cbf-8f95-c79b17911d5f": agentproto.ClassUpdate,     // Update Rollups
	"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": agentproto.ClassUpdate,     // Updates
	"b4832bd8-e735-4761-8daf-37f882276dab": agentproto.ClassUpdate,     // Tools
}

// wuaUpdate ist ein Eintrag aus dem PowerShell-Suchskript.
type wuaUpdate struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	KB       string   `json:"kb"`
	Classes  []string `json:"classes"` // Kategorie-IDs vom Typ UpdateClassification
	Severity string   `json:"severity"`
	Size     int64    `json:"size"`
	Date     string   `json:"date"`
	Type     int      `json:"type"` // 1 = Software, 2 = Treiber
}

type wuaScanOutput struct {
	Updates []wuaUpdate `json:"updates"`
	Reboot  bool        `json:"reboot"`
	Source  string      `json:"source"`
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// parseWUAScan übersetzt die Ausgabe des Suchskripts in eine UpdateScan.
func parseWUAScan(raw []byte) (agentproto.UpdateScan, error) {
	var out wuaScanOutput
	raw = []byte(strings.TrimSpace(strings.TrimPrefix(string(raw), "\xef\xbb\xbf")))
	if err := json.Unmarshal(raw, &out); err != nil {
		return agentproto.UpdateScan{}, fmt.Errorf("Ausgabe der Update-Suche nicht lesbar: %w", err)
	}
	sc := agentproto.UpdateScan{Source: out.Source, RebootPending: out.Reboot, Missing: []agentproto.UpdateInfo{}}
	if sc.Source == "" {
		sc.Source = "Windows Update"
	}
	for _, u := range out.Updates {
		if !guidRE.MatchString(u.ID) || u.Title == "" {
			continue
		}
		cls := agentproto.ClassUpdate
		if u.Type == 2 {
			cls = agentproto.ClassDriver
		}
		for _, c := range u.Classes {
			if v, ok := wuaClass[strings.ToLower(c)]; ok {
				cls = v
				break
			}
		}
		kb := ""
		if u.KB != "" {
			kb = "KB" + strings.TrimPrefix(strings.ToUpper(u.KB), "KB")
		}
		rel := ""
		if t, err := time.Parse(time.RFC3339, u.Date); err == nil {
			rel = t.UTC().Format(time.RFC3339)
		}
		sc.Missing = append(sc.Missing, agentproto.UpdateInfo{ID: "windows:" + strings.ToLower(u.ID), Title: u.Title, KB: kb, Classification: cls,
			Severity: u.Severity, SizeBytes: u.Size, ReleasedAt: rel})
	}
	return sc, nil
}

// wuaInstallOutput: Ergebnis des Installationsskripts.
type wuaInstallOutput struct {
	Results []struct {
		ID      string `json:"id"`
		Code    int    `json:"code"` // OperationResultCode: 2 ok, 3 ok mit Fehlern, 4 fehlgeschlagen, 5 abgebrochen
		HResult int64  `json:"hresult"`
		Reboot  bool   `json:"reboot"`
	} `json:"results"`
	Reboot bool   `json:"reboot"`
	Error  string `json:"error"`
}

func parseWUAInstall(raw []byte) ([]agentproto.PatchResult, bool, error) {
	var out wuaInstallOutput
	raw = []byte(strings.TrimSpace(strings.TrimPrefix(string(raw), "\xef\xbb\xbf")))
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, fmt.Errorf("Ausgabe der Installation nicht lesbar: %w", err)
	}
	if out.Error != "" {
		return nil, out.Reboot, fmt.Errorf("%s", out.Error)
	}
	res := []agentproto.PatchResult{}
	for _, r := range out.Results {
		pr := agentproto.PatchResult{ID: "windows:" + strings.ToLower(r.ID), RebootRequired: r.Reboot}
		switch r.Code {
		case 2, 3:
			pr.Result = "installed"
			if r.Reboot {
				pr.Message = "Neustart erforderlich"
			}
		default:
			pr.Result = "failed"
			pr.Message = fmt.Sprintf("Windows Update Code %d, HRESULT 0x%08X", r.Code, uint32(r.HResult))
		}
		res = append(res, pr)
	}
	return res, out.Reboot, nil
}

var pkgVerRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]*(:[a-z0-9]+)?=[A-Za-z0-9.+~:\-]+$`)

// AptTarget prüft eine Update-ID "linux:<paket>=<version>" und liefert
// "<paket>=<version>" für apt-get (kein Name, der als Option gelesen würde).
func AptTarget(id string) (string, bool) {
	pv := strings.TrimPrefix(id, "linux:")
	return pv, strings.HasPrefix(id, "linux:") && pkgVerRE.MatchString(pv)
}

// ParseAptUpgradable liest "apt list --upgradable".
// Beispiel: openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
func ParseAptUpgradable(s string) []agentproto.UpdateInfo {
	out := []agentproto.UpdateInfo{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !strings.Contains(f[0], "/") || strings.HasPrefix(line, "WARNING") || strings.HasPrefix(line, "Listing") {
			continue
		}
		name, origins, _ := strings.Cut(f[0], "/")
		ver := f[1]
		from := ""
		if i := strings.Index(line, "[upgradable from: "); i >= 0 {
			from = strings.TrimSuffix(strings.TrimSpace(line[i+len("[upgradable from: "):]), "]")
		}
		cls := agentproto.ClassUpdate
		for _, o := range strings.Split(origins, ",") {
			if strings.HasSuffix(o, "-security") || strings.Contains(o, "/security") || o == "security" {
				cls = agentproto.ClassSecurity
			}
		}
		title := name + " " + ver
		if from != "" {
			title = name + " " + from + " → " + ver
		}
		out = append(out, agentproto.UpdateInfo{ID: "linux:" + name + "=" + ver, Title: title, Classification: cls})
	}
	return out
}

// InWindow prüft, ob t im Wartungsfenster liegt (auch über Mitternacht).
func InWindow(t time.Time, w agentproto.MaintenanceWindow) bool {
	if len(w.Days) == 0 || w.Hours <= 0 {
		return false
	}
	start, err := time.Parse("15:04", w.Start)
	if err != nil {
		return false
	}
	for back := 0; back <= 1; back++ { // heute oder gestern begonnenes Fenster
		day := t.AddDate(0, 0, -back)
		wd := int(day.Weekday())
		if wd == 0 {
			wd = 7
		}
		allowed := false
		for _, d := range w.Days {
			if d == wd {
				allowed = true
			}
		}
		if !allowed {
			continue
		}
		begin := time.Date(day.Year(), day.Month(), day.Day(), start.Hour(), start.Minute(), 0, 0, t.Location())
		if !t.Before(begin) && t.Before(begin.Add(time.Duration(w.Hours)*time.Hour)) {
			return true
		}
	}
	return false
}

// WindowKey kennzeichnet das aktuelle Fenster (ein Installationsversuch je Fenster).
func WindowKey(t time.Time, w agentproto.MaintenanceWindow) string {
	start, _ := time.Parse("15:04", w.Start)
	begin := time.Date(t.Year(), t.Month(), t.Day(), start.Hour(), start.Minute(), 0, 0, t.Location())
	if t.Before(begin) {
		begin = begin.AddDate(0, 0, -1)
	}
	return begin.Format("2006-01-02T15:04")
}
