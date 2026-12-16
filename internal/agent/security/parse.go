package security

import (
	"encoding/json"
	"strings"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// ---- Windows: Ausgabe des Erfassungsskripts -----------------------------------------

type psCollect struct {
	Errors   []string `json:"errors"`
	Defender *struct {
		Enabled    bool     `json:"enabled"`
		Antivirus  bool     `json:"antivirus"`
		RealTime   bool     `json:"realTime"`
		Tamper     bool     `json:"tamper"`
		Mode       string   `json:"mode"`
		SigVer     string   `json:"sigVer"`
		SigUpdated string   `json:"sigUpdated"`
		Engine     string   `json:"engine"`
		Quick      string   `json:"quick"`
		Full       string   `json:"full"`
		ExPath     []string `json:"exPath"`
		ExExt      []string `json:"exExt"`
		ExProc     []string `json:"exProc"`
		Day        int      `json:"day"`
		Time       string   `json:"time"`
		ScanType   int      `json:"scanType"`
		Threats    []struct {
			Name     string `json:"name"`
			Severity int    `json:"sev"`
			Resource string `json:"res"`
			Detected string `json:"detected"`
			Status   int    `json:"status"`
			Active   bool   `json:"active"`
		} `json:"threats"`
	} `json:"defender"`
	Volumes []struct {
		Mount      string   `json:"mount"`
		Type       string   `json:"type"`
		Status     string   `json:"status"`
		Percent    float64  `json:"percent"`
		Protection string   `json:"protection"`
		Method     string   `json:"method"`
		Protectors []string `json:"protectors"`
		Recovery   []string `json:"recovery"`
	} `json:"volumes"`
	TPM *struct {
		Present bool   `json:"present"`
		Ready   bool   `json:"ready"`
		Version string `json:"version"`
	} `json:"tpm"`
}

var threatSeverity = map[int]string{1: "Low", 2: "Moderate", 4: "High", 5: "Severe"}

var threatStatus = map[int]string{1: "Detected", 2: "Cleaned", 3: "Quarantined", 4: "Removed", 5: "Allowed", 6: "Blocked",
	102: "QuarantineFailed", 103: "RemoveFailed", 104: "AllowFailed", 105: "Abandoned", 107: "BlockedFailed"}

// parseWindows wandelt die JSON-Ausgabe des Erfassungsskripts um.
func parseWindows(out []byte, collectedAt string) agentproto.SecurityState {
	st := agentproto.SecurityState{CollectedAt: collectedAt, Volumes: []agentproto.EncVolume{}}
	var c psCollect
	if err := json.Unmarshal(trimBOM(out), &c); err != nil {
		st.Errors = []string{"Ausgabe des Sicherheitsstatus nicht lesbar: " + err.Error()}
		return st
	}
	st.Errors = c.Errors
	if d := c.Defender; d != nil {
		def := &agentproto.Defender{Enabled: d.Enabled, Antivirus: d.Antivirus, RealTime: d.RealTime, TamperProtection: d.Tamper, Mode: d.Mode,
			SignatureVersion: d.SigVer, SignatureUpdated: d.SigUpdated, EngineVersion: d.Engine, QuickScanAt: d.Quick, FullScanAt: d.Full,
			Threats:    []agentproto.Threat{},
			Exclusions: agentproto.Exclusions{Paths: nonNil(d.ExPath), Extensions: nonNil(d.ExExt), Processes: nonNil(d.ExProc)},
			Schedule:   agentproto.ScanSchedule{Day: d.Day, Time: d.Time, Type: map[bool]string{true: "full", false: "quick"}[d.ScanType == 2]}}
		for _, t := range d.Threats {
			sev := threatSeverity[t.Severity]
			if sev == "" {
				sev = "Unknown"
			}
			status := threatStatus[t.Status]
			if status == "" {
				status = "Unknown"
			}
			def.Threats = append(def.Threats, agentproto.Threat{Name: t.Name, Severity: sev, Resource: t.Resource, DetectedAt: t.Detected, Status: status, Active: t.Active})
		}
		st.Defender = def
	}
	for _, v := range c.Volumes {
		ev := agentproto.EncVolume{Kind: "bitlocker", Mount: strings.ToUpper(v.Mount), OSVolume: v.Type == "OperatingSystem", Status: v.Status,
			Percent: int(v.Percent), Protection: v.Protection == "On", Method: v.Method, Protectors: nonNil(v.Protectors), RecoveryIDs: []string{}}
		if ev.Method == "None" {
			ev.Method = ""
		}
		ev.Encrypted = v.Status == "FullyEncrypted"
		for _, id := range v.Recovery {
			ev.RecoveryIDs = append(ev.RecoveryIDs, normID(id))
		}
		st.Volumes = append(st.Volumes, ev)
	}
	if c.TPM != nil {
		st.TPM = &agentproto.TPMState{Present: c.TPM.Present, Ready: c.TPM.Ready, Version: c.TPM.Version}
	}
	return st
}

// parseProtectors liest die Ausgabe des Skripts für Wiederherstellungskennwörter.
func parseProtectors(out []byte) ([]Protector, error) {
	var ps []Protector
	if err := json.Unmarshal(trimBOM(out), &ps); err != nil {
		return nil, err
	}
	for i := range ps {
		ps[i].ID = normID(ps[i].ID)
	}
	return ps, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func trimBOM(b []byte) []byte {
	return []byte(strings.TrimPrefix(strings.TrimSpace(string(b)), "\ufeff"))
}

// ---- Linux: lsblk / cryptsetup ---------------------------------------------------------

type lsblkNode struct {
	Name       string      `json:"name"`
	Path       string      `json:"path"`
	Type       string      `json:"type"`
	FSType     *string     `json:"fstype"`
	Mountpoint *string     `json:"mountpoint"`
	Children   []lsblkNode `json:"children"`
}

// skipMount: Bereiche, die üblicherweise unverschlüsselt sind und nicht bewertet werden.
func skipMount(m string) bool {
	return m == "" || m == "[SWAP]" || strings.HasPrefix(m, "/boot") || strings.HasPrefix(m, "/snap") || strings.HasPrefix(m, "/run") || strings.HasPrefix(m, "/media")
}

// LUKSMapping: eingehängtes Dateisystem auf einem Crypt-Gerät.
type luksMapping struct {
	Mount, Device, Mapper string
	Encrypted             bool
}

// parseLsblk ermittelt für jedes relevante eingehängte Dateisystem, ob es auf
// einem dm-crypt-Gerät (LUKS) liegt. Liefert auch den Mapper-Namen für cryptsetup.
func parseLsblk(out []byte) ([]luksMapping, error) {
	var d struct {
		Blockdevices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		return nil, err
	}
	var res []luksMapping
	var walk func(n lsblkNode, crypt *lsblkNode, parent *lsblkNode)
	walk = func(n lsblkNode, crypt *lsblkNode, parent *lsblkNode) {
		if n.Type == "loop" || n.Type == "rom" {
			return
		}
		cur := crypt
		if n.Type == "crypt" {
			dev := n.Path
			if parent != nil {
				dev = parent.Path // das LUKS-Gerät (Partition)
			}
			cur = &lsblkNode{Name: n.Name, Path: dev}
		}
		if n.Mountpoint != nil && !skipMount(*n.Mountpoint) {
			m := luksMapping{Mount: *n.Mountpoint, Device: n.Path}
			if cur != nil {
				m.Encrypted, m.Device, m.Mapper = true, cur.Path, cur.Name
			}
			res = append(res, m)
		}
		for _, ch := range n.Children {
			p := n
			walk(ch, cur, &p)
		}
	}
	for _, n := range d.Blockdevices {
		walk(n, nil, nil)
	}
	return res, nil
}

// parseCryptsetupCipher liest "cipher: aes-xts-plain64" aus `cryptsetup status`.
func parseCryptsetupCipher(out string) string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if ok && strings.TrimSpace(k) == "cipher" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// linuxVolumes baut die Laufwerksliste aus lsblk und den Cipher-Angaben.
func linuxVolumes(ms []luksMapping, cipher func(mapper string) string) []agentproto.EncVolume {
	vs := []agentproto.EncVolume{}
	for _, m := range ms {
		v := agentproto.EncVolume{Kind: "none", Mount: m.Mount, Device: m.Device, OSVolume: m.Mount == "/", Status: "FullyDecrypted", Protectors: []string{}, RecoveryIDs: []string{}}
		if m.Encrypted {
			v.Kind, v.Encrypted, v.Percent, v.Protection, v.Status = "luks", true, 100, true, "FullyEncrypted"
			if cipher != nil {
				v.Method = cipher(m.Mapper)
			}
		}
		vs = append(vs, v)
	}
	return vs
}

// parseFdesetup: "FileVault is On." / "FileVault is Off." / "Encryption in progress: Percent completed = 42"
func parseFdesetup(out string) agentproto.EncVolume {
	v := agentproto.EncVolume{Kind: "filevault", Mount: "/", OSVolume: true, Status: "FullyDecrypted", Protectors: []string{}, RecoveryIDs: []string{}}
	switch {
	case strings.Contains(out, "FileVault is On"):
		v.Encrypted, v.Protection, v.Percent, v.Status = true, true, 100, "FullyEncrypted"
	case strings.Contains(out, "Encryption in progress"):
		v.Status = "EncryptionInProgress"
		if i := strings.LastIndex(out, "="); i >= 0 {
			var n int
			for _, c := range strings.TrimSpace(out[i+1:]) {
				if c < '0' || c > '9' {
					break
				}
				n = n*10 + int(c-'0')
			}
			v.Percent = n
		}
	}
	return v
}
