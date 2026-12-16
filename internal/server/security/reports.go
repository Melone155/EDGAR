package security

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Schwellen für die Bewertung.
const (
	SignatureMaxAge = 3 * 24 * time.Hour  // Signaturen älter → veraltet
	ScanMaxAge      = 14 * 24 * time.Hour // kein Scan in dieser Zeit → Hinweis
	StateMaxAge     = 7 * 24 * time.Hour  // Status älter → „kein aktueller Status“
)

// DeviceRow: Sicherheitsstatus eines Geräts für Liste und Übersicht.
type DeviceRow struct {
	DeviceID    string     `json:"deviceId"`
	Hostname    string     `json:"hostname"`
	OSFamily    string     `json:"osFamily"`
	OSName      string     `json:"osName"`
	Online      bool       `json:"online"`
	CollectedAt *time.Time `json:"collectedAt"`
	// Defender (nur Windows)
	Defender         string     `json:"defender"` // ok | aus | echtzeit-aus | passiv | – (keine Daten)
	SignatureAge     *float64   `json:"signatureAgeDays"`
	SignatureVersion string     `json:"signatureVersion"`
	LastScan         *time.Time `json:"lastScan"`
	ActiveThreats    int        `json:"activeThreats"`
	Threats          int        `json:"threats"`
	// Verschlüsselung des Systemlaufwerks
	Encryption   string `json:"encryption"` // verschlüsselt | teilweise | angehalten | unverschlüsselt | –
	EncKind      string `json:"encKind"`    // bitlocker | luks | filevault
	EncPercent   int    `json:"encPercent"`
	Escrow       string `json:"escrow"` // ok | fehlt | – (nicht nötig)
	TPM          string `json:"tpm"`    // ja | nein | –
	OtherVolumes int    `json:"unencryptedDataVolumes"`
}

type Overview struct {
	Devices         int `json:"devices"`
	WithState       int `json:"withState"`
	Windows         int `json:"windows"`
	DefenderOK      int `json:"defenderOk"`
	DefenderProblem int `json:"defenderProblem"` // aus/Echtzeit aus
	SignaturesOld   int `json:"signaturesOld"`
	ActiveThreats   int `json:"activeThreats"` // Geräte mit aktiven Bedrohungen
	Encrypted       int `json:"encrypted"`
	Unencrypted     int `json:"unencrypted"` // inkl. teilweise/angehalten
	EscrowMissing   int `json:"escrowMissing"`
	NoTPM           int `json:"noTpm"`
}

type stateRow struct {
	row  DeviceRow
	data *agentproto.SecurityState
}

func (s *Service) load(ctx context.Context, where string, args ...any) ([]stateRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, d.hostname, d.os_family, d.os_name, ds.collected_at, ds.data,
			coalesce((SELECT array_agg(protector_id) FROM bitlocker_key k WHERE k.device_id = d.id AND k.retired_at IS NULL), '{}')
		FROM device d LEFT JOIN device_security ds ON ds.device_id = d.id
		WHERE d.revoked_at IS NULL `+where+` ORDER BY d.hostname`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stateRow
	for rows.Next() {
		var r stateRow
		var raw []byte
		var keys []string
		if err := rows.Scan(&r.row.DeviceID, &r.row.Hostname, &r.row.OSFamily, &r.row.OSName, &r.row.CollectedAt, &raw, &keys); err != nil {
			return nil, err
		}
		if raw != nil {
			var st agentproto.SecurityState
			if json.Unmarshal(raw, &st) == nil {
				r.data = &st
			}
		}
		s.evaluate(&r.row, r.data, keys)
		out = append(out, r)
	}
	return out, rows.Err()
}

func parseT(s string) *time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil && !t.IsZero() && t.Year() > 1601 {
		return &t
	}
	return nil
}

// evaluate leitet die Kurzbewertung aus dem gemeldeten Status ab.
func (s *Service) evaluate(r *DeviceRow, st *agentproto.SecurityState, escrowed []string) {
	r.Defender, r.Encryption, r.Escrow, r.TPM = "–", "–", "–", "–"
	if st == nil {
		return
	}
	now := s.now()
	if d := st.Defender; d != nil {
		switch {
		case !d.Enabled || !d.Antivirus:
			r.Defender = "aus"
		case d.Mode == "Passive" || d.Mode == "Passive Mode":
			r.Defender = "passiv"
		case !d.RealTime:
			r.Defender = "echtzeit-aus"
		default:
			r.Defender = "ok"
		}
		if t := parseT(d.SignatureUpdated); t != nil {
			age := now.Sub(*t).Hours() / 24
			r.SignatureAge = &age
		}
		r.SignatureVersion = d.SignatureVersion
		for _, x := range []string{d.QuickScanAt, d.FullScanAt} {
			if t := parseT(x); t != nil && (r.LastScan == nil || t.After(*r.LastScan)) {
				r.LastScan = t
			}
		}
		r.Threats = len(d.Threats)
		for _, t := range d.Threats {
			if t.Active {
				r.ActiveThreats++
			}
		}
	}
	if st.TPM != nil {
		r.TPM = map[bool]string{true: "ja", false: "nein"}[st.TPM.Present]
	}
	esc := map[string]bool{}
	for _, k := range escrowed {
		esc[k] = true
	}
	for _, v := range st.Volumes {
		if !v.OSVolume {
			if !v.Encrypted && v.Kind != "" {
				r.OtherVolumes++
			}
			continue
		}
		r.EncKind, r.EncPercent = v.Kind, v.Percent
		switch {
		case v.Encrypted && v.Kind == "bitlocker" && !v.Protection:
			r.Encryption = "angehalten"
		case v.Encrypted:
			r.Encryption = "verschlüsselt"
		case v.Percent > 0 || v.Status == "EncryptionInProgress":
			r.Encryption = "teilweise"
		default:
			r.Encryption = "unverschlüsselt"
		}
		if v.Kind == "bitlocker" && (v.Encrypted || v.Percent > 0) {
			r.Escrow = "ok"
			if len(v.RecoveryIDs) == 0 {
				r.Escrow = "fehlt"
			}
			for _, id := range v.RecoveryIDs {
				if !esc[id] {
					r.Escrow = "fehlt"
				}
			}
		}
	}
}

// Devices liefert den Status aller Geräte.
func (s *Service) Devices(ctx context.Context) ([]DeviceRow, error) {
	rs, err := s.load(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]DeviceRow, len(rs))
	for i, r := range rs {
		out[i] = r.row
	}
	return out, nil
}

func (s *Service) Overview(ctx context.Context) (Overview, error) {
	var o Overview
	rows, err := s.Devices(ctx)
	if err != nil {
		return o, err
	}
	for _, r := range rows {
		o.Devices++
		if r.OSFamily == "windows" {
			o.Windows++
		}
		if r.CollectedAt == nil {
			continue
		}
		o.WithState++
		switch r.Defender {
		case "ok":
			o.DefenderOK++
		case "aus", "echtzeit-aus":
			o.DefenderProblem++
		}
		if r.SignatureAge != nil && *r.SignatureAge > SignatureMaxAge.Hours()/24 {
			o.SignaturesOld++
		}
		if r.ActiveThreats > 0 {
			o.ActiveThreats++
		}
		switch r.Encryption {
		case "verschlüsselt":
			o.Encrypted++
		case "unverschlüsselt", "teilweise", "angehalten":
			o.Unencrypted++
		}
		if r.Escrow == "fehlt" {
			o.EscrowMissing++
		}
		if r.TPM == "nein" && r.OSFamily == "windows" {
			o.NoTPM++
		}
	}
	return o, nil
}

// DeviceDetail: vollständiger Status und Schlüssel (ohne Kennwörter).
type DeviceDetail struct {
	DeviceRow
	State *agentproto.SecurityState `json:"state"`
	Keys  []KeyInfo                 `json:"keys"`
}

func (s *Service) Device(ctx context.Context, deviceID string) (*DeviceDetail, error) {
	rs, err := s.load(ctx, "AND d.id::text = $1", deviceID)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, ErrNotFound
	}

	keys, err := s.DeviceKeys(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	return &DeviceDetail{DeviceRow: rs[0].row, State: rs[0].data, Keys: keys}, nil
}
