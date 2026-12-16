package vuln

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/server/audit"
)

var ErrNotFound = errors.New("nicht gefunden")

// Overview: Kennzahlen für Seite und Dashboard.
type Overview struct {
	OpenVulns       int            `json:"openVulns"`       // Schwachstellen mit mindestens einem Befund
	AffectedDevices int            `json:"affectedDevices"` // Geräte mit mindestens einem Befund
	Devices         int            `json:"devices"`         // aktive Geräte
	BySeverity      map[string]int `json:"bySeverity"`      // offene Schwachstellen je Schweregrad
	Certain         int            `json:"certain"`         // Befunde „sicher“
	Probable        int            `json:"probable"`        // Befunde „wahrscheinlich“
	Fixable         int            `json:"fixable"`         // Befunde mit bekanntem Fix
	Feeds           []FeedState    `json:"feeds"`
}

func (s *Service) Overview(ctx context.Context) (Overview, error) {
	o := Overview{BySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}}
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(DISTINCT vuln_id) FROM device_vuln),
		(SELECT count(DISTINCT device_id) FROM device_vuln),
		(SELECT count(*) FROM device WHERE revoked_at IS NULL),
		(SELECT count(*) FROM device_vuln WHERE confidence='sicher'),
		(SELECT count(*) FROM device_vuln WHERE confidence='wahrscheinlich'),
		(SELECT count(*) FROM device_vuln WHERE fixed_by <> '')`).Scan(&o.OpenVulns, &o.AffectedDevices, &o.Devices, &o.Certain, &o.Probable, &o.Fixable)
	if err != nil {
		return o, err
	}
	rows, err := s.pool.Query(ctx, `SELECT v.severity, count(DISTINCT v.id) FROM vuln v JOIN device_vuln dv ON dv.vuln_id=v.id GROUP BY v.severity`)
	if err != nil {
		return o, err
	}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			rows.Close()
			return o, err
		}
		o.BySeverity[sev] = n
	}
	rows.Close()
	o.Feeds, err = s.FeedStates(ctx)
	return o, err
}

// VulnRow: eine Schwachstelle mit Verbreitung.
type VulnRow struct {
	ID        string     `json:"id"`
	Summary   string     `json:"summary"`
	Severity  string     `json:"severity"`
	CVSS      *float64   `json:"cvss"`
	Published *time.Time `json:"published"`
	URL       string     `json:"url"`
	Devices   int        `json:"devices"`
	Certain   bool       `json:"certain"` // mindestens ein Befund „sicher“
	Items     []string   `json:"items"`   // betroffene Pakete/KBs/Software
	FixedBy   []string   `json:"fixedBy"` // bekannte Fixe (Version bzw. KB)
	Unfixed   bool       `json:"unfixed"` // mindestens ein Befund ohne Fix
	Kinds     []string   `json:"kinds"`
	FirstSeen time.Time  `json:"firstSeen"`
	Aliases   []string   `json:"aliases"`
}

// Vulns listet offene Schwachstellen (mit Befund), höchster Schweregrad zuerst.
func (s *Service) Vulns(ctx context.Context) ([]VulnRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT v.id, v.summary, v.severity, v.cvss, v.published, v.url, v.aliases,
			count(DISTINCT dv.device_id), bool_or(dv.confidence='sicher'),
			array_agg(DISTINCT dv.item), coalesce(array_agg(DISTINCT dv.fixed_by) FILTER (WHERE dv.fixed_by <> ''), '{}'),
			bool_or(dv.fixed_by = ''), array_agg(DISTINCT dv.kind), min(dv.first_seen)
		FROM vuln v JOIN device_vuln dv ON dv.vuln_id = v.id
		GROUP BY v.id
		ORDER BY array_position(ARRAY['critical','high','medium','low','unknown'], v.severity), v.cvss DESC NULLS LAST, count(DISTINCT dv.device_id) DESC, v.id
		LIMIT 20000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnRow{}
	for rows.Next() {
		var r VulnRow
		if err := rows.Scan(&r.ID, &r.Summary, &r.Severity, &r.CVSS, &r.Published, &r.URL, &r.Aliases, &r.Devices, &r.Certain, &r.Items, &r.FixedBy, &r.Unfixed, &r.Kinds, &r.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AffectedDevice: Befund einer Schwachstelle auf einem Gerät.
type AffectedDevice struct {
	DeviceID   string    `json:"deviceId"`
	Hostname   string    `json:"hostname"`
	OSName     string    `json:"osName"`
	Kind       string    `json:"kind"`
	Confidence string    `json:"confidence"`
	Item       string    `json:"item"`
	Installed  string    `json:"installed"`
	FixedBy    string    `json:"fixedBy"`
	FirstSeen  time.Time `json:"firstSeen"`
	// Verknüpfung mit dem Update-Management (nur KB): Update-ID und ob für den Ring des Geräts freigegeben.
	UpdateID string `json:"updateId,omitempty"`
	Approved bool   `json:"approved"`
}

type VulnDetail struct {
	VulnRow
	Modified *time.Time       `json:"modified"`
	KBs      []string         `json:"kbs"`
	Affected []AffectedDevice `json:"affected"`
}

func (s *Service) Vuln(ctx context.Context, id string) (*VulnDetail, error) {
	d := &VulnDetail{}
	err := s.pool.QueryRow(ctx, `SELECT id, summary, severity, cvss, published, modified, url, aliases,
		coalesce((SELECT array_agg(kb ORDER BY kb) FROM vuln_kb WHERE vuln_id=v.id), '{}') FROM vuln v WHERE id=$1`, id).
		Scan(&d.ID, &d.Summary, &d.Severity, &d.CVSS, &d.Published, &d.Modified, &d.URL, &d.Aliases, &d.KBs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.Affected, err = s.affected(ctx, "dv.vuln_id=$1", id)
	if err != nil {
		return nil, err
	}
	d.Devices = len(uniqueDevices(d.Affected))
	return d, nil
}

func uniqueDevices(a []AffectedDevice) map[string]bool {
	m := map[string]bool{}
	for _, x := range a {
		m[x.DeviceID] = true
	}
	return m
}

func (s *Service) affected(ctx context.Context, where string, arg any) ([]AffectedDevice, error) {
	fs, err := s.findings(ctx, where, arg)
	if err != nil {
		return nil, err
	}
	out := make([]AffectedDevice, len(fs))
	for i, f := range fs {
		out[i] = f.AffectedDevice
	}
	return out, nil
}

// DeviceFinding: offene Schwachstelle auf einem Gerät.
type DeviceFinding struct {
	AffectedDevice
	VulnID   string   `json:"vulnId"`
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"`
	CVSS     *float64 `json:"cvss"`
	URL      string   `json:"url"`
}

func (s *Service) findings(ctx context.Context, where string, arg any) ([]DeviceFinding, error) {
	rows, err := s.pool.Query(ctx, `SELECT dv.device_id::text, d.hostname, d.os_name, dv.kind, dv.confidence, dv.item, dv.installed, dv.fixed_by, dv.first_seen,
			coalesce(u.id, ''), coalesce(u.approved, false), v.id, v.summary, v.severity, v.cvss, v.url
		FROM device_vuln dv JOIN device d ON d.id = dv.device_id JOIN vuln v ON v.id = dv.vuln_id
		LEFT JOIN LATERAL (
			SELECT i.id, EXISTS (SELECT 1 FROM update_approval a WHERE a.update_id = i.id
				AND a.ring_id = coalesce(d.patch_ring_id, (SELECT id FROM patch_ring WHERE is_default LIMIT 1))) AS approved
			FROM update_item i JOIN device_update du ON du.update_id = i.id AND du.device_id = d.id
			WHERE dv.kind = 'kb' AND i.kb = dv.fixed_by LIMIT 1) u ON true
		WHERE `+where+`
		ORDER BY array_position(ARRAY['critical','high','medium','low','unknown'], v.severity), v.cvss DESC NULLS LAST, d.hostname, dv.item, v.id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeviceFinding{}
	for rows.Next() {
		var f DeviceFinding
		a := &f.AffectedDevice
		if err := rows.Scan(&a.DeviceID, &a.Hostname, &a.OSName, &a.Kind, &a.Confidence, &a.Item, &a.Installed, &a.FixedBy, &a.FirstSeen, &a.UpdateID, &a.Approved,
			&f.VulnID, &f.Summary, &f.Severity, &f.CVSS, &f.URL); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Service) DeviceFindings(ctx context.Context, deviceID string) ([]DeviceFinding, error) {
	return s.findings(ctx, "dv.device_id=$1::uuid", deviceID)
}

// ---- Software-Zuordnungen (CPE) -------------------------------------------------------

type Mapping struct {
	ID      string    `json:"id"`
	Pattern string    `json:"pattern"`
	Vendor  string    `json:"vendor"`
	Product string    `json:"product"`
	Builtin bool      `json:"builtin"`
	Enabled bool      `json:"enabled"`
	Matches int       `json:"matches"` // Geräte mit passender Software
	Created time.Time `json:"created"`
}

var cpePartRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.\-\\+]*$`)

func (s *Service) Mappings(ctx context.Context) ([]Mapping, error) {
	rows, err := s.pool.Query(ctx, `SELECT m.id::text, m.pattern, m.vendor, m.product, m.builtin, m.enabled, m.created_at,
		(SELECT count(DISTINCT i.device_id) FROM device_inventory i, jsonb_array_elements(i.data->'software') sw
		 WHERE sw->>'name' ~* m.pattern)
		FROM software_cpe m ORDER BY m.builtin, lower(m.pattern)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Mapping{}
	for rows.Next() {
		var m Mapping
		if err := rows.Scan(&m.ID, &m.Pattern, &m.Vendor, &m.Product, &m.Builtin, &m.Enabled, &m.Created, &m.Matches); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SaveMapping legt eine Zuordnung an oder ändert sie (eingebaute: nur ein/aus).
func (s *Service) SaveMapping(ctx context.Context, actor audit.Actor, m Mapping) (Mapping, error) {
	m.Pattern, m.Vendor, m.Product = strings.TrimSpace(m.Pattern), strings.ToLower(strings.TrimSpace(m.Vendor)), strings.ToLower(strings.TrimSpace(m.Product))
	if m.Pattern == "" || len(m.Pattern) > 200 {
		return m, fmt.Errorf("%w: Muster fehlt oder ist zu lang", ErrBadInput)
	}
	if _, err := regexp.Compile("(?i)" + m.Pattern); err != nil {
		return m, fmt.Errorf("%w: Muster ist kein gültiger regulärer Ausdruck", ErrBadInput)
	}
	if !cpePartRE.MatchString(m.Vendor) || !cpePartRE.MatchString(m.Product) || len(m.Vendor) > 100 || len(m.Product) > 100 {
		return m, fmt.Errorf("%w: Hersteller und Produkt wie im CPE-Namen (Kleinbuchstaben, z. B. 7-zip / 7-zip)", ErrBadInput)
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if m.ID == "" {
			err = tx.QueryRow(ctx, `INSERT INTO software_cpe (pattern, vendor, product, enabled) VALUES ($1,$2,$3,$4) RETURNING id::text, builtin, created_at`,
				m.Pattern, m.Vendor, m.Product, m.Enabled).Scan(&m.ID, &m.Builtin, &m.Created)
		} else {
			err = tx.QueryRow(ctx, `UPDATE software_cpe SET enabled=$5,
				pattern = CASE WHEN builtin THEN pattern ELSE $2 END, vendor = CASE WHEN builtin THEN vendor ELSE $3 END, product = CASE WHEN builtin THEN product ELSE $4 END
				WHERE id=$1::uuid RETURNING pattern, vendor, product, builtin, created_at`, m.ID, m.Pattern, m.Vendor, m.Product, m.Enabled).
				Scan(&m.Pattern, &m.Vendor, &m.Product, &m.Builtin, &m.Created)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "software_cpe_uq") {
				return fmt.Errorf("%w: diese Zuordnung gibt es schon", ErrBadInput)
			}
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionMapping, audit.Target{Type: "software_cpe", ID: m.ID}, map[string]any{"pattern": m.Pattern, "vendor": m.Vendor, "product": m.Product, "enabled": m.Enabled})
	})
	return m, err
}

// DeleteMapping löscht eine eigene Zuordnung (eingebaute lassen sich nur abschalten).
func (s *Service) DeleteMapping(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var pattern string
		var builtin bool
		err := tx.QueryRow(ctx, "SELECT pattern, builtin FROM software_cpe WHERE id=$1::uuid", id).Scan(&pattern, &builtin)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if builtin {
			return fmt.Errorf("%w: eingebaute Zuordnungen lassen sich nur abschalten", ErrBadInput)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM software_cpe WHERE id=$1::uuid", id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionMapping, audit.Target{Type: "software_cpe", ID: id}, map[string]any{"pattern": pattern, "deleted": true})
	})
}
