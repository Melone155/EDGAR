// Package patches ist das Update-Management des Servers: Freigaberinge,
// Update-Katalog (aus den Meldungen der Agenten), Freigaben je Ring
// (manuell und per Regel), Zustand je Gerät, Richtlinie für den Agenten
// und Compliance-Bericht.
package patches

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
)

const (
	ActionRingSaved     = "updates.ring_saved"
	ActionRingDeleted   = "updates.ring_deleted"
	ActionRingAssigned  = "updates.ring_assigned"
	ActionApproved      = "updates.approved"
	ActionUnapproved    = "updates.unapproved"
	ActionDeclined      = "updates.declined"
	ActionSettingsSaved = "updates.settings_saved"
	settingsKey         = "updates.settings"
	maxScanUpdates      = 5000
)

var (
	ErrNotFound = errors.New("Ring oder Update nicht gefunden")
	ErrBadInput = errors.New("ungültige Angaben")
	ErrDefault  = errors.New("der Standard-Ring kann nicht gelöscht werden")
)

// Classifications in der Reihenfolge der Anzeige.
var Classifications = []string{agentproto.ClassSecurity, agentproto.ClassCritical, agentproto.ClassDefinition, agentproto.ClassUpdate,
	agentproto.ClassDriver, agentproto.ClassFeature, agentproto.ClassUpgrade}

type Rule struct {
	Classifications []string `json:"classifications"`
	DelayDays       int      `json:"delayDays"` // erster Ring: ab erstem Auftreten, sonst ab Freigabe im vorherigen Ring
}

type Ring struct {
	ID             string                       `json:"id"`
	Name           string                       `json:"name"`
	Sort           int                          `json:"sort"`
	IsDefault      bool                         `json:"isDefault"`
	AutoRules      []Rule                       `json:"autoRules"`
	Window         agentproto.MaintenanceWindow `json:"window"`
	Reboot         string                       `json:"reboot"`
	RebootDelayMin int                          `json:"rebootDelayMin"`
	Devices        int                          `json:"devices"` // nur Ausgabe
	UpdatedAt      time.Time                    `json:"updatedAt"`
}

type Settings struct {
	ControlWindowsUpdate bool   `json:"controlWindowsUpdate"` // automatische Installation durch Windows aus
	WSUSServer           string `json:"wsusServer"`           // leer = Microsoft Update (Standard)
	AptProxy             string `json:"aptProxy"`             // z. B. http://apt-cache.example.com:3142
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	Now   func() time.Time
	// OnChange: Freigaben/Ringe/Einstellungen geändert (Agenten benachrichtigen).
	OnChange func()
}

func New(pool *pgxpool.Pool, a *audit.Log) *Service { return &Service{pool: pool, audit: a} }

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) changed() {
	if s.OnChange != nil {
		go s.OnChange()
	}
}

var (
	timeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	urlRE  = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?/?$`)
)

// ---- Einstellungen ------------------------------------------------------------------

func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st := Settings{ControlWindowsUpdate: true}
	var raw []byte
	err := s.pool.QueryRow(ctx, "SELECT value FROM setting WHERE key = $1", settingsKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	_ = json.Unmarshal(raw, &st)
	return st, nil
}

func (s *Service) SaveSettings(ctx context.Context, actor audit.Actor, st Settings) (Settings, error) {
	st.WSUSServer, st.AptProxy = strings.TrimRight(strings.TrimSpace(st.WSUSServer), "/"), strings.TrimRight(strings.TrimSpace(st.AptProxy), "/")
	if st.WSUSServer != "" && !urlRE.MatchString(st.WSUSServer) {
		return st, fmt.Errorf("%w: WSUS-Adresse in der Form http://wsus.example.com:8530", ErrBadInput)
	}
	if st.AptProxy != "" && !urlRE.MatchString(st.AptProxy) {
		return st, fmt.Errorf("%w: apt-Proxy in der Form http://apt-cache.example.com:3142", ErrBadInput)
	}
	raw, _ := json.Marshal(st)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1,$2,now(),$3)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`, settingsKey, raw, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionSettingsSaved, audit.Target{Type: "setting", ID: settingsKey},
			map[string]any{"steuerung": st.ControlWindowsUpdate, "wsus": st.WSUSServer, "apt_proxy": st.AptProxy})
	})
	if err == nil {
		s.changed()
	}
	return st, err
}

// ---- Ringe --------------------------------------------------------------------------

func (s *Service) Rings(ctx context.Context) ([]Ring, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.id::text, r.name, r.sort, r.is_default, r.auto_rules, r.maint_window, r.reboot, r.reboot_delay_min, r.updated_at,
			(SELECT count(*) FROM device d WHERE d.revoked_at IS NULL AND (d.patch_ring_id = r.id OR (d.patch_ring_id IS NULL AND r.is_default)))
		FROM patch_ring r ORDER BY r.sort, lower(r.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ring{}
	for rows.Next() {
		var r Ring
		var rules, win []byte
		if err := rows.Scan(&r.ID, &r.Name, &r.Sort, &r.IsDefault, &rules, &win, &r.Reboot, &r.RebootDelayMin, &r.UpdatedAt, &r.Devices); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rules, &r.AutoRules)
		_ = json.Unmarshal(win, &r.Window)
		if r.AutoRules == nil {
			r.AutoRules = []Rule{}
		}
		if r.Window.Days == nil {
			r.Window.Days = []int{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func validClass(c string) bool {
	for _, x := range Classifications {
		if x == c {
			return true
		}
	}
	return false
}

func (r *Ring) validate() error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 60 {
		return fmt.Errorf("%w: Name erforderlich (höchstens 60 Zeichen)", ErrBadInput)
	}
	if r.Reboot != "none" && r.Reboot != "auto" {
		return fmt.Errorf("%w: Neustart „none“ oder „auto“", ErrBadInput)
	}
	if r.RebootDelayMin < 0 || r.RebootDelayMin > 1440 {
		return fmt.Errorf("%w: Neustart-Ankündigung 0–1440 Minuten", ErrBadInput)
	}
	seen := map[int]bool{}
	for _, d := range r.Window.Days {
		if d < 1 || d > 7 || seen[d] {
			return fmt.Errorf("%w: Wochentage 1 (Montag) bis 7 (Sonntag)", ErrBadInput)
		}
		seen[d] = true
	}
	sort.Ints(r.Window.Days)
	if len(r.Window.Days) > 0 && (!timeRE.MatchString(r.Window.Start) || r.Window.Hours < 1 || r.Window.Hours > 24) {
		return fmt.Errorf("%w: Wartungsfenster mit Beginn HH:MM und 1–24 Stunden", ErrBadInput)
	}
	if len(r.AutoRules) > 10 {
		return fmt.Errorf("%w: höchstens 10 Regeln", ErrBadInput)
	}
	for _, rule := range r.AutoRules {
		if len(rule.Classifications) == 0 || rule.DelayDays < 0 || rule.DelayDays > 365 {
			return fmt.Errorf("%w: Regel braucht Klassifizierungen und 0–365 Tage", ErrBadInput)
		}
		for _, c := range rule.Classifications {
			if !validClass(c) {
				return fmt.Errorf("%w: unbekannte Klassifizierung %q", ErrBadInput, c)
			}
		}
	}
	if r.AutoRules == nil {
		r.AutoRules = []Rule{}
	}
	if r.Window.Days == nil {
		r.Window.Days = []int{}
	}
	return nil
}

func (s *Service) SaveRing(ctx context.Context, actor audit.Actor, r Ring) (*Ring, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	rules, _ := json.Marshal(r.AutoRules)
	win, _ := json.Marshal(r.Window)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if r.IsDefault { // es gibt genau einen Standard-Ring
			if _, err := tx.Exec(ctx, "UPDATE patch_ring SET is_default = false WHERE is_default AND id::text <> $1", r.ID); err != nil {
				return err
			}
		}
		var err error
		if r.ID == "" {
			err = tx.QueryRow(ctx, `INSERT INTO patch_ring (name, sort, is_default, auto_rules, maint_window, reboot, reboot_delay_min) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
				r.Name, r.Sort, r.IsDefault, rules, win, r.Reboot, r.RebootDelayMin).Scan(&r.ID)
		} else {
			err = tx.QueryRow(ctx, `UPDATE patch_ring SET name=$2, sort=$3, is_default = is_default OR $4, auto_rules=$5, maint_window=$6, reboot=$7, reboot_delay_min=$8, updated_at=now()
				WHERE id::text=$1 RETURNING id::text`, r.ID, r.Name, r.Sort, r.IsDefault, rules, win, r.Reboot, r.RebootDelayMin).Scan(&r.ID)
		}
		var pe *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case errors.As(err, &pe) && pe.Code == "23505":
			return fmt.Errorf("%w: Ring „%s“ gibt es bereits", ErrBadInput, r.Name)
		case err != nil:
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionRingSaved, audit.Target{Type: "patch_ring", ID: r.ID},
			map[string]any{"name": r.Name, "regeln": len(r.AutoRules), "neustart": r.Reboot, "fenster": r.Window})
	})
	if err != nil {
		return nil, err
	}
	s.changed()
	rings, err := s.Rings(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range rings {
		if x.ID == r.ID {
			return &x, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Service) DeleteRing(ctx context.Context, actor audit.Actor, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		var def bool
		if err := tx.QueryRow(ctx, "SELECT name, is_default FROM patch_ring WHERE id::text=$1", id).Scan(&name, &def); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if def {
			return ErrDefault
		}
		if _, err := tx.Exec(ctx, "DELETE FROM patch_ring WHERE id::text=$1", id); err != nil { // Geräte fallen auf den Standard-Ring zurück
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionRingDeleted, audit.Target{Type: "patch_ring", ID: id}, map[string]any{"name": name})
	})
	if err == nil {
		s.changed()
	}
	return err
}

// AssignRing ordnet Geräte einem Ring zu (ringID "" = Standard-Ring).
func (s *Service) AssignRing(ctx context.Context, actor audit.Actor, deviceIDs []string, ringID string) (int, error) {
	if len(deviceIDs) == 0 || len(deviceIDs) > 10000 {
		return 0, fmt.Errorf("%w: 1–10000 Geräte", ErrBadInput)
	}
	var n int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ring *string
		name := "Standard"
		if ringID != "" {
			if err := tx.QueryRow(ctx, "SELECT name FROM patch_ring WHERE id::text=$1", ringID).Scan(&name); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			ring = &ringID
		}
		ct, err := tx.Exec(ctx, "UPDATE device SET patch_ring_id = $1::uuid WHERE id::text = ANY($2)", ring, deviceIDs)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return s.audit.WriteTx(ctx, tx, actor, ActionRingAssigned, audit.Target{Type: "patch_ring", ID: ringID}, map[string]any{"ring": name, "geraete": n})
	})
	if err == nil {
		s.changed()
	}
	return int(n), err
}

// ---- Meldungen der Agenten -------------------------------------------------------------

func platformOf(id string) string {
	p, _, _ := strings.Cut(id, ":")
	return p
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// StoreScan übernimmt das Ergebnis einer Update-Suche: neue Updates in den
// Katalog, fehlende als "missing", bisher fehlende, die nicht mehr gemeldet
// werden, gelten als installiert (bzw. ersetzt).
func (s *Service) StoreScan(ctx context.Context, deviceID, osFamily string, scan agentproto.UpdateScan) error {
	if len(scan.Missing) > maxScanUpdates {
		return fmt.Errorf("%w: zu viele Updates gemeldet", ErrBadInput)
	}
	at, err := time.Parse(time.RFC3339, scan.ScannedAt)
	if err != nil || at.After(s.now().Add(time.Hour)) {
		at = s.now()
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_update_scan (device_id, scanned_at, source, reboot_pending, error) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (device_id) DO UPDATE SET scanned_at=EXCLUDED.scanned_at, source=EXCLUDED.source, reboot_pending=EXCLUDED.reboot_pending, error=EXCLUDED.error`,
			deviceID, at, clip(scan.Source, 200), scan.RebootPending, clip(scan.Error, 1000)); err != nil {
			return err
		}
		if scan.Error != "" {
			return nil // Suche fehlgeschlagen: bisherigen Stand behalten
		}
		ids := make([]string, 0, len(scan.Missing))
		batch := &pgx.Batch{}
		for _, u := range scan.Missing {
			if platformOf(u.ID) != osFamily || len(u.ID) > 300 || u.Title == "" {
				continue // nur Updates der eigenen Plattform
			}
			cls := u.Classification
			if !validClass(cls) {
				cls = agentproto.ClassUpdate
			}
			var rel *time.Time
			if t, err := time.Parse(time.RFC3339, u.ReleasedAt); err == nil {
				rel = &t
			}
			ids = append(ids, u.ID)
			batch.Queue(`INSERT INTO update_item (id, platform, title, kb, classification, severity, size_bytes, released_at, first_seen) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
				ON CONFLICT (id) DO UPDATE SET title=EXCLUDED.title, kb=EXCLUDED.kb, classification=EXCLUDED.classification, severity=EXCLUDED.severity,
					size_bytes=GREATEST(update_item.size_bytes, EXCLUDED.size_bytes), released_at=coalesce(update_item.released_at, EXCLUDED.released_at)`,
				u.ID, osFamily, clip(u.Title, 500), clip(u.KB, 40), cls, clip(u.Severity, 40), u.SizeBytes, rel, s.now())
			batch.Queue(`INSERT INTO device_update (device_id, update_id, state, last_seen, changed_at) VALUES ($1,$2,'missing',$3,$3)
				ON CONFLICT (device_id, update_id) DO UPDATE SET last_seen=$3,
					changed_at = CASE WHEN device_update.state='missing' THEN device_update.changed_at ELSE $3 END,
					state = CASE WHEN device_update.state='failed' THEN 'failed' ELSE 'missing' END`, deviceID, u.ID, at)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE device_update SET state='installed', changed_at=$3, message=''
			WHERE device_id=$1 AND state IN ('missing','failed') AND NOT (update_id = ANY($2))`, deviceID, ids, at)
		return err
	})
}

// StoreResults übernimmt Installationsergebnisse.
func (s *Service) StoreResults(ctx context.Context, deviceID string, res agentproto.PatchResults) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, r := range res.Results {
			if r.Result != "installed" && r.Result != "failed" {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE device_update SET state=$3, message=$4, changed_at=now() WHERE device_id=$1 AND update_id=$2`,
				deviceID, r.ID, r.Result, clip(r.Message, 500)); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE device_update_scan SET reboot_pending=$2 WHERE device_id=$1`, deviceID, res.RebootPending)
		return err
	})
}

// Policy liefert die Richtlinie eines Geräts: Ring, Wartungsfenster und die
// freigegebenen Updates, die dem Gerät fehlen.
func (s *Service) Policy(ctx context.Context, deviceID string) (*agentproto.UpdatePolicy, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	p := &agentproto.UpdatePolicy{Approved: []string{}, ControlWindowsUpdate: st.ControlWindowsUpdate, WSUSServer: st.WSUSServer, AptProxy: st.AptProxy}
	var ringID string
	var win []byte
	err = s.pool.QueryRow(ctx, `SELECT r.id::text, r.name, r.maint_window, r.reboot, r.reboot_delay_min
		FROM device d JOIN patch_ring r ON r.id = d.patch_ring_id OR (d.patch_ring_id IS NULL AND r.is_default)
		WHERE d.id::text = $1 ORDER BY (r.id = d.patch_ring_id) DESC LIMIT 1`, deviceID).Scan(&ringID, &p.Ring, &win, &p.Reboot, &p.RebootDelayMin)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	_ = json.Unmarshal(win, &p.Window)
	if p.Window.Days == nil {
		p.Window.Days = []int{}
	}
	if ringID != "" {
		rows, err := s.pool.Query(ctx, `SELECT du.update_id FROM device_update du
			JOIN update_approval a ON a.update_id = du.update_id AND a.ring_id::text = $2
			JOIN update_item i ON i.id = du.update_id AND i.declined_at IS NULL
			WHERE du.device_id::text = $1 AND du.state IN ('missing','failed') ORDER BY du.update_id`, deviceID, ringID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			p.Approved = append(p.Approved, id)
		}
		rows.Close()
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Version = hex.EncodeToString(sum[:8])
	return p, nil
}

// ---- Freigaben -------------------------------------------------------------------------

// SetApproval gibt Updates für einen Ring frei bzw. nimmt die Freigabe zurück.
func (s *Service) SetApproval(ctx context.Context, actor audit.Actor, updateIDs []string, ringID string, approve bool) (int, error) {
	if len(updateIDs) == 0 || len(updateIDs) > 5000 {
		return 0, fmt.Errorf("%w: 1–5000 Updates", ErrBadInput)
	}
	var n int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ring string
		if err := tx.QueryRow(ctx, "SELECT name FROM patch_ring WHERE id::text=$1", ringID).Scan(&ring); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var ct pgconn.CommandTag
		var err error
		action := ActionApproved
		if approve {
			ct, err = tx.Exec(ctx, `INSERT INTO update_approval (update_id, ring_id, approved_by, approved_at)
				SELECT id, $2::uuid, $3, $4 FROM update_item WHERE id = ANY($1) AND declined_at IS NULL ON CONFLICT DO NOTHING`, updateIDs, ringID, actor.Name, s.now())
		} else {
			action = ActionUnapproved
			ct, err = tx.Exec(ctx, "DELETE FROM update_approval WHERE update_id = ANY($1) AND ring_id::text = $2", updateIDs, ringID)
		}
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return s.audit.WriteTx(ctx, tx, actor, action, audit.Target{Type: "patch_ring", ID: ringID}, map[string]any{"ring": ring, "updates": n, "beispiel": firstN(updateIDs, 5)})
	})
	if err == nil && n > 0 {
		s.changed()
	}
	return int(n), err
}

func firstN(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

// SetDeclined lehnt Updates ab (überall gesperrt, Freigaben entfallen) bzw. hebt das auf.
func (s *Service) SetDeclined(ctx context.Context, actor audit.Actor, updateIDs []string, declined bool) (int, error) {
	if len(updateIDs) == 0 || len(updateIDs) > 5000 {
		return 0, fmt.Errorf("%w: 1–5000 Updates", ErrBadInput)
	}
	var n int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ct pgconn.CommandTag
		var err error
		if declined {
			ct, err = tx.Exec(ctx, "UPDATE update_item SET declined_at=now(), declined_by=$2 WHERE id = ANY($1) AND declined_at IS NULL", updateIDs, actor.Name)
			if err == nil {
				_, err = tx.Exec(ctx, "DELETE FROM update_approval WHERE update_id = ANY($1)", updateIDs)
			}
		} else {
			ct, err = tx.Exec(ctx, "UPDATE update_item SET declined_at=NULL, declined_by=NULL WHERE id = ANY($1) AND declined_at IS NOT NULL", updateIDs)
		}
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return s.audit.WriteTx(ctx, tx, actor, ActionDeclined, audit.Target{Type: "update"}, map[string]any{"abgelehnt": declined, "updates": n, "beispiel": firstN(updateIDs, 5)})
	})
	if err == nil && n > 0 {
		s.changed()
	}
	return int(n), err
}

// AutoApprove wendet die Regeln der Ringe an. Erster Ring (kleinste
// Reihenfolge): Frist ab erstem Auftreten; jeder weitere Ring: ab Freigabe
// im vorherigen Ring (gestaffelte Verteilung Test -> Server -> Alle).
func (s *Service) AutoApprove(ctx context.Context) (int, error) {
	rings, err := s.Rings(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	now := s.now()
	for i, r := range rings {
		for _, rule := range r.AutoRules {
			cutoff := now.Add(-time.Duration(rule.DelayDays) * 24 * time.Hour)
			var ct pgconn.CommandTag
			if i == 0 {
				ct, err = s.pool.Exec(ctx, `INSERT INTO update_approval (update_id, ring_id, approved_by, approved_at)
					SELECT i.id, $1::uuid, 'Regel', $4 FROM update_item i
					WHERE i.declined_at IS NULL AND i.classification = ANY($2) AND i.first_seen <= $3
					ON CONFLICT DO NOTHING`, r.ID, rule.Classifications, cutoff, now)
			} else {
				ct, err = s.pool.Exec(ctx, `INSERT INTO update_approval (update_id, ring_id, approved_by, approved_at)
					SELECT i.id, $1::uuid, 'Regel', $5 FROM update_item i
					JOIN update_approval prev ON prev.update_id = i.id AND prev.ring_id::text = $4
					WHERE i.declined_at IS NULL AND i.classification = ANY($2) AND prev.approved_at <= $3
					ON CONFLICT DO NOTHING`, r.ID, rule.Classifications, cutoff, rings[i-1].ID, now)
			}
			if err != nil {
				return total, err
			}
			total += int(ct.RowsAffected())
		}
	}
	if total > 0 {
		_ = s.audit.Write(ctx, audit.Actor{Type: "system", Name: "Regel"}, ActionApproved, audit.Target{Type: "patch_ring"}, map[string]any{"automatisch": total})
		s.changed()
	}
	return total, nil
}

// Cleanup entfernt alte Einträge: installierte Gerätezustände nach 90 Tagen,
// Katalogeinträge, die kein Gerät mehr braucht, nach 180 Tagen.
func (s *Service) Cleanup(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, "DELETE FROM device_update WHERE state='installed' AND changed_at < now() - interval '90 days'"); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM update_item i WHERE i.first_seen < now() - interval '180 days'
		AND NOT EXISTS (SELECT 1 FROM device_update du WHERE du.update_id = i.id)`)
	return err
}
