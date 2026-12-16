// Package jobs erzeugt Aufträge (Aufgabenversion × Geräte), signiert sie,
// verfolgt den Status jeder Ausführung und speichert die Protokolle.
//
// Zustände einer Ausführung:
//
//	pending -> delivered -> running -> succeeded | failed
//	pending/delivered -> canceled | expired;  running -> canceled (auf Wunsch)
package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
	"github.com/Melone155/EDGAR/internal/tasks"
)

var (
	ErrNotFound      = errors.New("Auftrag oder Ausführung nicht gefunden")
	ErrNotRunnable   = errors.New("diese Aufgabenversion kann nicht ausgeführt werden (Entwurf oder archiviert)")
	ErrNoDevices     = errors.New("keine Geräte ausgewählt")
	ErrTooMany       = errors.New("zu viele Geräte in einem Auftrag (max. 10000)")
	ErrNotCancelable = errors.New("die Ausführung ist bereits abgeschlossen")
)

const (
	ActionJobCreated   = "job.created"
	ActionJobCanceled  = "job.canceled"
	DefaultValidity    = 7 * 24 * time.Hour
	maxLogMessage      = 64 << 10
	maxLogEntriesPerEx = 20000
)

// Service verwaltet Aufträge.
type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	priv  ed25519.PrivateKey
	Pub   ed25519.PublicKey
}

// New lädt den Auftragsschlüssel (oder legt ihn beim ersten Start an).
func New(ctx context.Context, pool *pgxpool.Pool, a *audit.Log, masterKey []byte) (*Service, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeJobKey))
	if err != nil {
		return nil, err
	}
	var pub, enc []byte
	err = pool.QueryRow(ctx, "SELECT public_key, private_enc FROM job_signing_key WHERE id = 1").Scan(&pub, &enc)
	if errors.Is(err, pgx.ErrNoRows) {
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if _, err := pool.Exec(ctx, "INSERT INTO job_signing_key (id, public_key, private_enc) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
			[]byte(p), box.Seal(k.Seed(), []byte("job_signing_key"))); err != nil {
			return nil, err
		}
		return New(ctx, pool, a, masterKey)
	}
	if err != nil {
		return nil, err
	}
	seed, err := box.Open(enc, []byte("job_signing_key"))
	if err != nil {
		return nil, fmt.Errorf("Auftragsschlüssel nicht lesbar (Master-Key geändert?): %w", err)
	}
	return &Service{pool: pool, audit: a, priv: ed25519.NewKeyFromSeed(seed), Pub: pub}, nil
}

// PublicKeyB64 für die Übergabe an Agenten.
func (s *Service) PublicKeyB64() string { return base64.StdEncoding.EncodeToString(s.Pub) }

// CreateInput beschreibt einen neuen Auftrag.
type CreateInput struct {
	VersionID string            `json:"versionId"`
	DeviceIDs []string          `json:"deviceIds"`
	Params    map[string]string `json:"params"`
	ValidDays int               `json:"validDays"` // 0 = Standard (7)
}

// Rejected nennt Geräte, für die der Auftrag nicht angelegt wurde.
type Rejected struct {
	DeviceID string `json:"deviceId"`
	Hostname string `json:"hostname"`
	Reason   string `json:"reason"`
}

type CreateResult struct {
	JobID      string     `json:"jobId"`
	Executions []string   `json:"executions"` // IDs
	Rejected   []Rejected `json:"rejected"`
}

// jobSpec beschreibt, was ausgeführt wird (Einzelaufgabe oder Paket).
type jobSpec struct {
	taskVersionID, bundleID *string
	taskID, name, label     string
	stage                   string // test | released
	version                 int
	steps                   []tasks.Step
	files                   []string
	platforms               []string
	source                  string  // admin | kiosk
	kioskItemID             *string // nur bei source=kiosk
	kioskUser               string
}

// Create legt den Auftrag für eine Aufgabenversion an.
func (s *Service) Create(ctx context.Context, actor audit.Actor, in CreateInput) (*CreateResult, error) {
	var res *CreateResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var sp jobSpec
		var stepsJSON []byte
		vid := in.VersionID
		sp.taskVersionID = &vid
		err := tx.QueryRow(ctx, `SELECT v.task_id::text, t.name, v.version, v.status, v.steps, v.files, t.platforms
			FROM task_version v JOIN task t ON t.id = v.task_id WHERE v.id::text = $1 AND t.archived_at IS NULL`, in.VersionID).
			Scan(&sp.taskID, &sp.name, &sp.version, &sp.stage, &stepsJSON, &sp.files, &sp.platforms)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sp.stage != "test" && sp.stage != "released" {
			return ErrNotRunnable
		}
		if err := json.Unmarshal(stepsJSON, &sp.steps); err != nil {
			return err
		}
		sp.label = fmt.Sprintf("v%d", sp.version)
		res, err = s.create(ctx, tx, actor, sp, in)
		return err
	})
	return finish(res, err)
}

// ErrBundleIncomplete: eine Aufgabe des Pakets hat keine freigegebene Version.
var ErrBundleIncomplete = errors.New("eine Aufgabe des Pakets hat keine freigegebene Version")

// CreateBundle legt einen Auftrag für ein Aufgabenpaket an. Verwendet wird
// je Aufgabe die aktuell freigegebene Version; jede Aufgabe wird ein eigener
// Abschnitt ("group") im Manifest.
func (s *Service) CreateBundle(ctx context.Context, actor audit.Actor, bundleID string, in CreateInput) (*CreateResult, error) {
	var res *CreateResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		sp := jobSpec{bundleID: &bundleID, stage: "released", label: "Paket"}
		if err := tx.QueryRow(ctx, "SELECT name FROM task_bundle WHERE id::text = $1 AND archived_at IS NULL", bundleID).Scan(&sp.name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rows, err := tx.Query(ctx, `SELECT i.pos, t.name, t.platforms, v.version, v.steps, v.files, i.params, i.continue_on_error
			FROM task_bundle_item i JOIN task t ON t.id = i.task_id
			LEFT JOIN task_version v ON v.task_id = t.id AND v.status = 'released'
			WHERE i.bundle_id::text = $1 ORDER BY i.pos`, bundleID)
		if err != nil {
			return err
		}
		defer rows.Close()
		fileSet := map[string]bool{}
		var platSets [][]string
		for rows.Next() {
			var pos int
			var name string
			var plats, files []string
			var version *int
			var stepsJSON, paramsJSON []byte
			var cont bool
			if err := rows.Scan(&pos, &name, &plats, &version, &stepsJSON, &files, &paramsJSON, &cont); err != nil {
				return err
			}
			if version == nil {
				return fmt.Errorf("%w: „%s“", ErrBundleIncomplete, name)
			}
			var steps []tasks.Step
			if err := json.Unmarshal(stepsJSON, &steps); err != nil {
				return err
			}
			prefixIDs(steps, fmt.Sprintf("g%d_", pos))
			var params map[string]string
			_ = json.Unmarshal(paramsJSON, &params)
			gp, _ := json.Marshal(map[string]any{"taskName": name, "version": *version, "params": params})
			sp.steps = append(sp.steps, tasks.Step{ID: fmt.Sprintf("g%d", pos), Type: "group", Enabled: true, IgnoreError: cont,
				Description: fmt.Sprintf("%s v%d", name, *version), Params: gp, Then: steps})
			for _, f := range files {
				if !fileSet[f] {
					fileSet[f] = true
					sp.files = append(sp.files, f)
				}
			}
			platSets = append(platSets, plats)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(sp.steps) == 0 {
			return errors.New("das Paket enthält keine Aufgaben")
		}
		// Ein Gerät muss zu allen Aufgaben des Pakets passen.
		sp.platforms = platSets[0]
		for _, ps := range platSets[1:] {
			var keep []string
			for _, p := range sp.platforms {
				if contains(ps, p) {
					keep = append(keep, p)
				}
			}
			sp.platforms = keep
		}
		res, err = s.create(ctx, tx, actor, sp, in)
		return err
	})
	return finish(res, err)
}

// prefixIDs macht Schritt-IDs innerhalb eines Pakets eindeutig.
func prefixIDs(list []tasks.Step, prefix string) {
	for i := range list {
		list[i].ID = prefix + list[i].ID
		prefixIDs(list[i].Then, prefix)
		prefixIDs(list[i].Else, prefix)
	}
}

func finish(res *CreateResult, err error) (*CreateResult, error) {
	if errors.Is(err, errNoneAccepted) {
		return res, ErrNoneAccepted
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// create legt Auftrag und je Gerät eine signierte Ausführung an.
func (s *Service) create(ctx context.Context, tx pgx.Tx, actor audit.Actor, sp jobSpec, in CreateInput) (*CreateResult, error) {
	if len(in.DeviceIDs) == 0 {
		return nil, ErrNoDevices
	}
	if len(in.DeviceIDs) > 10000 {
		return nil, ErrTooMany
	}
	if len(in.Params) > 50 {
		return nil, errors.New("zu viele Parameter (max. 50)")
	}
	for k, v := range in.Params {
		if len(k) > 64 || len(v) > 4000 {
			return nil, errors.New("Parametername oder -wert zu lang")
		}
	}
	validity := DefaultValidity
	if in.ValidDays > 0 && in.ValidDays <= 90 {
		validity = time.Duration(in.ValidDays) * 24 * time.Hour
	}
	res := &CreateResult{Rejected: []Rejected{}, Executions: []string{}}

	fileRefs := []tasks.FileRef{}
	if len(sp.files) > 0 {
		rows, err := tx.Query(ctx, "SELECT sha256, name, size FROM repo_file WHERE sha256 = ANY($1)", sp.files)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var f tasks.FileRef
			if err := rows.Scan(&f.SHA256, &f.Name, &f.Size); err != nil {
				rows.Close()
				return nil, err
			}
			fileRefs = append(fileRefs, f)
		}
		rows.Close()
		if len(fileRefs) != len(sp.files) {
			return nil, errors.New("eine Datei der Aufgabe fehlt im Repository")
		}
	}
	if sp.files == nil {
		sp.files = []string{}
	}
	paramsJSON, _ := json.Marshal(in.Params)
	if sp.source == "" {
		sp.source = "admin"
	}
	if err := tx.QueryRow(ctx, `INSERT INTO job (task_version_id, bundle_id, name, label, stage, files, params, created_by, source, kiosk_item_id, kiosk_user)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id::text`,
		sp.taskVersionID, sp.bundleID, sp.name, sp.label, sp.stage, sp.files, paramsJSON, actor.Name, sp.source, sp.kioskItemID, sp.kioskUser).Scan(&res.JobID); err != nil {
		return nil, err
	}

	rows, err := tx.Query(ctx, `SELECT d.id::text, d.hostname, d.os_family, d.update_ring, d.revoked_at IS NOT NULL, d.mode, coalesce(t.level, '')
		FROM device d LEFT JOIN ssh_target t ON t.device_id = d.id WHERE d.id::text = ANY($1)`, in.DeviceIDs)
	if err != nil {
		return nil, err
	}
	type dev struct {
		id, host, os, ring string
		revoked            bool
		mode, level        string // agentlos: mode=ssh, level=inventory|manage
	}
	found := map[string]dev{}
	for rows.Next() {
		var d dev
		if err := rows.Scan(&d.id, &d.host, &d.os, &d.ring, &d.revoked, &d.mode, &d.level); err != nil {
			rows.Close()
			return nil, err
		}
		found[d.id] = d
	}
	rows.Close()

	now := time.Now().UTC().Truncate(time.Second)
	agentlessErr := tasks.CheckAgentless(sp.steps)
	seen := map[string]bool{}
	for _, id := range in.DeviceIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		d, ok := found[id]
		reject := func(reason string) {
			res.Rejected = append(res.Rejected, Rejected{DeviceID: id, Hostname: d.host, Reason: reason})
		}
		switch {
		case !ok:
			reject("Gerät nicht gefunden")
			continue
		case d.revoked:
			reject("Gerät ist gesperrt")
			continue
		case !contains(sp.platforms, d.os):
			reject("nicht für " + d.os + " verfügbar (" + strings.Join(sp.platforms, "/") + ")")
			continue
		case sp.stage == "test" && d.ring != "test":
			reject("Testversion: Gerät ist kein Testgerät (Ring „Test“)")
			continue
		case d.mode == "ssh" && sp.source == "kiosk":
			reject("agentloses Gerät: kein Software-Kiosk")
			continue
		case d.mode == "ssh" && d.level != "manage":
			reject("agentloses Gerät mit Stufe „Nur Inventar“: keine Aufgaben")
			continue
		case d.mode == "ssh" && agentlessErr != nil:
			reject("agentloses Gerät: " + agentlessErr.Error())
			continue
		}
		var execID string
		if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&execID); err != nil {
			return nil, err
		}
		m := &tasks.Manifest{ExecutionID: execID, DeviceID: id, TaskID: sp.taskID, TaskName: sp.name, Version: sp.version, Stage: sp.stage,
			Steps: sp.steps, Files: fileRefs, Params: in.Params, Created: now, Expires: now.Add(validity)}
		signed, err := tasks.SignManifest(m, s.priv)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO execution (id, job_id, device_id, status, expires_at, payload, signature)
			VALUES ($1,$2,$3,'pending',$4,$5,$6)`, execID, res.JobID, id, m.Expires, signed.Payload, signed.Signature); err != nil {
			return nil, err
		}
		res.Executions = append(res.Executions, execID)
	}
	if len(res.Executions) == 0 {
		return res, errNoneAccepted
	}
	details := map[string]any{"name": sp.name, "bezeichnung": sp.label, "stufe": sp.stage, "geraete": len(res.Executions), "abgelehnt": len(res.Rejected)}
	if sp.source == "kiosk" {
		details["herkunft"], details["benutzer"] = "kiosk", sp.kioskUser
	}
	return res, s.audit.WriteTx(ctx, tx, actor, ActionJobCreated, audit.Target{Type: "job", ID: res.JobID}, details)
}

var errNoneAccepted = errors.New("intern: keine Ausführung")

// ErrNoneAccepted: Für keines der Geräte konnte der Auftrag angelegt werden.
var ErrNoneAccepted = errors.New("für keines der ausgewählten Geräte möglich")

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- Zustellung und Rückmeldungen (Agent-Port) ---------------------------------

// Offers liefert alle offenen Aufträge eines Geräts (zum Zustellen beim
// Verbindungsaufbau oder sofort nach dem Anlegen).
func (s *Service) Offers(ctx context.Context, deviceID string, only []string) ([]agentproto.JobOffer, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, payload, signature FROM execution
		WHERE device_id::text = $1 AND status IN ('pending','delivered') AND expires_at > now()
		AND ($2::text[] IS NULL OR id::text = ANY($2)) ORDER BY created_at`, deviceID, nullIfEmpty(only))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []agentproto.JobOffer{}
	for rows.Next() {
		var o agentproto.JobOffer
		if err := rows.Scan(&o.ExecutionID, &o.Payload, &o.Signature); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func nullIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// update ändert den Status nur, wenn die Ausführung zum Gerät gehört und
// der Übergang erlaubt ist.
func (s *Service) update(ctx context.Context, deviceID, execID, sql string, args ...any) error {
	full := append([]any{execID, deviceID}, args...)
	_, err := s.pool.Exec(ctx, sql, full...)
	return err
}

func (s *Service) Ack(ctx context.Context, deviceID string, a agentproto.JobAck) error {
	if a.Accepted {
		return s.update(ctx, deviceID, a.ExecutionID, `UPDATE execution SET status = 'delivered', delivered_at = now()
			WHERE id::text = $1 AND device_id::text = $2 AND status = 'pending'`)
	}
	return s.update(ctx, deviceID, a.ExecutionID, `UPDATE execution SET status = 'failed', finished_at = now(), message = $3
		WHERE id::text = $1 AND device_id::text = $2 AND status IN ('pending','delivered')`, "vom Agenten abgelehnt: "+truncate(a.Reason, 500))
}

func (s *Service) Started(ctx context.Context, deviceID, execID string) error {
	return s.update(ctx, deviceID, execID, `UPDATE execution SET status = 'running', started_at = now(), delivered_at = coalesce(delivered_at, now())
		WHERE id::text = $1 AND device_id::text = $2 AND status IN ('pending','delivered')`)
}

// AppendLog speichert Protokolleinträge (doppelte werden ignoriert, damit
// der Agent nach einem Verbindungsabbruch einfach erneut senden kann).
func (s *Service) AppendLog(ctx context.Context, deviceID string, l agentproto.JobLog) error {
	var ok bool
	if err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM execution WHERE id::text = $1 AND device_id::text = $2)", l.ExecutionID, deviceID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	batch := &pgx.Batch{}
	for _, e := range l.Entries {
		if e.Seq < 0 || e.Seq > maxLogEntriesPerEx {
			continue
		}
		var data any
		if len(e.Data) > 0 && len(e.Data) < maxLogMessage && json.Valid(e.Data) {
			data = []byte(e.Data)
		}
		batch.Queue(`INSERT INTO execution_log (execution_id, seq, ts, step_id, kind, status, message, data)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
			l.ExecutionID, e.Seq, time.UnixMilli(e.Time), truncate(e.StepID, 40), truncate(e.Kind, 20), truncate(e.Status, 20), truncate(e.Message, maxLogMessage), data)
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// Done speichert das Endergebnis. Liefert true, wenn die Ausführung zum
// Gerät gehört (dann darf der Agent seinen Zwischenspeicher löschen).
func (s *Service) Done(ctx context.Context, deviceID string, d agentproto.JobDone) (bool, error) {
	status := d.Status
	if status != "succeeded" && status != "failed" && status != "canceled" {
		status = "failed"
	}
	tag, err := s.pool.Exec(ctx, `UPDATE execution SET status = CASE WHEN status IN ('succeeded','failed','canceled') THEN status ELSE $3 END,
		finished_at = coalesce(finished_at, now()), message = CASE WHEN status IN ('succeeded','failed','canceled') THEN message ELSE $4 END
		WHERE id::text = $1 AND device_id::text = $2`, d.ExecutionID, deviceID, status, truncate(d.Message, 2000))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// FileAllowed: Ein Gerät darf eine Repository-Datei nur laden, wenn ein
// offener Auftrag für dieses Gerät sie benötigt.
func (s *Service) FileAllowed(ctx context.Context, deviceID, sha string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM execution e JOIN job j ON j.id = e.job_id
		WHERE e.device_id::text = $1 AND e.status IN ('pending','delivered','running') AND $2 = ANY(j.files))`, deviceID, sha).Scan(&ok)
	return ok, err
}

// ExpireOld markiert abgelaufene, nie gestartete Ausführungen (Worker).
func (s *Service) ExpireOld(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE execution SET status = 'expired', finished_at = now(), message = 'Gerät war bis zum Ablauf nicht erreichbar'
		WHERE status IN ('pending','delivered') AND expires_at < now()`)
	return tag.RowsAffected(), err
}

// Cleanup löscht Ausführungen und Protokolle älter als die Aufbewahrungsfrist.
func (s *Service) Cleanup(ctx context.Context, retention time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM execution WHERE finished_at IS NOT NULL AND finished_at < $1`, time.Now().Add(-retention))
	if err != nil {
		return 0, err
	}
	_, _ = s.pool.Exec(ctx, `DELETE FROM job j WHERE NOT EXISTS (SELECT 1 FROM execution e WHERE e.job_id = j.id) AND j.created_at < $1`, time.Now().Add(-retention))
	return tag.RowsAffected(), nil
}

// Cancel bricht eine Ausführung ab. Laufende Ausführungen werden dem Agenten
// gemeldet (Rückgabe true); er beendet sie und meldet "canceled".
func (s *Service) Cancel(ctx context.Context, actor audit.Actor, execID string) (deviceID string, running bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, "SELECT device_id::text, status FROM execution WHERE id::text = $1 FOR UPDATE", execID).Scan(&deviceID, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		switch status {
		case "pending", "delivered":
			if _, err := tx.Exec(ctx, "UPDATE execution SET status = 'canceled', finished_at = now(), message = $2 WHERE id::text = $1", execID, "abgebrochen von "+actor.Name); err != nil {
				return err
			}
		case "running":
			running = true
			// agentlose Geräte: der Worker liest die Markierung und bricht ab
			if _, err := tx.Exec(ctx, "UPDATE execution SET cancel_requested_at = now() WHERE id::text = $1", execID); err != nil {
				return err
			}
		default:
			return ErrNotCancelable
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionJobCanceled, audit.Target{Type: "execution", ID: execID}, map[string]any{"status_vorher": status})
	})
	return deviceID, running, err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
