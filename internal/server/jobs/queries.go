package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// JobSummary für die Auftragsliste.
type JobSummary struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"` // task | bundle
	Name      string         `json:"name"`
	Label     string         `json:"label"`
	Stage     string         `json:"stage"`
	CreatedBy string         `json:"createdBy"`
	CreatedAt time.Time      `json:"createdAt"`
	Counts    map[string]int `json:"counts"` // Status -> Anzahl
	Total     int            `json:"total"`
	Source    string         `json:"source"` // admin | kiosk
}

func (s *Service) ListJobs(ctx context.Context, limit int) ([]JobSummary, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT j.id::text, CASE WHEN j.bundle_id IS NULL THEN 'task' ELSE 'bundle' END, j.name, j.label, j.stage, j.created_by, j.created_at, j.source,
			coalesce(jsonb_object_agg(c.status, c.n) FILTER (WHERE c.status IS NOT NULL), '{}'::jsonb), coalesce(sum(c.n), 0)
		FROM job j
		LEFT JOIN LATERAL (SELECT status, count(*) AS n FROM execution e WHERE e.job_id = j.id GROUP BY status) c ON true
		GROUP BY j.id, j.source ORDER BY j.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JobSummary{}
	for rows.Next() {
		var js JobSummary
		var counts []byte
		if err := rows.Scan(&js.ID, &js.Kind, &js.Name, &js.Label, &js.Stage, &js.CreatedBy, &js.CreatedAt, &js.Source, &counts, &js.Total); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(counts, &js.Counts)
		out = append(out, js)
	}
	return out, rows.Err()
}

// ExecutionInfo ist eine Ausführung mit Gerätenamen.
type ExecutionInfo struct {
	ID          string     `json:"id"`
	JobID       string     `json:"jobId"`
	DeviceID    string     `json:"deviceId"`
	Hostname    string     `json:"hostname"`
	TaskName    string     `json:"taskName"`
	Label       string     `json:"label"`
	Status      string     `json:"status"`
	Message     string     `json:"message"`
	CreatedAt   time.Time  `json:"createdAt"`
	DeliveredAt *time.Time `json:"deliveredAt"`
	StartedAt   *time.Time `json:"startedAt"`
	FinishedAt  *time.Time `json:"finishedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
}

const execSelect = `SELECT e.id::text, e.job_id::text, e.device_id::text, d.hostname, j.name, j.label, e.status, e.message,
	e.created_at, e.delivered_at, e.started_at, e.finished_at, e.expires_at
	FROM execution e JOIN device d ON d.id = e.device_id JOIN job j ON j.id = e.job_id`

func scanExec(row pgx.Row) (*ExecutionInfo, error) {
	var e ExecutionInfo
	err := row.Scan(&e.ID, &e.JobID, &e.DeviceID, &e.Hostname, &e.TaskName, &e.Label, &e.Status, &e.Message,
		&e.CreatedAt, &e.DeliveredAt, &e.StartedAt, &e.FinishedAt, &e.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &e, err
}

func (s *Service) listExec(ctx context.Context, where string, arg any) ([]*ExecutionInfo, error) {
	rows, err := s.pool.Query(ctx, execSelect+" WHERE "+where+" ORDER BY e.created_at DESC, d.hostname LIMIT 10000", arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExecutionInfo{}
	for rows.Next() {
		e, err := scanExec(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// JobExecutions liefert alle Ausführungen eines Auftrags.
func (s *Service) JobExecutions(ctx context.Context, jobID string) ([]*ExecutionInfo, error) {
	return s.listExec(ctx, "e.job_id::text = $1", jobID)
}

// DeviceExecutions liefert die Ausführungen eines Geräts (neueste zuerst).
func (s *Service) DeviceExecutions(ctx context.Context, deviceID string) ([]*ExecutionInfo, error) {
	return s.listExec(ctx, "e.device_id::text = $1", deviceID)
}

// LogEntry ist ein gespeicherter Protokolleintrag.
type LogEntry struct {
	Seq     int             `json:"seq"`
	Time    time.Time       `json:"ts"`
	StepID  string          `json:"stepId"`
	Kind    string          `json:"kind"`
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Execution liefert eine Ausführung mit Protokoll und den Schritten der
// zugehörigen Aufgabenversion (für die Darstellung als Baum).
func (s *Service) Execution(ctx context.Context, id string) (*ExecutionInfo, []LogEntry, json.RawMessage, error) {
	e, err := scanExec(s.pool.QueryRow(ctx, execSelect+" WHERE e.id::text = $1", id))
	if err != nil {
		return nil, nil, nil, err
	}
	rows, err := s.pool.Query(ctx, "SELECT seq, ts, step_id, kind, status, message, data FROM execution_log WHERE execution_id::text = $1 ORDER BY seq", id)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	logs := []LogEntry{}
	for rows.Next() {
		var l LogEntry
		var data []byte
		if err := rows.Scan(&l.Seq, &l.Time, &l.StepID, &l.Kind, &l.Status, &l.Message, &data); err != nil {
			return nil, nil, nil, err
		}
		l.Data = data
		logs = append(logs, l)
	}
	// Schritte aus dem signierten Manifest: genau das, was das Gerät bekommen hat.
	var payload string
	var steps json.RawMessage
	if s.pool.QueryRow(ctx, `SELECT payload FROM execution WHERE id::text = $1`, id).Scan(&payload) == nil {
		if raw, err := base64.StdEncoding.DecodeString(payload); err == nil {
			var m struct {
				Steps json.RawMessage `json:"steps"`
			}
			if json.Unmarshal(raw, &m) == nil {
				steps = m.Steps
			}
		}
	}
	return e, logs, steps, rows.Err()
}
