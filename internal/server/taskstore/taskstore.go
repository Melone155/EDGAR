// Package taskstore verwaltet Aufgaben und ihre Versionen mit dem
// Freigabe-Ablauf Entwurf -> Test -> Freigegeben.
//
// Regeln:
//   - Bearbeitet wird immer nur der Entwurf (höchstens einer je Aufgabe).
//   - Freigegeben werden kann nur eine Version, die im Test war.
//   - Eine neue Freigabe archiviert die vorherige freigegebene Version.
//   - Jede Änderung steht mit Name und Zeit im Audit-Log.
package taskstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/tasks"
)

var (
	ErrNotFound    = errors.New("Aufgabe oder Version nicht gefunden")
	ErrNameTaken   = errors.New("eine Aufgabe mit diesem Namen existiert bereits")
	ErrWrongStatus = errors.New("dieser Schritt ist im aktuellen Status der Version nicht möglich")
	ErrBadInput    = errors.New("ungültige Angaben")
	ErrMissingFile = errors.New("die Aufgabe verweist auf eine Datei, die nicht im Repository liegt")
)

const (
	ActionTaskCreated = "task.created"
	ActionDraftSaved  = "task.draft_saved"
	ActionToTest      = "task.version_test"
	ActionReleased    = "task.version_released"
	ActionRejected    = "task.version_rejected"
	ActionArchived    = "task.archived"
)

type Task struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Folder      string           `json:"folder"`
	Description string           `json:"description"`
	Platforms   []tasks.Platform `json:"platforms"`
	CreatedBy   string           `json:"createdBy"`
	CreatedAt   time.Time        `json:"createdAt"`
	// Versionsnummern je Status (0 = keine)
	Draft    int `json:"draft"`
	Test     int `json:"test"`
	Released int `json:"released"`
}

type Version struct {
	ID         string       `json:"id"`
	TaskID     string       `json:"taskId"`
	Version    int          `json:"version"`
	Status     string       `json:"status"`
	Steps      []tasks.Step `json:"steps,omitempty"`
	Files      []string     `json:"files"`
	Comment    string       `json:"comment"`
	CreatedBy  string       `json:"createdBy"`
	CreatedAt  time.Time    `json:"createdAt"`
	UpdatedAt  time.Time    `json:"updatedAt"`
	TestBy     *string      `json:"testBy"`
	TestAt     *time.Time   `json:"testAt"`
	ReleasedBy *string      `json:"releasedBy"`
	ReleasedAt *time.Time   `json:"releasedAt"`
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
}

func New(pool *pgxpool.Pool, a *audit.Log) *Service { return &Service{pool: pool, audit: a} }

// Meta sind die beschreibenden Angaben einer Aufgabe.
type Meta struct {
	Name        string           `json:"name"`
	Folder      string           `json:"folder"`
	Description string           `json:"description"`
	Platforms   []tasks.Platform `json:"platforms"`
}

func (m *Meta) normalize() error {
	m.Name, m.Folder, m.Description = strings.TrimSpace(m.Name), strings.Trim(strings.TrimSpace(m.Folder), "/"), strings.TrimSpace(m.Description)
	if m.Name == "" || len(m.Name) > 120 || len(m.Folder) > 200 || len(m.Description) > 2000 {
		return fmt.Errorf("%w: Name 1–120 Zeichen, Ordner max. 200, Beschreibung max. 2000", ErrBadInput)
	}
	seen := map[tasks.Platform]bool{}
	for _, p := range m.Platforms {
		if p != tasks.Windows && p != tasks.Linux && p != tasks.Darwin || seen[p] {
			return fmt.Errorf("%w: ungültige Plattform %q", ErrBadInput, p)
		}
		seen[p] = true
	}
	if len(m.Platforms) == 0 {
		return fmt.Errorf("%w: mindestens eine Plattform wählen", ErrBadInput)
	}
	return nil
}

// validate prüft die Schritte und dass alle Dateien im Repository liegen.
func (s *Service) validate(ctx context.Context, q pgx.Tx, steps []tasks.Step, platforms []tasks.Platform) ([]string, error) {
	files, err := tasks.Validate(steps, platforms)
	if err != nil {
		return nil, err
	}
	if len(files) > 0 {
		var n int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM repo_file WHERE sha256 = ANY($1)", files).Scan(&n); err != nil {
			return nil, err
		}
		if n != len(files) {
			return nil, ErrMissingFile
		}
	}
	if files == nil {
		files = []string{}
	}
	return files, nil
}

// Create legt eine Aufgabe mit Entwurf Version 1 an.
func (s *Service) Create(ctx context.Context, actor audit.Actor, m Meta, steps []tasks.Step) (*Task, error) {
	if err := m.normalize(); err != nil {
		return nil, err
	}
	var t Task
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		files, err := s.validate(ctx, tx, steps, m.Platforms)
		if err != nil {
			return err
		}
		stepsJSON, _ := json.Marshal(steps)
		err = tx.QueryRow(ctx, `INSERT INTO task (name, folder, description, platforms, created_by) VALUES ($1,$2,$3,$4,$5)
			RETURNING id::text, created_at`, m.Name, m.Folder, m.Description, platformsText(m.Platforms), actor.Name).Scan(&t.ID, &t.CreatedAt)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_version (task_id, version, status, steps, files, created_by) VALUES ($1, 1, 'draft', $2, $3, $4)`,
			t.ID, stepsJSON, files, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTaskCreated, audit.Target{Type: "task", ID: t.ID}, map[string]any{"name": m.Name, "schritte": len(steps)})
	})
	if err != nil {
		return nil, err
	}
	t.Name, t.Folder, t.Description, t.Platforms, t.CreatedBy, t.Draft = m.Name, m.Folder, m.Description, m.Platforms, actor.Name, 1
	return &t, nil
}

// SaveDraft speichert Angaben und Schritte. Gibt es keinen Entwurf, wird
// eine neue Version als Entwurf angelegt.
func (s *Service) SaveDraft(ctx context.Context, actor audit.Actor, taskID string, m Meta, steps []tasks.Step, comment string) (*Version, error) {
	if err := m.normalize(); err != nil {
		return nil, err
	}
	if len(comment) > 1000 {
		return nil, fmt.Errorf("%w: Kommentar zu lang", ErrBadInput)
	}
	var v *Version
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM task WHERE id::text = $1 AND archived_at IS NULL FOR UPDATE", taskID); err != nil {
			return err
		}
		files, err := s.validate(ctx, tx, steps, m.Platforms)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "UPDATE task SET name = $2, folder = $3, description = $4, platforms = $5 WHERE id::text = $1 AND archived_at IS NULL",
			taskID, m.Name, m.Folder, m.Description, platformsText(m.Platforms))
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		stepsJSON, _ := json.Marshal(steps)
		var id string
		err = tx.QueryRow(ctx, `UPDATE task_version SET steps = $2, files = $3, comment = $4, updated_at = now()
			WHERE task_id::text = $1 AND status = 'draft' RETURNING id::text`, taskID, stepsJSON, files, comment).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `INSERT INTO task_version (task_id, version, status, steps, files, comment, created_by)
				SELECT $1::uuid, coalesce(max(version), 0) + 1, 'draft', $2, $3, $4, $5 FROM task_version WHERE task_id = $1::uuid
				RETURNING id::text`, taskID, stepsJSON, files, comment, actor.Name).Scan(&id)
		}
		if err != nil {
			return err
		}
		if v, err = getVersion(ctx, tx, id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionDraftSaved, audit.Target{Type: "task", ID: taskID}, map[string]any{"version": v.Version, "schritte": len(steps)})
	})
	return v, err
}

// ToTest gibt einen Entwurf zum Test frei (läuft dann nur auf Testgeräten).
// Eine bisherige Testversion wird archiviert.
func (s *Service) ToTest(ctx context.Context, actor audit.Actor, versionID string) error {
	return s.transition(ctx, actor, versionID, "draft", func(tx pgx.Tx, v *Version) error {
		if _, err := tx.Exec(ctx, "UPDATE task_version SET status = 'archived' WHERE task_id::text = $1 AND status = 'test'", v.TaskID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE task_version SET status = 'test', test_by = $2, test_at = now() WHERE id::text = $1", versionID, actor.Name)
		return err
	}, ActionToTest)
}

// Release gibt eine getestete Version frei; die bisherige wird archiviert.
func (s *Service) Release(ctx context.Context, actor audit.Actor, versionID string) error {
	return s.transition(ctx, actor, versionID, "test", func(tx pgx.Tx, v *Version) error {
		if _, err := tx.Exec(ctx, "UPDATE task_version SET status = 'archived' WHERE task_id::text = $1 AND status = 'released'", v.TaskID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE task_version SET status = 'released', released_by = $2, released_at = now() WHERE id::text = $1", versionID, actor.Name)
		return err
	}, ActionReleased)
}

// Reject schickt eine Testversion zurück in den Entwurf (falls es keinen
// gibt) oder archiviert sie.
func (s *Service) Reject(ctx context.Context, actor audit.Actor, versionID string) error {
	return s.transition(ctx, actor, versionID, "test", func(tx pgx.Tx, v *Version) error {
		var drafts int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM task_version WHERE task_id::text = $1 AND status = 'draft'", v.TaskID).Scan(&drafts); err != nil {
			return err
		}
		next := "draft"
		if drafts > 0 {
			next = "archived"
		}
		_, err := tx.Exec(ctx, "UPDATE task_version SET status = $2, test_by = NULL, test_at = NULL WHERE id::text = $1", versionID, next)
		return err
	}, ActionRejected)
}

func (s *Service) transition(ctx context.Context, actor audit.Actor, versionID, from string, apply func(pgx.Tx, *Version) error, action string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		v, err := getVersion(ctx, tx, versionID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT 1 FROM task WHERE id::text = $1 FOR UPDATE", v.TaskID); err != nil {
			return err
		}
		if v.Status != from {
			return ErrWrongStatus
		}
		if err := apply(tx, v); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, action, audit.Target{Type: "task", ID: v.TaskID}, map[string]any{"version": v.Version})
	})
}

// Archive blendet eine Aufgabe aus (Versionen und Protokolle bleiben erhalten).
func (s *Service) Archive(ctx context.Context, actor audit.Actor, taskID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, "UPDATE task SET archived_at = now() WHERE id::text = $1 AND archived_at IS NULL RETURNING name", taskID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionArchived, audit.Target{Type: "task", ID: taskID}, map[string]string{"name": name})
	})
}

const taskSelect = `SELECT t.id::text, t.name, t.folder, t.description, t.platforms, t.created_by, t.created_at,
	coalesce(max(v.version) FILTER (WHERE v.status = 'draft'), 0),
	coalesce(max(v.version) FILTER (WHERE v.status = 'test'), 0),
	coalesce(max(v.version) FILTER (WHERE v.status = 'released'), 0)
	FROM task t LEFT JOIN task_version v ON v.task_id = t.id`

func scanTask(row pgx.Row) (*Task, error) {
	var t Task
	var plats []string
	err := row.Scan(&t.ID, &t.Name, &t.Folder, &t.Description, &plats, &t.CreatedBy, &t.CreatedAt, &t.Draft, &t.Test, &t.Released)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	for _, p := range plats {
		t.Platforms = append(t.Platforms, tasks.Platform(p))
	}
	return &t, err
}

func (s *Service) List(ctx context.Context) ([]*Task, error) {
	rows, err := s.pool.Query(ctx, taskSelect+" WHERE t.archived_at IS NULL GROUP BY t.id ORDER BY lower(t.folder), lower(t.name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) Get(ctx context.Context, id string) (*Task, error) {
	return scanTask(s.pool.QueryRow(ctx, taskSelect+" WHERE t.id::text = $1 GROUP BY t.id", id))
}

const versionCols = `id::text, task_id::text, version, status, steps, files, comment, created_by, created_at, updated_at, test_by, test_at, released_by, released_at`

func scanVersion(row pgx.Row) (*Version, error) {
	var v Version
	var steps []byte
	err := row.Scan(&v.ID, &v.TaskID, &v.Version, &v.Status, &steps, &v.Files, &v.Comment, &v.CreatedBy, &v.CreatedAt, &v.UpdatedAt,
		&v.TestBy, &v.TestAt, &v.ReleasedBy, &v.ReleasedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, json.Unmarshal(steps, &v.Steps)
}

func getVersion(ctx context.Context, q pgx.Tx, id string) (*Version, error) {
	return scanVersion(q.QueryRow(ctx, "SELECT "+versionCols+" FROM task_version WHERE id::text = $1", id))
}

// Version liefert eine Version mit Schritten.
func (s *Service) Version(ctx context.Context, id string) (*Version, error) {
	return scanVersion(s.pool.QueryRow(ctx, "SELECT "+versionCols+" FROM task_version WHERE id::text = $1", id))
}

// Versions liefert alle Versionen einer Aufgabe (neueste zuerst, ohne Schritte).
func (s *Service) Versions(ctx context.Context, taskID string) ([]*Version, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+versionCols+" FROM task_version WHERE task_id::text = $1 ORDER BY version DESC", taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Version{}
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		v.Steps = nil
		out = append(out, v)
	}
	return out, rows.Err()
}

func platformsText(p []tasks.Platform) []string {
	out := make([]string, len(p))
	for i, x := range p {
		out[i] = string(x)
	}
	return out
}
