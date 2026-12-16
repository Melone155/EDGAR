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

	"github.com/Melone155/EDGAR/internal/server/audit"
)

const (
	ActionBundleCreated  = "bundle.created"
	ActionBundleUpdated  = "bundle.updated"
	ActionBundleArchived = "bundle.archived"
	maxBundleItems       = 50
)

// Bundle ist ein Aufgabenpaket (geordnete Liste von Aufgaben).
type Bundle struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Folder      string       `json:"folder"`
	Description string       `json:"description"`
	CreatedBy   string       `json:"createdBy"`
	CreatedAt   time.Time    `json:"createdAt"`
	UpdatedAt   time.Time    `json:"updatedAt"`
	Items       []BundleItem `json:"items"`
	// Unreleased: Anzahl Aufgaben ohne freigegebene Version (nur Liste; das Paket ist dann nicht ausführbar)
	Unreleased int `json:"unreleased"`
}

type BundleItem struct {
	TaskID          string            `json:"taskId"`
	Params          map[string]string `json:"params"`
	ContinueOnError bool              `json:"continueOnError"`
	// nur Ausgabe:
	TaskName        string `json:"taskName,omitempty"`
	ReleasedVersion int    `json:"releasedVersion"`
}

// BundleInput beschreibt ein Paket beim Anlegen/Ändern.
type BundleInput struct {
	Name        string       `json:"name"`
	Folder      string       `json:"folder"`
	Description string       `json:"description"`
	Items       []BundleItem `json:"items"`
}

func (in *BundleInput) normalize() error {
	in.Name, in.Folder, in.Description = strings.TrimSpace(in.Name), strings.Trim(strings.TrimSpace(in.Folder), "/"), strings.TrimSpace(in.Description)
	if in.Name == "" || len(in.Name) > 120 || len(in.Folder) > 200 || len(in.Description) > 2000 {
		return fmt.Errorf("%w: Name 1–120 Zeichen", ErrBadInput)
	}
	if len(in.Items) == 0 || len(in.Items) > maxBundleItems {
		return fmt.Errorf("%w: 1–%d Aufgaben je Paket", ErrBadInput, maxBundleItems)
	}
	for _, it := range in.Items {
		if len(it.Params) > 50 {
			return fmt.Errorf("%w: zu viele Parameter", ErrBadInput)
		}
		for k, v := range it.Params {
			if k == "" || len(k) > 64 || len(v) > 4000 {
				return fmt.Errorf("%w: Parametername oder -wert ungültig", ErrBadInput)
			}
		}
	}
	return nil
}

func (s *Service) writeItems(ctx context.Context, tx pgx.Tx, bundleID string, items []BundleItem) error {
	if _, err := tx.Exec(ctx, "DELETE FROM task_bundle_item WHERE bundle_id::text = $1", bundleID); err != nil {
		return err
	}
	for i, it := range items {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM task WHERE id::text = $1 AND archived_at IS NULL)", it.TaskID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: Aufgabe %s existiert nicht", ErrBadInput, it.TaskID)
		}
		p, _ := json.Marshal(it.Params)
		if it.Params == nil {
			p = []byte("{}")
		}
		if _, err := tx.Exec(ctx, "INSERT INTO task_bundle_item (bundle_id, pos, task_id, params, continue_on_error) VALUES ($1,$2,$3,$4,$5)",
			bundleID, i+1, it.TaskID, p, it.ContinueOnError); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) CreateBundle(ctx context.Context, actor audit.Actor, in BundleInput) (*Bundle, error) {
	if err := in.normalize(); err != nil {
		return nil, err
	}
	var id string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "INSERT INTO task_bundle (name, folder, description, created_by) VALUES ($1,$2,$3,$4) RETURNING id::text",
			in.Name, in.Folder, in.Description, actor.Name).Scan(&id)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if err := s.writeItems(ctx, tx, id, in.Items); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionBundleCreated, audit.Target{Type: "bundle", ID: id}, map[string]any{"name": in.Name, "aufgaben": len(in.Items)})
	})
	if err != nil {
		return nil, err
	}
	return s.Bundle(ctx, id)
}

func (s *Service) UpdateBundle(ctx context.Context, actor audit.Actor, id string, in BundleInput) (*Bundle, error) {
	if err := in.normalize(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE task_bundle SET name = $2, folder = $3, description = $4, updated_at = now() WHERE id::text = $1 AND archived_at IS NULL",
			id, in.Name, in.Folder, in.Description)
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
		if err := s.writeItems(ctx, tx, id, in.Items); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionBundleUpdated, audit.Target{Type: "bundle", ID: id}, map[string]any{"name": in.Name, "aufgaben": len(in.Items)})
	})
	if err != nil {
		return nil, err
	}
	return s.Bundle(ctx, id)
}

func (s *Service) ArchiveBundle(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, "UPDATE task_bundle SET archived_at = now() WHERE id::text = $1 AND archived_at IS NULL RETURNING name", id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionBundleArchived, audit.Target{Type: "bundle", ID: id}, map[string]string{"name": name})
	})
}

// Bundle liefert ein Paket mit seinen Aufgaben und deren freigegebener Version.
func (s *Service) Bundle(ctx context.Context, id string) (*Bundle, error) {
	var b Bundle
	err := s.pool.QueryRow(ctx, "SELECT id::text, name, folder, description, created_by, created_at, updated_at FROM task_bundle WHERE id::text = $1 AND archived_at IS NULL", id).
		Scan(&b.ID, &b.Name, &b.Folder, &b.Description, &b.CreatedBy, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT i.task_id::text, t.name, i.params, i.continue_on_error,
			coalesce((SELECT version FROM task_version v WHERE v.task_id = t.id AND v.status = 'released'), 0)
		FROM task_bundle_item i JOIN task t ON t.id = i.task_id WHERE i.bundle_id::text = $1 ORDER BY i.pos`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	b.Items = []BundleItem{}
	for rows.Next() {
		var it BundleItem
		var p []byte
		if err := rows.Scan(&it.TaskID, &it.TaskName, &p, &it.ContinueOnError, &it.ReleasedVersion); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(p, &it.Params)
		b.Items = append(b.Items, it)
	}
	return &b, rows.Err()
}

func (s *Service) Bundles(ctx context.Context) ([]Bundle, error) {
	rows, err := s.pool.Query(ctx, `SELECT b.id::text, b.name, b.folder, b.description, b.created_by, b.created_at, b.updated_at,
			(SELECT count(*) FROM task_bundle_item i WHERE i.bundle_id = b.id),
			(SELECT count(*) FROM task_bundle_item i WHERE i.bundle_id = b.id
				AND NOT EXISTS (SELECT 1 FROM task_version v WHERE v.task_id = i.task_id AND v.status = 'released'))
		FROM task_bundle b WHERE b.archived_at IS NULL ORDER BY lower(b.folder), lower(b.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Bundle{}
	for rows.Next() {
		var b Bundle
		var n int
		if err := rows.Scan(&b.ID, &b.Name, &b.Folder, &b.Description, &b.CreatedBy, &b.CreatedAt, &b.UpdatedAt, &n, &b.Unreleased); err != nil {
			return nil, err
		}
		b.Items = make([]BundleItem, n) // nur Anzahl für die Liste
		out = append(out, b)
	}
	return out, rows.Err()
}
