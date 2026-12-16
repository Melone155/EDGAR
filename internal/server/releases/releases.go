// Package releases verwaltet signierte Agent-Versionen und ihre Freigabe.
package releases

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/release"
	"github.com/Melone155/EDGAR/internal/server/audit"
)

var (
	ErrNoKeys     = errors.New("keine Update-Schlüssel konfiguriert (EDGAR_UPDATE_PUBLIC_KEYS)")
	ErrMismatch   = errors.New("Datei passt nicht zur Signatur (Prüfsumme oder Größe abweichend)")
	ErrDuplicate  = errors.New("diese Version ist für Betriebssystem/Architektur bereits vorhanden")
	ErrNotFound   = errors.New("Version nicht gefunden")
	ErrInUse      = errors.New("freigegebene Versionen können nicht gelöscht werden (zuerst Freigabe zurücknehmen)")
	ErrBadRollout = errors.New("Freigabe muss none, test oder all sein")
)

const (
	ActionUploaded = "agent_release.uploaded"
	ActionRollout  = "agent_release.rollout"
	ActionDeleted  = "agent_release.deleted"
	ActionResult   = "agent_update.result"
)

type Release struct {
	ID         string     `json:"id"`
	Version    string     `json:"version"`
	OS         string     `json:"os"`
	Arch       string     `json:"arch"`
	Format     string     `json:"format"`
	FileName   string     `json:"fileName"`
	SHA256     string     `json:"sha256"`
	Size       int64      `json:"size"`
	KeyID      string     `json:"keyId"`
	UploadedBy string     `json:"uploadedBy"`
	UploadedAt time.Time  `json:"uploadedAt"`
	Rollout    string     `json:"rollout"`
	RolloutAt  *time.Time `json:"rolloutChangedAt"`

	Signed release.Signed `json:"-"`
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	dir   string
	keys  []ed25519.PublicKey
}

// New: dir ist das Ablageverzeichnis (beschreibbares Volume).
func New(pool *pgxpool.Pool, a *audit.Log, dir string, keys []ed25519.PublicKey) (*Service, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("Ablage für Agent-Versionen %s: %w", dir, err)
	}
	return &Service{pool: pool, audit: a, dir: dir, keys: keys}, nil
}

// KeysConfigured meldet, ob Uploads möglich sind.
func (s *Service) KeysConfigured() bool { return len(s.keys) > 0 }

// Path liefert den Ablagepfad einer Version.
func (s *Service) Path(r *Release) string { return filepath.Join(s.dir, r.SHA256+"."+r.Format) }

// Upload prüft Signatur, Prüfsumme und Größe und legt die Version ab.
// Die Datei wird gestreamt (keine vollständige Kopie im Speicher).
func (s *Service) Upload(ctx context.Context, actor audit.Actor, signed release.Signed, file io.Reader) (*Release, error) {
	if len(s.keys) == 0 {
		return nil, ErrNoKeys
	}
	m, err := release.Verify(signed, s.keys)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(s.dir, "upload-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(file, m.Size+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return nil, ErrMismatch
	}
	r := &Release{Version: m.Version, OS: m.OS, Arch: m.Arch, Format: m.Format, FileName: m.File, SHA256: m.SHA256,
		Size: m.Size, KeyID: signed.KeyID, UploadedBy: actor.Name, Rollout: "none", Signed: signed}
	if err := os.Rename(tmp.Name(), s.Path(r)); err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO agent_release (version, os, arch, format, file_name, sha256, size, signed_payload, signature, key_id, uploaded_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id::text, uploaded_at`,
			r.Version, r.OS, r.Arch, r.Format, r.FileName, r.SHA256, r.Size, signed.Payload, signed.Signature, signed.KeyID, r.UploadedBy).Scan(&r.ID, &r.UploadedAt)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrDuplicate
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionUploaded, audit.Target{Type: "agent_release", ID: r.ID},
			map[string]any{"version": r.Version, "os": r.OS, "arch": r.Arch, "sha256": r.SHA256, "schluessel": r.KeyID})
	})
	if err != nil {
		if !errors.Is(err, ErrDuplicate) {
			return nil, err
		}
		// Datei gehört ggf. zu einer bestehenden Version mit gleichem Hash – nicht löschen.
		return nil, err
	}
	return r, nil
}

const cols = `id::text, version, os, arch, format, file_name, sha256, size, key_id, uploaded_by, uploaded_at, rollout, rollout_changed_at, signed_payload, signature`

func scan(row pgx.Row) (*Release, error) {
	var r Release
	err := row.Scan(&r.ID, &r.Version, &r.OS, &r.Arch, &r.Format, &r.FileName, &r.SHA256, &r.Size, &r.KeyID, &r.UploadedBy,
		&r.UploadedAt, &r.Rollout, &r.RolloutAt, &r.Signed.Payload, &r.Signed.Signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	r.Signed.KeyID = r.KeyID
	return &r, err
}

func (s *Service) List(ctx context.Context) ([]*Release, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+cols+" FROM agent_release ORDER BY uploaded_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Release{}
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) Get(ctx context.Context, id string) (*Release, error) {
	return scan(s.pool.QueryRow(ctx, "SELECT "+cols+" FROM agent_release WHERE id::text = $1", id))
}

// SetRollout ändert die Freigabe (none | test | all).
func (s *Service) SetRollout(ctx context.Context, actor audit.Actor, id, rollout string) error {
	if rollout != "none" && rollout != "test" && rollout != "all" {
		return ErrBadRollout
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ver string
		err := tx.QueryRow(ctx, "UPDATE agent_release SET rollout = $2, rollout_changed_at = now() WHERE id::text = $1 RETURNING version", id, rollout).Scan(&ver)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionRollout, audit.Target{Type: "agent_release", ID: id}, map[string]string{"version": ver, "freigabe": rollout})
	})
}

// Delete entfernt eine nicht freigegebene Version samt Datei.
func (s *Service) Delete(ctx context.Context, actor audit.Actor, id string) error {
	r, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if r.Rollout != "none" {
		return ErrInUse
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM agent_release WHERE id::text = $1", id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionDeleted, audit.Target{Type: "agent_release", ID: id}, map[string]string{"version": r.Version})
	})
	if err != nil {
		return err
	}
	var others int
	_ = s.pool.QueryRow(ctx, "SELECT count(*) FROM agent_release WHERE sha256 = $1", r.SHA256).Scan(&others)
	if others == 0 {
		_ = os.Remove(s.Path(r))
	}
	return nil
}

// Offer liefert die neueste freigegebene Version, die für ein Gerät in
// Frage kommt und neuer als seine aktuelle ist (nil = keine).
func (s *Service) Offer(ctx context.Context, osName, arch, current, ring string) (*Release, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+cols+` FROM agent_release
		WHERE os = $1 AND arch = $2 AND (rollout = 'all' OR (rollout = 'test' AND $3 = 'test'))`, osName, arch, ring)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var best *Release
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		if release.Newer(r.Version, current) && (best == nil || release.Newer(r.Version, best.Version)) {
			best = r
		}
	}
	return best, rows.Err()
}
