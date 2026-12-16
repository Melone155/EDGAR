// Package repo ist das Datei-Repository für Aufgaben (Installationsdateien,
// Skripte …). Dateien werden inhaltsadressiert unter ihrem SHA-256
// abgelegt: gleiche Dateien liegen nur einmal vor, und der Dateiname kann
// keinen Pfad enthalten (kein Path Traversal möglich).
package repo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
)

var (
	ErrNotFound = errors.New("Datei nicht gefunden")
	ErrInUse    = errors.New("die Datei wird von einer Aufgabenversion verwendet")
	ErrBadName  = errors.New("Dateiname ungültig")
)

const (
	ActionUploaded = "repo.file_uploaded"
	ActionDeleted  = "repo.file_deleted"
	// MaxFileSize begrenzt eine einzelne Datei.
	MaxFileSize = 8 << 30
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type File struct {
	SHA256      string    `json:"sha256"`
	Name        string    `json:"name"`
	Folder      string    `json:"folder"`
	Size        int64     `json:"size"`
	Description string    `json:"description"`
	UploadedBy  string    `json:"uploadedBy"`
	UploadedAt  time.Time `json:"uploadedAt"`
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	dir   string
}

func New(pool *pgxpool.Pool, a *audit.Log, dir string) (*Service, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("Repository-Ordner %s: %w", dir, err)
	}
	return &Service{pool: pool, audit: a, dir: dir}, nil
}

// Path liefert den Ablagepfad; sha muss geprüft sein.
func (s *Service) Path(sha string) (string, error) {
	if !shaRe.MatchString(sha) {
		return "", ErrNotFound
	}
	return filepath.Join(s.dir, sha), nil
}

func cleanName(n string) (string, error) {
	n = strings.TrimSpace(filepath.Base(strings.ReplaceAll(n, "\\", "/")))
	if n == "" || n == "." || n == "/" || len(n) > 200 || strings.ContainsAny(n, "<>:\"|?*\x00") {
		return "", ErrBadName
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f { // Steuerzeichen (z. B. Zeilenumbrüche) – auch im Download-Header
			return "", ErrBadName
		}
	}
	return n, nil
}

// Upload speichert eine Datei (gestreamt). Existiert der Inhalt bereits,
// wird nur der Eintrag zurückgegeben.
func (s *Service) Upload(ctx context.Context, actor audit.Actor, name, folder, description string, r io.Reader) (*File, error) {
	name, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	folder = strings.Trim(strings.TrimSpace(folder), "/")
	if len(folder) > 200 || len(description) > 1000 {
		return nil, fmt.Errorf("Ordner oder Beschreibung zu lang")
	}
	tmp, err := os.CreateTemp(s.dir, "upload-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, MaxFileSize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n > MaxFileSize {
		return nil, fmt.Errorf("Datei zu groß (max. %d GB)", MaxFileSize>>30)
	}
	sha := hex.EncodeToString(h.Sum(nil))
	if existing, err := s.Get(ctx, sha); err == nil {
		return existing, nil
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.dir, sha)); err != nil {
		return nil, err
	}
	f := &File{SHA256: sha, Name: name, Folder: folder, Size: n, Description: strings.TrimSpace(description), UploadedBy: actor.Name}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO repo_file (sha256, name, folder, size, description, uploaded_by) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (sha256) DO UPDATE SET sha256 = EXCLUDED.sha256 RETURNING uploaded_at`,
			f.SHA256, f.Name, f.Folder, f.Size, f.Description, f.UploadedBy).Scan(&f.UploadedAt); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionUploaded, audit.Target{Type: "repo_file", ID: sha}, map[string]any{"name": name, "groesse": n})
	})
	return f, err
}

func (s *Service) Get(ctx context.Context, sha string) (*File, error) {
	var f File
	err := s.pool.QueryRow(ctx, "SELECT sha256, name, folder, size, description, uploaded_by, uploaded_at FROM repo_file WHERE sha256 = $1", sha).
		Scan(&f.SHA256, &f.Name, &f.Folder, &f.Size, &f.Description, &f.UploadedBy, &f.UploadedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &f, err
}

func (s *Service) List(ctx context.Context) ([]File, error) {
	rows, err := s.pool.Query(ctx, "SELECT sha256, name, folder, size, description, uploaded_by, uploaded_at FROM repo_file ORDER BY lower(folder), lower(name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []File{}
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.SHA256, &f.Name, &f.Folder, &f.Size, &f.Description, &f.UploadedBy, &f.UploadedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Delete entfernt eine Datei, die von keiner nicht archivierten Version genutzt wird.
func (s *Service) Delete(ctx context.Context, actor audit.Actor, sha string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var used int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM task_version WHERE $1 = ANY(files) AND status <> 'archived'", sha).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return ErrInUse
		}
		var name string
		err := tx.QueryRow(ctx, "DELETE FROM repo_file WHERE sha256 = $1 RETURNING name", sha).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionDeleted, audit.Target{Type: "repo_file", ID: sha}, map[string]string{"name": name})
	})
	if err == nil {
		_ = os.Remove(filepath.Join(s.dir, sha))
	}
	return err
}
