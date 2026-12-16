package db

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLockID: fester Schlüssel für pg_advisory_lock, damit bei mehreren
// gleichzeitig startenden Containern nur einer migriert.
const migrationLockID = 0x706c6174666f726d // "platform"

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

type migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("Migrationsdatei mit ungültigem Namen: %s", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("Migrationsversion %d doppelt (%s, %s)", v, prev, e.Name())
		}
		seen[v] = e.Name()
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out = append(out, migration{Version: v, Name: m[2], SQL: string(b), Checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// SchemaStatus vergleicht nur lesend die angewendeten mit den bekannten
// Migrationen (für die Wiederherstellungsprüfung).
type SchemaStatus struct {
	Applied int      // angewendete Migrationen
	Latest  int      // höchste bekannte Version dieser Programmversion
	Pending []string // bekannt, aber nicht angewendet
	Unknown []int    // angewendet, aber dieser Programmversion unbekannt (Datenbank neuer als Programm)
	Changed []string // angewendet, aber Datei seitdem verändert
}

func Status(ctx context.Context, pool *pgxpool.Pool) (SchemaStatus, error) {
	var st SchemaStatus
	migs, err := loadMigrations()
	if err != nil {
		return st, err
	}
	applied := map[int]string{}
	rows, err := pool.Query(ctx, "SELECT version, checksum FROM schema_migration")
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			rows.Close()
			return st, err
		}
		applied[v] = sum
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}
	st.Applied = len(applied)
	known := map[int]bool{}
	for _, m := range migs {
		known[m.Version] = true
		st.Latest = max(st.Latest, m.Version)
		sum, ok := applied[m.Version]
		switch {
		case !ok:
			st.Pending = append(st.Pending, fmt.Sprintf("%04d_%s", m.Version, m.Name))
		case sum != m.Checksum:
			st.Changed = append(st.Changed, fmt.Sprintf("%04d_%s", m.Version, m.Name))
		}
	}
	for v := range applied {
		if !known[v] {
			st.Unknown = append(st.Unknown, v)
		}
	}
	sort.Ints(st.Unknown)
	return st, nil
}

// Migrate bringt das Schema auf den neuesten Stand. Migrationen laufen nur
// vorwärts, jede in einer eigenen Transaktion. Wurde eine bereits
// angewendete Migrationsdatei nachträglich verändert, bricht Migrate ab.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	migs, err := loadMigrations()
	if err != nil {
		return err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(migrationLockID)); err != nil {
		return fmt.Errorf("Migrationssperre: %w", err)
	}
	defer conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", int64(migrationLockID))

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migration (
		version    integer PRIMARY KEY,
		name       text NOT NULL,
		checksum   text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}

	applied := map[int]string{}
	rows, err := conn.Query(ctx, "SELECT version, checksum FROM schema_migration")
	if err != nil {
		return err
	}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			rows.Close()
			return err
		}
		applied[v] = sum
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	known := map[int]bool{}
	for _, m := range migs {
		known[m.Version] = true
		if sum, ok := applied[m.Version]; ok {
			if sum != m.Checksum {
				return fmt.Errorf("Migration %04d_%s wurde nach dem Anwenden verändert (Prüfsumme weicht ab)", m.Version, m.Name)
			}
			continue
		}
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, m.SQL); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migration(version, name, checksum) VALUES ($1,$2,$3)", m.Version, m.Name, m.Checksum)
			return err
		}); err != nil {
			return fmt.Errorf("Migration %04d_%s: %w", m.Version, m.Name, err)
		}
		slog.Info("Migration angewendet", "version", m.Version, "name", m.Name)
	}
	for v := range applied {
		if !known[v] {
			return fmt.Errorf("Datenbank hat Migration %04d, die diese Programmversion nicht kennt (ältere Version gestartet?)", v)
		}
	}
	return nil
}
