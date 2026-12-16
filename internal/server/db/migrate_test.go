package db_test

import (
	"context"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/db"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

func TestMigrateIsIdempotent(t *testing.T) {
	pool := pgtest.New(t) // bereits einmal migriert
	ctx := context.Background()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("zweiter Lauf: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migration").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("keine Migration eingetragen")
	}
}

func TestMigrateDetectsChangedMigration(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "UPDATE schema_migration SET checksum = 'manipuliert' WHERE version = 1"); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err == nil {
		t.Fatal("veränderte Migration wurde nicht erkannt")
	}
}

func TestMigrateRejectsUnknownNewerVersion(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migration(version, name, checksum) VALUES (9999, 'zukunft', 'x')"); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err == nil {
		t.Fatal("unbekannte neuere Migration wurde nicht erkannt")
	}
}
