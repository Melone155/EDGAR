// Package pgtest startet für Tests eine temporäre PostgreSQL (nur
// localhost, freier Port, Daten im Temp-Verzeichnis) und legt pro Test eine
// eigene, frisch migrierte Datenbank an.
//
// Verwendung in einem Paket:
//
//	func TestMain(m *testing.M) { pgtest.Main(m) }
//	func TestX(t *testing.T)    { pool := pgtest.New(t) ... }
//
// Ist EDGAR_TEST_DB_URL gesetzt (z. B. in CI mit eigenem Container),
// wird diese Instanz statt der eingebetteten genutzt.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/db"
)

var adminURL string // Verbindung zur Verwaltungsdatenbank "postgres"

// Main startet die Test-Datenbank, führt die Tests aus und räumt auf.
func Main(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	if u := os.Getenv("EDGAR_TEST_DB_URL"); u != "" {
		adminURL = u
		return m.Run()
	}
	port, err := freePort()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pgtest:", err)
		return 1
	}
	base := filepath.Join(os.TempDir(), fmt.Sprintf("edgar-pgtest-%d", os.Getpid()))
	cache, _ := os.UserCacheDir()
	pw := randHex(16)
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V17).
		Port(uint32(port)).
		Username("edgar_test").
		Password(pw).
		Database("postgres").
		RuntimePath(filepath.Join(base, "runtime")).
		DataPath(filepath.Join(base, "data")).
		BinariesPath(filepath.Join(base, "bin")).
		CachePath(filepath.Join(cache, "edgar-pgtest")).
		StartParameters(map[string]string{"listen_addresses": "127.0.0.1", "fsync": "off"}).
		StartTimeout(60 * time.Second).
		Logger(io.Discard))
	// Mehrere Testpakete laufen parallel und teilen sich den Binär-Cache:
	// Herunterladen/Entpacken per Sperrdatei serialisieren.
	unlock := lockFile(filepath.Join(cache, "edgar-pgtest", ".lock"))
	err = pg.Start()
	unlock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pgtest: Start fehlgeschlagen:", err)
		os.RemoveAll(base)
		return 1
	}
	adminURL = fmt.Sprintf("postgres://edgar_test:%s@127.0.0.1:%d/postgres?sslmode=disable", pw, port)
	code := m.Run()
	if err := pg.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "pgtest: Stop fehlgeschlagen:", err)
	}
	os.RemoveAll(base)
	return code
}

// New legt eine frische, migrierte Datenbank an und liefert einen Pool.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if adminURL == "" {
		t.Fatal("pgtest.Main fehlt in TestMain")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	name := "t_" + randHex(6)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(adminURL)
	u.Path = "/" + name
	pool, err := db.Open(ctx, u.String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		a, err := pgxpool.New(context.Background(), adminURL)
		if err == nil {
			a.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			a.Close()
		}
	})
	return pool
}

// lockFile wartet, bis die Sperrdatei angelegt werden kann. Sperren, die
// älter als 5 Minuten sind (abgestürzter Lauf), werden übernommen.
func lockFile(path string) (unlock func()) {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	deadline := time.Now().Add(3 * time.Minute)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }
		}
		if fi, serr := os.Stat(path); serr == nil && time.Since(fi.ModTime()) > 5*time.Minute {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return func() {} // ohne Sperre weiter; schlimmstenfalls wie bisher
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
