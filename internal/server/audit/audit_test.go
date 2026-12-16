package audit_test

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var key = bytes.Repeat([]byte{7}, 32)

var admin = audit.Actor{Type: "admin", ID: "u1", Name: "anna", IP: "10.0.0.5"}

func fill(t *testing.T, l *audit.Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		err := l.Write(context.Background(), admin, audit.ActionLoginSuccess, audit.Target{Type: "admin_user", ID: "u1"},
			map[string]any{"methode": "local", "nr": i, "groß": 12345678901234567, "text": "<a&b>"})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func mustVerify(t *testing.T, l *audit.Log) audit.VerifyResult {
	t.Helper()
	r, err := l.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestChainVerifies(t *testing.T) {
	pool := pgtest.New(t)
	l := audit.New(pool, key)
	fill(t, l, 5)
	if r := mustVerify(t, l); !r.OK || r.Entries != 5 {
		t.Fatalf("Prüfung: %+v", r)
	}
}

func TestConcurrentWritesKeepChain(t *testing.T) {
	pool := pgtest.New(t)
	l := audit.New(pool, key)
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if err := l.Write(context.Background(), admin, audit.ActionSettingChanged, audit.Target{}, nil); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if r := mustVerify(t, l); !r.OK || r.Entries != 50 {
		t.Fatalf("Prüfung: %+v", r)
	}
}

func TestUpdateAndDeleteAreBlocked(t *testing.T) {
	pool := pgtest.New(t)
	l := audit.New(pool, key)
	fill(t, l, 1)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "UPDATE audit_log SET actor_name = 'mallory'"); err == nil {
		t.Error("UPDATE war möglich")
	}
	if _, err := pool.Exec(ctx, "DELETE FROM audit_log"); err == nil {
		t.Error("DELETE war möglich")
	}
}

// Ein Angreifer mit Datenbankrechten schaltet den Schutz-Trigger ab.
func tamper(t *testing.T, sql string) audit.VerifyResult {
	t.Helper()
	pool := pgtest.New(t)
	l := audit.New(pool, key)
	fill(t, l, 5)
	ctx := context.Background()
	for _, s := range []string{"ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update", sql} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	return mustVerify(t, l)
}

func TestDetectsModifiedEntry(t *testing.T) {
	r := tamper(t, "UPDATE audit_log SET actor_name = 'mallory' WHERE seq = 3")
	if r.OK || r.BrokenAt != 3 {
		t.Fatalf("Änderung nicht erkannt: %+v", r)
	}
}

func TestDetectsModifiedDetails(t *testing.T) {
	r := tamper(t, `UPDATE audit_log SET details = details || '{"methode":"oidc"}' WHERE seq = 2`)
	if r.OK || r.BrokenAt != 2 {
		t.Fatalf("Änderung nicht erkannt: %+v", r)
	}
}

func TestDetectsDeletedEntry(t *testing.T) {
	r := tamper(t, "DELETE FROM audit_log WHERE seq = 4")
	if r.OK || r.BrokenAt != 5 {
		t.Fatalf("Löschung nicht erkannt: %+v", r)
	}
}

func TestDetectsForgedChainWithoutKey(t *testing.T) {
	// Angreifer kopiert Eintrag 5 als neuen Eintrag 6 mit korrektem
	// Vorgänger-Hash, kann aber den HMAC ohne Master-Key nicht berechnen.
	r := tamper(t, `INSERT INTO audit_log (seq, ts, actor_type, actor_id, actor_name, action, target_type, target_id, details, client_ip, prev_hash, hash)
		SELECT 6, ts, actor_type, actor_id, 'mallory', action, target_type, target_id, details, client_ip, hash, hash FROM audit_log WHERE seq = 5`)
	if r.OK || r.BrokenAt != 6 {
		t.Fatalf("Fälschung nicht erkannt: %+v", r)
	}
}

func TestWrongKeyFailsVerification(t *testing.T) {
	pool := pgtest.New(t)
	fill(t, audit.New(pool, key), 2)
	other := audit.New(pool, bytes.Repeat([]byte{8}, 32))
	if r := mustVerify(t, other); r.OK {
		t.Fatal("Prüfung mit falschem Schlüssel war erfolgreich")
	}
}
