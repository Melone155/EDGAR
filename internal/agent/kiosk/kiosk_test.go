package kiosk

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/kioskipc"
)

type fakeBackend struct {
	mu      sync.Mutex
	online  bool
	err     error
	calls   []string // Benutzer je Start
	nextID  int
	catalog *agentproto.KioskCatalog
}

func (f *fakeBackend) KioskCatalog(ctx context.Context, known string) (*agentproto.KioskCatalog, error) {
	if f.catalog != nil && f.catalog.Version == known {
		return nil, nil
	}
	return f.catalog, nil
}

func (f *fakeBackend) KioskRun(ctx context.Context, entryID, user string) (*agentproto.KioskRunResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.calls = append(f.calls, user)
	f.nextID++
	return &agentproto.KioskRunResponse{ExecutionID: "exec-" + string(rune('0'+f.nextID)), TaskName: "T"}, nil
}

func (f *fakeBackend) Online() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.online }

func catalog(ids ...string) *agentproto.KioskCatalog {
	c := &agentproto.KioskCatalog{Version: strings.Join(ids, ","), Categories: []agentproto.KioskCategory{{ID: "c", Name: agentproto.I18n{DE: "K"}}}}
	for _, id := range ids {
		c.Categories[0].Entries = append(c.Categories[0].Entries, agentproto.KioskEntry{ID: id, Name: agentproto.I18n{DE: id}})
	}
	return c
}

func code(err error) string {
	var e *kioskipc.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type recorder struct {
	mu sync.Mutex
	ps []kioskipc.Progress
}

func (r *recorder) emit(p kioskipc.Progress) { r.mu.Lock(); r.ps = append(r.ps, p); r.mu.Unlock() }
func (r *recorder) last() kioskipc.Progress {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ps[len(r.ps)-1]
}

func newKiosk(t *testing.T, ids ...string) (*Kiosk, *fakeBackend) {
	b := &fakeBackend{online: true, catalog: catalog(ids...)}
	k := &Kiosk{Backend: b, CacheFile: t.TempDir() + "/c.json"}
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return k, b
}

var anna = kioskipc.Peer{User: "S-1-5-21-1", UserName: `FIRMA\anna`, Session: 2}

func TestRunProgressAndBusy(t *testing.T) {
	k, b := newKiosk(t, "a", "b")
	rec := &recorder{}
	id, err := k.Run(context.Background(), anna, "a", rec.emit)
	if err != nil || id != "exec-1" || b.calls[0] != `FIRMA\anna` {
		t.Fatalf("Start: %q %v %v", id, err, b.calls)
	}
	if _, err := k.Run(context.Background(), anna, "a", rec.emit); code(err) != kioskipc.ErrCodeBusy {
		t.Fatalf("Doppelstart: %v", err)
	}
	k.Observe(agentexec.RunEvent{ExecutionID: id, Type: "start", StepsTotal: 2})
	k.Observe(agentexec.RunEvent{ExecutionID: id, Type: "step", StepsTotal: 2, StepsDone: 1, StepLabel: "MSI installieren"})
	if p := rec.last(); p.Percent != 50 || !strings.Contains(p.Message.DE, "Schritt 2 von 2: MSI installieren") {
		t.Fatalf("Schritt: %+v", p)
	}
	k.Observe(agentexec.RunEvent{ExecutionID: id, Type: "done", Status: "failed", Message: "Exit-Code 1603"})
	p := rec.last()
	if p.State != kioskipc.StateFailed || p.Percent != 50 || !strings.Contains(p.Message.DE, "1603") || !strings.Contains(p.Message.EN, "contact IT") {
		t.Fatalf("Fehler: %+v", p)
	}
	// nach dem Ende wieder startbar
	if _, err := k.Run(context.Background(), anna, "a", rec.emit); err != nil {
		t.Fatalf("Neustart: %v", err)
	}
}

func TestEarlyEventsAreReplayed(t *testing.T) {
	k, b := newKiosk(t, "a")
	rec := &recorder{}
	// Meldung trifft ein, während der Start noch auf die Server-Antwort wartet
	b.mu.Lock()
	b.err = nil
	b.mu.Unlock()
	k.mu.Lock()
	k.runs, k.busy, k.starts, k.early = map[string]*run{}, map[string]string{"x": "pending"}, map[string][]time.Time{}, map[string][]agentexec.RunEvent{}
	k.mu.Unlock()
	k.Observe(agentexec.RunEvent{ExecutionID: "exec-1", Type: "done", Status: "succeeded"})
	k.mu.Lock()
	delete(k.busy, "x")
	k.mu.Unlock()
	if _, err := k.Run(context.Background(), anna, "a", rec.emit); err != nil {
		t.Fatal(err)
	}
	if p := rec.last(); p.State != kioskipc.StateSucceeded || p.Percent != 100 {
		t.Fatalf("nachgereichte Meldung: %+v", p)
	}
}

func TestRejections(t *testing.T) {
	k, b := newKiosk(t, "a", "b", "c", "d", "e")
	ctx := context.Background()
	rec := &recorder{}
	if _, err := k.Run(ctx, anna, "nicht-im-katalog", rec.emit); code(err) != kioskipc.ErrCodeNotFound {
		t.Errorf("unbekannt: %v", err)
	}
	b.online = false
	if _, err := k.Run(ctx, anna, "a", rec.emit); code(err) != kioskipc.ErrCodeOffline {
		t.Errorf("offline: %v", err)
	}
	b.online = true
	b.err = client.ErrKioskUnavailable
	if _, err := k.Run(ctx, anna, "a", rec.emit); code(err) != kioskipc.ErrCodeNotFound {
		t.Errorf("vom Server abgelehnt: %v", err)
	}
	b.err = client.ErrKioskRateLimited
	if _, err := k.Run(ctx, anna, "a", rec.emit); code(err) != kioskipc.ErrCodeRateLimited {
		t.Errorf("Server-Ratenbegrenzung: %v", err)
	}
	b.err = nil
	// höchstens 3 gleichzeitig je Gerät
	for _, id := range []string{"a", "b", "c"} {
		if _, err := k.Run(ctx, anna, id, rec.emit); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if _, err := k.Run(ctx, anna, "d", rec.emit); code(err) != kioskipc.ErrCodeRateLimited {
		t.Errorf("gleichzeitige: %v", err)
	}
	// je Benutzer höchstens 10 Starts pro Minute (Fehlversuche oben zählen mit)
	bert := kioskipc.Peer{User: "S-1-5-21-2", Session: 3}
	k.mu.Lock()
	k.runs = map[string]*run{}
	k.busy = map[string]string{}
	k.starts[bert.User] = make([]time.Time, maxStartsPerUser)
	for i := range k.starts[bert.User] {
		k.starts[bert.User][i] = time.Now()
	}
	k.mu.Unlock()
	if _, err := k.Run(ctx, bert, "e", rec.emit); code(err) != kioskipc.ErrCodeRateLimited {
		t.Errorf("Benutzer-Ratenbegrenzung: %v", err)
	}
	if _, err := k.Run(ctx, anna, "e", rec.emit); err != nil {
		t.Errorf("anderer Benutzer betroffen: %v", err)
	}
}

func TestCatalogCacheAndAuthorize(t *testing.T) {
	k, _ := newKiosk(t, "a")
	k2 := &Kiosk{Backend: &fakeBackend{}, CacheFile: k.CacheFile}
	k2.Load() // ohne Server: zwischengespeicherter Katalog
	c, _ := k2.Catalog(context.Background(), anna)
	if len(c.Categories) != 1 || c.Version != "a" {
		t.Fatalf("Zwischenspeicher: %+v", c)
	}
	if err := Authorize(kioskipc.Peer{Session: 1}); err == nil {
		t.Error("Peer ohne Benutzer zugelassen")
	}
	if runtime.GOOS == "windows" {
		if err := Authorize(kioskipc.Peer{User: "S-1-5-18", Session: 0}); err == nil {
			t.Error("Sitzung 0 (Dienste) zugelassen")
		}
	}
	if err := Authorize(anna); err != nil {
		t.Errorf("normaler Benutzer abgelehnt: %v", err)
	}
}
