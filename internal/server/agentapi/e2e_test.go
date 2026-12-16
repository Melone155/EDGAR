package agentapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/config"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/agentapi"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var admin = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

type env struct {
	srv   *agentapi.Server
	ts    *httptest.Server
	dev   *devices.Service
	hub   *agentapi.Hub
	ca    *pki.CA
	audit *audit.Log
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{4}, 32)
	a := audit.New(pool, key)
	ca, err := pki.LoadOrCreate(context.Background(), pool, key)
	if err != nil {
		t.Fatal(err)
	}
	dev := devices.NewService(pool, a, ca)
	hub := agentapi.NewHub()
	dev.OnRevoke = hub.Disconnect
	srv := &agentapi.Server{Devices: dev, Hub: hub, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Hosts: []string{"127.0.0.1"}}
	tlsCfg, err := srv.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return &env{srv: srv, ts: ts, dev: dev, hub: hub, ca: ca, audit: a}
}

type agent struct {
	c          *client.Client
	inventoryN atomic.Int32
}

func (e *env) newAgent(t *testing.T, caPEM, machineID string) *agent {
	t.Helper()
	store := &config.Store{Dir: t.TempDir(), SkipACL: true}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBootstrap(&config.Bootstrap{ServerURL: e.ts.URL, CA: caPEM}); err != nil {
		t.Fatal(err)
	}
	a := &agent{}
	a.c = &client.Client{
		Store: store,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Info: func() agentproto.DeviceInfo {
			return agentproto.DeviceInfo{Hostname: "PC-TEST-01", OSFamily: "windows", OSName: "Windows 11 Pro", OSVersion: "10.0.26100", Arch: "amd64", AgentVersion: "0.1.0-test", MachineID: machineID}
		},
		Inventory: func(ctx context.Context) (json.RawMessage, error) {
			n := a.inventoryN.Add(1)
			return json.RawMessage(`{"lauf":` + string(rune('0'+n)) + `}`), nil
		},
	}
	return a
}

func (e *env) token(t *testing.T, uses int) string {
	t.Helper()
	tok, _, err := e.dev.CreateToken(context.Background(), admin, "Test", time.Hour, uses)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("Zeitüberschreitung: %s", what)
}

func TestEnrollConnectInventoryRevoke(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok := e.token(t, 1)
	a := e.newAgent(t, e.ca.CertPEM, "machine-1")

	id, err := a.c.Enroll(ctx, tok)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	// Token ist aufgebraucht (max. 1 Nutzung).
	if _, err := e.newAgent(t, e.ca.CertPEM, "machine-2").c.Enroll(ctx, tok); err == nil || !strings.Contains(err.Error(), "ungültig") {
		t.Fatalf("aufgebrauchtes Token akzeptiert: %v", err)
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go a.c.Run(runCtx)
	waitFor(t, "Agent online", func() bool { return e.hub.Online(id) })
	waitFor(t, "erstes Inventar", func() bool { inv, _, _ := e.dev.Inventory(ctx, id); return inv != nil })

	d, err := e.dev.Get(ctx, id)
	if err != nil || d.Hostname != "PC-TEST-01" || d.LastSeenAt == nil || d.AgentVersion != "0.1.0-test" {
		t.Fatalf("Gerät: %+v %v", d, err)
	}

	// Inventar auf Anforderung
	before := a.inventoryN.Load()
	if !e.hub.Send(id, agentproto.Envelope{Type: agentproto.TypeInventoryRequest}) {
		t.Fatal("Senden an Agent fehlgeschlagen")
	}
	waitFor(t, "Inventar auf Anforderung", func() bool { return a.inventoryN.Load() > before })

	// Widerruf trennt sofort; Wiederverbindung wird abgewiesen.
	if err := e.dev.Revoke(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "Agent getrennt", func() bool { return !e.hub.Online(id) })
	time.Sleep(3 * time.Second) // Agent versucht in dieser Zeit neu zu verbinden
	if e.hub.Online(id) {
		t.Fatal("widerrufenes Gerät wieder verbunden")
	}
	if r, _ := e.audit.Verify(ctx); !r.OK || r.Entries < 3 {
		t.Fatalf("Audit: %+v", r)
	}
}

func TestEnrollWithWrongToken(t *testing.T) {
	e := newEnv(t)
	_, err := e.newAgent(t, e.ca.CertPEM, "m").c.Enroll(context.Background(), "pt_falsch")
	if err == nil || !strings.Contains(err.Error(), "ungültig") {
		t.Fatalf("%v", err)
	}
}

func TestAgentRejectsForeignServer(t *testing.T) {
	e := newEnv(t)
	// Agent kennt eine andere CA (z. B. gefälschter Server) -> TLS schlägt fehl.
	other := newEnv(t)
	_, err := e.newAgent(t, other.ca.CertPEM, "m").c.Enroll(context.Background(), e.token(t, 1))
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("fremder Server akzeptiert: %v", err)
	}
}

func TestReinstallReplacesOldDevice(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok := e.token(t, 2)
	id1, err := e.newAgent(t, e.ca.CertPEM, "machine-X").c.Enroll(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := e.newAgent(t, e.ca.CertPEM, "machine-X").c.Enroll(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatal("gleiche ID")
	}
	d1, _ := e.dev.Get(ctx, id1)
	d2, _ := e.dev.Get(ctx, id2)
	if d1.RevokedAt == nil || d2.RevokedAt != nil {
		t.Fatalf("alt widerrufen=%v neu widerrufen=%v", d1.RevokedAt != nil, d2.RevokedAt != nil)
	}
	list, _ := e.dev.List(ctx, false)
	if len(list) != 1 {
		t.Fatalf("%d aktive Geräte statt 1", len(list))
	}
}

// Ein gesperrtes Gerät kommt mit dem Installationspaket nicht zurück, bis der
// Administrator es zulässt. Eine Neuinstallation ohne Sperre bleibt möglich.
func TestBlockedDeviceCannotReenrollWithPackage(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok, err := e.dev.PackageToken(ctx, admin, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(machine string) (string, error) {
		return e.newAgent(t, e.ca.CertPEM, machine).c.Enroll(ctx, tok)
	}
	old, err := enroll("m-1")
	if err != nil {
		t.Fatal(err)
	}
	id, err := enroll("m-1")
	if err != nil {
		t.Fatalf("Neuinstallation: %v", err)
	}
	if d, _ := e.dev.Get(ctx, old); d.RevokedAt == nil || d.Blocked {
		t.Fatalf("ersetztes Gerät: %+v", d)
	}
	if err := e.dev.Revoke(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.dev.Get(ctx, id); !d.Blocked {
		t.Fatal("nicht als gesperrt vermerkt")
	}
	if _, err := enroll("m-1"); err == nil || !strings.Contains(err.Error(), "gesperrt") {
		t.Fatalf("gesperrtes Gerät registriert: %v", err)
	}
	if _, err := enroll("m-2"); err != nil {
		t.Fatalf("anderes Gerät: %v", err)
	}
	if err := e.dev.Unblock(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	if err := e.dev.Unblock(ctx, admin, id); !errors.Is(err, devices.ErrNotFound) {
		t.Errorf("zweimal zulassen: %v", err)
	}
	neu, err := enroll("m-1")
	if err != nil {
		t.Fatalf("nach Zulassung: %v", err)
	}
	// Nur ein nach der Sperre erzeugtes Token (z. B. OS-Deployment) hebt sie auf
	before := e.token(t, 5)
	if err := e.dev.Revoke(ctx, admin, neu); err != nil {
		t.Fatal(err)
	}
	if _, err := e.newAgent(t, e.ca.CertPEM, "m-1").c.Enroll(ctx, before); err == nil || !strings.Contains(err.Error(), "gesperrt") {
		t.Fatalf("älteres Token hebt die Sperre auf: %v", err)
	}
	if _, err := e.newAgent(t, e.ca.CertPEM, "m-1").c.Enroll(ctx, e.token(t, 1)); err != nil {
		t.Fatalf("Einzel-Token: %v", err)
	}
}

func TestEnrollLimitPerAddress(t *testing.T) {
	e := newEnv(t)
	e.srv.EnrollPerIP = 2
	for i := range 3 {
		_, err := e.newAgent(t, e.ca.CertPEM, "m").c.Enroll(context.Background(), "pt_falsch")
		if err == nil || strings.Contains(err.Error(), "zu viele") != (i == 2) {
			t.Fatalf("Versuch %d: %v", i, err)
		}
	}
}

func TestRenewIssuesNewCert(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, err := e.newAgent(t, e.ca.CertPEM, "m").c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	_, csr, _ := config.NewKeyAndCSR("x")
	pemCert, err := e.dev.Renew(ctx, id, csr, "127.0.0.1")
	if err != nil || !strings.Contains(pemCert, "BEGIN CERTIFICATE") {
		t.Fatalf("Renew: %v", err)
	}
	if _, err := e.dev.Renew(ctx, id, "kein csr", ""); err == nil {
		t.Fatal("ungültige CSR akzeptiert")
	}
}
