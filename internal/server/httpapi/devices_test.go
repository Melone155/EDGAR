package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

type fakeHub struct{ online map[string]bool }

func (f fakeHub) Online(id string) bool                      { return f.online[id] }
func (f fakeHub) Send(id string, _ agentproto.Envelope) bool { return f.online[id] }

// loginAdmin richtet einen Admin ein und meldet den Client vollständig an.
func loginAdmin(t *testing.T, c *client, svc *auth.Service) {
	t.Helper()
	code, _ := svc.PrepareSetupCode(context.Background())
	if st, m := c.do("POST", "/api/v1/setup", map[string]string{"code": code, "username": "anna", "password": testPW}, false); st != 201 {
		t.Fatalf("setup: %d %v", st, m)
	}
	c.do("POST", "/api/v1/auth/login", map[string]string{"username": "anna", "password": testPW}, false)
	_, m := c.do("POST", "/api/v1/auth/totp/begin", nil, true)
	if st, m := c.do("POST", "/api/v1/auth/totp/confirm", map[string]string{"code": totpNow(fmt.Sprint(m["secret"]))}, true); st != 200 {
		t.Fatalf("totp: %d %v", st, m)
	}
}

func TestDeviceAndTokenEndpoints(t *testing.T) {
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{6}, 32)
	a := audit.New(pool, key)
	svc, _ := auth.NewService(pool, a, key, time.Hour, 30*time.Minute)
	ca, err := pki.LoadOrCreate(context.Background(), pool, key)
	if err != nil {
		t.Fatal(err)
	}
	dev := devices.NewService(pool, a, ca)
	ts := httptest.NewUnstartedServer(nil)
	pub, _ := url.Parse("http://" + ts.Listener.Addr().String())
	srv := &Server{Cfg: &config.Config{PublicURL: pub, SessionTTL: time.Hour, IdleTimeout: 30 * time.Minute, AgentURL: "https://edgar.test:8443"},
		Pool: pool, Audit: a, Auth: svc, Devices: dev, Hub: fakeHub{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)

	anon := newClient(t, ts)
	if st, _ := anon.do("GET", "/api/v1/devices", nil, false); st != 401 {
		t.Fatalf("Geräteliste ohne Anmeldung: %d", st)
	}
	if st, _ := anon.do("GET", "/api/v1/agent/bootstrap", nil, false); st != 401 {
		t.Fatalf("Bootstrap ohne Anmeldung: %d", st)
	}

	c := newClient(t, ts)
	loginAdmin(t, c, svc)

	if st, m := c.do("POST", "/api/v1/enrollment-tokens", map[string]any{"description": "x", "validHours": 0, "maxUses": 1}, true); st != 400 {
		t.Fatalf("ungültige Gültigkeit: %d %v", st, m)
	}
	st, m := c.do("POST", "/api/v1/enrollment-tokens", map[string]any{"description": "Rollout", "validHours": 24, "maxUses": 5}, true)
	if st != 201 || !strings.HasPrefix(fmt.Sprint(m["token"]), "pt_") {
		t.Fatalf("Token anlegen: %d %v", st, m)
	}
	tok := fmt.Sprint(m["token"])
	st, m = c.do("GET", "/api/v1/enrollment-tokens", nil, false)
	b, _ := json.Marshal(m)
	if st != 200 || strings.Contains(string(b), tok) || !strings.Contains(string(b), "Rollout") {
		t.Fatalf("Tokenliste (Klartext darf nicht erscheinen): %d %s", st, b)
	}

	resp, err := c.hc.Get(ts.URL + "/api/v1/agent/bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	var boot map[string]string
	json.NewDecoder(resp.Body).Decode(&boot)
	resp.Body.Close()
	if boot["serverUrl"] != "https://edgar.test:8443" || !strings.Contains(boot["ca"], "BEGIN CERTIFICATE") || resp.Header.Get("X-CA-Fingerprint") != ca.Fingerprint() {
		t.Fatalf("Bootstrap: %v", boot)
	}

	// Gerät direkt über den Dienst registrieren, dann über die API ansehen und sperren.
	_, csrPEM := mustCSR(t)
	er, err := dev.Enroll(context.Background(), agentproto.EnrollRequest{ProtocolVersion: agentproto.Version, Token: tok, CSR: csrPEM,
		Device: agentproto.DeviceInfo{Hostname: "PC-1", OSFamily: "windows", OSName: "Windows 11 Pro"}}, "10.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if st, m := c.do("GET", "/api/v1/devices", nil, false); st != 200 || len(m["items"].([]any)) != 1 {
		t.Fatalf("Geräteliste: %d %v", st, m)
	}
	if st, _ := c.do("POST", "/api/v1/devices/"+er.DeviceID+"/inventory", nil, true); st != 409 {
		t.Fatalf("Inventar bei offline-Gerät: %d", st)
	}
	if st, _ := c.do("POST", "/api/v1/devices/"+er.DeviceID+"/revoke", nil, false); st != 403 {
		t.Fatalf("Sperren ohne CSRF: %d", st)
	}
	if st, _ := c.do("POST", "/api/v1/devices/"+er.DeviceID+"/revoke", nil, true); st != 204 {
		t.Fatalf("Sperren: %d", st)
	}
	if st, m := c.do("GET", "/api/v1/devices", nil, false); st != 200 || len(m["items"].([]any)) != 0 {
		t.Fatalf("gesperrtes Gerät noch in Liste: %v", m)
	}
}
