package httpapi

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/agentpkg"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/pki"
)

func TestAgentPackages(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"edgar-agent-0.1.7-x64.msi", "edgar-agent_0.1.7_arm64.deb", "edgar-kiosk_0.1.7_amd64.deb", "edgar-agent.exe", "geheim.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("inhalt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := agentpkg.Scan(dir)
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("Scan: %v %v", pkgs, err)
	}
	if p := pkgs[0]; p.OS != "windows" || p.Kind != "agent" || p.Version != "0.1.7" || p.Size != 6 || len(p.SHA256) != 64 {
		t.Fatalf("MSI: %+v", p)
	}
	if p := pkgs[1]; p.OS != "linux" || p.Arch != "arm64" || p.Kind != "agent" {
		t.Fatalf("deb: %+v", p)
	}
	if none, err := agentpkg.Scan(filepath.Join(dir, "fehlt")); err != nil || len(none) != 0 {
		t.Fatalf("fehlendes Verzeichnis: %v %v", none, err)
	}

	ctx, master := context.Background(), bytes.Repeat([]byte{9}, 32)
	var dev *devices.Service
	ts, svc := newTestServerWith(t, func(s *Server) {
		ca, err := pki.LoadOrCreate(ctx, s.Pool, master)
		if err != nil {
			t.Fatal(err)
		}
		dev = devices.NewService(s.Pool, s.Audit, ca)
		s.AgentPackages, s.Devices, s.Hub, s.Cfg.MasterKey = pkgs, dev, fakeHub{}, master
	})
	// Agent-Pakete enthalten den Registrierungsschlüssel: nur mit Anmeldung.
	anon := newClient(t, ts)
	for _, p := range []string{"", "/edgar-agent_0.1.7_arm64.deb", "/edgar-kiosk_0.1.7_amd64.deb"} {
		if st, _ := anon.do("GET", "/api/v1/agent-packages"+p, nil, false); st != 401 {
			t.Errorf("%q ohne Anmeldung: %d", p, st)
		}
	}
	c := newClient(t, ts)
	loginAdmin(t, c, svc)
	if st, m := c.do("GET", "/api/v1/agent-packages", nil, false); st != 200 || len(m["items"].([]any)) != 3 {
		t.Fatalf("Liste: %d %v", st, m)
	}
	resp, err := c.hc.Get(ts.URL + "/api/v1/agent-packages/edgar-kiosk_0.1.7_amd64.deb")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "inhalt" {
		t.Fatalf("Kiosk: %d %q", resp.StatusCode, b)
	}
	// Beschädigtes Agent-Paket: Fehler statt Paket ohne Registrierung.
	if st, _ := c.do("GET", "/api/v1/agent-packages/edgar-agent-0.1.7-x64.msi", nil, false); st != 500 {
		t.Fatalf("beschädigtes MSI: %d", st)
	}
	for _, n := range []string{"geheim.txt", "..%2fgeheim.txt", "edgar-agent.exe"} {
		if st, _ := c.do("GET", "/api/v1/agent-packages/"+n, nil, false); st != 404 {
			t.Errorf("%s: %d, erwartet 404", n, st)
		}
	}

	// Schlüssel: gleich bleibend bis zum Sperren; danach neu, der alte ungültig.
	act := audit.Actor{Type: "user", Name: "anna"}
	osdTok, _, err := dev.CreateToken(ctx, audit.Actor{Type: "system", Name: "OS-Deployment"}, "osd", 1e12, 1)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := dev.PackageToken(ctx, act, master)
	if err != nil {
		t.Fatal(err)
	}
	if k2, err := dev.PackageToken(ctx, act, master); err != nil || k2 != k1 {
		t.Fatalf("zweiter Abruf: %v gleich=%v", err, k1 == k2)
	}
	enroll := func(tok string) error {
		_, csr := mustCSR(t)
		_, err := dev.Enroll(ctx, agentproto.EnrollRequest{ProtocolVersion: agentproto.Version, Token: tok, CSR: csr,
			Device: agentproto.DeviceInfo{Hostname: "pc", OSFamily: "windows"}}, "127.0.0.1")
		return err
	}
	for range 3 {
		if err := enroll(k1); err != nil {
			t.Fatalf("Registrierung mit Paketschlüssel: %v", err)
		}
	}
	if st, m := c.do("POST", "/api/v1/agent-packages/rotate", nil, true); st != 204 {
		t.Fatalf("Sperren: %d %v", st, m)
	}
	if err := enroll(k1); err == nil {
		t.Fatal("gesperrter Schlüssel wird noch angenommen")
	}
	if err := enroll(osdTok); err != nil {
		t.Fatalf("OSD-Token darf nicht gesperrt werden: %v", err)
	}
	if k3, err := dev.PackageToken(ctx, act, master); err != nil || k3 == k1 {
		t.Fatalf("neuer Schlüssel: %v neu=%v", err, k3 != k1)
	} else if err := enroll(k3); err != nil {
		t.Fatal(err)
	}
}
