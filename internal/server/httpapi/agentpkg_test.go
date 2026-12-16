package httpapi

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/agentpkg"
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

	ts, svc := newTestServerWith(t, func(s *Server) { s.AgentPackages = pkgs })
	anon := newClient(t, ts)
	if st, _ := anon.do("GET", "/api/v1/agent-packages", nil, false); st != 401 {
		t.Fatalf("Liste ohne Anmeldung: %d", st)
	}
	resp, err := anon.hc.Get(ts.URL + "/api/v1/agent-packages/edgar-agent-0.1.7-x64.msi")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "inhalt" {
		t.Fatalf("Download: %d %q", resp.StatusCode, b)
	}
	for _, n := range []string{"geheim.txt", "..%2fgeheim.txt", "edgar-agent.exe"} {
		if st, _ := anon.do("GET", "/api/v1/agent-packages/"+n, nil, false); st != 404 {
			t.Errorf("%s: %d, erwartet 404", n, st)
		}
	}
	c := newClient(t, ts)
	loginAdmin(t, c, svc)
	if st, m := c.do("GET", "/api/v1/agent-packages", nil, false); st != 200 || len(m["items"].([]any)) != 3 || m["baseUrl"] != ts.URL {
		t.Fatalf("Liste: %d %v", st, m)
	}
}
