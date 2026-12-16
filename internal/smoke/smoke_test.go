// Package smoke enthält den Gesamttest: kompletter Server (wie main.go),
// echter Agent und die Weboberfläche, durchgeklickt in einem simulierten
// Browser (jsdom, tests/ui/smoke.mjs).
//
// Start: EDGAR_SMOKE=1 go test ./internal/smoke -v
// (benötigt Node.js und "npm install" in tests/ui)
package smoke

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/config"
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	agentkiosk "github.com/Melone155/EDGAR/internal/agent/kiosk"
	"github.com/Melone155/EDGAR/internal/agent/patch"
	agentsec "github.com/Melone155/EDGAR/internal/agent/security"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/kioskipc"
	"github.com/Melone155/EDGAR/internal/server/agentapi"
	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/agentpkg"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	srvcfg "github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/httpapi"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/server/releases"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/server/vuln"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
	webapp "github.com/Melone155/EDGAR/web/app"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

type logWriter struct{ t *testing.T }

func (w logWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func TestSmokeUI(t *testing.T) {
	if os.Getenv("EDGAR_SMOKE") != "1" {
		t.Skip("nur mit EDGAR_SMOKE=1")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{2}, 32)
	logger := slog.New(slog.NewTextHandler(logWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))

	// --- Server wie in main.go ---
	webL, _ := net.Listen("tcp", "127.0.0.1:0")
	agentL, _ := net.Listen("tcp", "127.0.0.1:0")
	pub, _ := url.Parse("http://" + webL.Addr().String())
	cfg := &srvcfg.Config{PublicURL: pub, SessionTTL: 12 * time.Hour, IdleTimeout: 30 * time.Minute,
		AgentURL: "https://" + agentL.Addr().String(), AgentHosts: []string{"127.0.0.1"}}
	auditLog := audit.New(pool, key)
	authSvc, err := auth.NewService(pool, auditLog, key, cfg.SessionTTL, cfg.IdleTimeout)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.LoadOrCreate(ctx, pool, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	devSvc := devices.NewService(pool, auditLog, ca)
	hub := agentapi.NewHub()
	devSvc.OnRevoke = hub.Disconnect
	relSvc, _ := releases.New(pool, auditLog, filepath.Join(dir, "releases"), nil)
	repoSvc, _ := repo.New(pool, auditLog, filepath.Join(dir, "repo"))
	jobSvc, err := jobs.New(ctx, pool, auditLog, key)
	if err != nil {
		t.Fatal(err)
	}
	kioskSvc := kiosk.New(pool, auditLog)
	patchSvc := patches.New(pool, auditLog)
	secSvc, err := security.New(pool, auditLog, key)
	if err != nil {
		t.Fatal(err)
	}
	// OS-Deployment: Testmedien und OSD-Dienst (nur HTTP auf 127.0.0.1; kein DHCP/TFTP)
	media := filepath.Join(dir, "osd-media")
	for _, f := range []string{"shimx64.efi", "grubx64.efi", "linux", "initrd.gz"} {
		_ = os.MkdirAll(filepath.Join(media, "linux", "debian-12"), 0o755)
		_ = os.WriteFile(filepath.Join(media, "linux", "debian-12", f), []byte("netboot:"+f), 0o644)
	}
	osdSvc, err := osd.New(pool, auditLog, key, media)
	if err != nil {
		t.Fatal(err)
	}
	osdRT := &osd.Runtime{S: osdSvc, IP: net.IPv4(127, 0, 0, 1),
		Bootstrap: func(context.Context) (string, error) { return "Qk9PVFNUUkFQ", nil },
		Enroll: func(ctx context.Context, desc string) (string, string, error) {
			plain, tok, err := devSvc.CreateToken(ctx, audit.Actor{Type: "system", Name: "OS-Deployment"}, desc, 48*time.Hour, 1)
			if err != nil {
				return "", "", err
			}
			return plain, tok.ID, nil
		},
		AgentPackage: func(context.Context, string, string) (string, error) {
			return filepath.Join(media, "linux", "debian-12", "linux"), nil
		}}
	osdHTTP := httptest.NewServer(osdRT.Handler())
	defer osdHTTP.Close()
	osdRT.Base = osdHTTP.URL
	agentSrv := &agentapi.Server{Devices: devSvc, Hub: hub, Log: logger, Hosts: cfg.AgentHosts, Releases: relSvc, Jobs: jobSvc, Repo: repoSvc, Kiosk: kioskSvc, Patches: patchSvc, Security: secSvc}
	kioskSvc.OnChange = agentSrv.NotifyKiosk
	patchSvc.OnChange = agentSrv.NotifyPatches
	tlsCfg, err := agentSrv.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	go (&http.Server{Handler: agentSrv.Handler(), TLSConfig: tlsCfg}).ServeTLS(agentL, "", "")
	// Schwachstellen: Feeds von einem lokalen Testserver (MSRC: CVE zum simulierten Kumulativen Update),
	// Abgleich jede Sekunde statt alle 10 Minuten.
	vulnSvc := vuln.New(pool, auditLog)
	vulnSvc.TempDir = dir
	vulnSvc.Log = logger
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/cvrf/v3.0/updates":
			_, _ = w.Write([]byte(`{"value":[{"ID":"2026-Dec","CurrentReleaseDate":"2026-12-09T08:00:00Z"}]}`))
		case r.URL.Path == "/cvrf/v3.0/cvrf/2026-Dec":
			_, _ = w.Write([]byte(`{"Vulnerability":[{"CVE":"CVE-2026-21001","Title":{"Value":"Windows Kernel Elevation of Privilege Vulnerability"},
				"Threats":[{"Type":3,"Description":{"Value":"Critical"}}],"CVSSScoreSets":[{"BaseScore":8.8}],"Remediations":[{"Type":2,"Description":{"Value":"5050001"}}]}]}`))
		case r.URL.Path == "/rest/json/cves/2.0":
			_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer feeds.Close()
	vulnSvc.OSVBase, vulnSvc.MSRCBase, vulnSvc.NVDBase = feeds.URL, feeds.URL, feeds.URL
	go func() {
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			if err := vulnSvc.RunDue(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("Schwachstellen-Abgleich fehlgeschlagen", "fehler", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
		}
	}()
	alSvc, err := agentless.New(pool, auditLog, key)
	if err != nil {
		t.Fatal(err)
	}
	pkgDir := t.TempDir()
	for _, n := range []string{"edgar-agent-0.1.0-x64.msi", "edgar-agent_0.1.0_amd64.deb"} {
		if err := os.WriteFile(filepath.Join(pkgDir, n), []byte("paket"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := agentpkg.Scan(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	web := &httpapi.Server{AgentPackages: pkgs, Agentless: alSvc, Cfg: cfg, Pool: pool, Audit: auditLog, Auth: authSvc, Log: logger, Web: webapp.Handler(),
		Devices: devSvc, Hub: hub, Releases: relSvc, Tasks: taskstore.New(pool, auditLog), Repo: repoSvc, Jobs: jobSvc, Kiosk: kioskSvc, Patches: patchSvc, OnUpdateScan: agentSrv.RequestUpdateScan, Vuln: vulnSvc, Security: secSvc, OnSecurityRefresh: agentSrv.RequestSecurityRefresh, OSD: osdSvc,
		OnUpdatesChanged: func() { agentSrv.NotifyUpdates(context.Background()) },
		OnJobsCreated:    func(ids []string) { agentSrv.PushJobs(context.Background(), ids) },
		OnCancelRunning:  agentSrv.CancelRunning}
	go (&http.Server{Handler: web.Handler()}).Serve(webL)
	code, _ := authSvc.PrepareSetupCode(ctx)

	// Statische Dateien kurz direkt prüfen
	for _, p := range []string{"/", "/geraete", "/auftraege/123"} {
		resp, err := http.Get(pub.String() + p)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", p, err, resp)
		}
		resp.Body.Close()
	}
	// frühere Übergangsoberfläche leitet um
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := noRedirect.Get(pub.String() + "/alt/"); err != nil || resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/" {
		t.Fatalf("/alt/ leitet nicht auf / um: %v %v", err, resp)
	}

	// --- Agent (startet, sobald die Oberfläche ein Token erzeugt hat) ---
	agentKiosk := make(chan *agentkiosk.Kiosk, 1)
	startAgent := func(token string) {
		store := &config.Store{Dir: t.TempDir(), SkipACL: true}
		store.Init()
		if err := store.SaveBootstrap(&config.Bootstrap{ServerURL: cfg.AgentURL, CA: ca.CertPEM}); err != nil {
			t.Error(err)
			return
		}
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		c := &client.Client{Store: store, Log: quiet,
			Info: func() agentproto.DeviceInfo {
				return agentproto.DeviceInfo{Hostname: "SMOKE-PC", OSFamily: "windows", OSName: "Windows 11 Pro", OSVersion: "10.0.26100", Arch: "amd64", AgentVersion: "0.1.0-smoke", MachineID: "smoke"}
			},
			Inventory: func(context.Context) (json.RawMessage, error) {
				return json.RawMessage(`{"schema":1,"computer":{"hostname":"SMOKE-PC","manufacturer":"Test"},"software":[]}`), nil
			},
		}
		c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: quiet, DeviceID: c.DeviceID, JobKey: c.JobKey, Download: c.DownloadRepoFile, Send: c.Send}
		k := &agentkiosk.Kiosk{Backend: c, CacheFile: filepath.Join(t.TempDir(), "kiosk.json"), Log: quiet}
		c.OnKioskChanged = func() { _ = k.Refresh(ctx) }
		c.Runner.Observer = k.Observe
		agentKiosk <- k
		// Update-Management mit simuliertem Windows Update (hier wird nichts installiert)
		pm := &patch.Manager{Backend: c, Platform: &smokeWU{}, StateFile: filepath.Join(t.TempDir(), "patch.json"), Log: quiet}
		c.OnPatchPolicy = func() { _ = pm.RefreshPolicy(ctx) }
		c.OnPatchScan = func() { _, _ = pm.Scan(ctx) }
		c.Runner.Updates = pm
		// Sicherheitsmodul mit simuliertem BitLocker/Defender (hier wird nichts verschlüsselt)
		sm := &agentsec.Manager{Backend: c, Platform: &smokeBL{}, Log: quiet}
		c.OnSecurityRefresh = sm.Refresh
		c.Runner.Security = sm
		go sm.Run(ctx)
		if _, err := c.Enroll(ctx, token); err != nil {
			t.Errorf("Agent-Registrierung: %v", err)
			return
		}
		c.Runner.Start(ctx)
		go c.Run(ctx)
		t.Log("Agent registriert und gestartet")
	}
	_ = tls.VersionTLS13

	// --- Oberfläche im simulierten Browser ---
	uiDir, _ := filepath.Abs("../../tests/ui")
	cmd := exec.CommandContext(ctx, "node", "smoke.mjs")
	cmd.Dir = uiDir
	cmd.Env = append(os.Environ(), "BASE="+pub.String(), "SETUP_CODE="+code, "OSD_BASE="+osdHTTP.URL)
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = logWriter{t}
	if err := cmd.Start(); err != nil {
		t.Fatalf("node: %v", err)
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	passed := false
	for sc.Scan() {
		line := sc.Text()
		t.Log("UI: " + line)
		if tok, ok := strings.CutPrefix(line, "TOKEN="); ok {
			go startAgent(tok)
		}
		if entry, ok := strings.CutPrefix(line, "KIOSK_RUN="); ok {
			go func() {
				k := <-agentKiosk
				agentKiosk <- k
				// wie die Kiosk-App: Benutzer und Sitzung kommen vom Betriebssystem
				peer := kioskipc.Peer{User: "S-1-5-21-1000", UserName: "FIRMA\\mitarbeiter", Session: 1}
				for i := 0; i < 100; i++ {
					_ = k.Refresh(ctx)
					if _, err := k.Run(ctx, peer, entry, func(p kioskipc.Progress) { t.Logf("Kiosk: %s %d%% %s", p.State, p.Percent, p.Message.DE) }); err == nil {
						return
					} else if i == 99 {
						t.Errorf("Kiosk-Start: %v", err)
					}
					time.Sleep(200 * time.Millisecond)
				}
			}()
		}
		if line == "SMOKE OK" {
			passed = true
		}
	}
	err = cmd.Wait()
	if !passed || err != nil {
		t.Fatalf("UI-Test fehlgeschlagen (node: %v)", err)
	}
	if r, _ := auditLog.Verify(ctx); !r.OK {
		t.Fatalf("Audit-Kette: %+v", r)
	}
}

// smokeWU simuliert Windows Update für den Gesamttest.
type smokeWU struct {
	mu   sync.Mutex
	done map[string]bool
}

func (s *smokeWU) Scan(context.Context) (agentproto.UpdateScan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []agentproto.UpdateInfo{
		{ID: "windows:5c0ffee0-0000-4000-8000-000000000001", Title: "2026-12 Kumulatives Update für Windows 11 (KB5050001)", KB: "KB5050001", Classification: agentproto.ClassSecurity, Severity: "Critical", SizeBytes: 734003200},
		{ID: "windows:5c0ffee0-0000-4000-8000-000000000002", Title: "Intel - Display - 31.0.101.5186", Classification: agentproto.ClassDriver, SizeBytes: 52428800},
	}
	var missing []agentproto.UpdateInfo
	for _, u := range all {
		if !s.done[u.ID] {
			missing = append(missing, u)
		}
	}
	return agentproto.UpdateScan{Source: "Microsoft Update (simuliert)", Missing: missing, RebootPending: len(s.done) > 0}, nil
}

func (s *smokeWU) Install(_ context.Context, ids []string, _ func(string)) ([]agentproto.PatchResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = map[string]bool{}
	}
	var res []agentproto.PatchResult
	for _, id := range ids {
		s.done[id] = true
		res = append(res, agentproto.PatchResult{ID: id, Result: "installed", RebootRequired: true})
	}
	return res, true, nil
}

func (s *smokeWU) Apply(agentproto.UpdatePolicy) error { return nil }
func (s *smokeWU) Reboot(time.Duration, string) error  { return nil }

// smokeBL simuliert BitLocker, TPM und Defender für den Gesamttest.
type smokeBL struct {
	mu         sync.Mutex
	encrypted  bool
	protectors []agentsec.Protector
}

func (s *smokeBL) Collect(context.Context) agentproto.SecurityState {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := []string{}
	for _, p := range s.protectors {
		ids = append(ids, p.ID)
	}
	pct := 0
	if s.encrypted {
		pct = 100
	}
	return agentproto.SecurityState{CollectedAt: time.Now().UTC().Format(time.RFC3339), TPM: &agentproto.TPMState{Present: true, Ready: true, Version: "2.0"},
		Defender: &agentproto.Defender{Enabled: true, Antivirus: true, RealTime: true, Mode: "Normal", SignatureVersion: "1.421.10.0", SignatureUpdated: time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339),
			Threats: []agentproto.Threat{}, Exclusions: agentproto.Exclusions{Paths: []string{}, Extensions: []string{}, Processes: []string{}}},
		Volumes: []agentproto.EncVolume{{Kind: "bitlocker", Mount: "C:", OSVolume: true, Encrypted: s.encrypted, Percent: pct, Protection: s.encrypted, Method: "XtsAes256", Protectors: []string{}, RecoveryIDs: ids}}}
}
func (s *smokeBL) DefenderUpdate(context.Context) error                               { return nil }
func (s *smokeBL) DefenderScan(context.Context, bool) error                           { return nil }
func (s *smokeBL) DefenderConfigure(context.Context, agentsec.DefenderSettings) error { return nil }
func (s *smokeBL) RecoveryProtectors(context.Context, string) ([]agentsec.Protector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agentsec.Protector(nil), s.protectors...), nil
}
func (s *smokeBL) AddRecoveryProtector(context.Context, string) (agentsec.Protector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := agentsec.Protector{ID: "5A0C1E55-1234-4000-8000-00000000C0DE", Password: "123354-000011-654357-111111-222222-333333-444444-555555"}
	s.protectors = append(s.protectors, p)
	return p, nil
}
func (s *smokeBL) RemoveProtector(context.Context, string, string) error { return nil }
func (s *smokeBL) EnableBitLocker(context.Context, string, agentsec.EnableOptions) error {
	s.mu.Lock()
	s.encrypted = true
	s.mu.Unlock()
	return nil
}
func (s *smokeBL) SuspendBitLocker(context.Context, string, int) error { return nil }
func (s *smokeBL) ResumeBitLocker(context.Context, string) error       { return nil }
