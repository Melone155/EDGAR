//go:build linux

package agentapi_test

// Linux-Gesamttest mit echtem Agenten als root: Inventar, Shell, apt,
// .deb aus dem Repository, systemd-Dienst, Bedingung "Software installiert",
// "als Benutzer" ohne Sitzung und der Kiosk über den Unix-Socket.
// Läuft in der CI (Job linux-e2e): EDGAR_LINUX_E2E=1, als root.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agent/inventory"
	agentkiosk "github.com/Melone155/EDGAR/internal/agent/kiosk"
	"github.com/Melone155/EDGAR/internal/agent/patch"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/kioskipc"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func requireLinuxE2E(t *testing.T) {
	if os.Getenv("EDGAR_LINUX_E2E") != "1" {
		t.Skip("nur mit EDGAR_LINUX_E2E=1 (CI, als root)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Linux-Gesamttest braucht root")
	}
}

func TestLinuxInventory(t *testing.T) {
	requireLinuxE2E(t)
	raw, err := inventory.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var inv inventory.Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	t.Logf("OS=%q Kernel=%q CPUs=%+v RAM=%d MB Pakete=%d Dienste=%d Laufwerke=%d Netz=%d Fehler=%v",
		inv.OS.Name, inv.OS.Build, inv.CPUs, inv.Computer.TotalMemoryMB, len(inv.Software), len(inv.Services), len(inv.Volumes), len(inv.Network), inv.Errors)
	switch {
	case !strings.Contains(inv.OS.Name, "Ubuntu") && !strings.Contains(inv.OS.Name, "Debian"):
		t.Errorf("OS: %q", inv.OS.Name)
	case inv.OS.Build == "" || inv.OS.LastBoot == nil:
		t.Error("Kernel oder Startzeit fehlt")
	case len(inv.CPUs) == 0 || inv.CPUs[0].LogicalCores == 0 || inv.Computer.TotalMemoryMB == 0:
		t.Error("CPU/RAM fehlt")
	case len(inv.Software) < 50:
		t.Errorf("nur %d Pakete", len(inv.Software))
	case len(inv.Services) < 5:
		t.Errorf("nur %d Dienste", len(inv.Services))
	case len(inv.Volumes) == 0 || len(inv.Network) == 0:
		t.Error("Laufwerke/Netzwerk fehlen")
	}
}

// buildDeb erzeugt mit dpkg-deb ein kleines Testpaket.
func buildDeb(t *testing.T) []byte {
	dir := t.TempDir()
	root := filepath.Join(dir, "pkg")
	_ = os.MkdirAll(filepath.Join(root, "DEBIAN"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "usr/share/edgar-e2e"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "DEBIAN/control"), []byte("Package: edgar-e2e-test\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <t@x>\nDescription: Testpaket\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "usr/share/edgar-e2e/hallo.txt"), []byte("hallo\n"), 0o644)
	out := filepath.Join(dir, "test.deb")
	if b, err := osexec.Command("dpkg-deb", "--root-owner-group", "--build", root, out).CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb: %v %s", err, b)
	}
	b, _ := os.ReadFile(out)
	return b
}

func TestLinuxTasksAndKiosk(t *testing.T) {
	requireLinuxE2E(t)
	e := newEnv(t)
	ctx := context.Background()
	pool := e.dev.Pool()
	repoSvc, _ := repo.New(pool, e.audit, t.TempDir())
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kioskSvc := kiosk.New(pool, e.audit)
	e.srv.Jobs, e.srv.Repo, e.srv.Kiosk = jobSvc, repoSvc, kioskSvc
	ts := taskstore.New(pool, e.audit)
	deb, err := repoSvc.Upload(ctx, admin, "edgar-e2e-test_1.0_all.deb", "Linux", "", bytes.NewReader(buildDeb(t)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = osexec.Command("apt-get", "remove", "-y", "edgar-e2e-test", "tree").Run()
		_ = osexec.Command("systemctl", "stop", "edgar-e2e.service").Run()
		_ = os.Remove("/etc/systemd/system/edgar-e2e.service")
		_ = osexec.Command("systemctl", "daemon-reload").Run()
	})

	sh := func(id, script string) tasks.Step {
		return tasks.Step{ID: id, Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": script, "interpreter": "/bin/bash"})}
	}
	steps := []tasks.Step{
		sh("s1", `echo "Hallo von $(hostname) als $(id -un), Parameter: $EDGAR_VAR_GRUSS"`),
		{ID: "s2", Type: "apt.install", Enabled: true, Params: pj(map[string]any{"packages": []string{"tree"}, "update": true})},
		{ID: "s3", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "software.installed", "arg": "tree"}),
			Then: []tasks.Step{{ID: "s3a", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "TREE", "value": "ja"})}},
			Else: []tasks.Step{sh("s3b", "exit 9")}},
		{ID: "s4", Type: "deb.install", Enabled: true, Params: pj(map[string]any{"file": deb.SHA256})},
		sh("s5", `test "$(cat /usr/share/edgar-e2e/hallo.txt)" = hallo && echo "deb ok"`),
		sh("s6", "printf '[Service]\\nExecStart=/bin/sleep 600\\n' > /etc/systemd/system/edgar-e2e.service && systemctl daemon-reload"),
		{ID: "s7", Type: "service.control", Enabled: true, Params: pj(map[string]any{"name": "edgar-e2e", "action": "start"})},
		sh("s8", `systemctl is-active edgar-e2e.service`),
		{ID: "s9", Type: "service.control", Enabled: true, Params: pj(map[string]any{"name": "edgar-e2e", "action": "stop"})},
		// keine Benutzersitzung in der CI -> Fehler, aber bewusst ignoriert
		{ID: "s10", Type: "script.shell", Enabled: true, IgnoreError: true, Params: pj(map[string]any{"script": "id", "runAs": "user"})},
		{ID: "s11", Type: "apt.remove", Enabled: true, Params: pj(map[string]any{"packages": []string{"tree", "edgar-e2e-test"}})},
		// Schutz: Paketname als Option wird abgelehnt
		{ID: "s12", Type: "apt.install", Enabled: true, IgnoreError: true, Params: pj(map[string]any{"packages": []string{"-oAPT::Get::Show-Versions=1"}, "update": false})},
	}
	task, err := ts.Create(ctx, admin, taskstore.Meta{Name: "Linux-Test", Platforms: []tasks.Platform{tasks.Linux}}, steps)
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := ts.Versions(ctx, task.ID)
	_ = ts.ToTest(ctx, admin, vs[0].ID)
	if err := ts.Release(ctx, admin, vs[0].ID); err != nil {
		t.Fatal(err)
	}

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ag := e.newAgent(t, e.ca.CertPEM, "m-linux")
	host, _ := os.Hostname()
	ag.c.Info = func() agentproto.DeviceInfo {
		return agentproto.DeviceInfo{Hostname: host, OSFamily: "linux", OSName: "Ubuntu (CI)", Arch: "amd64", AgentVersion: "0.1.0-test", MachineID: "m-linux"}
	}
	ag.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: quiet, DeviceID: ag.c.DeviceID, JobKey: ag.c.JobKey, Download: ag.c.DownloadRepoFile, Send: ag.c.Send}
	devID, err := ag.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	k := &agentkiosk.Kiosk{Backend: ag.c, CacheFile: filepath.Join(t.TempDir(), "k.json"), Log: quiet}
	sock := filepath.Join(t.TempDir(), "kiosk.sock")
	l, err := kioskipc.Listen(kioskipc.ListenOptions{Address: sock})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	ipc := &kioskipc.Server{Handler: k, Info: kioskipc.HelloResult{ProtocolVersion: kioskipc.ProtocolVersion, DeviceName: host}, Authorize: agentkiosk.Authorize}
	k.Broadcast = ipc.Broadcast
	ag.c.OnKioskChanged = func() { _ = k.Refresh(runCtx) }
	ag.c.Runner.Observer = k.Observe
	go ipc.Serve(runCtx, l)
	ag.c.Runner.Start(runCtx)
	go ag.c.Run(runCtx)

	res, err := jobSvc.Create(ctx, admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: []string{devID}, Params: map[string]string{"GRUSS": "Moin"}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.PushJobs(ctx, []string{devID})
	var info *jobs.ExecutionInfo
	var logs []jobs.LogEntry
	deadline := time.Now().Add(10 * time.Minute) // apt-get update kann dauern
	for time.Now().Before(deadline) {
		info, logs, _, _ = jobSvc.Execution(ctx, res.Executions[0])
		if info != nil && (info.Status == "succeeded" || info.Status == "failed") {
			break
		}
		time.Sleep(time.Second)
	}
	status := map[string]string{}
	var out strings.Builder
	for _, lg := range logs {
		if lg.Kind == "step.end" {
			status[lg.StepID] = lg.Status + " " + lg.Message
		}
		if lg.Kind == "output" {
			out.WriteString(lg.Message)
		}
	}
	t.Logf("Ergebnis: %s %s\nSchritte: %v\nAusgabe:\n%s", info.Status, info.Message, status, out.String())
	if info.Status != "succeeded" {
		t.Fatalf("Ausführung: %s", info.Message)
	}
	for _, want := range []string{"als root, Parameter: Moin", "deb ok", "active"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Ausgabe ohne %q", want)
		}
	}
	if !strings.HasPrefix(status["s10"], "ignored") || !strings.Contains(status["s10"], "kein Benutzer angemeldet") {
		t.Errorf("als Benutzer ohne Sitzung: %q", status["s10"])
	}
	if !strings.HasPrefix(status["s12"], "ignored") || !strings.Contains(status["s12"], "ungültiger Paketname") {
		t.Errorf("Options-Einschleusung: %q", status["s12"])
	}
	if st, _ := osexec.Command("dpkg-query", "-W", "-f", "${db:Status-Abbrev}", "edgar-e2e-test").Output(); strings.HasPrefix(string(st), "ii") {
		t.Error("Testpaket nach apt.remove noch installiert")
	}

	// Kiosk über den Unix-Socket (Agent läuft als root -> Prüfung der Gegenseite greift ohne Ausnahme)
	cat, _ := kioskSvc.SaveCategory(ctx, admin, kiosk.Category{NameDE: "Linux"})
	item, err := kioskSvc.SaveItem(ctx, admin, kiosk.Item{NameDE: "Linux-Test", CategoryID: cat.ID, TaskID: task.ID, Enabled: true, Params: map[string]string{"GRUSS": "Kiosk"}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.NotifyKiosk()
	app, err := kioskipc.Connect(ctx, kioskipc.DialOptions{Address: sock}, "linux-test")
	if err != nil {
		t.Fatalf("Kiosk-Verbindung (root-Agent): %v", err)
	}
	defer app.Close()
	waitFor(t, "Kiosk-Katalog", func() bool {
		c, _ := app.Catalog(ctx)
		return c != nil && len(c.Categories) == 1
	})
	runID, err := app.Run(ctx, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	timeout := time.After(10 * time.Minute)
	for {
		select {
		case p := <-app.Events():
			if p.RunID == runID && (p.State == kioskipc.StateSucceeded || p.State == kioskipc.StateFailed) {
				if p.State != kioskipc.StateSucceeded {
					t.Fatalf("Kiosk-Ausführung: %+v", p)
				}
				return
			}
		case <-timeout:
			t.Fatal("Kiosk-Ausführung ohne Ende")
		}
	}
}

func TestLinuxPatchSystem(t *testing.T) {
	requireLinuxE2E(t)
	sys := patch.NewSystem()
	sc, err := sys.Scan(context.Background())
	if err != nil {
		t.Fatalf("apt-Suche: %v", err)
	}
	sec := 0
	for _, u := range sc.Missing {
		if !strings.HasPrefix(u.ID, "linux:") || !strings.Contains(u.ID, "=") {
			t.Errorf("Update-ID: %+v", u)
		}
		if u.Classification == agentproto.ClassSecurity {
			sec++
		}
	}
	t.Logf("apt: %d Updates verfügbar, davon %d Sicherheitsupdates, Neustart ausstehend: %v", len(sc.Missing), sec, sc.RebootPending)
	// Steuerung und Proxy setzen und wieder entfernen
	if err := sys.Apply(agentproto.UpdatePolicy{ControlWindowsUpdate: true, AptProxy: "http://127.0.0.1:3142"}); err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile("/etc/apt/apt.conf.d/52edgar-steuerung")
	b2, _ := os.ReadFile("/etc/apt/apt.conf.d/90edgar-proxy")
	if !strings.Contains(string(b1), `Unattended-Upgrade "0"`) || !strings.Contains(string(b2), "127.0.0.1:3142") {
		t.Fatalf("apt-Konfiguration: %q %q", b1, b2)
	}
	if out, err := osexec.Command("apt-config", "dump", "Acquire::http::Proxy").Output(); err != nil || !strings.Contains(string(out), "127.0.0.1:3142") {
		t.Errorf("apt übernimmt den Proxy nicht: %s %v", out, err)
	}
	if err := sys.Apply(agentproto.UpdatePolicy{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"/etc/apt/apt.conf.d/52edgar-steuerung", "/etc/apt/apt.conf.d/90edgar-proxy"} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s nicht entfernt", f)
		}
	}
}
