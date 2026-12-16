package agentapi_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	agentkiosk "github.com/Melone155/EDGAR/internal/agent/kiosk"
	"github.com/Melone155/EDGAR/internal/kioskipc"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func kioskCode(err error) string {
	var e *kioskipc.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return fmt.Sprint(err)
}

// Kiosk-App (Benutzer) -> lokale Schnittstelle -> Agent -> Server -> signierter
// Auftrag -> Ausführung -> Fortschritt zurück an die App.
func TestKioskEndToEnd(t *testing.T) {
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
	kioskSvc.OnChange = e.srv.NotifyKiosk
	ts := taskstore.New(pool, e.audit)

	mkTask := func(name string, plats []tasks.Platform, release bool) string {
		tk, err := ts.Create(ctx, admin, taskstore.Meta{Name: name, Platforms: plats}, []tasks.Step{
			{ID: "s1", Type: "var.set", Description: "Vorbereiten", Enabled: true, Params: pj(map[string]any{"name": "A", "value": "${DRUCKER}"})},
			{ID: "s2", Type: "var.set", Description: "Einrichten", Enabled: true, Params: pj(map[string]any{"name": "B", "value": "2"})},
		})
		if err != nil {
			t.Fatal(err)
		}
		if release {
			vs, _ := ts.Versions(ctx, tk.ID)
			_ = ts.ToTest(ctx, admin, vs[0].ID)
			if err := ts.Release(ctx, admin, vs[0].ID); err != nil {
				t.Fatal(err)
			}
		}
		return tk.ID
	}
	cat, _ := kioskSvc.SaveCategory(ctx, admin, kiosk.Category{NameDE: "Drucker"})
	item, err := kioskSvc.SaveItem(ctx, admin, kiosk.Item{NameDE: "Drucker OG2", CategoryID: cat.ID, TaskID: mkTask("Drucker verbinden", []tasks.Platform{tasks.Windows}, true),
		Enabled: true, Params: map[string]string{"DRUCKER": "OG2-Farbe"}})
	if err != nil {
		t.Fatal(err)
	}
	linuxOnly, _ := kioskSvc.SaveItem(ctx, admin, kiosk.Item{NameDE: "Nur Linux", CategoryID: cat.ID, TaskID: mkTask("linux", []tasks.Platform{tasks.Linux}, true), Enabled: true})
	draft, _ := kioskSvc.SaveItem(ctx, admin, kiosk.Item{NameDE: "Entwurf", CategoryID: cat.ID, TaskID: mkTask("entwurf", []tasks.Platform{tasks.Windows}, false), Enabled: true})

	// Agent mit Runner und Kiosk-Schnittstelle (Entwicklungsadresse, Test läuft ohne Systemrechte)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ag := e.newAgent(t, e.ca.CertPEM, "m-kiosk")
	ag.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: quiet, DeviceID: ag.c.DeviceID, JobKey: ag.c.JobKey, Download: ag.c.DownloadRepoFile, Send: ag.c.Send}
	devID, err := ag.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	k := &agentkiosk.Kiosk{Backend: ag.c, CacheFile: filepath.Join(t.TempDir(), "catalog.json"), Log: quiet}
	addr := fmt.Sprintf(`\\.\pipe\edgar-kiosk-e2e-%d`, time.Now().UnixNano())
	if runtime.GOOS != "windows" {
		addr = filepath.Join(t.TempDir(), "k.sock")
	}
	l, err := kioskipc.Listen(kioskipc.ListenOptions{Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	ipc := &kioskipc.Server{Handler: k, Info: kioskipc.HelloResult{ProtocolVersion: kioskipc.ProtocolVersion, AgentVersion: "test", DeviceName: "PC-TEST-01"}}
	k.Broadcast = ipc.Broadcast
	ag.c.OnKioskChanged = func() { _ = k.Refresh(runCtx) }
	ag.c.Runner.Observer = k.Observe
	go ipc.Serve(runCtx, l)
	ag.c.Runner.Start(runCtx)
	go ag.c.Run(runCtx)

	app, err := kioskipc.Connect(ctx, kioskipc.DialOptions{Address: addr, AllowUnprivilegedServer: true}, "kiosk-test")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// Katalog: nur der Windows-Eintrag mit freigegebener Aufgabe
	var c *kioskipc.Catalog
	waitFor(t, "Katalog im Agenten", func() bool {
		c, _ = app.Catalog(ctx)
		return c != nil && len(c.Categories) == 1
	})
	if n := len(c.Categories[0].Entries); n != 1 || c.Categories[0].Entries[0].ID != item.ID {
		t.Fatalf("Katalog: %+v", c)
	}

	// Start und Fortschritt bis zum Erfolg
	runID, err := app.Run(ctx, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	var states []string
	last := -1
	deadline := time.After(20 * time.Second)
wait:
	for {
		select {
		case p := <-app.Events():
			if p.RunID != runID {
				continue
			}
			if p.Percent < last {
				t.Errorf("Fortschritt rückwärts: %d -> %d", last, p.Percent)
			}
			last = p.Percent
			states = append(states, p.State+":"+p.Message.DE)
			if p.State == kioskipc.StateSucceeded || p.State == kioskipc.StateFailed {
				if p.State != kioskipc.StateSucceeded || p.Percent != 100 {
					t.Fatalf("Ende: %+v (%v)", p, states)
				}
				break wait
			}
		case <-deadline:
			t.Fatalf("kein Ende: %v", states)
		}
	}
	if len(states) < 4 { // vorbereitet, gestartet, 2 Schritte, fertig
		t.Errorf("zu wenige Fortschrittsmeldungen: %v", states)
	}

	// Auftrag auf dem Server: Herkunft Kiosk, Parameter aus dem Eintrag
	var info *jobs.ExecutionInfo
	var logs []jobs.LogEntry
	waitFor(t, "Ergebnis auf dem Server", func() bool {
		info, logs, _, _ = jobSvc.Execution(ctx, runID)
		return info != nil && info.Status != "running" && info.Status != "delivered" && info.Status != "pending"
	})
	if info == nil || info.Status != "succeeded" || info.DeviceID != devID {
		t.Fatalf("Ausführung: %+v", info)
	}
	found := false
	for _, lg := range logs {
		if lg.Kind == "var" && bytes.Contains(lg.Data, []byte("OG2-Farbe")) {
			found = true
		}
	}
	if !found {
		t.Error("Parameter des Kiosk-Eintrags kam nicht in der Ausführung an")
	}
	jl, _ := jobSvc.ListJobs(ctx, 5)
	if len(jl) == 0 || jl[0].Source != "kiosk" {
		t.Fatalf("Herkunft: %+v", jl)
	}

	// Negativtests: nicht im Katalog / falsche Plattform / nicht freigegeben
	for _, id := range []string{"00000000-0000-0000-0000-000000000000", linuxOnly.ID, draft.ID} {
		if _, err := app.Run(ctx, id); kioskCode(err) != kioskipc.ErrCodeNotFound {
			t.Errorf("Start von %s: %v", id, err)
		}
	}
	// Direkt am Server (falls ein manipulierter Agent es versucht): ebenfalls abgelehnt
	for _, id := range []string{linuxOnly.ID, draft.ID} {
		if _, err := jobSvc.CreateForKiosk(ctx, devID, id, "mallory"); !errors.Is(err, jobs.ErrKioskItemUnavailable) {
			t.Errorf("Server-Start %s: %v", id, err)
		}
	}

	// Deaktivieren: Agent hat noch den alten Katalog -> Server lehnt ab, Agent lädt neu
	select { // ältere Meldung (erstes Laden) verwerfen
	case <-app.CatalogChanged():
	default:
	}
	item.Enabled = false
	if _, err := kioskSvc.SaveItem(ctx, admin, *item); err != nil {
		t.Fatal(err)
	}
	select {
	case <-app.CatalogChanged():
	case <-time.After(10 * time.Second):
		t.Fatal("Kiosk-App wurde über die Katalogänderung nicht informiert")
	}
	c, _ = app.Catalog(ctx)
	if len(c.Categories) != 0 {
		t.Fatalf("deaktivierter Eintrag noch im Katalog: %+v", c)
	}
	if _, err := jobSvc.CreateForKiosk(ctx, devID, item.ID, "anna"); !errors.Is(err, jobs.ErrKioskItemUnavailable) {
		t.Fatalf("deaktivierter Eintrag am Server: %v", err)
	}
	if r, _ := e.audit.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}
