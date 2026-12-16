package agentapi_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agent/patch"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// simOS simuliert Windows Update: drei fehlende Updates, Installation entfernt sie.
type simOS struct {
	mu        sync.Mutex
	missing   []agentproto.UpdateInfo
	installed []string
	applied   agentproto.UpdatePolicy
	reboots   int
}

func (s *simOS) Scan(context.Context) (agentproto.UpdateScan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return agentproto.UpdateScan{Source: "Microsoft Update (simuliert)", Missing: append([]agentproto.UpdateInfo(nil), s.missing...), RebootPending: len(s.installed) > 0}, nil
}
func (s *simOS) Install(_ context.Context, ids []string, logf func(string)) ([]agentproto.PatchResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res []agentproto.PatchResult
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
		s.installed = append(s.installed, id)
		res = append(res, agentproto.PatchResult{ID: id, Result: "installed", RebootRequired: true})
	}
	keep := s.missing[:0]
	for _, u := range s.missing {
		if !want[u.ID] {
			keep = append(keep, u)
		}
	}
	s.missing = keep
	return res, true, nil
}
func (s *simOS) Apply(p agentproto.UpdatePolicy) error {
	s.mu.Lock()
	s.applied = p
	s.mu.Unlock()
	return nil
}
func (s *simOS) Reboot(time.Duration, string) error {
	s.mu.Lock()
	s.reboots++
	s.mu.Unlock()
	return nil
}

func TestPatchManagementEndToEnd(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	pool := e.dev.Pool()
	repoSvc, _ := repo.New(pool, e.audit, t.TempDir())
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	patchSvc := patches.New(pool, e.audit)
	patchSvc.OnChange = e.srv.NotifyPatches
	e.srv.Jobs, e.srv.Repo, e.srv.Patches = jobSvc, repoSvc, patchSvc
	ts := taskstore.New(pool, e.audit)

	sim := &simOS{missing: []agentproto.UpdateInfo{
		{ID: "windows:11111111-1111-1111-1111-111111111111", Title: "Kumulatives Update (KB5050001)", KB: "KB5050001", Classification: agentproto.ClassSecurity},
		{ID: "windows:22222222-2222-2222-2222-222222222222", Title: "Treiber Intel", Classification: agentproto.ClassDriver},
		{ID: "windows:33333333-3333-3333-3333-333333333333", Title: "Feature-Update 25H2", Classification: agentproto.ClassUpgrade},
	}}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ag := e.newAgent(t, e.ca.CertPEM, "m-patch")
	ag.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: quiet, DeviceID: ag.c.DeviceID, JobKey: ag.c.JobKey, Download: ag.c.DownloadRepoFile, Send: ag.c.Send}
	devID, err := ag.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	m := &patch.Manager{Backend: ag.c, Platform: sim, StateFile: filepath.Join(t.TempDir(), "p.json"), Log: quiet}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	ag.c.OnPatchPolicy = func() { _ = m.RefreshPolicy(runCtx) }
	ag.c.OnPatchScan = func() { _, _ = m.Scan(runCtx) }
	ag.c.Runner.Updates = m
	ag.c.Runner.Start(runCtx)
	go ag.c.Run(runCtx)
	waitFor(t, "Agent verbunden", func() bool { return e.hub.Online(devID) })

	// Gerät in den Test-Ring, Suche auf Anforderung des Servers
	rings, _ := patchSvc.Rings(ctx)
	var test patches.Ring
	for _, r := range rings {
		if r.Name == "Test" {
			test = r
		}
	}
	if _, err := patchSvc.AssignRing(ctx, admin, []string{devID}, test.ID); err != nil {
		t.Fatal(err)
	}
	if !e.srv.RequestUpdateScan(devID) {
		t.Fatal("Suchanforderung nicht zugestellt")
	}
	waitFor(t, "Updates im Katalog", func() bool {
		c, _ := patchSvc.Catalog(ctx, "windows")
		return len(c) == 3
	})
	// Agent hat die Steuerung übernommen (Windows Update installiert nicht selbst)
	waitFor(t, "Richtlinie angewendet", func() bool {
		sim.mu.Lock()
		defer sim.mu.Unlock()
		return sim.applied.ControlWindowsUpdate // Steuerung am System angewendet
	})
	waitFor(t, "Ring beim Agenten", func() bool {
		p := m.Policy()
		return p != nil && p.Ring == "Test"
	})

	// Nur das Sicherheitsupdate freigeben (manuell)
	if _, err := patchSvc.SetApproval(ctx, admin, []string{"windows:11111111-1111-1111-1111-111111111111"}, test.ID, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "Freigabe beim Agenten", func() bool { p := m.Policy(); return p != nil && len(p.Approved) == 1 })

	// Installation über eine Aufgabe (wie aus einem Paket heraus)
	task, err := ts.Create(ctx, admin, taskstore.Meta{Name: "Patchday", Platforms: []tasks.Platform{tasks.Windows}}, []tasks.Step{
		{ID: "s1", Type: "updates.install", Enabled: true, Params: pj(map[string]any{"reboot": "never"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := ts.Versions(ctx, task.ID)
	_ = ts.ToTest(ctx, admin, vs[0].ID)
	_ = ts.Release(ctx, admin, vs[0].ID)
	res, err := jobSvc.Create(ctx, admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: []string{devID}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.PushJobs(ctx, []string{devID})
	var info *jobs.ExecutionInfo
	var logs []jobs.LogEntry
	waitFor(t, "Patchday-Aufgabe beendet", func() bool {
		info, logs, _, _ = jobSvc.Execution(ctx, res.Executions[0])
		return info != nil && (info.Status == "succeeded" || info.Status == "failed")
	})
	msg := ""
	for _, l := range logs {
		if l.Kind == "step.end" {
			msg = l.Message
		}
	}
	if info.Status != "succeeded" || !strings.Contains(msg, "1 von 1 Updates installiert") {
		t.Fatalf("Aufgabe: %s / %s", info.Status, msg)
	}
	if len(sim.installed) != 1 || sim.installed[0] != "windows:11111111-1111-1111-1111-111111111111" {
		t.Fatalf("installiert: %v (nur Freigegebenes erlaubt)", sim.installed)
	}
	if sim.reboots != 0 {
		t.Fatal("Neustart trotz reboot=never")
	}

	// Server kennt das Ergebnis: installiert, Neustart ausstehend, Ring konform
	waitFor(t, "Ergebnis auf dem Server", func() bool {
		st, _ := patchSvc.DeviceStatus(ctx, devID)
		for _, u := range st.Updates {
			if u.ID == "windows:11111111-1111-1111-1111-111111111111" && u.State == "installed" {
				return st.RebootPending
			}
		}
		return false
	})
	cr, _, _ := patchSvc.Compliance(ctx)
	for _, r := range cr {
		if r.Ring == "Test" && (r.Devices != 1 || r.Compliant != 1 || r.RebootPending != 1) {
			t.Fatalf("Compliance Test-Ring: %+v", r)
		}
	}
	if r, _ := e.audit.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}
