package agentapi_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	agentsec "github.com/Melone155/EDGAR/internal/agent/security"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/security"
)

// simBitLocker simuliert BitLocker, TPM und Defender eines Windows-Geräts.
type simBitLocker struct {
	mu         sync.Mutex
	percent    int
	protectors []agentsec.Protector
	n          int
	scans      int
}

func validRecovery(seed int) string {
	var b []string
	for i := 0; i < 8; i++ {
		b = append(b, fmt.Sprintf("%06d", ((seed*31337+i*7777)%65536)*11))
	}
	return strings.Join(b, "-")
}

func (s *simBitLocker) Collect(context.Context) agentproto.SecurityState {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := []string{}
	for _, p := range s.protectors {
		ids = append(ids, p.ID)
	}
	return agentproto.SecurityState{CollectedAt: "2026-12-10T10:00:00Z", TPM: &agentproto.TPMState{Present: true, Ready: true, Version: "2.0"},
		Defender: &agentproto.Defender{Enabled: true, Antivirus: true, RealTime: true, SignatureUpdated: "2026-12-10T08:00:00Z"},
		Volumes:  []agentproto.EncVolume{{Kind: "bitlocker", Mount: "C:", OSVolume: true, Encrypted: s.percent == 100, Percent: s.percent, Protection: s.percent == 100, RecoveryIDs: ids}}}
}
func (s *simBitLocker) DefenderUpdate(context.Context) error { return nil }
func (s *simBitLocker) DefenderScan(context.Context, bool) error {
	s.mu.Lock()
	s.scans++
	s.mu.Unlock()
	return nil
}
func (s *simBitLocker) DefenderConfigure(context.Context, agentsec.DefenderSettings) error {
	return nil
}
func (s *simBitLocker) RecoveryProtectors(context.Context, string) ([]agentsec.Protector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agentsec.Protector(nil), s.protectors...), nil
}
func (s *simBitLocker) AddRecoveryProtector(context.Context, string) (agentsec.Protector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	p := agentsec.Protector{ID: fmt.Sprintf("%08X-0000-4000-8000-000000000000", s.n), Password: validRecovery(s.n)}
	s.protectors = append(s.protectors, p)
	return p, nil
}
func (s *simBitLocker) RemoveProtector(_ context.Context, _, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.protectors {
		if p.ID == id {
			s.protectors = append(s.protectors[:i], s.protectors[i+1:]...)
			break
		}
	}
	return nil
}
func (s *simBitLocker) EnableBitLocker(context.Context, string, agentsec.EnableOptions) error {
	s.mu.Lock()
	s.percent = 100 // in der Simulation sofort fertig
	s.mu.Unlock()
	return nil
}
func (s *simBitLocker) SuspendBitLocker(context.Context, string, int) error { return nil }
func (s *simBitLocker) ResumeBitLocker(context.Context, string) error       { return nil }

func TestSecurityEndToEnd(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	pool := e.dev.Pool()
	repoSvc, _ := repo.New(pool, e.audit, t.TempDir())
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := security.New(pool, e.audit, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Jobs, e.srv.Repo, e.srv.Security = jobSvc, repoSvc, secSvc

	sim := &simBitLocker{}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ag := e.newAgent(t, e.ca.CertPEM, "m-sec")
	ag.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: quiet, DeviceID: ag.c.DeviceID, JobKey: ag.c.JobKey, Download: ag.c.DownloadRepoFile, Send: ag.c.Send}
	devID, err := ag.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	m := &agentsec.Manager{Backend: ag.c, Platform: sim, Log: quiet}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	ag.c.OnSecurityRefresh = m.Refresh
	ag.c.Runner.Security = m
	ag.c.Runner.Start(runCtx)
	go ag.c.Run(runCtx)
	go m.Run(runCtx)
	waitFor(t, "Agent verbunden", func() bool { return e.hub.Online(devID) })

	// Status auf Anforderung
	if !e.srv.RequestSecurityRefresh(devID) {
		t.Fatal("Statusanforderung nicht zugestellt")
	}
	waitFor(t, "Status beim Server", func() bool {
		d, err := secSvc.Device(ctx, devID)
		return err == nil && d.CollectedAt != nil && d.Encryption == "unverschlüsselt" && d.Defender == "ok"
	})

	run := func(action string, params map[string]any) (*jobs.ExecutionInfo, []jobs.LogEntry) {
		t.Helper()
		res, err := jobSvc.CreateAction(ctx, admin, action, []jobs.ActionStep{{Type: action, Params: params}}, []string{devID})
		if err != nil {
			t.Fatal(err)
		}
		e.srv.PushJobs(ctx, []string{devID})
		var info *jobs.ExecutionInfo
		var logs []jobs.LogEntry
		waitFor(t, action+" beendet", func() bool {
			info, logs, _, _ = jobSvc.Execution(ctx, res.Executions[0])
			return info != nil && (info.Status == "succeeded" || info.Status == "failed")
		})
		return info, logs
	}

	// BitLocker aktivieren: Schlüssel wird hinterlegt, dann verschlüsselt
	info, logs := run("bitlocker.enable", map[string]any{"protector": "tpm"})
	if info.Status != "succeeded" {
		t.Fatalf("Aktivieren: %s %+v", info.Status, logs)
	}
	pw1 := validRecovery(1)
	for _, l := range logs {
		if strings.Contains(l.Message, pw1[:13]) {
			t.Fatalf("Wiederherstellungskennwort im Protokoll: %s", l.Message)
		}
	}
	var d *security.DeviceDetail
	waitFor(t, "verschlüsselt und hinterlegt", func() bool {
		d, _ = secSvc.Device(ctx, devID)
		return d != nil && d.Encryption == "verschlüsselt" && d.Escrow == "ok" && len(d.Keys) == 1
	})
	got, _, err := secSvc.Reveal(ctx, admin, d.Keys[0].ID, "Wiederherstellungstest")
	if err != nil || got != pw1 {
		t.Fatalf("Abruf: %q %v", got, err)
	}

	// Rotation: neuer Schlüssel hinterlegt, alter als ersetzt markiert
	info, logs = run("bitlocker.rotate", nil)
	if info.Status != "succeeded" {
		t.Fatalf("Rotation: %s %+v", info.Status, logs)
	}
	waitFor(t, "Rotation beim Server", func() bool {
		ks, _ := secSvc.DeviceKeys(ctx, devID)
		return len(ks) == 2 && ks[0].RetiredAt == nil && ks[1].RetiredAt != nil
	})
	ks, _ := secSvc.DeviceKeys(ctx, devID)
	if got, _, _ := secSvc.Reveal(ctx, admin, ks[0].ID, "Wiederherstellungstest 2"); got != validRecovery(2) {
		t.Fatalf("neuer Schlüssel: %q", got)
	}

	// Defender-Scan als Schnellaktion
	if info, _ := run("defender.scan", map[string]any{"scanType": "quick"}); info.Status != "succeeded" || sim.scans != 1 {
		t.Fatalf("Scan: %s %d", info.Status, sim.scans)
	}
	// Schnellaktion mit unbekanntem Schritt wird abgelehnt
	if _, err := jobSvc.CreateAction(ctx, admin, "x", []jobs.ActionStep{{Type: "gibt.es.nicht"}}, []string{devID}); err == nil {
		t.Error("unbekannter Schritt angenommen")
	}
	if r, _ := e.audit.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}
