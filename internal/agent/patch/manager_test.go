package patch

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

type fakePlatform struct {
	mu        sync.Mutex
	missing   []agentproto.UpdateInfo
	installed [][]string
	applied   []agentproto.UpdatePolicy
	reboots   int
	reboot    bool
}

func (f *fakePlatform) Scan(context.Context) (agentproto.UpdateScan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return agentproto.UpdateScan{Source: "test", RebootPending: f.reboot, Missing: append([]agentproto.UpdateInfo(nil), f.missing...)}, nil
}

func (f *fakePlatform) Install(_ context.Context, ids []string, _ func(string)) ([]agentproto.PatchResult, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installed = append(f.installed, ids)
	var res []agentproto.PatchResult
	keep := f.missing[:0]
	done := map[string]bool{}
	for _, id := range ids {
		done[id] = true
		res = append(res, agentproto.PatchResult{ID: id, Result: "installed", RebootRequired: true})
	}
	for _, u := range f.missing {
		if !done[u.ID] {
			keep = append(keep, u)
		}
	}
	f.missing = keep
	f.reboot = true
	return res, true, nil
}

func (f *fakePlatform) Apply(p agentproto.UpdatePolicy) error {
	f.mu.Lock()
	f.applied = append(f.applied, p)
	f.mu.Unlock()
	return nil
}
func (f *fakePlatform) Reboot(time.Duration, string) error {
	f.mu.Lock()
	f.reboots++
	f.mu.Unlock()
	return nil
}

type fakeBackend struct {
	mu      sync.Mutex
	online  bool
	policy  agentproto.UpdatePolicy
	scans   []agentproto.UpdateScan
	results []agentproto.PatchResults
}

func (b *fakeBackend) PatchScan(_ context.Context, s agentproto.UpdateScan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.online {
		return errors.New("offline")
	}
	b.scans = append(b.scans, s)
	return nil
}
func (b *fakeBackend) PatchPolicy(_ context.Context, known string) (*agentproto.UpdatePolicy, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.policy.Version == known {
		return nil, nil
	}
	p := b.policy
	return &p, nil
}
func (b *fakeBackend) PatchResults(_ context.Context, r agentproto.PatchResults) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.online {
		return errors.New("offline")
	}
	b.results = append(b.results, r)
	return nil
}
func (b *fakeBackend) Online() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.online }

func setupManager(t *testing.T) (*Manager, *fakePlatform, *fakeBackend, *time.Time) {
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.Local) // Montag 9 Uhr
	plat := &fakePlatform{missing: []agentproto.UpdateInfo{
		{ID: "windows:sicher", Classification: agentproto.ClassSecurity},
		{ID: "windows:normal", Classification: agentproto.ClassUpdate},
		{ID: "windows:nicht-freigegeben", Classification: agentproto.ClassSecurity},
	}}
	be := &fakeBackend{online: true, policy: agentproto.UpdatePolicy{Version: "v1", Ring: "Test", Approved: []string{"windows:sicher", "windows:normal"},
		Window: agentproto.MaintenanceWindow{Days: []int{1, 2, 3, 4, 5}, Start: "12:00", Hours: 2}, Reboot: "auto", RebootDelayMin: 15, ControlWindowsUpdate: true}}
	m := &Manager{Backend: be, Platform: plat, StateFile: filepath.Join(t.TempDir(), "patch.json"), Now: func() time.Time { return now }}
	return m, plat, be, &now
}

func TestOnlyApprovedInWindowOnce(t *testing.T) {
	m, plat, be, now := setupManager(t)
	ctx := context.Background()
	m.Tick(ctx) // 9 Uhr: Suche + Richtlinie, aber kein Fenster
	if len(plat.installed) != 0 || len(be.scans) != 1 || len(plat.applied) != 1 || !plat.applied[0].ControlWindowsUpdate {
		t.Fatalf("vor dem Fenster: installiert=%v scans=%d applied=%d", plat.installed, len(be.scans), len(plat.applied))
	}
	*now = now.Add(3*time.Hour + 30*time.Minute) // 12:30 im Fenster
	m.Tick(ctx)
	if len(plat.installed) != 1 || len(plat.installed[0]) != 2 {
		t.Fatalf("im Fenster: %v", plat.installed)
	}
	for _, id := range plat.installed[0] {
		if id == "windows:nicht-freigegeben" {
			t.Fatal("nicht freigegebenes Update installiert")
		}
	}
	if plat.reboots != 1 || len(be.results) != 1 || len(be.results[0].Results) != 2 {
		t.Fatalf("Neustart/Ergebnisse: %d %+v", plat.reboots, be.results)
	}
	// gleiche Fensterrunde: kein zweiter Versuch, auch wenn neue Freigaben kommen
	plat.missing = append(plat.missing, agentproto.UpdateInfo{ID: "windows:neu", Classification: agentproto.ClassSecurity})
	be.policy.Version, be.policy.Approved = "v2", []string{"windows:neu"}
	_ = m.RefreshPolicy(ctx)
	*now = now.Add(30 * time.Minute)
	m.Tick(ctx)
	if len(plat.installed) != 1 {
		t.Fatalf("zweiter Versuch im selben Fenster: %v", plat.installed)
	}
	// nächster Tag, neues Fenster
	*now = now.Add(24 * time.Hour)
	m.Tick(ctx)
	if len(plat.installed) != 2 || plat.installed[1][0] != "windows:neu" {
		t.Fatalf("nächstes Fenster: %v", plat.installed)
	}
}

func TestNoRebootWhenRingSaysNone(t *testing.T) {
	m, plat, be, _ := setupManager(t)
	be.policy.Reboot = "none"
	ctx := context.Background()
	_ = m.RefreshPolicy(ctx)
	sum, err := m.InstallApproved(ctx, false, nil)
	if err != nil || sum.Installed != 2 || !sum.RebootPending {
		t.Fatalf("%+v %v", sum, err)
	}
	m.RebootIfAllowed(sum)
	if plat.reboots != 0 {
		t.Fatal("Neustart trotz Ring-Einstellung „none“")
	}
}

func TestSecurityOnlyAndOfflineResults(t *testing.T) {
	m, plat, be, _ := setupManager(t)
	ctx := context.Background()
	_ = m.RefreshPolicy(ctx)
	be.online = false // Ergebnisse können nicht gemeldet werden
	// InstallApproved sucht vorher; Richtlinie ist bekannt, Server nicht erreichbar
	sum, err := m.InstallApproved(ctx, true, nil)
	if err != nil || sum.Attempted != 1 || plat.installed[0][0] != "windows:sicher" {
		t.Fatalf("nur Sicherheitsupdates: %+v %v %v", sum, err, plat.installed)
	}
	if len(be.results) != 0 {
		t.Fatal("Ergebnis trotz offline gemeldet")
	}
	// neuer Manager liest den Zustand und meldet nach, sobald online
	m2 := &Manager{Backend: be, Platform: plat, StateFile: m.StateFile, Now: m.Now}
	m2.Load()
	be.online = true
	m2.Tick(ctx)
	if len(be.results) != 1 || be.results[0].Results[0].ID != "windows:sicher" {
		t.Fatalf("Nachmeldung: %+v", be.results)
	}
	if s := (Summary{}).String(); s != "keine freigegebenen Updates offen" {
		t.Fatal(s)
	}
}
