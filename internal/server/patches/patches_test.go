package patches_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

type fx struct {
	s    *patches.Service
	pool *pgxpool.Pool
	now  time.Time
	log  *audit.Log
}

func setup(t *testing.T) *fx {
	pool := pgtest.New(t)
	a := audit.New(pool, bytes.Repeat([]byte{9}, 32))
	f := &fx{s: patches.New(pool, a), pool: pool, now: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), log: a}
	f.s.Now = func() time.Time { return f.now }
	return f
}

func (f *fx) device(t *testing.T, host, os string) string {
	var id string
	if err := f.pool.QueryRow(context.Background(), "INSERT INTO device (hostname, os_family) VALUES ($1,$2) RETURNING id::text", host, os).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func ring(t *testing.T, s *patches.Service, name string) patches.Ring {
	rs, _ := s.Rings(context.Background())
	for _, r := range rs {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("Ring %s fehlt", name)
	return patches.Ring{}
}

func scan(at time.Time, ids ...string) agentproto.UpdateScan {
	sc := agentproto.UpdateScan{ScannedAt: at.Format(time.RFC3339), Source: "Microsoft Update"}
	for _, id := range ids {
		cls := agentproto.ClassSecurity
		if id == "windows:treiber" {
			cls = agentproto.ClassDriver
		}
		sc.Missing = append(sc.Missing, agentproto.UpdateInfo{ID: id, Title: "Update " + id, KB: "KB5000001", Classification: cls, SizeBytes: 1000})
	}
	return sc
}

func TestStagedRolloutAndPolicy(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	test, server, alle := ring(t, f.s, "Test"), ring(t, f.s, "Server"), ring(t, f.s, "Alle")
	if !alle.IsDefault || len(test.AutoRules) != 1 || test.Window.Start != "12:00" {
		t.Fatalf("Standard-Ringe: %+v %+v", test, alle)
	}
	pcTest, pcSrv, pcAlle := f.device(t, "PC-TEST", "windows"), f.device(t, "SRV-01", "windows"), f.device(t, "PC-01", "windows")
	lin := f.device(t, "LNX-01", "linux")
	if _, err := f.s.AssignRing(ctx, anna, []string{pcTest}, test.ID); err != nil {
		t.Fatal(err)
	}
	_, _ = f.s.AssignRing(ctx, anna, []string{pcSrv}, server.ID)

	for _, d := range []string{pcTest, pcSrv, pcAlle} {
		if err := f.s.StoreScan(ctx, d, "windows", scan(f.now, "windows:sicher", "windows:treiber", "linux:fremd=1")); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.s.StoreScan(ctx, lin, "linux", agentproto.UpdateScan{ScannedAt: f.now.Format(time.RFC3339), Source: "apt",
		Missing: []agentproto.UpdateInfo{{ID: "linux:openssl=3.0.13-1", Title: "openssl", Classification: agentproto.ClassSecurity}}})

	cat, _ := f.s.Catalog(ctx, "windows")
	if len(cat) != 2 { // fremde Plattform verworfen
		t.Fatalf("Katalog: %+v", cat)
	}
	// Tag 0: Test-Ring gibt Sicherheitsupdates sofort frei, Treiber nicht
	n, err := f.s.AutoApprove(ctx)
	if err != nil || n != 2 { // windows:sicher + linux:openssl im Test-Ring
		t.Fatalf("AutoApprove Tag 0: %d %v", n, err)
	}
	p, _ := f.s.Policy(ctx, pcTest)
	if p.Ring != "Test" || len(p.Approved) != 1 || p.Approved[0] != "windows:sicher" || p.Reboot != "auto" || !p.ControlWindowsUpdate {
		t.Fatalf("Richtlinie Test: %+v", p)
	}
	if p2, _ := f.s.Policy(ctx, pcSrv); len(p2.Approved) != 0 {
		t.Fatalf("Server-Ring zu früh: %+v", p2)
	}
	// Tag 3: Server-Ring (3 Tage nach Freigabe im Test-Ring)
	f.now = f.now.Add(3*24*time.Hour + time.Minute)
	_, _ = f.s.AutoApprove(ctx)
	if p2, _ := f.s.Policy(ctx, pcSrv); len(p2.Approved) != 1 {
		t.Fatalf("Server-Ring Tag 3: %+v", p2)
	}
	if p3, _ := f.s.Policy(ctx, pcAlle); len(p3.Approved) != 0 || p3.Ring != "Alle" {
		t.Fatalf("Alle zu früh: %+v", p3)
	}
	// Tag 10: Alle (7 Tage nach Server)
	f.now = f.now.Add(7*24*time.Hour + time.Minute)
	_, _ = f.s.AutoApprove(ctx)
	p3, _ := f.s.Policy(ctx, pcAlle)
	if len(p3.Approved) != 1 {
		t.Fatalf("Alle Tag 10: %+v", p3)
	}
	// Version ändert sich mit dem Inhalt
	v := p3.Version
	_, _ = f.s.SetApproval(ctx, anna, []string{"windows:treiber"}, alle.ID, true)
	if p4, _ := f.s.Policy(ctx, pcAlle); p4.Version == v || len(p4.Approved) != 2 {
		t.Fatalf("manuelle Freigabe: %+v", p4)
	}

	// Ergebnis: installiert -> nicht mehr in der Richtlinie; nächste Suche bestätigt
	_ = f.s.StoreResults(ctx, pcAlle, agentproto.PatchResults{Results: []agentproto.PatchResult{{ID: "windows:sicher", Result: "installed"}, {ID: "windows:treiber", Result: "failed", Message: "0x80070005"}}, RebootPending: true})
	p5, _ := f.s.Policy(ctx, pcAlle)
	if len(p5.Approved) != 1 || p5.Approved[0] != "windows:treiber" {
		t.Fatalf("nach Installation: %+v", p5)
	}
	sc := scan(f.now, "windows:treiber")
	sc.RebootPending = true
	_ = f.s.StoreScan(ctx, pcAlle, "windows", sc)
	st, _ := f.s.DeviceStatus(ctx, pcAlle)
	states := map[string]string{}
	for _, u := range st.Updates {
		states[u.ID] = u.State
	}
	if states["windows:sicher"] != "installed" || states["windows:treiber"] != "failed" || st.Ring != "Alle" {
		t.Fatalf("Gerätestatus: %+v %v", st, states)
	}

	// Ablehnen: Freigaben weg, nicht mehr freigebbar
	if _, err := f.s.SetDeclined(ctx, anna, []string{"windows:treiber"}, true); err != nil {
		t.Fatal(err)
	}
	if p6, _ := f.s.Policy(ctx, pcAlle); len(p6.Approved) != 0 {
		t.Fatalf("abgelehntes Update noch freigegeben: %+v", p6)
	}
	if n, _ := f.s.SetApproval(ctx, anna, []string{"windows:treiber"}, alle.ID, true); n != 0 {
		t.Fatal("abgelehntes Update ließ sich freigeben")
	}

	// Compliance
	rings, devs, err := f.s.Compliance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byRing := map[string]patches.ComplianceRing{}
	for _, r := range rings {
		byRing[r.Ring] = r
	}
	// Alle: PC-01 (konform, Treiber abgelehnt, Neustart offen) + LNX-01 (openssl freigegeben, offen)
	if byRing["Test"].Devices != 1 || byRing["Test"].MissingDev != 1 || byRing["Alle"].Devices != 2 || byRing["Alle"].Compliant != 1 ||
		byRing["Alle"].MissingDev != 1 || byRing["Alle"].RebootPending != 1 || byRing["Alle"].NoScan != 1 {
		t.Fatalf("Compliance: %+v", byRing)
	}
	if len(devs) != 4 {
		t.Fatalf("Geräte im Bericht: %d", len(devs))
	}
	if r, _ := f.log.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}

func TestRingsAndSettings(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bad := []patches.Ring{
		{Name: "", Reboot: "none"},
		{Name: "x", Reboot: "sofort"},
		{Name: "x", Reboot: "none", Window: agentproto.MaintenanceWindow{Days: []int{8}, Start: "12:00", Hours: 1}},
		{Name: "x", Reboot: "none", Window: agentproto.MaintenanceWindow{Days: []int{1}, Start: "25:00", Hours: 1}},
		{Name: "x", Reboot: "none", AutoRules: []patches.Rule{{Classifications: []string{"Spam"}}}},
		{Name: "Test", Reboot: "none"}, // gibt es schon
	}
	for i, r := range bad {
		if _, err := f.s.SaveRing(ctx, anna, r); !errors.Is(err, patches.ErrBadInput) {
			t.Errorf("Fall %d: %v", i, err)
		}
	}
	nr, err := f.s.SaveRing(ctx, anna, patches.Ring{Name: "Pilot", Sort: 15, Reboot: "auto", RebootDelayMin: 30, IsDefault: true,
		Window: agentproto.MaintenanceWindow{Days: []int{3, 1}, Start: "06:30", Hours: 2}})
	if err != nil || !nr.IsDefault || nr.Window.Days[0] != 1 {
		t.Fatalf("neuer Ring: %+v %v", nr, err)
	}
	if ring(t, f.s, "Alle").IsDefault {
		t.Fatal("zwei Standard-Ringe")
	}
	if err := f.s.DeleteRing(ctx, anna, nr.ID); !errors.Is(err, patches.ErrDefault) {
		t.Fatalf("Standard-Ring löschbar: %v", err)
	}
	if _, err := f.s.SaveSettings(ctx, anna, patches.Settings{WSUSServer: "ftp://x"}); !errors.Is(err, patches.ErrBadInput) {
		t.Fatalf("WSUS-Prüfung: %v", err)
	}
	st, err := f.s.SaveSettings(ctx, anna, patches.Settings{ControlWindowsUpdate: true, WSUSServer: "http://wsus.example.com:8530/", AptProxy: "http://apt-cache:3142"})
	if err != nil || st.WSUSServer != "http://wsus.example.com:8530" {
		t.Fatalf("Einstellungen: %+v %v", st, err)
	}
	d := f.device(t, "PC", "windows")
	p, _ := f.s.Policy(ctx, d)
	if p.WSUSServer != "http://wsus.example.com:8530" || p.AptProxy != "http://apt-cache:3142" || p.Ring != "Pilot" {
		t.Fatalf("Richtlinie mit Einstellungen: %+v", p)
	}
}
