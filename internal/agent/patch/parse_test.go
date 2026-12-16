package patch

import (
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

func TestParseWUAScan(t *testing.T) {
	raw := "\xef\xbb\xbf" + `{"source":"WSUS http://wsus:8530","reboot":true,"updates":[
 {"id":"6C5C4B4E-1111-4A2B-9C3D-0123456789AB","title":"2026-12 Kumulatives Update für Windows 11 (KB5050001)","kb":"5050001","classes":["0FA1201D-4330-4FA8-8AE9-B877473B6441"],"severity":"Critical","size":734003200,"date":"2026-12-09T00:00:00+01:00","type":1},
 {"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","title":"Intel - Display - 31.0.101.5186","kb":"","classes":[],"type":2},
 {"id":"kein-guid","title":"x","classes":[]},
 {"id":"11111111-2222-3333-4444-555555555555","title":"Security Intelligence-Update für Microsoft Defender","kb":"2267602","classes":["e0789628-ce08-4437-be74-2495b842f43b"],"type":1}
]}`
	sc, err := parseWUAScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !sc.RebootPending || sc.Source != "WSUS http://wsus:8530" || len(sc.Missing) != 3 {
		t.Fatalf("%+v", sc)
	}
	u := sc.Missing[0]
	if u.ID != "windows:6c5c4b4e-1111-4a2b-9c3d-0123456789ab" || u.KB != "KB5050001" || u.Classification != agentproto.ClassSecurity || u.ReleasedAt != "2026-12-08T23:00:00Z" {
		t.Errorf("CU: %+v", u)
	}
	if sc.Missing[1].Classification != agentproto.ClassDriver || sc.Missing[2].Classification != agentproto.ClassDefinition {
		t.Errorf("Klassen: %+v", sc.Missing)
	}
}

func TestParseWUAInstall(t *testing.T) {
	res, reboot, err := parseWUAInstall([]byte(`{"reboot":true,"results":[{"id":"6C5C4B4E-1111-4A2B-9C3D-0123456789AB","code":2,"reboot":true},{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","code":4,"hresult":-2145124329}]}`))
	if err != nil || !reboot || len(res) != 2 {
		t.Fatal(res, reboot, err)
	}
	if res[0].Result != "installed" || !res[0].RebootRequired || res[1].Result != "failed" || res[1].Message != "Windows Update Code 4, HRESULT 0x80240017" {
		t.Fatalf("%+v", res)
	}
	if _, _, err := parseWUAInstall([]byte(`{"error":"0x8024402C: Server nicht erreichbar"}`)); err == nil {
		t.Fatal("Fehler nicht erkannt")
	}
}

func TestParseApt(t *testing.T) {
	out := `WARNING: apt does not have a stable CLI interface. Use with caution in scripts.

Listing...
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
tzdata/noble-updates 2024b-0ubuntu0.24.04 all [upgradable from: 2024a-3ubuntu1.1]
libssl3/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]
`
	u := ParseAptUpgradable(out)
	if len(u) != 3 {
		t.Fatalf("%+v", u)
	}
	if u[0].ID != "linux:openssl=3.0.13-0ubuntu3.4" || u[0].Classification != agentproto.ClassSecurity || u[0].Title != "openssl 3.0.13-0ubuntu3.1 → 3.0.13-0ubuntu3.4" {
		t.Errorf("openssl: %+v", u[0])
	}
	if u[1].Classification != agentproto.ClassUpdate || u[2].Classification != agentproto.ClassSecurity {
		t.Errorf("Klassen: %+v", u)
	}
}

func TestInWindow(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	w := agentproto.MaintenanceWindow{Days: []int{1, 2, 3, 4, 5}, Start: "12:00", Hours: 2}
	mon := func(h, m int) time.Time { return time.Date(2026, 12, 7, h, m, 0, 0, loc) } // Montag
	if !InWindow(mon(12, 0), w) || !InWindow(mon(13, 59), w) || InWindow(mon(14, 0), w) || InWindow(mon(11, 59), w) {
		t.Error("Montag 12–14 Uhr")
	}
	if InWindow(time.Date(2026, 12, 6, 12, 30, 0, 0, loc), w) { // Sonntag
		t.Error("Sonntag nicht im Fenster")
	}
	night := agentproto.MaintenanceWindow{Days: []int{6}, Start: "22:00", Hours: 4} // Sa 22 – So 2
	sat23 := time.Date(2026, 12, 12, 23, 0, 0, 0, loc)
	sun1 := time.Date(2026, 12, 13, 1, 30, 0, 0, loc)
	sun3 := time.Date(2026, 12, 13, 3, 0, 0, 0, loc)
	if !InWindow(sat23, night) || !InWindow(sun1, night) || InWindow(sun3, night) {
		t.Error("Fenster über Mitternacht")
	}
	if WindowKey(sat23, night) != WindowKey(sun1, night) {
		t.Errorf("Fensterkennung über Mitternacht: %s / %s", WindowKey(sat23, night), WindowKey(sun1, night))
	}
	if InWindow(mon(12, 0), agentproto.MaintenanceWindow{}) {
		t.Error("leeres Fenster")
	}
}
