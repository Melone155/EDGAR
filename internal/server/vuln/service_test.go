package vuln_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/vuln"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

const osvDeb = `{"id":"DEBIAN-CVE-2024-5535","upstream":["CVE-2024-5535"],"details":"OpenSSL SSL_select_next_proto buffer overread",
 "affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.14-1~deb12u1"}]}]}]}`
const osvDebOpen = `{"id":"DEBIAN-CVE-2025-0001","upstream":["CVE-2025-0001"],"details":"noch ohne Fix",
 "affected":[{"package":{"ecosystem":"Debian:12","name":"glibc"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
const osvUbu = `{"id":"UBUNTU-CVE-2024-6387","aliases":["CVE-2024-6387"],"details":"regreSSHion",
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]}]}`

const msrcIdx = `{"value":[{"ID":"2026-Nov","CvrfUrl":"http://ignored/2026-Nov","CurrentReleaseDate":"2026-11-10T08:00:00Z"},
 {"ID":"2026-Dec","CvrfUrl":"http://ignored/2026-Dec","CurrentReleaseDate":"2026-12-09T08:00:00Z"}]}`
const msrcDec = `{"Vulnerability":[{"CVE":"CVE-2026-21001","Title":{"Value":"Windows Kernel Elevation of Privilege Vulnerability"},
 "Threats":[{"Type":3,"Description":{"Value":"Important"}}],"CVSSScoreSets":[{"BaseScore":7.8}],
 "Remediations":[{"Type":2,"Description":{"Value":"5050001"}}]}]}`

const nvd7zip = `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-11477","descriptions":[{"lang":"en","value":"7-Zip Zstandard Decompression Integer Underflow"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.8}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*","versionEndExcluding":"24.07"}]}]}]}}]}`

func zipOf(t *testing.T, docs ...string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, d := range docs {
		w, _ := zw.Create(string(rune('a'+i)) + ".json")
		_, _ = w.Write([]byte(d))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fx struct {
	s    *vuln.Service
	pool *pgxpool.Pool
	now  time.Time
	hits atomic.Int32
}

func setup(t *testing.T) *fx {
	pool := pgtest.New(t)
	a := audit.New(pool, bytes.Repeat([]byte{9}, 32))
	f := &fx{s: vuln.New(pool, a), pool: pool, now: time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)}
	f.s.Now = func() time.Time { return f.now }
	f.s.TempDir = t.TempDir()
	debZip, ubuZip := zipOf(t, osvDeb, osvDebOpen), zipOf(t, osvUbu)
	mux := http.NewServeMux()
	mux.HandleFunc("/Debian/all.zip", func(w http.ResponseWriter, r *http.Request) { f.hits.Add(1); _, _ = w.Write(debZip) })
	mux.HandleFunc("/Ubuntu/all.zip", func(w http.ResponseWriter, r *http.Request) { f.hits.Add(1); _, _ = w.Write(ubuZip) })
	mux.HandleFunc("/cvrf/v3.0/updates", func(w http.ResponseWriter, r *http.Request) { f.hits.Add(1); _, _ = w.Write([]byte(msrcIdx)) })
	mux.HandleFunc("/cvrf/v3.0/cvrf/2026-Dec", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(msrcDec)) })
	mux.HandleFunc("/cvrf/v3.0/cvrf/2026-Nov", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"Vulnerability":[]}`)) })
	mux.HandleFunc("/rest/json/cves/2.0", func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if strings.Contains(r.URL.Query().Get("virtualMatchString"), ":7-zip:7-zip") {
			_, _ = w.Write([]byte(nvd7zip))
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.s.OSVBase, f.s.MSRCBase, f.s.NVDBase = srv.URL, srv.URL, srv.URL
	return f
}

func (f *fx) device(t *testing.T, host, family, osName string, inv map[string]any) string {
	ctx := context.Background()
	var id string
	if err := f.pool.QueryRow(ctx, "INSERT INTO device (hostname, os_family, os_name) VALUES ($1,$2,$3) RETURNING id::text", host, family, osName).Scan(&id); err != nil {
		t.Fatal(err)
	}
	f.inventory(t, id, inv)
	return id
}

func (f *fx) inventory(t *testing.T, id string, inv map[string]any) {
	raw, _ := json.Marshal(inv)
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO device_inventory (device_id, collected_at, data) VALUES ($1, now(), $2)
		ON CONFLICT (device_id) DO UPDATE SET data=EXCLUDED.data`, id, raw); err != nil {
		t.Fatal(err)
	}
}

func deb(name, ver, src, srcVer string) map[string]any {
	return map[string]any{"name": name, "version": ver, "source": "dpkg", "srcName": src, "srcVersion": srcVer}
}

func TestFeedsMatchAndFix(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	debInv := func(sslVer string) map[string]any {
		return map[string]any{"os": map[string]any{"name": "Debian GNU/Linux 12 (bookworm)", "version": "12"},
			"software": []any{deb("libssl3", sslVer, "openssl", sslVer), deb("openssl", sslVer, "", ""), deb("libc6", "2.36-9+deb12u7", "glibc", "2.36-9+deb12u7")}}
	}
	debian := f.device(t, "deb1", "linux", "Debian GNU/Linux 12 (bookworm)", debInv("3.0.13-1~deb12u1"))
	ubuntu := f.device(t, "ubu1", "linux", "Ubuntu 24.04.1 LTS", map[string]any{"os": map[string]any{"name": "Ubuntu 24.04.1 LTS", "version": "24.04"},
		"software": []any{deb("openssh-server", "1:9.6p1-3ubuntu13.4", "openssh", "1:9.6p1-3ubuntu13.4")}}) // bereits behoben
	win := f.device(t, "win1", "windows", "Microsoft Windows 11 Pro", map[string]any{"os": map[string]any{"name": "Microsoft Windows 11 Pro"},
		"software": []any{map[string]any{"name": "7-Zip 24.06 (x64)", "version": "24.06", "source": "msi"}, map[string]any{"name": "Irgendwas", "version": "1.0"}}})
	// Windows: fehlendes Update mit KB laut Update-Suche
	if _, err := f.pool.Exec(ctx, `INSERT INTO update_item (id, platform, title, kb, classification) VALUES ('windows:cu', 'windows', '2026-12 Kumulatives Update', 'KB5050001', 'Security');
		INSERT INTO device_update (device_id, update_id, state) VALUES ('`+win+`', 'windows:cu', 'missing')`); err != nil {
		t.Fatal(err)
	}

	// Ohne passende Geräte würde nichts geladen; hier sind alle vier Feeds nötig.
	if err := f.s.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	states, _ := f.s.FeedStates(ctx)
	for _, st := range states {
		if !st.Needed || st.LastSuccess == nil || st.LastError != "" || st.Items == 0 {
			t.Errorf("Feed %s: %+v", st.Feed, st)
		}
	}

	dfs, err := f.s.DeviceFindings(ctx, debian)
	if err != nil {
		t.Fatal(err)
	}
	if len(dfs) != 2 {
		t.Fatalf("Debian: %d Befunde %+v", len(dfs), dfs)
	}
	got := map[string]vuln.DeviceFinding{}
	for _, d := range dfs {
		got[d.VulnID] = d
	}
	if d := got["CVE-2024-5535"]; d.Item != "openssl" || d.Installed != "3.0.13-1~deb12u1" || d.FixedBy != "3.0.14-1~deb12u1" || d.Confidence != "sicher" || d.Kind != "package" {
		t.Errorf("openssl: %+v", d)
	}
	if d := got["CVE-2025-0001"]; d.Item != "glibc" || d.FixedBy != "" {
		t.Errorf("glibc ohne Fix: %+v", d)
	}
	if u, _ := f.s.DeviceFindings(ctx, ubuntu); len(u) != 0 {
		t.Errorf("Ubuntu ist behoben, trotzdem: %+v", u)
	}
	w, _ := f.s.DeviceFindings(ctx, win)
	wm := map[string]vuln.DeviceFinding{}
	for _, d := range w {
		wm[d.VulnID] = d
	}
	if d := wm["CVE-2026-21001"]; len(w) != 2 || d.Kind != "kb" || d.Confidence != "sicher" || d.FixedBy != "KB5050001" || d.UpdateID != "windows:cu" || d.Approved || d.Severity != "high" {
		t.Errorf("Windows KB: %+v", w)
	}
	if d := wm["CVE-2024-11477"]; d.Kind != "cpe" || d.Confidence != "wahrscheinlich" || d.Item != "7-Zip 24.06 (x64)" || d.FixedBy != "24.07" {
		t.Errorf("Windows 7-Zip: %+v", d)
	}

	// Freigabe im Update-Management wird in der Schwachstelle angezeigt
	if _, err := f.pool.Exec(ctx, `INSERT INTO update_approval (update_id, ring_id, approved_by) SELECT 'windows:cu', id, 'anna' FROM patch_ring WHERE is_default`); err != nil {
		t.Fatal(err)
	}
	det, err := f.s.Vuln(ctx, "CVE-2026-21001")
	if err != nil || len(det.Affected) != 1 || !det.Affected[0].Approved || len(det.KBs) != 1 || det.Devices != 1 {
		t.Fatalf("Detail: %+v %v", det, err)
	}
	if _, err := f.s.Vuln(ctx, "CVE-1999-0001"); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("unbekannt: %v", err)
	}

	ov, _ := f.s.Overview(ctx)
	if ov.OpenVulns != 4 || ov.AffectedDevices != 2 || ov.Devices != 3 || ov.Certain != 3 || ov.Probable != 1 || ov.Fixable != 3 || ov.BySeverity["high"] != 2 {
		t.Errorf("Übersicht: %+v", ov)
	}
	vs, _ := f.s.Vulns(ctx)
	if len(vs) != 4 || vs[0].Severity != "high" {
		t.Errorf("Liste: %+v", vs)
	}

	// Update eingespielt -> Befund verschwindet beim nächsten Abgleich; first_seen bleibt für Übriges
	var first time.Time
	_ = f.pool.QueryRow(ctx, "SELECT first_seen FROM device_vuln WHERE device_id=$1 AND item='glibc'", debian).Scan(&first)
	f.now = f.now.Add(time.Hour)
	f.inventory(t, debian, debInv("3.0.15-1~deb12u1"))
	if _, err := f.pool.Exec(ctx, "UPDATE device_update SET state='installed' WHERE device_id=$1", win); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Match(ctx); err != nil {
		t.Fatal(err)
	}
	dfs, _ = f.s.DeviceFindings(ctx, debian)
	if len(dfs) != 1 || dfs[0].VulnID != "CVE-2025-0001" || !dfs[0].FirstSeen.Equal(first) {
		t.Errorf("nach Update: %+v", dfs)
	}
	if w, _ := f.s.DeviceFindings(ctx, win); len(w) != 1 || w[0].Kind != "cpe" {
		t.Errorf("Windows nach KB: %+v", w)
	}

	// nicht fällig -> kein erneuter Download; Neuladen angefordert -> Download
	before := f.hits.Load()
	if err := f.s.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	if f.hits.Load() != before {
		t.Error("Feeds trotz frischem Stand neu geladen")
	}
	f.now = f.now.Add(time.Minute)
	if err := f.s.RequestRefresh(ctx, anna); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	_ = f.s.RunDue(ctx)
	if f.hits.Load() < before+4 {
		t.Errorf("Neuladen: %d -> %d", before, f.hits.Load())
	}
}

func TestFeedErrorsAndSettings(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.device(t, "win1", "windows", "Windows", map[string]any{})
	f.s.MSRCBase = "http://example.invalid" // kein HTTPS
	f.s.NVDBase = f.s.OSVBase + "/fehlt"
	_ = f.s.RunDue(ctx)
	states, _ := f.s.FeedStates(ctx)
	for _, st := range states {
		switch st.Feed {
		case vuln.FeedMSRC:
			if !strings.Contains(st.LastError, "HTTPS") || st.LastSuccess != nil {
				t.Errorf("MSRC: %+v", st)
			}
		case vuln.FeedNVD:
			if st.LastError == "" {
				t.Errorf("NVD: %+v", st)
			}
		case vuln.FeedOSVDebian, vuln.FeedOSVUbuntu:
			if st.Needed || st.LastRun != nil {
				t.Errorf("%s ohne Linux-Geräte geladen: %+v", st.Feed, st)
			}
		}
	}
	st, _ := f.s.Settings(ctx)
	st.NVD = false
	st.MSRCMonths = 0
	if _, err := f.s.SaveSettings(ctx, anna, st); !errors.Is(err, vuln.ErrBadInput) {
		t.Errorf("Monate 0: %v", err)
	}
	st.MSRCMonths = 12
	if _, err := f.s.SaveSettings(ctx, anna, st); err != nil {
		t.Fatal(err)
	}
	states, _ = f.s.FeedStates(ctx)
	for _, s := range states {
		if s.Feed == vuln.FeedNVD && s.Needed {
			t.Error("NVD abgeschaltet, trotzdem nötig")
		}
	}
}

func TestMappings(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.device(t, "win1", "windows", "Windows", map[string]any{"software": []any{map[string]any{"name": "Contoso Tool 3", "version": "3.1"}}})
	ms, _ := f.s.Mappings(ctx)
	if len(ms) < 20 || !ms[0].Builtin && ms[len(ms)-1].Builtin {
		t.Fatalf("Vorgaben: %d", len(ms))
	}
	for _, bad := range []vuln.Mapping{{Pattern: "(", Vendor: "a", Product: "b"}, {Pattern: "x", Vendor: "A B", Product: "b"}, {Pattern: "", Vendor: "a", Product: "b"}} {
		if _, err := f.s.SaveMapping(ctx, anna, bad); !errors.Is(err, vuln.ErrBadInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	m, err := f.s.SaveMapping(ctx, anna, vuln.Mapping{Pattern: "^Contoso Tool", Vendor: "Contoso", Product: "tool", Enabled: true})
	if err != nil || m.ID == "" || m.Vendor != "contoso" {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := f.s.SaveMapping(ctx, anna, vuln.Mapping{Pattern: "^contoso tool", Vendor: "contoso", Product: "tool"}); !errors.Is(err, vuln.ErrBadInput) {
		t.Errorf("doppelt: %v", err)
	}
	ms, _ = f.s.Mappings(ctx)
	var builtinID string
	for _, x := range ms {
		if x.ID == m.ID && x.Matches != 1 {
			t.Errorf("Treffer: %+v", x)
		}
		if x.Builtin {
			builtinID = x.ID
		}
	}
	if err := f.s.DeleteMapping(ctx, anna, builtinID); !errors.Is(err, vuln.ErrBadInput) {
		t.Errorf("eingebaut gelöscht: %v", err)
	}
	b, err := f.s.SaveMapping(ctx, anna, vuln.Mapping{ID: builtinID, Pattern: "anders", Vendor: "x", Product: "y", Enabled: false})
	if err != nil || b.Enabled || b.Pattern == "anders" {
		t.Errorf("eingebaut abschalten: %+v %v", b, err)
	}
	if err := f.s.DeleteMapping(ctx, anna, m.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DeleteMapping(ctx, anna, m.ID); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("zweimal: %v", err)
	}
}
