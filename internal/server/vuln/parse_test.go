package vuln

import (
	"archive/zip"
	"bytes"
	"slices"
	"testing"
)

func TestCVSS3Base(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for v, want := range cases {
		got, ok := CVSS3Base(v)
		if !ok || got != want {
			t.Errorf("%s: %v (%v), erwartet %v", v, got, ok, want)
		}
	}
	if _, ok := CVSS3Base("CVSS:4.0/AV:N"); ok {
		t.Error("CVSS 4 als 3 gewertet")
	}
}

const osvDebian = `{"id":"DEBIAN-CVE-2024-5535","aliases":[],"upstream":["CVE-2024-5535"],"summary":"","details":"Issue summary: Calling the OpenSSL API function SSL_select_next_proto...\nmore",
 "published":"2024-06-27T11:15:24Z","modified":"2024-11-20T05:20:46Z",
 "affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.14-1~deb12u1"}]}]},
             {"package":{"ecosystem":"Debian:13","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.3.1-6"}]}]},
             {"package":{"ecosystem":"Debian:11","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`

const osvUbuntu = `{"id":"UBUNTU-CVE-2024-6387","aliases":["CVE-2024-6387"],"details":"regreSSHion: signal handler race","published":"2024-07-01T13:00:00Z",
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"high"}],
 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]},
             {"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`

func TestParseOSV(t *testing.T) {
	r, err := ParseOSV([]byte(osvDebian))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "CVE-2024-5535" || len(r.Pkgs) != 3 || r.Pkgs[0].Ecosystem != "Debian:12" || r.Pkgs[0].Fixed != "3.0.14-1~deb12u1" || r.Pkgs[2].Fixed != "" {
		t.Fatalf("Debian: %+v", r)
	}
	if r.Summary == "" || r.URL != "https://nvd.nist.gov/vuln/detail/CVE-2024-5535" {
		t.Errorf("Zusammenfassung/URL: %+v", r)
	}
	if !InDebRange("3.0.13-1~deb12u1", r.Pkgs[0]) || InDebRange("3.0.14-1~deb12u1", r.Pkgs[0]) || InDebRange("3.0.15-1~deb12u1", r.Pkgs[0]) {
		t.Error("Bereichsprüfung Debian")
	}
	u, _ := ParseOSV([]byte(osvUbuntu))
	if u.ID != "CVE-2024-6387" || len(u.Pkgs) != 1 || u.Pkgs[0].Ecosystem != "Ubuntu:24.04" || u.CVSS == nil || *u.CVSS != 8.1 || u.Severity != "high" {
		t.Fatalf("Ubuntu: %+v cvss=%v", u, u.CVSS)
	}
	if !InDebRange("1:9.6p1-3ubuntu13.2", u.Pkgs[0]) || InDebRange("1:9.6p1-3ubuntu13.3", u.Pkgs[0]) || InDebRange("1:9.6p1-3ubuntu13.4", u.Pkgs[0]) {
		t.Error("Bereichsprüfung Ubuntu (mit Epoche)")
	}
	// Archiv
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, s := range map[string]string{"a.json": osvDebian, "b.json": osvUbuntu, "readme.txt": "x"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(s))
	}
	_ = zw.Close()
	var ids []string
	n, err := ParseOSVZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), func(r *Record) error { ids = append(ids, r.ID); return nil })
	if err != nil || n != 2 {
		t.Fatalf("Archiv: %d %v %v", n, err, ids)
	}
}

const msrcSample = `{"Vulnerability":[
 {"CVE":"CVE-2026-21001","Title":{"Value":"Windows Kernel Elevation of Privilege Vulnerability"},
  "Threats":[{"Type":0,"Description":{"Value":"Elevation of Privilege"}},{"Type":3,"Description":{"Value":"Important"}},{"Type":3,"Description":{"Value":"Critical"}}],
  "CVSSScoreSets":[{"BaseScore":7.8},{"BaseScore":8.8}],
  "Remediations":[{"Type":2,"Description":{"Value":"5050001"}},{"Type":2,"Description":{"Value":"KB5050002"}},{"Type":5,"Description":{"Value":"Release Notes"}},{"Type":2,"Description":{"Value":"5050001"}}],
  "RevisionHistory":[{"Date":"2026-12-09T08:00:00"},{"Date":"2026-12-12T08:00:00"}]},
 {"CVE":"ADV990001","Title":{"Value":"Servicing Stack"}, "Remediations":[{"Type":2,"Description":{"Value":"5050003"}}]},
 {"CVE":"CVE-2026-21002","Title":{"Value":"ohne KB"},"Remediations":[{"Type":3,"Description":{"Value":"Workaround"}}]}
]}`

func TestParseMSRC(t *testing.T) {
	rs, err := ParseMSRC([]byte(msrcSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("%d Einträge", len(rs))
	}
	r := rs[0]
	if r.ID != "CVE-2026-21001" || r.Severity != "critical" || *r.CVSS != 8.8 || len(r.KBs) != 2 || r.KBs[0] != "KB5050001" || r.KBs[1] != "KB5050002" || r.Published == nil {
		t.Fatalf("%+v", r)
	}
}

func TestMSRCIndexSortsByMonth(t *testing.T) {
	idx, err := parseMSRCIndex([]byte(`{"value":[
 {"ID":"2026-Dec","CurrentReleaseDate":"2026-12-10T08:00:00Z"},{"ID":"2000-Feb","CurrentReleaseDate":"2026-12-11T08:00:00Z"},{"ID":"2025-Jun","CurrentReleaseDate":"2025-07-01T08:00:00Z"}]}`))
	if err != nil || len(idx) != 3 || idx[0].id != "2000-Feb" || idx[1].id != "2025-Jun" || idx[2].id != "2026-Dec" {
		t.Fatalf("%+v %v", idx, err)
	}
}

func TestParseMSRCBuilds(t *testing.T) {
	rs, err := ParseMSRC([]byte(`{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server 2025"},{"ProductID":"2","Value":"Windows 11 Version 24H2 for x64-based Systems"},{"ProductID":"3","Value":"Microsoft Edge"}]},
 "Vulnerability":[{"CVE":"CVE-2025-1","Remediations":[]},{"CVE":"CVE-2025-10001","Remediations":[
  {"Type":2,"Description":{"Value":"5060841"},"ProductID":["1"],"SubType":"SecurityHotpatchUpdate","FixedBuild":"10.0.26100.4270"},
  {"Type":2,"Description":{"Value":"5060842"},"ProductID":["1","2"],"SubType":"Security Update","FixedBuild":"10.0.26100.4349"},
  {"Type":2,"Description":{"Value":"5047621"},"ProductID":["1"],"SubType":"ServicingStackUpdate","FixedBuild":"10.0.26100.2303"},
  {"Type":2,"Description":{"Value":"5060000"},"ProductID":["1"],"FixedBuild":"1.000"},
  {"Type":2,"Description":{"Value":"5060001"},"ProductID":["3"],"FixedBuild":"10.0.26100.1"}]}]}`))
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	want := []WinBuild{{Build: 26100, FixedRev: 4270, Server: true, KB: "KB5060842"}, {Build: 26100, FixedRev: 4349, KB: "KB5060842"}}
	if !slices.Equal(rs[0].Builds, want) {
		t.Fatalf("%+v", rs[0].Builds)
	}
}

const nvdPage = `{"resultsPerPage":2,"startIndex":0,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-11477","published":"2024-11-22T21:15:08.613","lastModified":"2024-12-02T15:15:11.100",
  "descriptions":[{"lang":"en","value":"7-Zip Zstandard Decompression Integer Underflow Remote Code Execution Vulnerability."}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.8,"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*","versionEndExcluding":"24.07"},
                                           {"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2016-2334","descriptions":[{"lang":"en","value":"Heap overflow in HFS+"}],"metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":9.3}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:7-zip:7-zip:9.20:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"}]}]}]}}
]}`

func TestParseNVD(t *testing.T) {
	rs, next, err := ParseNVD([]byte(nvdPage), "7-zip", "7-zip")
	if err != nil || next != 2 || len(rs) != 2 {
		t.Fatalf("%d %d %v", len(rs), next, err)
	}
	r := rs[0]
	if r.ID != "CVE-2024-11477" || r.Severity != "high" || len(r.CPEs) != 1 || r.CPEs[0].EndExcl != "24.07" {
		t.Fatalf("%+v", r)
	}
	if !InCPERange("24.06", r.CPEs[0]) || InCPERange("24.07", r.CPEs[0]) || InCPERange("24.08", r.CPEs[0]) {
		t.Error("Bereich bis 24.07 (ausschließlich)")
	}
	// exakte Version; "alle Versionen" wird verworfen
	if len(rs[1].CPEs) != 1 || rs[1].CPEs[0].Version != "9.20" || rs[1].Severity != "critical" {
		t.Fatalf("exakt: %+v", rs[1])
	}
	if !InCPERange("9.20", rs[1].CPEs[0]) || InCPERange("9.21", rs[1].CPEs[0]) {
		t.Error("exakte Version")
	}
	if _, nx, _ := ParseNVD([]byte(`{"resultsPerPage":2,"startIndex":2,"totalResults":3,"vulnerabilities":[]}`), "7-zip", "7-zip"); nx != -1 {
		t.Error("letzte Seite")
	}
}
