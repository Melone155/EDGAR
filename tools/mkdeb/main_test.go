package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readAr zerlegt ein ar-Archiv (Gegenprobe zu writeAr).
func readAr(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		t.Fatal("kein ar-Archiv")
	}
	out := map[string][]byte{}
	var order []string
	b = b[8:]
	for len(b) >= 60 {
		hdr := string(b[:60])
		if hdr[58:60] != "`\n" {
			t.Fatalf("ar-Kopf ungültig: %q", hdr)
		}
		name := strings.TrimSpace(hdr[:16])
		var size int
		for _, c := range strings.TrimSpace(hdr[48:58]) {
			size = size*10 + int(c-'0')
		}
		out[name] = b[60 : 60+size]
		order = append(order, name)
		b = b[60+size:]
		if size%2 == 1 {
			b = b[1:]
		}
	}
	if strings.Join(order, ",") != "debian-binary,control.tar.gz,data.tar.gz" {
		t.Fatalf("Reihenfolge der Bestandteile: %v", order)
	}
	return out
}

func readTarGz(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(tr)
		h.PAXRecords = map[string]string{"content": string(content)}
		out[h.Name] = h
	}
}

func TestBuildDeb(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	bin := write("bin/agent", "\x7fELF-Programm")
	write("s/postinst", "#!/bin/sh\r\necho ${VERSION}\r\n")
	write("x.service", "[Unit]\r\nDescription=x\r\n")
	spec := write("spec.json", `{"package":"edgar-test","maintainer":"IT <it@x>","description":"Kurz\nLang 1\n\nLang 2",
		"depends":"systemd","files":[{"src":"${BIN}","dst":"/usr/bin/edgar-test","mode":"0755"},{"src":"x.service","dst":"/lib/systemd/system/x.service"}],
		"conffiles":["/etc/x.conf"],"scripts":{"postinst":"s/postinst"}}`)
	out, err := build(options{specPath: spec, version: "1.2.3", arch: "arm64", out: dir + "/", vars: map[string]string{"BIN": bin}, mtime: time.Unix(1700000000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out) != "edgar-test_1.2.3_arm64.deb" {
		t.Fatalf("Dateiname: %s", out)
	}
	raw, _ := os.ReadFile(out)
	ar := readAr(t, raw)
	if string(ar["debian-binary"]) != "2.0\n" {
		t.Fatal("debian-binary")
	}
	ctrl := readTarGz(t, ar["control.tar.gz"])
	control := ctrl["./control"].PAXRecords["content"]
	for _, want := range []string{"Package: edgar-test\n", "Version: 1.2.3\n", "Architecture: arm64\n", "Depends: systemd\n", "Description: Kurz\n Lang 1\n .\n Lang 2\n", "Installed-Size: 1\n"} {
		if !strings.Contains(control, want) {
			t.Errorf("control ohne %q:\n%s", want, control)
		}
	}
	if pi := ctrl["./postinst"]; pi == nil || pi.Mode != 0o755 || pi.PAXRecords["content"] != "#!/bin/sh\necho 1.2.3\n" {
		t.Errorf("postinst: %+v", pi)
	}
	if !strings.Contains(ctrl["./md5sums"].PAXRecords["content"], "  usr/bin/edgar-test") || ctrl["./conffiles"] == nil {
		t.Error("md5sums/conffiles fehlen")
	}
	data := readTarGz(t, ar["data.tar.gz"])
	if h := data["./usr/bin/edgar-test"]; h == nil || h.Mode != 0o755 || h.Uname != "root" || h.PAXRecords["content"] != "\x7fELF-Programm" {
		t.Errorf("Programm: %+v", h)
	}
	if h := data["./lib/systemd/system/x.service"]; h == nil || h.Mode != 0o644 || strings.Contains(h.PAXRecords["content"], "\r") {
		t.Errorf("Unit: %+v", h)
	}
	for _, d := range []string{"./usr/", "./usr/bin/", "./lib/", "./lib/systemd/", "./lib/systemd/system/"} {
		if h := data[d]; h == nil || h.Typeflag != tar.TypeDir {
			t.Errorf("Ordner %s fehlt", d)
		}
	}
	if _, err := build(options{specPath: spec, version: "-1", out: dir}); err == nil {
		t.Error("ungültige Version akzeptiert")
	}
}
