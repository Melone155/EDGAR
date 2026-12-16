package agentpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testDeb(t *testing.T) []byte {
	t.Helper()
	var data bytes.Buffer
	zw := gzip.NewWriter(&data)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./usr/bin/edgar-agent", Mode: 0o755, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_, _ = tw.Close(), zw.Close()
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, m := range []struct {
		n string
		b []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", []byte("xyz")}, {"data.tar.gz", data.Bytes()}} {
		fmt.Fprintf(&out, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.n, 0, 0, 0, "100644", len(m.b))
		out.Write(m.b)
		if len(m.b)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func TestAddToDeb(t *testing.T) {
	out, err := addToDeb(testDeb(t), []byte(`{"token":"pt_x"}`))
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(out, []byte("data.tar.gz"))
	zr, err := gzip.NewReader(bytes.NewReader(out[i+60:]))
	if err != nil {
		t.Fatal(err)
	}
	zr.Multistream(false)
	got := map[string]string{}
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name] = fmt.Sprintf("%o %s", h.Mode, b)
	}
	if got["./usr/bin/edgar-agent"] != "755 bin" || got["./etc/edgar-agent/enroll.json"] != `600 {"token":"pt_x"}` || got["./etc/edgar-agent/"] != "700 " {
		t.Fatalf("Inhalt: %v", got)
	}
	if _, err := addToDeb([]byte("kein deb"), nil); err == nil {
		t.Fatal("ungültige Datei muss abgelehnt werden")
	}
}

func TestFillMSIRejectsGarbage(t *testing.T) {
	hdr := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0xFF}, 2000)...)
	for _, b := range [][]byte{nil, []byte("MSI"), hdr} {
		if err := fillMSI(b, "x"); err == nil {
			t.Fatal("ungültige Datei muss abgelehnt werden")
		}
	}
}

// TestRealMSI baut die Registrierung in ein echtes MSI ein (CI, Job agent-msi):
// EDGAR_TEST_MSI = Eingabe, EDGAR_TEST_MSI_OUT = Ausgabe für die Probeinstallation.
func TestRealMSI(t *testing.T) {
	in, out := os.Getenv("EDGAR_TEST_MSI"), os.Getenv("EDGAR_TEST_MSI_OUT")
	if in == "" {
		t.Skip("EDGAR_TEST_MSI nicht gesetzt")
	}
	boot := os.Getenv("EDGAR_TEST_BOOTSTRAP")
	if boot == "" {
		boot = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 1500)))
	}
	orig, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	p := Package{Name: filepath.Base(in), Kind: "agent", OS: "windows", path: in}
	b, err := p.Personalize(boot, "pt_ci")
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != len(orig) || bytes.Equal(b, orig) {
		t.Fatal("MSI muss gleich groß und verändert sein")
	}
	if err := fillMSI(b, strings.Repeat("x", 9000)); err == nil {
		t.Fatal("zu lange oder doppelte Daten müssen abgelehnt werden")
	}
	if out != "" {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
