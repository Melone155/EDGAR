// mkdeb baut ein Debian-Paket (.deb) ohne dpkg-deb – damit lassen sich die
// Linux-Pakete auch unter Windows und in jeder CI erzeugen.
//
//	mkdeb -spec deploy/deb/agent.json -version 0.1.5 -arch amd64 \
//	      -var BIN=dist/edgar-agent-linux-amd64 -out dist/
//
// Aufbau eines .deb: ar-Archiv mit "debian-binary", "control.tar.gz" und
// "data.tar.gz". In der Spezifikation stehen Paketdaten, Dateien
// (Quelle -> Ziel, Rechte) und Maintainer-Skripte; ${VAR} wird ersetzt.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type fileSpec struct {
	Src  string `json:"src"`  // Pfad relativ zur Spezifikation oder ${VAR}
	Dst  string `json:"dst"`  // absoluter Zielpfad im System
	Mode string `json:"mode"` // oktal, z. B. "0755"
}

type spec struct {
	Package     string            `json:"package"`
	Maintainer  string            `json:"maintainer"`
	Description string            `json:"description"` // erste Zeile = Kurzbeschreibung
	Section     string            `json:"section"`
	Priority    string            `json:"priority"`
	Depends     string            `json:"depends"`
	Recommends  string            `json:"recommends"`
	Homepage    string            `json:"homepage"`
	Files       []fileSpec        `json:"files"`
	Conffiles   []string          `json:"conffiles"`
	Scripts     map[string]string `json:"scripts"` // postinst/prerm/postrm/preinst -> Datei
}

type options struct {
	specPath, version, arch, out string
	vars                         map[string]string
	mtime                        time.Time
}

func main() {
	o := options{vars: map[string]string{}}
	flag.StringVar(&o.specPath, "spec", "", "Paketspezifikation (JSON)")
	flag.StringVar(&o.version, "version", "", "Paketversion, z. B. 0.1.5")
	flag.StringVar(&o.arch, "arch", "amd64", "Architektur (amd64, arm64)")
	flag.StringVar(&o.out, "out", ".", "Zielordner oder Dateiname")
	flag.Func("var", "Variable NAME=WERT (mehrfach)", func(s string) error {
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("NAME=WERT erwartet")
		}
		o.vars[k] = v
		return nil
	})
	flag.Parse()
	o.mtime = time.Now().UTC().Truncate(time.Second)
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" { // reproduzierbare Builds
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			o.mtime = time.Unix(n, 0).UTC()
		}
	}
	file, err := build(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
	fmt.Println(file)
}

var versionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~-]*$`)

func build(o options) (string, error) {
	if o.specPath == "" || !versionRE.MatchString(o.version) {
		return "", errors.New("-spec und eine gültige -version sind Pflicht")
	}
	raw, err := os.ReadFile(o.specPath)
	if err != nil {
		return "", err
	}
	vars := map[string]string{"VERSION": o.version, "ARCH": o.arch}
	for k, v := range o.vars {
		vars[k] = v
	}
	expand := func(s string) string {
		return os.Expand(s, func(k string) string {
			if v, ok := vars[k]; ok {
				return v
			}
			return "${" + k + "}"
		})
	}
	var sp spec
	if err := json.Unmarshal(raw, &sp); err != nil {
		return "", fmt.Errorf("Spezifikation: %w", err)
	}
	// Variablen erst nach dem Einlesen ersetzen (Windows-Pfade enthalten "\")
	for _, s := range []*string{&sp.Package, &sp.Maintainer, &sp.Description, &sp.Depends, &sp.Recommends, &sp.Homepage} {
		*s = expand(*s)
	}
	for i := range sp.Files {
		sp.Files[i].Src, sp.Files[i].Dst = expand(sp.Files[i].Src), expand(sp.Files[i].Dst)
	}
	base := filepath.Dir(o.specPath)
	resolve := func(p string) string {
		if filepath.IsAbs(p) || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
			return p
		}
		if _, err := os.Stat(p); err == nil { // relativ zum Arbeitsordner (z. B. dist/...)
			return p
		}
		return filepath.Join(base, p)
	}

	// data.tar.gz
	data, md5sums, size, err := dataTar(sp, resolve, o.mtime)
	if err != nil {
		return "", err
	}
	// control.tar.gz
	ctrl := controlFile(sp, o, size)
	cfiles := map[string][]byte{"control": []byte(ctrl), "md5sums": md5sums}
	if len(sp.Conffiles) > 0 {
		cfiles["conffiles"] = []byte(strings.Join(sp.Conffiles, "\n") + "\n")
	}
	for name, src := range sp.Scripts {
		b, err := os.ReadFile(resolve(src))
		if err != nil {
			return "", fmt.Errorf("Skript %s: %w", name, err)
		}
		cfiles[name] = bytes.ReplaceAll([]byte(expand(string(b))), []byte("\r\n"), []byte("\n"))
	}
	control, err := controlTar(cfiles, sp.Scripts, o.mtime)
	if err != nil {
		return "", err
	}

	out := o.out
	if fi, err := os.Stat(out); err == nil && fi.IsDir() || strings.HasSuffix(out, "/") || strings.HasSuffix(out, `\`) {
		_ = os.MkdirAll(out, 0o755)
		out = filepath.Join(out, fmt.Sprintf("%s_%s_%s.deb", sp.Package, o.version, o.arch))
	}
	f, err := os.Create(out)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := writeAr(f, o.mtime, []arMember{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", control}, {"data.tar.gz", data}}); err != nil {
		return "", err
	}
	return out, f.Close()
}

func controlFile(sp spec, o options, installedBytes int64) string {
	var b strings.Builder
	w := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	w("Package", sp.Package)
	w("Version", o.version)
	w("Architecture", o.arch)
	w("Maintainer", sp.Maintainer)
	w("Installed-Size", strconv.FormatInt((installedBytes+1023)/1024, 10))
	w("Depends", sp.Depends)
	w("Recommends", sp.Recommends)
	w("Section", sp.Section)
	w("Priority", sp.Priority)
	w("Homepage", sp.Homepage)
	lines := strings.Split(strings.TrimSpace(sp.Description), "\n")
	fmt.Fprintf(&b, "Description: %s\n", lines[0])
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			l = "."
		}
		fmt.Fprintf(&b, " %s\n", strings.TrimSpace(l))
	}
	return b.String()
}

func dataTar(sp spec, resolve func(string) string, mtime time.Time) ([]byte, []byte, int64, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dirs := map[string]bool{}
	var total int64
	var sums []string
	files := append([]fileSpec(nil), sp.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Dst < files[j].Dst })
	for _, f := range files {
		if !strings.HasPrefix(f.Dst, "/") || strings.Contains(f.Dst, "..") {
			return nil, nil, 0, fmt.Errorf("Ziel %q muss ein absoluter Pfad sein", f.Dst)
		}
		// übergeordnete Ordner anlegen
		var parents []string
		for d := path.Dir(f.Dst); d != "/" && !dirs[d]; d = path.Dir(d) {
			parents = append([]string{d}, parents...)
		}
		for _, d := range parents {
			dirs[d] = true
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "." + d + "/", Mode: 0o755, ModTime: mtime, Uname: "root", Gname: "root"}); err != nil {
				return nil, nil, 0, err
			}
		}
		content, err := os.ReadFile(resolve(f.Src))
		if err != nil {
			return nil, nil, 0, fmt.Errorf("Datei %s: %w", f.Src, err)
		}
		if strings.HasSuffix(f.Dst, ".service") || strings.HasSuffix(f.Dst, ".desktop") {
			content = bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))
		}
		mode := int64(0o644)
		if f.Mode != "" {
			m, err := strconv.ParseInt(f.Mode, 8, 32)
			if err != nil {
				return nil, nil, 0, fmt.Errorf("Rechte %q: %w", f.Mode, err)
			}
			mode = m
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "." + f.Dst, Mode: mode, Size: int64(len(content)), ModTime: mtime, Uname: "root", Gname: "root"}); err != nil {
			return nil, nil, 0, err
		}
		if _, err := tw.Write(content); err != nil {
			return nil, nil, 0, err
		}
		sum := md5.Sum(content)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+strings.TrimPrefix(f.Dst, "/"))
		total += int64(len(content))
	}
	if err := tw.Close(); err != nil {
		return nil, nil, 0, err
	}
	if err := gz.Close(); err != nil {
		return nil, nil, 0, err
	}
	return buf.Bytes(), []byte(strings.Join(sums, "\n") + "\n"), total, nil
}

func controlTar(files map[string][]byte, scripts map[string]string, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0o755, ModTime: mtime, Uname: "root", Gname: "root"}); err != nil {
		return nil, err
	}
	for _, n := range names {
		mode := int64(0o644)
		if _, isScript := scripts[n]; isScript {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./" + n, Mode: mode, Size: int64(len(files[n])), ModTime: mtime, Uname: "root", Gname: "root"}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type arMember struct {
	name string
	data []byte
}

// writeAr schreibt ein ar-Archiv im gemeinsamen Format (wie dpkg-deb).
func writeAr(w io.Writer, mtime time.Time, members []arMember) error {
	if _, err := io.WriteString(w, "!<arch>\n"); err != nil {
		return err
	}
	for _, m := range members {
		hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, mtime.Unix(), 0, 0, "100644", len(m.data))
		if len(hdr) != 60 {
			return fmt.Errorf("ar-Kopf für %s ungültig", m.name)
		}
		if _, err := io.WriteString(w, hdr); err != nil {
			return err
		}
		if _, err := w.Write(m.data); err != nil {
			return err
		}
		if len(m.data)%2 == 1 {
			if _, err := w.Write([]byte("\n")); err != nil {
				return err
			}
		}
	}
	return nil
}
