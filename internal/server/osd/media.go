package osd

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Medium ist ein erkanntes Installationsmedium im Medienverzeichnis.
type Medium struct {
	Path     string   `json:"path"` // z. B. winpe/win11, linux/ubuntu-24.04, windows/win11-24h2, drivers/Dell/Latitude 5450
	Kind     string   `json:"kind"` // winpe | linux | windows | drivers
	Distro   string   `json:"distro,omitempty"`
	Files    []string `json:"files"`
	Size     int64    `json:"size"`
	OK       bool     `json:"ok"`
	Problems []string `json:"problems"`
	// gefundene Dateinamen (tatsächliche Schreibweise)
	Kernel string `json:"kernel,omitempty"`
	Initrd string `json:"initrd,omitempty"`
	ISO    string `json:"iso,omitempty"`
	Image  string `json:"image,omitempty"` // install.wim / install.esd
}

// lookup sucht einen Eintrag ohne Beachtung der Groß-/Kleinschreibung.
func lookup(dir, name string) (string, bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range ents {
		if strings.EqualFold(e.Name(), name) {
			return e.Name(), true
		}
	}
	return "", false
}

// Resolve bildet einen relativen, bereits normalisierten Pfad (a/b/c) auf eine
// Datei unter MediaDir ab – ohne Beachtung der Groß-/Kleinschreibung (der
// Windows-bootmgr fragt z. B. \Boot\BCD an). Nur unterhalb der erlaubten
// Bereiche; Symlinks werden nicht verfolgt.
func (s *Service) Resolve(rel string, allowed ...string) (string, error) {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 {
		return "", fs.ErrNotExist
	}
	okTop := false
	for _, a := range allowed {
		if strings.EqualFold(parts[0], a) {
			okTop = true
		}
	}
	if !okTop || s.MediaDir == "" {
		return "", fs.ErrNotExist
	}
	cur := s.MediaDir
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fs.ErrNotExist
		}
		name, ok := lookup(cur, p)
		if !ok {
			return "", fs.ErrNotExist
		}
		cur = filepath.Join(cur, name)
		fi, err := os.Lstat(cur)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			return "", fs.ErrNotExist
		}
	}
	fi, err := os.Stat(cur)
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", errors.New("Verzeichnis")
	}
	return cur, nil
}

// MediaList durchsucht das Medienverzeichnis und prüft die Vollständigkeit.
func (s *Service) MediaList() ([]Medium, error) {
	out := []Medium{}
	if s.MediaDir == "" {
		return out, nil
	}
	for _, kind := range []string{"winpe", "linux", "windows"} {
		top, ok := lookup(s.MediaDir, kind)
		if !ok {
			continue
		}
		ents, _ := os.ReadDir(filepath.Join(s.MediaDir, top))
		for _, e := range ents {
			if e.IsDir() {
				out = append(out, s.inspect(kind, e.Name(), filepath.Join(s.MediaDir, top, e.Name())))
			}
		}
	}
	if top, ok := lookup(s.MediaDir, "drivers"); ok {
		mans, _ := os.ReadDir(filepath.Join(s.MediaDir, top))
		for _, m := range mans {
			if !m.IsDir() {
				continue
			}
			models, _ := os.ReadDir(filepath.Join(s.MediaDir, top, m.Name()))
			for _, md := range models {
				if md.IsDir() {
					dir := filepath.Join(s.MediaDir, top, m.Name(), md.Name())
					n, size := countFiles(dir, ".inf")
					me := Medium{Path: "drivers/" + m.Name() + "/" + md.Name(), Kind: "drivers", Size: size, Files: []string{}, OK: n > 0, Problems: []string{}}
					if n == 0 {
						me.Problems = append(me.Problems, "keine .inf-Dateien gefunden")
					} else {
						me.Files = append(me.Files, itoa(n)+" Treiber (.inf)")
					}
					out = append(out, me)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func countFiles(dir, ext string) (int, int64) {
	n := 0
	var size int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			size += fi.Size()
		}
		if strings.EqualFold(filepath.Ext(p), ext) {
			n++
		}
		return nil
	})
	return n, size
}

func (s *Service) inspect(kind, name, dir string) Medium {
	m := Medium{Path: kind + "/" + name, Kind: kind, Files: []string{}, Problems: []string{}}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && !e.IsDir() {
			m.Files = append(m.Files, e.Name())
			m.Size += fi.Size()
		}
	}
	need := func(names ...string) string {
		for _, n := range names {
			if f, ok := lookup(dir, n); ok {
				return f
			}
		}
		m.Problems = append(m.Problems, strings.Join(names, " oder ")+" fehlt")
		return ""
	}
	switch kind {
	case "winpe":
		need("bootmgfw.efi")
		need("BCD")
		need("boot.sdi")
		need("boot.wim")
	case "linux":
		need("shimx64.efi")
		need("grubx64.efi")
		m.Kernel = need("vmlinuz", "linux")
		m.Initrd = need("initrd", "initrd.gz", "initrd.lz")
		m.Distro = distroOf(name, dir)
		switch m.Distro {
		case "ubuntu":
			for _, f := range m.Files {
				if strings.EqualFold(filepath.Ext(f), ".iso") {
					m.ISO = f
				}
			}
			if m.ISO == "" {
				m.Problems = append(m.Problems, "Ubuntu: Installations-ISO (live-server) fehlt")
			}
		case "":
			m.Problems = append(m.Problems, "Distribution unbekannt (Name mit ubuntu/debian oder media.json mit {\"distro\": …})")
		}
	case "windows":
		m.Image = need("install.wim", "install.esd")
	}
	m.OK = len(m.Problems) == 0
	return m
}

func distroOf(name, dir string) string {
	if f, ok := lookup(dir, "media.json"); ok {
		var mj struct {
			Distro string `json:"distro"`
		}
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil && json.Unmarshal(b, &mj) == nil {
			if d := strings.ToLower(mj.Distro); d == "ubuntu" || d == "debian" {
				return d
			}
		}
	}
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "ubuntu"):
		return "ubuntu"
	case strings.Contains(n, "debian"):
		return "debian"
	}
	return ""
}

// medium liefert ein Medium per Pfad (z. B. "linux/ubuntu-24.04").
func (s *Service) medium(path string) (*Medium, error) {
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		return nil, ErrNotFound
	}
	top, ok := lookup(s.MediaDir, parts[0])
	if !ok {
		return nil, ErrNotFound
	}
	name, ok := lookup(filepath.Join(s.MediaDir, top), parts[1])
	if !ok {
		return nil, ErrNotFound
	}
	m := s.inspect(strings.ToLower(parts[0]), name, filepath.Join(s.MediaDir, top, name))
	return &m, nil
}

// driverDir sucht Treiber für Hersteller/Modell (Groß/Klein egal; Modell auch als Präfix,
// z. B. Ordner "Latitude 5450" für Modell "Latitude 5450 (Intel)").
func (s *Service) driverDir(manufacturer, model string) string {
	top, ok := lookup(s.MediaDir, "drivers")
	if !ok || manufacturer == "" || model == "" {
		return ""
	}
	base := filepath.Join(s.MediaDir, top)
	mans, _ := os.ReadDir(base)
	for _, m := range mans {
		if !m.IsDir() || !matchVendor(m.Name(), manufacturer) {
			continue
		}
		models, _ := os.ReadDir(filepath.Join(base, m.Name()))
		best := ""
		for _, md := range models {
			n := strings.ToLower(md.Name())
			if md.IsDir() && strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), n) && len(n) > len(best) {
				best = md.Name()
			}
		}
		if best != "" {
			return "drivers/" + m.Name() + "/" + best
		}
	}
	return ""
}

func matchVendor(folder, manufacturer string) bool {
	f, m := strings.ToLower(folder), strings.ToLower(manufacturer)
	return f == m || strings.HasPrefix(m, f) // "Dell" passt zu "Dell Inc.", "HP" zu "HP Inc." usw.
}
