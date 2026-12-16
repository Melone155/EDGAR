// Package agentpkg stellt die mit dem Server-Image ausgelieferten
// Installationspakete (Agent und Kiosk) zum Herunterladen bereit.
package agentpkg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// DefaultDir: Ablage im Server-Image (deploy/docker/Dockerfile.server).
const DefaultDir = "/usr/local/share/edgar/agents"

// Package beschreibt ein Installationspaket.
type Package struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // agent | kiosk
	OS      string `json:"os"`   // windows | linux
	Arch    string `json:"arch"` // amd64 | arm64
	Version string `json:"version"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`

	path string
}

// Open öffnet die Paketdatei.
func (p Package) Open() (*os.File, error) { return os.Open(p.path) }

var (
	msiName = regexp.MustCompile(`^edgar-agent-(\d+\.\d+\.\d+)-x64\.msi$`)
	debName = regexp.MustCompile(`^edgar-(agent|kiosk)_(\d+\.\d+\.\d+)_(amd64|arm64)\.deb$`)
)

// Scan liest die Pakete aus dir. Dateien mit anderen Namen werden ignoriert;
// ein fehlendes Verzeichnis ergibt eine leere Liste (z. B. selbst gebautes Image).
func Scan(dir string) ([]Package, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		p := Package{Name: e.Name(), path: filepath.Join(dir, e.Name())}
		if m := msiName.FindStringSubmatch(e.Name()); m != nil {
			p.Kind, p.OS, p.Arch, p.Version = "agent", "windows", "amd64", m[1]
		} else if m := debName.FindStringSubmatch(e.Name()); m != nil {
			p.Kind, p.OS, p.Arch, p.Version = m[1], "linux", m[3], m[2]
		} else {
			continue
		}
		if p.Size, p.SHA256, err = hashFile(p.path); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return n, hex.EncodeToString(h.Sum(nil)), err
}
