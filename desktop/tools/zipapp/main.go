// zipapp packt ein macOS-App-Paket (.app) in ein ZIP und setzt dabei die
// Unix-Rechte (Programme unter Contents/MacOS ausführbar). Nötig, weil die
// Pakete unter Windows gebaut werden, wo das Dateisystem kein
// Ausführbar-Bit kennt.
//
//	zipapp <Ziel.zip> <Ordner, der "X.app" enthält> <X.app>
package main

import (
	"archive/zip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "Aufruf: zipapp <Ziel.zip> <Basisordner> <Name.app>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func run(dst, base, app string) error {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	err = filepath.WalkDir(filepath.Join(base, app), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		name := filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = name
		switch {
		case d.IsDir():
			h.Name += "/"
			h.SetMode(fs.ModeDir | 0o755)
		case strings.Contains(name, "/Contents/MacOS/"):
			h.SetMode(0o755)
			h.Method = zip.Deflate
		default:
			h.SetMode(0o644)
			h.Method = zip.Deflate
		}
		w, err := zw.CreateHeader(h)
		if err != nil || d.IsDir() {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(w, src)
		return err
	})
	if err != nil {
		return err
	}
	return zw.Close()
}
