//go:build windows

package config

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Melone155/EDGAR/internal/agent/safedir"
)

// protectKey verschlüsselt den Schlüssel mit DPAPI im Maschinenkontext.
// Kopiert man die Datei auf einen anderen Rechner, ist sie dort unlesbar.
// Zusätzlich schützen die Verzeichnisrechte (nur SYSTEM und Administratoren).
func protectKey(der []byte) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(der)), Data: &der[0]}
	var out windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("EDGAR Agent")
	if err := windows.CryptProtectData(&in, desc, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func unprotectKey(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, windows.ERROR_INVALID_DATA
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// secureDir: Datenordner und der Ordner darüber (EDGAR) nur für SYSTEM und
// Administratoren. Fremde Ordner und Dateien werden nicht übernommen.
func secureDir(dir string) ([]string, error) {
	found, err := safedir.Private(filepath.Dir(dir), dir)
	if err != nil {
		return found, err
	}
	removed, err := safedir.Clean(dir)
	return append(found, removed...), err
}
