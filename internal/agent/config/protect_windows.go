//go:build windows

package config

import (
	"unsafe"

	"golang.org/x/sys/windows"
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

// restrictDir: nur SYSTEM und Administratoren, keine Vererbung von oben.
func restrictDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
