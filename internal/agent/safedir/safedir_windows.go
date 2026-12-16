package safedir

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Rechte: P = keine Vererbung von oben, OICI = gilt auch für den Inhalt,
// SY = SYSTEM, BA = Administratoren, AU = angemeldete Benutzer.
var (
	owner      = "O:BAG:BA"
	privateACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// Nur für den Ordner selbst: Benutzer dürfen hindurchgehen und auflisten, mehr nicht.
	sharedACL = privateACL + "(A;;0x1200a9;;;AU)"
	// Vertrauenswürdige Besitzer: SYSTEM, Administratoren, TrustedInstaller.
	trusted = []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
)

// Private stellt sicher, dass die Ordner (von oben nach unten) nur SYSTEM und
// Administratoren zugänglich sind. Der Ordner über dem ersten muss bestehen.
// moved nennt fremde Ordner, die beiseite geschoben wurden.
func Private(paths ...string) (moved []string, err error) {
	for _, p := range paths {
		m, err := ensure(p, privateACL)
		moved = append(moved, m...)
		if err != nil {
			return moved, fmt.Errorf("Ordner %s: %w", p, err)
		}
	}
	return moved, nil
}

// Shared wie Private, angemeldete Benutzer dürfen den Ordner aber durchqueren.
func Shared(path string) error {
	if _, err := ensure(path, sharedACL); err != nil {
		return fmt.Errorf("Ordner %s: %w", path, err)
	}
	return nil
}

// Create legt einen neuen Ordner an, auf den zusätzlich der Benutzer mit dieser
// SID Zugriff hat (nur lesen/ausführen oder auch ändern). Die Rechte gelten ab
// dem Anlegen; gibt es den Ordner schon, ist das ein Fehler.
func Create(path, userSID string, writable bool) error {
	mask := "0x1200a9" // lesen und ausführen
	if writable {
		mask = "0x1301bf" // ändern
	}
	return mkdir(path, privateACL+fmt.Sprintf("(A;OICI;%s;;;%s)", mask, userSID))
}

func mkdir(path, acl string) error {
	sd, err := windows.SecurityDescriptorFromString(owner + acl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateDirectory(p, sa)
}

func ensure(path, acl string) (moved []string, err error) {
	for range 5 {
		err = mkdir(path, acl)
		if err == nil {
			return moved, nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return moved, err
		}
		ok, err := adopt(path, acl)
		if err != nil {
			return moved, err
		}
		if ok {
			return moved, nil
		}
		to, err := moveAside(path)
		if err != nil {
			return moved, fmt.Errorf("gehört nicht SYSTEM/Administratoren und lässt sich nicht verschieben: %w", err)
		}
		moved = append(moved, to)
	}
	return moved, errors.New("wird ständig von einem anderen Programm angelegt")
}

// open öffnet einen Eintrag selbst, nie das Ziel einer Verknüpfung.
func open(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func plainDir(h windows.Handle) (bool, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return false, err
	}
	return fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0, nil
}

func trustedOwner(h windows.Handle) (bool, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	sid, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	return sid != nil && slices.Contains(trusted, sid.String()), nil
}

// adopt übernimmt einen bestehenden Ordner und setzt seine Rechte. false: Der
// Ordner ist nicht vertrauenswürdig.
func adopt(path, acl string) (bool, error) {
	// FILE_LIST_DIRECTORY, damit die Freigabe (ohne Löschen) wirkt und der Ordner nicht ausgetauscht werden kann.
	h, err := open(path, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return false, nil // SYSTEM ausgesperrt: kein Ordner des Agenten
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	if ok, err := plainDir(h); err != nil || !ok {
		return false, err
	}
	if ok, err := trustedOwner(h); err != nil || !ok {
		return false, err
	}
	sd, err := windows.SecurityDescriptorFromString(acl)
	if err != nil {
		return false, err
	}
	if err := windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd); err != nil {
		return false, err
	}
	// Bis hierher hätte ein leerer Ordner noch zur Verknüpfung werden können, ab jetzt nicht mehr.
	if ok, err := plainDir(h); err != nil || !ok {
		return false, err
	}
	// Noch einmal über den Pfad: gibt die Rechte auch an bestehenden Inhalt weiter.
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	return true, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// moveAside benennt einen fremden Eintrag um. Übernehmen und leeren wäre
// unsicher: Der Besitzer könnte noch offene Zugriffe darauf haben.
func moveAside(path string) (string, error) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	to := path + ".fremd-" + hex.EncodeToString(b)
	err := os.Rename(path, to)
	if err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return to, err
	}
	// Der Besitzer hat SYSTEM ausgesperrt: Besitz übernehmen, dann umbenennen.
	if terr := takeOwnership(path); terr != nil {
		return to, errors.Join(err, terr)
	}
	return to, os.Rename(path, to)
}

func takeOwnership(path string) error {
	if err := enablePrivilege("SeTakeOwnershipPrivilege"); err != nil {
		return err
	}
	for _, s := range []struct {
		access uint32
		info   windows.SECURITY_INFORMATION
		sddl   string
	}{
		{windows.WRITE_OWNER, windows.OWNER_SECURITY_INFORMATION, "O:BA"},
		{windows.WRITE_DAC, windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION, privateACL},
	} {
		sd, err := windows.SecurityDescriptorFromString(s.sddl)
		if err != nil {
			return err
		}
		h, err := open(path, s.access)
		if err != nil {
			return err
		}
		err = windows.SetKernelObjectSecurity(h, s.info, sd)
		windows.CloseHandle(h)
		if err != nil {
			return err
		}
	}
	return nil
}

func enablePrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, n, &tp.Privileges[0].Luid); err != nil {
		return err
	}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

// Clean entfernt aus einem mit Private geschützten Ordner alles, was nicht vom
// Agenten stammt: Einträge fremder Besitzer, Verknüpfungen und Dateien mit
// mehreren Namen (Hardlinks). Solche Reste können aus der Zeit stammen, bevor
// die Rechte gesetzt waren.
func Clean(dir string) (removed []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		ok, err := ours(p, e)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return removed, fmt.Errorf("%s: %w", p, err)
		}
		if !ok {
			if err := os.RemoveAll(p); err != nil { // folgt keinen Verknüpfungen
				return removed, err
			}
			removed = append(removed, p)
			continue
		}
		if e.IsDir() {
			sub, err := Clean(p)
			removed = append(removed, sub...)
			if err != nil {
				return removed, err
			}
		}
	}
	return removed, nil
}

func ours(path string, e fs.DirEntry) (bool, error) {
	if e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return false, nil
	}
	h, err := open(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return false, err
	}
	if !e.IsDir() && fi.NumberOfLinks > 1 {
		return false, nil
	}
	return trustedOwner(h)
}
