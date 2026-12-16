//go:build windows

package exec

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// userCtx ist der Kontext des angemeldeten Benutzers für einen Schritt.
type userCtx struct {
	token windows.Token
	env   []string
	dir   string // Arbeitsordner: nur SYSTEM, Administratoren und dieser Benutzer
	name  string
}

func (u *userCtx) Close() {
	if u == nil {
		return
	}
	_ = os.RemoveAll(u.dir)
	_ = u.token.Close()
}

// ErrNoUser: Es ist kein Benutzer angemeldet.
var ErrNoUser = errors.New("kein Benutzer angemeldet – Schritt „als Benutzer“ nicht möglich")

// activeSession liefert die Sitzung des angemeldeten Benutzers: bevorzugt
// die Konsole, sonst die erste aktive (z. B. RDP-)Sitzung.
func activeSession() (uint32, error) {
	if id := windows.WTSGetActiveConsoleSessionId(); id != 0xFFFFFFFF {
		var t windows.Token
		if windows.WTSQueryUserToken(id, &t) == nil {
			t.Close()
			return id, nil
		}
	}
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil {
		return 0, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	for _, s := range unsafe.Slice(sessions, count) {
		if s.State == windows.WTSActive && s.SessionID != 0 {
			return s.SessionID, nil
		}
	}
	return 0, ErrNoUser
}

// newUserCtx holt das Token des angemeldeten Benutzers. Nur als SYSTEM
// möglich (Agent-Dienst).
func (ru *run) newUserCtx() (*userCtx, error) {
	sid, err := activeSession()
	if err != nil {
		return nil, err
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sid, &tok); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			return nil, errors.New("„als Benutzer ausführen“ ist nur im Agent-Dienst (SYSTEM) möglich")
		}
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			return nil, ErrNoUser
		}
		return nil, fmt.Errorf("Benutzer-Token: %w", err)
	}
	u := &userCtx{token: tok}
	tu, err := tok.GetTokenUser()
	if err != nil {
		tok.Close()
		return nil, err
	}
	if acc, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
		u.name = dom + `\` + acc
	}
	if u.env, err = tok.Environ(false); err != nil {
		tok.Close()
		return nil, fmt.Errorf("Benutzerumgebung: %w", err)
	}
	// Eigener Ordner, lesbar/ausführbar nur für SYSTEM, Administratoren und diesen Benutzer.
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	base := filepath.Join(os.Getenv("ProgramData"), "EdgarRun")
	_ = os.MkdirAll(base, 0o755)
	u.dir = filepath.Join(base, hex.EncodeToString(b))
	if err := os.Mkdir(u.dir, 0o700); err != nil {
		tok.Close()
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;%s)", tu.User.Sid.String()))
	if err == nil {
		dacl, _, derr := sd.DACL()
		if derr == nil {
			err = windows.SetNamedSecurityInfo(u.dir, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
		} else {
			err = derr
		}
	}
	if err != nil {
		u.Close()
		return nil, fmt.Errorf("Rechte für Benutzerordner: %w", err)
	}
	return u, nil
}

// applyUser startet den Prozess mit dem Benutzer-Token.
func applyUser(cmd *osexec.Cmd, u *userCtx) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Token = syscall.Token(u.token)
	cmd.Dir = u.dir
}

// ownFile: unter Windows regeln die Rechte des Benutzerordners den Zugriff.
func ownFile(string, *userCtx) error { return nil }
