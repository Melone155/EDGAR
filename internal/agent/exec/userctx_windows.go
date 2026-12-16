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

	"github.com/Melone155/EDGAR/internal/agent/safedir"
)

// userCtx ist der Kontext des angemeldeten Benutzers für einen Schritt.
type userCtx struct {
	token windows.Token
	env   []string
	dir   string // Skripte und Programme des Agenten: für den Benutzer nur lesbar
	work  string // Arbeitsordner, vom Benutzer beschreibbar; der Agent schreibt hier nie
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

// ActiveSession liefert die Sitzung des angemeldeten Benutzers: bevorzugt
// die Konsole, sonst die erste aktive (z. B. RDP-)Sitzung.
func ActiveSession() (uint32, error) {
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
	sid, err := ActiveSession()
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
	// Könnte der Benutzer in den Ordner schreiben, in dem der Agent (SYSTEM) Dateien ablegt,
	// ließe sich der Agent über Verknüpfungen auf fremde Dateien umlenken. Daher zwei Ordner.
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	base := filepath.Join(os.Getenv("ProgramData"), "EdgarRun")
	if err := safedir.Shared(base); err != nil {
		tok.Close()
		return nil, err
	}
	u.dir = filepath.Join(base, hex.EncodeToString(b))
	u.work = filepath.Join(u.dir, "work")
	err = safedir.Create(u.dir, tu.User.Sid.String(), false)
	if err == nil {
		err = safedir.Create(u.work, tu.User.Sid.String(), true)
	}
	if err != nil {
		u.Close()
		return nil, fmt.Errorf("Benutzerordner: %w", err)
	}
	return u, nil
}

// applyUser startet den Prozess mit dem Benutzer-Token.
func applyUser(cmd *osexec.Cmd, u *userCtx) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Token = syscall.Token(u.token)
	cmd.Dir = u.work
}

// ownFile: unter Windows regeln die Rechte des Benutzerordners den Zugriff.
func ownFile(string, *userCtx) error { return nil }
