//go:build darwin

package kioskipc

import (
	"errors"

	"golang.org/x/sys/unix"
)

func peerCred(fd int) (pid, uid int, err error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	// PID ist nur zur Protokollierung; Fehler hier sind nicht kritisch.
	pid, _ = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	return pid, int(x.Uid), nil
}

// processPath ist auf macOS ohne cgo (proc_pidpath) nicht verfügbar.
// Für die Prüfung reicht die UID; der Pfad dient nur der Protokollierung.
func processPath(pid int) (string, error) {
	return "", errors.New("nicht unterstützt")
}
