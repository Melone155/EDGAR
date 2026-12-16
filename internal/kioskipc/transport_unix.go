//go:build linux || darwin

package kioskipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// DefaultAddress ist der Pfad des Unix-Sockets.
const DefaultAddress = "/var/run/edgar/kiosk.sock"

// Listen öffnet den Unix-Socket des Agenten. Das Verzeichnis gehört root
// (0755), der Socket ist für alle lokalen Benutzer beschreibbar (0666),
// denn die Kiosk-App läuft als normaler Benutzer. Was ein Benutzer darüber
// tun kann, begrenzt das Protokoll (nur Katalog lesen, Eintrag per ID starten).
func Listen(opts ListenOptions) (net.Listener, error) {
	addr := opts.Address
	if addr == "" {
		addr = DefaultAddress
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o755); err != nil {
		return nil, err
	}
	// Alten Socket nur entfernen, wenn es wirklich ein Socket ist.
	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existiert und ist kein Socket", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(addr, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Dial verbindet die Kiosk-App mit dem Agenten und prüft über die
// Socket-Credentials des Kernels, dass der Agent als root läuft.
func Dial(ctx context.Context, opts DialOptions) (net.Conn, Peer, error) {
	addr := opts.Address
	if addr == "" {
		addr = DefaultAddress
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, Peer{}, err
	}
	peer, err := PeerOf(conn)
	if err != nil {
		conn.Close()
		return nil, Peer{}, err
	}
	if peer.User != "0" && !opts.AllowUnprivilegedServer {
		conn.Close()
		return nil, peer, fmt.Errorf("Socket gehört keinem root-Dienst (%s), Verbindung abgelehnt", peer)
	}
	return conn, peer, nil
}

// PeerOf liefert PID und UID der Gegenseite.
func PeerOf(conn net.Conn) (Peer, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return Peer{}, errors.New("keine Unix-Socket-Verbindung")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var (
		pid, uid int
		credErr  error
	)
	if err := raw.Control(func(fd uintptr) { pid, uid, credErr = peerCred(int(fd)) }); err != nil {
		return Peer{}, err
	}
	if credErr != nil {
		return Peer{}, credErr
	}
	p := Peer{PID: pid, User: strconv.Itoa(uid), Session: -1}
	if u, err := user.LookupId(p.User); err == nil {
		p.UserName = u.Username
	}
	if pid > 0 {
		if exe, err := processPath(pid); err == nil {
			p.ImagePath = exe
		}
	}
	return p, nil
}
