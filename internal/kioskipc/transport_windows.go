//go:build windows

package kioskipc

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// DefaultAddress ist der Name der Named Pipe.
const DefaultAddress = `\\.\pipe\edgar-kiosk`

// pipeSDDL:
//   - Zugriff über das Netzwerk (NU) ausdrücklich verweigert
//   - SYSTEM, Administratoren und Besitzer (Entwicklungsbetrieb): Vollzugriff
//   - interaktiv angemeldete Benutzer (Konsole und RDP): lesen/schreiben
const pipeSDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;IU)"

const sidLocalSystem = "S-1-5-18"

var (
	modkernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procGetNamedPipeServerProcessId = modkernel32.NewProc("GetNamedPipeServerProcessId")
	procGetNamedPipeClientProcessId = modkernel32.NewProc("GetNamedPipeClientProcessId")
)

// Listen öffnet die Named Pipe des Agenten. go-winio legt die erste Instanz
// exklusiv an: Existiert die Pipe schon (z. B. von einem fremden Prozess),
// schlägt Listen fehl, statt eine untergeschobene Pipe zu teilen.
func Listen(opts ListenOptions) (net.Listener, error) {
	addr := opts.Address
	if addr == "" {
		addr = DefaultAddress
	}
	return winio.ListenPipe(addr, &winio.PipeConfig{
		SecurityDescriptor: pipeSDDL,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
}

// Dial verbindet die Kiosk-App mit dem Agenten und prüft, dass der Prozess
// hinter der Pipe als LocalSystem läuft (Schutz gegen eine gefälschte Pipe
// eines normalen Benutzerprozesses).
func Dial(ctx context.Context, opts DialOptions) (net.Conn, Peer, error) {
	addr := opts.Address
	if addr == "" {
		addr = DefaultAddress
	}
	conn, err := winio.DialPipeContext(ctx, addr)
	if err != nil {
		return nil, Peer{}, err
	}
	h, err := pipeHandle(conn)
	if err != nil {
		conn.Close()
		return nil, Peer{}, err
	}
	var pid uint32
	if r, _, e := procGetNamedPipeServerProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&pid))); r == 0 {
		conn.Close()
		return nil, Peer{}, fmt.Errorf("Server-Prozess nicht ermittelbar: %w", e)
	}
	peer := describeProcess(int(pid))
	if peer.User != sidLocalSystem && !opts.AllowUnprivilegedServer {
		conn.Close()
		return nil, peer, fmt.Errorf("Pipe gehört keinem Systemdienst (%s), Verbindung abgelehnt", peer)
	}
	return conn, peer, nil
}

// PeerOf ermittelt auf Serverseite, welcher Prozess sich verbunden hat.
func PeerOf(conn net.Conn) (Peer, error) {
	h, err := pipeHandle(conn)
	if err != nil {
		return Peer{}, err
	}
	var pid uint32
	if r, _, e := procGetNamedPipeClientProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&pid))); r == 0 {
		return Peer{}, fmt.Errorf("Client-Prozess nicht ermittelbar: %w", e)
	}
	return describeProcess(int(pid)), nil
}

func pipeHandle(conn net.Conn) (windows.Handle, error) {
	f, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0, fmt.Errorf("Verbindung liefert kein Handle (%T)", conn)
	}
	return windows.Handle(f.Fd()), nil
}

// describeProcess liest Benutzer-SID, Sitzung und Programmpfad. Fehlende
// Rechte führen zu leeren Feldern, nicht zu einem Fehler.
func describeProcess(pid int) Peer {
	p := Peer{PID: pid, Session: -1}
	var sess uint32
	if windows.ProcessIdToSessionId(uint32(pid), &sess) == nil {
		p.Session = int(sess)
	}
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return p
	}
	defer windows.CloseHandle(ph)

	buf := make([]uint16, 4096)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(ph, 0, &buf[0], &n) == nil {
		p.ImagePath = windows.UTF16ToString(buf[:n])
	}
	var tok windows.Token
	if windows.OpenProcessToken(ph, windows.TOKEN_QUERY, &tok) != nil {
		return p
	}
	defer tok.Close()
	if tu, err := tok.GetTokenUser(); err == nil {
		p.User = tu.User.Sid.String()
		if acc, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
			p.UserName = dom + "\\" + acc
		}
	}
	return p
}
