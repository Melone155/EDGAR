package agentless

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Runner führt einen Befehl auf dem Zielsystem aus (stdout und stderr
// zusammen in out). Exit-Code -1 bei Verbindungs- oder Zeitfehlern.
type Runner interface {
	Run(ctx context.Context, cmd string, stdin io.Reader, out io.Writer) (int, error)
}

// Endpoint ist die Adresse eines Zielsystems.
type Endpoint struct {
	Address string
	Port    int
	User    string
}

func (e Endpoint) hostPort() string { return net.JoinHostPort(e.Address, strconv.Itoa(e.Port)) }

const (
	dialTimeout      = 15 * time.Second
	handshakeTimeout = 20 * time.Second
)

// hostKeyAlgorithms beschränkt die Aushandlung auf den Typ des
// festgelegten Host-Keys (sonst böte der Server ggf. einen anderen an).
func hostKeyAlgorithms(k ssh.PublicKey) []string {
	switch k.Type() {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	default:
		return []string{k.Type()}
	}
}

// pinned akzeptiert nur genau den bestätigten Host-Key.
func pinned(want ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, got ssh.PublicKey) error {
		if !bytes.Equal(got.Marshal(), want.Marshal()) {
			return ErrHostKeyMismatch
		}
		return nil
	}
}

var (
	ErrHostKeyMismatch = errors.New("Host-Key des Zielsystems stimmt nicht mit dem bestätigten überein (anderes System oder Angriff?)")
	ErrNoHostKey       = errors.New("Host-Key noch nicht bestätigt (Verbindung prüfen und Fingerabdruck bestätigen)")
)

// dialSSH baut die Verbindung auf. hostKey == nil nur für die Prüfung
// ("Verbindung prüfen"): dann wird der angebotene Host-Key in seen
// gespeichert und die Anmeldung trotzdem versucht (der Client gibt dabei
// nichts preis, die Signatur ist an die Sitzung gebunden).
func dialSSH(ctx context.Context, ep Endpoint, signer ssh.Signer, hostKey ssh.PublicKey, seen *ssh.PublicKey) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User:          ep.User,
		Auth:          []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout:       dialTimeout,
		ClientVersion: "SSH-2.0-EDGAR",
	}
	if hostKey != nil {
		cfg.HostKeyCallback = pinned(hostKey)
		cfg.HostKeyAlgorithms = hostKeyAlgorithms(hostKey)
	} else {
		cfg.HostKeyCallback = func(_ string, _ net.Addr, k ssh.PublicKey) error {
			*seen = k
			return nil
		}
	}
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.DialContext(ctx, "tcp", ep.hostPort())
	if err != nil {
		return nil, fmt.Errorf("Verbindung zu %s nicht möglich: %w", ep.hostPort(), err)
	}
	_ = nc.SetDeadline(time.Now().Add(handshakeTimeout))
	c, chans, reqs, err := ssh.NewClientConn(nc, ep.hostPort(), cfg)
	if err != nil {
		nc.Close()
		if errors.Is(err, ErrHostKeyMismatch) {
			return nil, ErrHostKeyMismatch
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("%w: %s", ErrAuth, ep.User)
		}
		return nil, fmt.Errorf("SSH-Verbindung zu %s: %w", ep.hostPort(), err)
	}
	_ = nc.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	// Keepalive, damit lange Installationen nicht an NAT/Firewalls hängen bleiben
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// ErrAuth: Schlüssel wird vom Zielsystem nicht angenommen.
var ErrAuth = errors.New("Anmeldung abgelehnt (öffentlicher Schlüssel nicht in authorized_keys?)")

// sshRunner führt Befehle über eine bestehende SSH-Verbindung aus.
type sshRunner struct{ c *ssh.Client }

// lockedWriter: stdout und stderr schreiben aus zwei Goroutinen.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (r sshRunner) Run(ctx context.Context, cmd string, stdin io.Reader, out io.Writer) (int, error) {
	s, err := r.c.NewSession()
	if err != nil {
		return -1, fmt.Errorf("SSH-Sitzung: %w", err)
	}
	defer s.Close()
	lw := &lockedWriter{w: out}
	s.Stdin, s.Stdout, s.Stderr = stdin, lw, lw
	if err := s.Start(cmd); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		// OpenSSH unterstützt Signale je nach Version nicht; die Befehle
		// laufen deshalb zusätzlich unter "timeout" (siehe remote.timed).
		_ = s.Signal(ssh.SIGKILL)
		_ = s.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		return -1, ctx.Err()
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return ee.ExitStatus(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}
