package agentless

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testServer ist ein SSH-Server im Testprozess. Befehle führt er nicht aus,
// sondern übergibt sie handle (die Tests ahmen das Zielsystem nach).
type testServer struct {
	addr    string
	hostKey ssh.Signer
	user    string

	mu         sync.Mutex
	authorized []ssh.PublicKey
	cmds       []string
	handle     func(cmd string, stdin []byte) (string, int)
}

func newTestServer(t *testing.T, user string, handle func(cmd string, stdin []byte) (string, int)) *testServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{hostKey: hk, user: user, handle: handle}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		for _, a := range ts.authorized {
			if c.User() == ts.user && bytes.Equal(a.Marshal(), k.Marshal()) {
				return nil, nil
			}
		}
		return nil, errors.New("nicht berechtigt")
	}}
	cfg.AddHostKey(hk)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ts.addr = l.Addr().String()
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go ts.serve(nc, cfg)
		}
	}()
	return ts
}

func (ts *testServer) authorize(line string) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimPrefix(line, "restrict ")))
	if err != nil {
		panic(err)
	}
	ts.mu.Lock()
	ts.authorized = append(ts.authorized, k)
	ts.mu.Unlock()
}

func (ts *testServer) commands() []string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]string(nil), ts.cmds...)
}

func (ts *testServer) endpoint() Endpoint {
	h, p, _ := net.SplitHostPort(ts.addr)
	port := 0
	for _, c := range p {
		port = port*10 + int(c-'0')
	}
	return Endpoint{Address: h, Port: port, User: ts.user}
}

func (ts *testServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "nur session")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" || len(req.Payload) < 4 {
					_ = req.Reply(false, nil)
					continue
				}
				n := binary.BigEndian.Uint32(req.Payload)
				cmd := string(req.Payload[4 : 4+n])
				_ = req.Reply(true, nil)
				in, _ := io.ReadAll(ch)
				ts.mu.Lock()
				ts.cmds = append(ts.cmds, cmd)
				h := ts.handle
				ts.mu.Unlock()
				out, code := h(cmd, in)
				_, _ = ch.Write([]byte(out))
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(code)}))
				return
			}
		}()
	}
}

func newSigner(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDialSSH(t *testing.T) {
	ts := newTestServer(t, "edgar", func(cmd string, stdin []byte) (string, int) {
		if cmd == "langsam" {
			time.Sleep(2 * time.Second)
		}
		return "befehl=" + cmd + " eingabe=" + string(stdin), 3
	})
	client := newSigner(t)
	ts.authorize(string(ssh.MarshalAuthorizedKey(client.PublicKey())))
	ctx := context.Background()

	// Prüfung ohne festen Host-Key: Schlüssel wird gemeldet
	var seen ssh.PublicKey
	c, err := dialSSH(ctx, ts.endpoint(), client, nil, &seen)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if seen == nil || !bytes.Equal(seen.Marshal(), ts.hostKey.PublicKey().Marshal()) {
		t.Fatal("Host-Key nicht gemeldet")
	}

	// fester Host-Key, Befehl mit Eingabe und Exit-Code
	c, err = dialSSH(ctx, ts.endpoint(), client, ts.hostKey.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var out bytes.Buffer
	code, err := sshRunner{c: c}.Run(ctx, "echo 'a b'", strings.NewReader("hallo"), &out)
	if err != nil || code != 3 || out.String() != "befehl=echo 'a b' eingabe=hallo" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
	// Abbruch über den Kontext
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := (sshRunner{c: c}).Run(cctx, "langsam", nil, io.Discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Abbruch: %v", err)
	}

	// anderer Host-Key -> Abbruch vor der Anmeldung
	if _, err := dialSSH(ctx, ts.endpoint(), client, newSigner(t).PublicKey(), nil); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("Host-Key-Wechsel nicht erkannt: %v", err)
	}
	// unbekannter Client-Schlüssel
	if _, err := dialSSH(ctx, ts.endpoint(), newSigner(t), ts.hostKey.PublicKey(), nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("Anmeldung: %v", err)
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":          "''",
		"a b":       "'a b'",
		"it's":      `'it'\''s'`,
		"$(rm -rf)": "'$(rm -rf)'",
	} {
		if got := q(in); got != want {
			t.Errorf("q(%q) = %s", in, got)
		}
	}
	m := &remote{mode: rootSudo}
	got, _ := m.asRoot(timed(90*time.Second, "echo 'x'"))
	if !strings.HasPrefix(got, "sudo -n -- sh -c 'timeout -k 10 90 sh -c ") {
		t.Errorf("asRoot: %s", got)
	}
	if _, err := (&remote{mode: rootNone}).asRoot("id"); !errors.Is(err, errNoRoot) {
		t.Error("Stufe Inventar darf keine Root-Befehle bilden")
	}
	if e := envPrefix(map[string]string{"B": "x y", "A": "1"}); e != "env A='1' B='x y' " {
		t.Errorf("env: %s", e)
	}
	if a := splitArgs(`-a "b c" '' d`); len(a) != 4 || a[1] != "b c" || a[2] != "" {
		t.Errorf("splitArgs: %q", a)
	}
}

func TestDangerousPath(t *testing.T) {
	for _, p := range []string{"/", "/etc", "/etc/*", "/usr/", "relativ/pfad", "", "/tmp"} {
		if !isDangerousPath(p) {
			t.Errorf("%q nicht abgelehnt", p)
		}
	}
	for _, p := range []string{"/opt/firma/app", "/tmp/edgar.x/datei", "/var/log/app/*.log"} {
		if isDangerousPath(p) {
			t.Errorf("%q abgelehnt", p)
		}
	}
}
