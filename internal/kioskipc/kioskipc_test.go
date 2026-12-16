package kioskipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

type stub struct{}

func (stub) Catalog(ctx context.Context, p Peer) (*Catalog, error) {
	return &Catalog{Version: "v1", Categories: []Category{{ID: "c", Entries: []Entry{{ID: "e"}}}}}, nil
}
func (stub) Run(ctx context.Context, p Peer, id string, emit func(Progress)) (string, error) {
	if id != "e" {
		return "", &Error{Code: ErrCodeNotFound, Message: "nicht im Katalog"}
	}
	go emit(Progress{RunID: "r1", EntryID: id, State: StateSucceeded, Percent: 100})
	return "r1", nil
}

func listen(t *testing.T, srv *Server) string {
	t.Helper()
	addr := fmt.Sprintf(`\\.\pipe\edgar-kiosk-ipc-%d`, time.Now().UnixNano())
	if runtime.GOOS != "windows" {
		addr = filepath.Join(t.TempDir(), "k.sock")
	}
	l, err := Listen(ListenOptions{Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx, l)
	return addr
}

func dial(t *testing.T, addr string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Connect(ctx, DialOptions{Address: addr, AllowUnprivilegedServer: true}, "test")
}

func TestProtocol(t *testing.T) {
	srv := &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion, AgentVersion: "t", DeviceName: "PC"}}
	addr := listen(t, srv)
	c, err := dial(t, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Server.DeviceName != "PC" {
		t.Fatalf("hello: %+v", c.Server)
	}
	cat, err := c.Catalog(context.Background())
	if err != nil || cat.Version != "v1" {
		t.Fatalf("Katalog: %+v %v", cat, err)
	}
	if _, err := c.Run(context.Background(), "x"); err == nil || err.(*Error).Code != ErrCodeNotFound {
		t.Fatalf("unbekannter Eintrag: %v", err)
	}
	if id, err := c.Run(context.Background(), "e"); err != nil || id != "r1" {
		t.Fatal(id, err)
	}
	select {
	case p := <-c.Events():
		if p.State != StateSucceeded {
			t.Fatalf("%+v", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("keine Fortschrittsmeldung")
	}
	// Methoden außerhalb der Erlaubnisliste
	if err := c.call(context.Background(), "exec", map[string]string{"cmd": "whoami"}, nil); err == nil || err.(*Error).Code != ErrCodeUnknownMethod {
		t.Fatalf("freie Methode: %v", err)
	}
	// Benachrichtigung an alle Verbindungen
	waitConns(t, srv, 1)
	srv.Broadcast(EventCatalogChanged, map[string]string{"version": "v2"})
	select {
	case <-c.CatalogChanged():
	case <-time.After(5 * time.Second):
		t.Fatal("keine Katalog-Benachrichtigung")
	}
}

func waitConns(t *testing.T, s *Server, n int) {
	for i := 0; i < 100 && s.Connections() < n; i++ {
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAuthorizeRejects(t *testing.T) {
	srv := &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion}, Authorize: func(p Peer) error {
		if p.User == "" {
			return errors.New("ohne Benutzer")
		}
		return errors.New("Test: niemand zugelassen")
	}}
	addr := listen(t, srv)
	if c, err := dial(t, addr); err == nil {
		c.Close()
		t.Fatal("abgelehnte Gegenseite konnte sich verbinden")
	}
}

// Die Kiosk-App verbindet sich nur mit einem Agenten, der als SYSTEM/root läuft.
func TestUnprivilegedServerRejected(t *testing.T) {
	if os.Getenv("TEST_AS_SYSTEM") == "1" {
		t.Skip("läuft als SYSTEM/root")
	}
	addr := listen(t, &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Connect(ctx, DialOptions{Address: addr}, "test")
	if err == nil {
		c.Close()
		t.Fatal("Agent ohne Systemrechte wurde akzeptiert")
	}
}

func TestOversizedMessageClosesConnection(t *testing.T) {
	addr := listen(t, &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion}})
	conn, _, err := Dial(context.Background(), DialOptions{Address: addr, AllowUnprivilegedServer: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	big := make([]byte, MaxLineBytes+10)
	for i := range big {
		big[i] = 'a'
	}
	_, _ = conn.Write(append(big, '\n'))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("Verbindung nach übergroßer Nachricht nicht geschlossen")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("Server hat die Verbindung offen gelassen")
	}
}

func TestPINRequest(t *testing.T) {
	srv := &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion}}
	addr := listen(t, srv)
	type res struct {
		pin string
		err error
	}
	ask := func(ctx context.Context) chan res {
		ch := make(chan res, 1)
		go func() { p, err := srv.RequestPIN(ctx, "C:", 6, I18n{DE: "PIN festlegen"}); ch <- res{p, err} }()
		return ch
	}
	// Anfrage, bevor eine Kiosk-App verbunden ist: wird beim Verbinden nachgereicht
	r1 := ask(context.Background())
	for i := 0; i < 100 && !srv.PendingPIN(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	c, err := dial(t, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var req PINRequest
	select {
	case req = <-c.PINRequests():
	case <-time.After(5 * time.Second):
		t.Fatal("PIN-Anfrage nicht nachgereicht")
	}
	if req.Mount != "C:" || req.MinLength != 6 || req.Message.DE != "PIN festlegen" {
		t.Fatalf("%+v", req)
	}
	ctx := context.Background()
	// zu kurz / keine Ziffern / unbekannte Anfrage
	for _, bad := range []PINSubmit{{RequestID: req.RequestID, PIN: "123"}, {RequestID: req.RequestID, PIN: "12ab5678"}, {RequestID: "gibtsnicht", PIN: "123456"}} {
		if err := c.SubmitPIN(ctx, bad.RequestID, bad.PIN, false); err == nil {
			t.Errorf("%+v angenommen", bad)
		}
	}
	if err := c.SubmitPIN(ctx, req.RequestID, "24681357", false); err != nil {
		t.Fatal(err)
	}
	if r := <-r1; r.err != nil || r.pin != "24681357" {
		t.Fatalf("%+v", r)
	}
	select {
	case id := <-c.PINDone():
		if id != req.RequestID {
			t.Errorf("erledigt: %s", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("keine Erledigt-Meldung")
	}
	if err := c.SubmitPIN(ctx, req.RequestID, "24681357", false); err == nil {
		t.Error("zweite Antwort angenommen")
	}
	// Abbruch durch den Benutzer
	r2 := ask(ctx)
	req = <-c.PINRequests()
	if err := c.SubmitPIN(ctx, req.RequestID, "", true); err != nil {
		t.Fatal(err)
	}
	if r := <-r2; !errors.Is(r.err, ErrPINCanceled) {
		t.Errorf("Abbruch: %+v", r)
	}
	// Zeitlimit
	tctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if r := <-ask(tctx); !errors.Is(r.err, context.DeadlineExceeded) || srv.PendingPIN() {
		t.Errorf("Zeitlimit: %+v", r)
	}
}

// Nicht zugelassene Sitzungen sehen die PIN-Anfrage nicht und können sie nicht
// beantworten. Wird die Sitzung aktiv, kommt die Anfrage nach.
func TestPINOnlyForAllowedPeer(t *testing.T) {
	old := pinRecheck
	pinRecheck = 50 * time.Millisecond
	defer func() { pinRecheck = old }()
	var active atomic.Bool
	srv := &Server{Handler: stub{}, Info: HelloResult{ProtocolVersion: ProtocolVersion}, PINPeer: func(Peer) bool { return active.Load() }}
	c, err := dial(t, listen(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan string, 1)
	go func() { p, _ := srv.RequestPIN(ctx, "C:", 6, I18n{}); got <- p }()
	select {
	case <-c.PINRequests():
		t.Fatal("PIN-Anfrage an nicht aktive Sitzung")
	case <-time.After(300 * time.Millisecond):
	}
	srv.mu.Lock()
	id := ""
	for k := range srv.pins {
		id = k
	}
	srv.mu.Unlock()
	if err := c.SubmitPIN(ctx, id, "24681357", false); err == nil {
		t.Fatal("PIN aus nicht aktiver Sitzung angenommen")
	}
	active.Store(true)
	select {
	case r := <-c.PINRequests():
		if err := c.SubmitPIN(ctx, r.RequestID, "24681357", false); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Anfrage nach Sitzungswechsel nicht nachgereicht")
	}
	if p := <-got; p != "24681357" {
		t.Fatalf("PIN %q", p)
	}
}
