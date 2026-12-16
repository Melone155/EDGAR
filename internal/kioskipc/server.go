package kioskipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"sync"
)

// Handler ist die Agent-Seite: Sie entscheidet, was angezeigt und was
// ausgeführt wird. Der Peer stammt vom Betriebssystem und kann für
// Protokollierung und Ratenbegrenzung genutzt werden.
type Handler interface {
	Catalog(ctx context.Context, peer Peer) (*Catalog, error)
	// Run startet einen Eintrag und liefert sofort die RunID. Fortschritt
	// wird über emit gemeldet, auch nachdem Run zurückgekehrt ist.
	Run(ctx context.Context, peer Peer, entryID string, emit func(Progress)) (string, error)
}

// Server nimmt Verbindungen von Kiosk-Apps an.
type Server struct {
	Handler Handler
	Info    HelloResult
	// Authorize prüft die Gegenseite, bevor irgendetwas beantwortet wird
	// (optional; nil = alle, die die Pipe-/Socket-Rechte zulassen).
	Authorize func(Peer) error
	// Logf protokolliert Verbindungsereignisse (optional).
	Logf func(format string, args ...any)

	mu    sync.Mutex
	conns map[*Codec]struct{}
	pins  map[string]*pendingPIN
}

type pendingPIN struct {
	req PINRequest
	ch  chan PINSubmit
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Broadcast sendet ein Ereignis an alle verbundenen Kiosk-Apps (z. B.
// "Katalog geändert"). Langsame Gegenstellen blockieren den Agenten nicht.
func (s *Server) Broadcast(event string, data any) {
	msg := &Message{Event: event, Data: mustJSON(data)}
	s.mu.Lock()
	list := make([]*Codec, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	s.mu.Unlock()
	for _, c := range list {
		go func(c *Codec) { _ = c.Write(msg) }(c)
	}
}

// Connections liefert die Anzahl verbundener Kiosk-Apps.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Serve bedient Verbindungen, bis ctx endet oder der Listener schließt.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); l.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); conn.Close() }()

	peer, err := PeerOf(conn)
	if err != nil {
		s.logf("Verbindung ohne ermittelbaren Peer abgelehnt: %v", err)
		return
	}
	codec := NewCodec(conn)
	if s.Authorize != nil {
		if err := s.Authorize(peer); err != nil {
			s.logf("Kiosk-Verbindung abgelehnt (%s): %v", peer, err)
			_ = codec.Write(&Message{ID: 1, Error: &Error{Code: ErrCodeForbidden, Message: "Verbindung nicht zugelassen"}})
			return
		}
	}
	s.logf("Kiosk verbunden: %s", peer)
	defer s.logf("Kiosk getrennt: %s", peer)

	s.mu.Lock()
	if s.conns == nil {
		s.conns = map[*Codec]struct{}{}
	}
	s.conns[codec] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, codec)
		s.mu.Unlock()
	}()

	emit := func(p Progress) {
		_ = codec.Write(&Message{Event: EventProgress, Data: mustJSON(p)})
	}

	helloDone := false
	for {
		msg, err := codec.Read()
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				s.logf("Lesefehler (%s): %v", peer, err)
			}
			return
		}
		if msg.ID == 0 || msg.Method == "" {
			s.logf("Ungültige Nachricht von %s verworfen", peer)
			return
		}
		reply := &Message{ID: msg.ID}
		sendPINs := false

		switch {
		case msg.Method == MethodHello:
			var p HelloParams
			if json.Unmarshal(msg.Params, &p) != nil {
				reply.Error = &Error{Code: ErrCodeBadRequest, Message: "hello: ungültige Parameter"}
			} else if p.ProtocolVersion != ProtocolVersion {
				reply.Error = &Error{Code: ErrCodeVersion, Message: "Protokollversion passt nicht zum Agenten"}
			} else {
				helloDone = true
				reply.Result = mustJSON(s.Info)
				sendPINs = true // nach der Antwort: offene PIN-Anfragen nachreichen
			}

		case !helloDone:
			reply.Error = &Error{Code: ErrCodeBadRequest, Message: "hello erforderlich"}

		case msg.Method == MethodCatalog:
			cat, err := s.Handler.Catalog(ctx, peer)
			if err != nil {
				reply.Error = toError(err)
			} else {
				reply.Result = mustJSON(cat)
			}

		case msg.Method == MethodPIN:
			var p PINSubmit
			if json.Unmarshal(msg.Params, &p) != nil || p.RequestID == "" {
				reply.Error = &Error{Code: ErrCodeBadRequest, Message: "pin: ungültige Parameter"}
				break
			}
			if err := s.answerPIN(p); err != nil {
				reply.Error = toError(err)
			} else {
				reply.Result = mustJSON(struct{}{})
			}

		case msg.Method == MethodRun:
			var p RunParams
			if json.Unmarshal(msg.Params, &p) != nil || p.EntryID == "" || len(p.EntryID) > 128 {
				reply.Error = &Error{Code: ErrCodeBadRequest, Message: "run: ungültige Eintrags-ID"}
				break
			}
			runID, err := s.Handler.Run(ctx, peer, p.EntryID, emit)
			if err != nil {
				reply.Error = toError(err)
			} else {
				reply.Result = mustJSON(RunResult{RunID: runID})
			}

		default:
			reply.Error = &Error{Code: ErrCodeUnknownMethod, Message: "Methode nicht erlaubt"}
		}

		if err := codec.Write(reply); err != nil {
			return
		}
		if sendPINs {
			s.sendPendingPINs(codec)
		}
	}
}

func toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: ErrCodeInternal, Message: "interner Fehler im Agenten"}
}

// ---- PIN-Anfragen ------------------------------------------------------------------

// ErrPINCanceled: Der Benutzer hat die PIN-Eingabe abgebrochen.
var ErrPINCanceled = errors.New("PIN-Eingabe vom Benutzer abgebrochen")

var pinRE = regexp.MustCompile(`^\d{4,20}$`)

// RequestPIN zeigt allen verbundenen (und später verbindenden) Kiosk-Apps einen
// PIN-Dialog und wartet auf die erste Antwort oder das Ende von ctx.
func (s *Server) RequestPIN(ctx context.Context, mount string, minLen int, msg I18n) (string, error) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	req := PINRequest{RequestID: hex.EncodeToString(b), Mount: mount, MinLength: minLen, Message: msg}
	p := &pendingPIN{req: req, ch: make(chan PINSubmit, 1)}
	s.mu.Lock()
	if s.pins == nil {
		s.pins = map[string]*pendingPIN{}
	}
	s.pins[req.RequestID] = p
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pins, req.RequestID)
		s.mu.Unlock()
		s.Broadcast(EventPINDone, PINDone{RequestID: req.RequestID})
	}()
	s.Broadcast(EventPINRequest, req)
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case a := <-p.ch:
		if a.Cancel {
			return "", ErrPINCanceled
		}
		return a.PIN, nil
	}
}

// PendingPIN meldet, ob gerade eine PIN-Anfrage offen ist (für Tests/Anzeige).
func (s *Server) PendingPIN() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pins) > 0
}

func (s *Server) answerPIN(a PINSubmit) error {
	s.mu.Lock()
	p := s.pins[a.RequestID]
	s.mu.Unlock()
	if p == nil {
		return &Error{Code: ErrCodeNotFound, Message: "keine offene PIN-Anfrage"}
	}
	if !a.Cancel && (!pinRE.MatchString(a.PIN) || len(a.PIN) < p.req.MinLength) {
		return &Error{Code: ErrCodeBadRequest, Message: "PIN ungültig"}
	}
	select {
	case p.ch <- a:
		return nil
	default:
		return &Error{Code: ErrCodeBusy, Message: "PIN wurde bereits eingegeben"}
	}
}

func (s *Server) sendPendingPINs(c *Codec) {
	s.mu.Lock()
	var reqs []PINRequest
	for _, p := range s.pins {
		reqs = append(reqs, p.req)
	}
	s.mu.Unlock()
	for _, r := range reqs {
		_ = c.Write(&Message{Event: EventPINRequest, Data: mustJSON(r)})
	}
}
