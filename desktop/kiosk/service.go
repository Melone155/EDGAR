package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/Melone155/EDGAR/internal/kioskipc"
)

// Ereignisnamen für die Oberfläche.
const (
	evConnection = "kiosk:connection"
	evProgress   = "kiosk:progress"
	evCatalog    = "kiosk:catalog"
	evPIN        = "kiosk:pin"
	evPINDone    = "kiosk:pindone"
)

// KioskService wird an die Oberfläche gebunden (main.KioskService.*).
type KioskService struct {
	app  *application.App
	dial kioskipc.DialOptions
	show func() // Fenster nach vorn holen (PIN-Anfrage)

	mu     sync.Mutex
	client *kioskipc.Client
	conn   ConnectionInfo
}

// ConnectionInfo beschreibt den Verbindungszustand zum Agenten.
type ConnectionInfo struct {
	Connected  bool   `json:"connected"`
	DeviceName string `json:"deviceName"`
	Agent      string `json:"agent"`
	Error      string `json:"error"`
}

func (s *KioskService) ServiceStartup(ctx context.Context, _ application.ServiceOptions) error {
	go s.connectLoop(ctx)
	return nil
}

func (s *KioskService) ServiceShutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		s.client.Close()
	}
	return nil
}

// Connection liefert den aktuellen Verbindungszustand.
func (s *KioskService) Connection() ConnectionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

// Catalog lädt den Katalog vom Agenten.
func (s *KioskService) Catalog() (*kioskipc.Catalog, error) {
	c, err := s.currentClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.Catalog(ctx)
}

// Run startet einen Katalogeintrag. Fehler kommen als "code: Text" in der
// Oberfläche an, damit sie dort verständlich übersetzt werden können.
func (s *KioskService) Run(entryID string) (string, error) {
	c, err := s.currentClient()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	return c.Run(ctx, entryID)
}

// SubmitPIN gibt die PIN an den Agenten weiter (nur lokal, nie an den Server).
func (s *KioskService) SubmitPIN(requestID, pin string) error {
	c, err := s.currentClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.SubmitPIN(ctx, requestID, pin, false)
}

// CancelPIN bricht die PIN-Eingabe ab.
func (s *KioskService) CancelPIN(requestID string) error {
	c, err := s.currentClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.SubmitPIN(ctx, requestID, "", true)
}

func (s *KioskService) currentClient() (*kioskipc.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return nil, &kioskipc.Error{Code: "not_connected", Message: "keine Verbindung zum Agenten"}
	}
	return s.client, nil
}

func (s *KioskService) setConn(ci ConnectionInfo, c *kioskipc.Client) {
	s.mu.Lock()
	s.conn = ci
	s.client = c
	s.mu.Unlock()
	s.app.Event.Emit(evConnection, ci)
}

// connectLoop hält die Verbindung zum Agenten und baut sie nach Abbruch
// (z. B. Agent-Neustart oder -Update) mit wachsender Pause neu auf.
func (s *KioskService) connectLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := kioskipc.Connect(dctx, s.dial, "kiosk/"+version)
		cancel()
		if err != nil {
			s.setConn(ConnectionInfo{Error: errorText(err)}, nil)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		s.setConn(ConnectionInfo{Connected: true, DeviceName: c.Server.DeviceName, Agent: c.Server.AgentVersion}, c)

	forward:
		for {
			select {
			case p := <-c.Events():
				s.app.Event.Emit(evProgress, p)
			case <-c.CatalogChanged():
				s.app.Event.Emit(evCatalog, nil)
			case r := <-c.PINRequests():
				if s.show != nil {
					s.show()
				}
				s.app.Event.Emit(evPIN, r)
			case id := <-c.PINDone():
				s.app.Event.Emit(evPINDone, id)
			case <-c.Done():
				break forward
			case <-ctx.Done():
				c.Close()
				return
			}
		}
		s.setConn(ConnectionInfo{Error: "Verbindung zum Agenten unterbrochen"}, nil)
	}
}

func errorText(err error) string {
	var e *kioskipc.Error
	if errors.As(err, &e) {
		return e.Message
	}
	return err.Error()
}
