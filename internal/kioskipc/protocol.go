// Package kioskipc implementiert die lokale Verbindung zwischen Kiosk-App
// (Benutzerkontext) und Agent (SYSTEM/root).
//
// Protokoll: zeilenweise JSON (ein Objekt pro Zeile) über eine Named Pipe
// (Windows) bzw. einen Unix-Socket (Linux/macOS).
//
// Sicherheitsprinzip: Die Kiosk-App darf nur zwei Dinge: den Katalog lesen
// und einen Katalogeintrag per ID starten. Welche Aktion dahinter steckt,
// entscheidet ausschließlich der Agent. Freie Befehle gibt es nicht.
package kioskipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// ProtocolVersion wird beim Verbindungsaufbau geprüft.
const ProtocolVersion = 1

// MaxLineBytes begrenzt eine einzelne Nachricht (Schutz vor Speicherverbrauch).
const MaxLineBytes = 256 * 1024

// Methoden, die die Kiosk-App aufrufen darf. Alles andere lehnt der Agent ab.
const (
	MethodHello   = "hello"
	MethodCatalog = "catalog"
	MethodRun     = "run"
	// MethodPIN beantwortet eine PIN-Anfrage des Agenten (BitLocker-PIN).
	MethodPIN = "pin.submit"
)

// Ereignistypen vom Agenten an die Kiosk-App.
const (
	EventProgress       = "progress"
	EventCatalogChanged = "catalog.changed" // Katalog neu laden
	EventPINRequest     = "pin.request"     // Benutzer um eine PIN bitten
	EventPINDone        = "pin.done"        // Anfrage erledigt (Dialog schließen)
)

// Zustände einer Kiosk-Ausführung.
const (
	StateQueued    = "queued"
	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
)

// Message ist der gemeinsame Umschlag für Anfragen, Antworten und Ereignisse.
//   - Anfrage:   ID > 0, Method gesetzt
//   - Antwort:   ID > 0, Result oder Error gesetzt
//   - Ereignis:  ID == 0, Event gesetzt
type Message struct {
	ID     uint64          `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
	Event  string          `json:"event,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// Error ist ein Fehler mit maschinenlesbarem Code und lesbarem Text.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Fehlercodes.
const (
	ErrCodeUnknownMethod = "unknown_method"
	ErrCodeBadRequest    = "bad_request"
	ErrCodeNotFound      = "not_found"
	ErrCodeRateLimited   = "rate_limited"
	ErrCodeBusy          = "already_running"
	ErrCodeVersion       = "version_mismatch"
	ErrCodeOffline       = "offline"   // Agent hat keine Verbindung zum Server
	ErrCodeForbidden     = "forbidden" // Gegenseite nicht zugelassen
	ErrCodeInternal      = "internal"
)

// HelloParams/HelloResult: Versionsabgleich beim Verbindungsaufbau.
type HelloParams struct {
	ProtocolVersion int    `json:"protocolVersion"`
	Client          string `json:"client"`
}

type HelloResult struct {
	ProtocolVersion int    `json:"protocolVersion"`
	AgentVersion    string `json:"agentVersion"`
	DeviceName      string `json:"deviceName"`
}

// Katalogtypen: identisch mit dem Format, das der Server an den Agenten
// liefert (agentproto), damit der Agent ihn unverändert weiterreichen kann.
type (
	Catalog  = agentproto.KioskCatalog
	Branding = agentproto.KioskBranding
	Category = agentproto.KioskCategory
	Entry    = agentproto.KioskEntry
	I18n     = agentproto.I18n
)

type RunParams struct {
	EntryID string `json:"entryId"`
}

type RunResult struct {
	RunID string `json:"runId"`
}

// Progress ist das Ereignis zum Fortschritt einer Ausführung.
type Progress struct {
	RunID   string `json:"runId"`
	EntryID string `json:"entryId"`
	State   string `json:"state"`
	Percent int    `json:"percent"`
	// Message ist eine für Endanwender verständliche Meldung (DE/EN).
	Message I18n `json:"message"`
}

// PINRequest: Der Agent bittet den angemeldeten Benutzer um eine PIN (z. B.
// BitLocker-Start-PIN). Die PIN geht nur an den Agenten, nie an den Server.
type PINRequest struct {
	RequestID string `json:"requestId"`
	Mount     string `json:"mount"`
	MinLength int    `json:"minLength"`
	Message   I18n   `json:"message"`
}

type PINSubmit struct {
	RequestID string `json:"requestId"`
	PIN       string `json:"pin"`
	Cancel    bool   `json:"cancel"`
}

type PINDone struct {
	RequestID string `json:"requestId"`
}

// Codec liest und schreibt Nachrichten zeilenweise. Schreiben ist
// nebenläufig sicher, Lesen erfolgt aus genau einer Goroutine.
type Codec struct {
	r  *bufio.Scanner
	w  io.Writer
	mu sync.Mutex
}

func NewCodec(rw io.ReadWriter) *Codec {
	s := bufio.NewScanner(rw)
	s.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	return &Codec{r: s, w: rw}
}

func (c *Codec) Read() (*Message, error) {
	if !c.r.Scan() {
		if err := c.r.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	var m Message
	if err := json.Unmarshal(c.r.Bytes(), &m); err != nil {
		return nil, fmt.Errorf("ungültige Nachricht: %w", err)
	}
	return &m, nil
}

func (c *Codec) Write(m *Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) >= MaxLineBytes {
		return errors.New("Nachricht zu groß")
	}
	b = append(b, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.w.Write(b)
	return err
}

// mustJSON kodiert v; bei den hier verwendeten Typen kann das nicht fehlschlagen.
func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
