package agentapi

import (
	"sync"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Hub verwaltet die verbundenen Agenten dieser Server-Instanz.
// (Für mehrere API-Instanzen bräuchte es eine Verteilung, z. B. über
// PostgreSQL LISTEN/NOTIFY; für das Mengengerüst genügt eine Instanz.)
type Hub struct {
	mu    sync.RWMutex
	conns map[string]*agentConn
}

type agentConn struct {
	send  chan agentproto.Envelope
	close func()
}

func NewHub() *Hub { return &Hub{conns: map[string]*agentConn{}} }

// register ersetzt eine bestehende Verbindung desselben Geräts (der alte
// Kanal wird geschlossen).
func (h *Hub) register(id string, c *agentConn) {
	h.mu.Lock()
	old := h.conns[id]
	h.conns[id] = c
	h.mu.Unlock()
	if old != nil {
		old.close()
	}
}

func (h *Hub) unregister(id string, c *agentConn) {
	h.mu.Lock()
	if h.conns[id] == c {
		delete(h.conns, id)
	}
	h.mu.Unlock()
}

// Online meldet, ob das Gerät gerade verbunden ist.
func (h *Hub) Online(id string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[id] != nil
}

// OnlineCount liefert die Zahl der verbundenen Agenten.
func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

// Send stellt eine Nachricht zu; false, wenn das Gerät nicht verbunden ist
// oder seine Warteschlange voll ist.
func (h *Hub) Send(id string, e agentproto.Envelope) bool {
	h.mu.RLock()
	c := h.conns[id]
	h.mu.RUnlock()
	if c == nil {
		return false
	}
	select {
	case c.send <- e:
		return true
	default:
		return false
	}
}

// Disconnect trennt ein Gerät (z. B. nach Widerruf).
func (h *Hub) Disconnect(id string) {
	h.mu.RLock()
	c := h.conns[id]
	h.mu.RUnlock()
	if c != nil {
		c.close()
	}
}

// OnlineIDs liefert die IDs aller verbundenen Geräte.
func (h *Hub) OnlineIDs() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	return ids
}
