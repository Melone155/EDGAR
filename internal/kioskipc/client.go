package kioskipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// ErrClosed wird geliefert, wenn die Verbindung zum Agenten weg ist.
var ErrClosed = errors.New("Verbindung zum Agenten getrennt")

// Client ist die Kiosk-Seite der Verbindung.
type Client struct {
	conn    net.Conn
	codec   *Codec
	nextID  atomic.Uint64
	mu      sync.Mutex
	pending map[uint64]chan *Message
	events  chan Progress
	changed chan struct{}
	pins    chan PINRequest
	pinDone chan string
	done    chan struct{}
	once    sync.Once

	Server HelloResult
	Peer   Peer
}

// Connect verbindet sich mit dem Agenten, prüft ihn (siehe Dial) und
// führt den Versionsabgleich durch.
func Connect(ctx context.Context, opts DialOptions, clientName string) (*Client, error) {
	conn, peer, err := Dial(ctx, opts)
	if err != nil {
		return nil, err
	}
	c := &Client{
		conn:    conn,
		codec:   NewCodec(conn),
		pending: make(map[uint64]chan *Message),
		events:  make(chan Progress, 64),
		changed: make(chan struct{}, 1),
		pins:    make(chan PINRequest, 8),
		pinDone: make(chan string, 8),
		done:    make(chan struct{}),
		Peer:    peer,
	}
	go c.readLoop()

	var hello HelloResult
	if err := c.call(ctx, MethodHello, HelloParams{ProtocolVersion: ProtocolVersion, Client: clientName}, &hello); err != nil {
		c.Close()
		return nil, err
	}
	c.Server = hello
	return c, nil
}

func (c *Client) Catalog(ctx context.Context) (*Catalog, error) {
	var cat Catalog
	if err := c.call(ctx, MethodCatalog, nil, &cat); err != nil {
		return nil, err
	}
	return &cat, nil
}

func (c *Client) Run(ctx context.Context, entryID string) (string, error) {
	var r RunResult
	if err := c.call(ctx, MethodRun, RunParams{EntryID: entryID}, &r); err != nil {
		return "", err
	}
	return r.RunID, nil
}

// PINRequests liefert PIN-Anfragen des Agenten; PINDone die erledigten Anfrage-IDs.
func (c *Client) PINRequests() <-chan PINRequest { return c.pins }
func (c *Client) PINDone() <-chan string         { return c.pinDone }

// SubmitPIN beantwortet eine PIN-Anfrage (cancel = Abbruch durch den Benutzer).
func (c *Client) SubmitPIN(ctx context.Context, requestID, pin string, cancel bool) error {
	return c.call(ctx, MethodPIN, PINSubmit{RequestID: requestID, PIN: pin, Cancel: cancel}, nil)
}

// CatalogChanged meldet, dass der Agent einen neuen Katalog hat.
func (c *Client) CatalogChanged() <-chan struct{} { return c.changed }

// Events liefert Fortschrittsmeldungen des Agenten.
func (c *Client) Events() <-chan Progress { return c.events }

// Done wird geschlossen, wenn die Verbindung endet.
func (c *Client) Done() <-chan struct{} { return c.done }

func (c *Client) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.conn.Close()
}

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	id := c.nextID.Add(1)
	ch := make(chan *Message, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	msg := &Message{ID: id, Method: method}
	if params != nil {
		msg.Params = mustJSON(params)
	}
	if err := c.codec.Write(msg); err != nil {
		return ErrClosed
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return ErrClosed
	case resp := <-ch:
		if resp.Error != nil {
			return resp.Error
		}
		if out != nil {
			return json.Unmarshal(resp.Result, out)
		}
		return nil
	}
}

func (c *Client) readLoop() {
	defer c.Close()
	for {
		msg, err := c.codec.Read()
		if err != nil {
			return
		}
		if msg.Event == EventCatalogChanged {
			select {
			case c.changed <- struct{}{}:
			default:
			}
			continue
		}
		if msg.Event == EventPINRequest {
			var r PINRequest
			if json.Unmarshal(msg.Data, &r) == nil {
				select {
				case c.pins <- r:
				default:
				}
			}
			continue
		}
		if msg.Event == EventPINDone {
			var d PINDone
			if json.Unmarshal(msg.Data, &d) == nil {
				select {
				case c.pinDone <- d.RequestID:
				default:
				}
			}
			continue
		}
		if msg.Event == EventProgress {
			var p Progress
			if json.Unmarshal(msg.Data, &p) == nil {
				select {
				case c.events <- p:
				default: // UI hängt hinterher: Meldung verwerfen statt blockieren
				}
			}
			continue
		}
		c.mu.Lock()
		ch := c.pending[msg.ID]
		c.mu.Unlock()
		if ch != nil {
			ch <- msg
		}
	}
}
