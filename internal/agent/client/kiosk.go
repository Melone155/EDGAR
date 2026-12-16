package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// ErrOffline: keine Verbindung zum Server (Kiosk-Start nicht möglich).
var ErrOffline = errors.New("keine Verbindung zum Server")

// ErrKioskUnavailable: Der Server lehnt den Eintrag ab (deaktiviert, nicht
// freigegeben, falsche Plattform).
var ErrKioskUnavailable = errors.New("Eintrag nicht verfügbar")

// ErrKioskRateLimited: zu viele Kiosk-Starts auf diesem Gerät.
var ErrKioskRateLimited = errors.New("zu viele Kiosk-Starts")

func (c *Client) currentHC() *http.Client {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return c.connHC
}

// Online meldet, ob gerade eine Verbindung zum Server besteht.
func (c *Client) Online() bool { return c.currentHC() != nil }

// KioskCatalog lädt den Katalog. Mit known (bisherige Version) liefert der
// Server bei unverändertem Inhalt nichts (nil, nil).
func (c *Client) KioskCatalog(ctx context.Context, known string) (*agentproto.KioskCatalog, error) {
	hc := c.currentHC()
	if hc == nil {
		return nil, ErrOffline
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.url(agentproto.PathKioskCatalog)+"?known="+url.QueryEscape(known), nil)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
		var cat agentproto.KioskCatalog
		if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&cat); err != nil {
			return nil, err
		}
		return &cat, nil
	default:
		return nil, fmt.Errorf("Kiosk-Katalog: %s", resp.Status)
	}
}

// KioskRun bittet den Server, einen Katalogeintrag für dieses Gerät auszuführen.
func (c *Client) KioskRun(ctx context.Context, entryID, user string) (*agentproto.KioskRunResponse, error) {
	hc := c.currentHC()
	if hc == nil {
		return nil, ErrOffline
	}
	var out agentproto.KioskRunResponse
	err := c.postJSON(ctx, hc, agentproto.PathKioskRun, agentproto.KioskRunRequest{EntryID: entryID, User: user}, &out)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) {
			switch se.status {
			case http.StatusNotFound:
				return nil, ErrKioskUnavailable
			case http.StatusTooManyRequests:
				return nil, ErrKioskRateLimited
			}
		}
		return nil, err
	}
	return &out, nil
}
