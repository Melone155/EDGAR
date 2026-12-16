package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// PatchScan meldet das Ergebnis einer Update-Suche.
func (c *Client) PatchScan(ctx context.Context, scan agentproto.UpdateScan) error {
	hc := c.currentHC()
	if hc == nil {
		return ErrOffline
	}
	return c.postJSON(ctx, hc, agentproto.PathUpdatesScan, scan, nil)
}

// PatchResults meldet Installationsergebnisse.
func (c *Client) PatchResults(ctx context.Context, res agentproto.PatchResults) error {
	hc := c.currentHC()
	if hc == nil {
		return ErrOffline
	}
	return c.postJSON(ctx, hc, agentproto.PathUpdatesResult, res, nil)
}

// PatchPolicy holt die Update-Richtlinie (nil, nil = unverändert).
func (c *Client) PatchPolicy(ctx context.Context, known string) (*agentproto.UpdatePolicy, error) {
	hc := c.currentHC()
	if hc == nil {
		return nil, ErrOffline
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.url(agentproto.PathUpdatesPolicy)+"?known="+url.QueryEscape(known), nil)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
		var p agentproto.UpdatePolicy
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&p); err != nil {
			return nil, err
		}
		return &p, nil
	default:
		return nil, fmt.Errorf("Update-Richtlinie: %s", resp.Status)
	}
}
