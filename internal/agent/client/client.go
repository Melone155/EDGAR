// Package client ist die Verbindung des Agenten zum Server.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Melone155/EDGAR/internal/agent/config"
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agent/update"
	"github.com/Melone155/EDGAR/internal/agentproto"
)

// ErrRevoked: Der Server hat das Gerät gesperrt. Der Agent versucht dann
// nicht endlos neu zu verbinden, sondern wartet lange.
var ErrRevoked = errors.New("Gerät wurde auf dem Server gesperrt")

// Client verbindet den Agenten mit dem Server.
type Client struct {
	Store     *config.Store
	Log       *slog.Logger
	Info      func() agentproto.DeviceInfo
	Inventory func(ctx context.Context) (json.RawMessage, error)
	// Updater verarbeitet Update-Angebote (nil = Updates aus).
	Updater *update.Updater
	// Runner führt Aufträge aus (nil = keine Aufträge).
	Runner *agentexec.Runner
	// OnKioskChanged: Kiosk-Katalog neu laden (nach Verbindungsaufbau und auf Hinweis des Servers).
	OnKioskChanged func()
	// OnPatchPolicy: Update-Richtlinie neu holen; OnPatchScan: Updates suchen (Bitte des Servers).
	OnPatchPolicy func()
	OnPatchScan   func()
	// OnSecurityRefresh: Sicherheitsstatus melden (Bitte des Servers).
	OnSecurityRefresh func()

	connMu  sync.Mutex
	conn    *websocket.Conn
	connHC  *http.Client
	connCtx context.Context

	started time.Time
	mu      sync.Mutex
	boot    *config.Bootstrap
	invOnce sync.Once
	invReq  chan struct{}
}

// RequestInventory stößt ein Inventar an (wird bei bestehender Verbindung
// sofort gesendet, sonst nach dem nächsten Verbindungsaufbau ohnehin).
func (c *Client) RequestInventory() {
	select {
	case c.inventoryChan() <- struct{}{}:
	default:
	}
}

func (c *Client) inventoryChan() chan struct{} {
	c.invOnce.Do(func() { c.invReq = make(chan struct{}, 1) })
	return c.invReq
}

// tlsClient baut einen HTTP-Client, der nur der Geräte-CA vertraut.
func (c *Client) tlsClient(cert *tls.Certificate) (*http.Client, error) {
	if c.boot == nil {
		b, err := c.Store.LoadBootstrap()
		if err != nil {
			return nil, fmt.Errorf("Bootstrap-Daten fehlen oder sind ungültig: %w", err)
		}
		c.boot = b
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: c.boot.CAPool()}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 60 * time.Second}
	return &http.Client{Transport: tr, Timeout: 0}, nil
}

func (c *Client) url(path string) string { return strings.TrimRight(c.boot.ServerURL, "/") + path }

func (c *Client) postJSON(ctx context.Context, hc *http.Client, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(path), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusForbidden && strings.Contains(string(body), `"revoked"`) {
		return ErrRevoked
	}
	if resp.StatusCode >= 300 {
		var e agentproto.ErrorData
		_ = json.Unmarshal(body, &e)
		return &statusError{status: resp.StatusCode, msg: fmt.Sprintf("Server: %s (%s)", e.Message, resp.Status)}
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

// statusError: Fehlerantwort des Servers mit HTTP-Status.
type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return e.msg }

// Enroll registriert den Agenten mit einem Token.
func (c *Client) Enroll(ctx context.Context, token string) (string, error) {
	hc, err := c.tlsClient(nil)
	if err != nil {
		return "", err
	}
	info := c.Info()
	key, csr, err := config.NewKeyAndCSR(info.Hostname)
	if err != nil {
		return "", err
	}
	var resp agentproto.EnrollResponse
	if err := c.postJSON(ctx, hc, agentproto.PathEnroll, agentproto.EnrollRequest{
		ProtocolVersion: agentproto.Version, Token: strings.TrimSpace(token), CSR: csr, Device: info,
	}, &resp); err != nil {
		return "", err
	}
	if err := c.Store.SaveIdentity(key, resp.Certificate); err != nil {
		return "", err
	}
	if err := c.Store.SaveState(&config.State{DeviceID: resp.DeviceID, EnrolledAt: time.Now(), JobKey: resp.JobKey}); err != nil {
		return "", err
	}
	return resp.DeviceID, nil
}

// Run hält die Verbindung zum Server, bis ctx endet.
func (c *Client) Run(ctx context.Context) error {
	c.started = time.Now()
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		connected, err := c.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		wait := backoff
		switch {
		case errors.Is(err, ErrRevoked):
			c.Log.Error("Gerät ist gesperrt; neuer Versuch in 1 Stunde")
			wait = time.Hour
		case errors.Is(err, config.ErrNotEnrolled):
			return err
		case err != nil:
			c.Log.Warn("Verbindung zum Server fehlgeschlagen", "fehler", err, "naechster_versuch_s", int(wait.Seconds()))
		}
		if connected {
			backoff = 2 * time.Second
		} else if backoff < 5*time.Minute {
			backoff *= 2
		}
		// Zufällige Streuung, damit nach einem Server-Neustart nicht alle
		// Agenten gleichzeitig zurückkommen.
		jitter := time.Duration(rand.Int64N(int64(wait/2) + 1))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait/2 + jitter):
		}
	}
	return nil
}

// session baut eine Verbindung auf und hält sie, bis sie abbricht.
func (c *Client) session(ctx context.Context) (connected bool, err error) {
	if _, err := c.Store.LoadState(); err != nil {
		return false, err
	}
	cert, leaf, err := c.Store.Identity()
	if err != nil {
		return false, err
	}
	hc, err := c.tlsClient(cert)
	if err != nil {
		return false, err
	}
	wsURL := "wss" + strings.TrimPrefix(c.url(agentproto.PathConnect), "https")
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: hc})
	cancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return false, ErrRevoked
		}
		return false, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)

	hello, _ := agentproto.Marshal(agentproto.TypeHello, "", agentproto.Hello{ProtocolVersion: agentproto.Version, Device: c.Info(), CertNotAfter: leaf.NotAfter.Unix()})
	if err := wsjson.Write(ctx, conn, hello); err != nil {
		return false, err
	}
	var env agentproto.Envelope
	rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
	err = wsjson.Read(rctx, conn, &env)
	rcancel()
	if err != nil {
		return false, err
	}
	if env.Type == agentproto.TypeError {
		var e agentproto.ErrorData
		_ = json.Unmarshal(env.Data, &e)
		return false, fmt.Errorf("Server lehnt ab: %s", e.Message)
	}
	var w agentproto.Welcome
	if env.Type != agentproto.TypeWelcome || json.Unmarshal(env.Data, &w) != nil {
		return false, errors.New("unerwartete Antwort des Servers")
	}
	c.Log.Info("mit Server verbunden", "server", c.boot.ServerURL)
	c.pinJobKey(w.JobKey)

	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	c.setConn(sctx, conn, hc)
	defer c.setConn(nil, nil, nil)
	if c.Runner != nil {
		go c.Runner.ResendAll()
	}
	if c.OnKioskChanged != nil {
		go c.OnKioskChanged()
	}
	if c.OnPatchPolicy != nil {
		go c.OnPatchPolicy()
	}
	if c.OnSecurityRefresh != nil {
		go c.OnSecurityRefresh() // Status bei jeder (Neu-)Verbindung melden
	}
	if w.RenewCert || time.Until(leaf.NotAfter) < 30*24*time.Hour {
		go func() {
			if err := c.renew(sctx, hc); err != nil {
				c.Log.Warn("Zertifikatserneuerung fehlgeschlagen", "fehler", err)
			} else {
				c.Log.Info("Gerätezertifikat erneuert")
				scancel() // neu verbinden, damit das neue Zertifikat genutzt wird
			}
		}()
	}
	go c.sendInventory(sctx, hc) // Inventar nach jedem Verbindungsaufbau
	go func() {
		for {
			select {
			case <-sctx.Done():
				return
			case <-c.inventoryChan():
				go c.sendInventory(sctx, hc)
			}
		}
	}()

	// Heartbeat
	hb := time.Duration(max(w.HeartbeatSec, 15)) * time.Second
	go func() {
		t := time.NewTicker(hb)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				e, _ := agentproto.Marshal(agentproto.TypeHeartbeat, "", agentproto.Heartbeat{UptimeSec: int64(time.Since(c.started).Seconds())})
				if err := wsjson.Write(sctx, conn, e); err != nil {
					scancel()
					return
				}
			}
		}
	}()

	// Nachrichten des Servers
	for {
		var in agentproto.Envelope
		if err := wsjson.Read(sctx, conn, &in); err != nil {
			if sctx.Err() != nil && ctx.Err() == nil {
				return true, nil // bewusst neu verbinden (z. B. nach Erneuerung)
			}
			return true, err
		}
		switch in.Type {
		case agentproto.TypeInventoryRequest:
			go c.sendInventory(sctx, hc)
		case agentproto.TypeJobOffer:
			var o agentproto.JobOffer
			if c.Runner != nil && json.Unmarshal(in.Data, &o) == nil {
				go c.Runner.Accept(o)
			}
		case agentproto.TypeJobCancel:
			var r agentproto.JobRef
			if c.Runner != nil && json.Unmarshal(in.Data, &r) == nil {
				c.Runner.Cancel(r.ExecutionID)
			}
		case agentproto.TypeJobDoneAck:
			var r agentproto.JobRef
			if c.Runner != nil && json.Unmarshal(in.Data, &r) == nil {
				c.Runner.DoneAcked(r.ExecutionID)
			}
		case agentproto.TypeUpdatePolicyChanged:
			if c.OnPatchPolicy != nil {
				go c.OnPatchPolicy()
			}
		case agentproto.TypeUpdatesScanRequest:
			if c.OnPatchScan != nil {
				go c.OnPatchScan()
			}
		case agentproto.TypeSecurityRefresh:
			if c.OnSecurityRefresh != nil {
				go c.OnSecurityRefresh()
			}
		case agentproto.TypeKioskChanged:
			if c.OnKioskChanged != nil {
				go c.OnKioskChanged()
			}
		case agentproto.TypeUpdateAvailable:
			var offer agentproto.UpdateOffer
			if c.Updater != nil && json.Unmarshal(in.Data, &offer) == nil {
				go c.Updater.Handle(sctx, offer, c.downloader(hc), func(r agentproto.UpdateResult) {
					if e, err := agentproto.Marshal(agentproto.TypeUpdateResult, "", r); err == nil {
						_ = wsjson.Write(sctx, conn, e)
					}
				})
			}
		default:
			c.Log.Debug("unbekannte Nachricht ignoriert", "typ", in.Type)
		}
	}
}

func (c *Client) renew(ctx context.Context, hc *http.Client) error {
	key, csr, err := config.NewKeyAndCSR(c.Info().Hostname)
	if err != nil {
		return err
	}
	var resp agentproto.RenewResponse
	if err := c.postJSON(ctx, hc, agentproto.PathRenew, agentproto.RenewRequest{CSR: csr}, &resp); err != nil {
		return err
	}
	return c.Store.SaveIdentity(key, resp.Certificate)
}

func (c *Client) sendInventory(ctx context.Context, hc *http.Client) {
	if c.Inventory == nil {
		return
	}
	c.mu.Lock() // nie zwei Inventarläufe gleichzeitig
	defer c.mu.Unlock()
	start := time.Now()
	data, err := c.Inventory(ctx)
	if err != nil {
		c.Log.Warn("Inventar fehlgeschlagen", "fehler", err)
		return
	}
	body := map[string]any{"collectedAt": start.UTC(), "data": data}
	if err := c.postJSON(ctx, hc, agentproto.PathInventory, body, nil); err != nil {
		if ctx.Err() == nil {
			c.Log.Warn("Inventar senden fehlgeschlagen", "fehler", err)
		}
		return
	}
	c.Log.Info("Inventar gesendet", "dauer_ms", time.Since(start).Milliseconds(), "bytes", len(data))
}

// downloader lädt eine Agent-Version über die mTLS-Verbindung, auf Wunsch
// ab einer Position (Fortsetzung nach Abbruch).
func (c *Client) downloader(hc *http.Client) update.Download {
	return func(ctx context.Context, releaseID string, offset int64, w io.Writer) error {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		return c.downloadPath(ctx, hc, agentproto.PathReleasePrefix+releaseID+"/file", offset, w)
	}
}

// downloadPath lädt eine Datei vom Agent-Port (mit Fortsetzung ab offset).
func (c *Client) downloadPath(ctx context.Context, hc *http.Client, path string, offset int64, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(path), nil)
	if err != nil {
		return err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case offset == 0 && resp.StatusCode == http.StatusOK:
	case offset > 0 && resp.StatusCode == http.StatusPartialContent:
	case offset > 0 && resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		return nil // bereits vollständig
	default:
		return fmt.Errorf("Download: %s", resp.Status)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func (c *Client) setConn(ctx context.Context, conn *websocket.Conn, hc *http.Client) {
	c.connMu.Lock()
	c.conn, c.connHC, c.connCtx = conn, hc, ctx
	c.connMu.Unlock()
}

// Send überträgt eine Nachricht über die aktuelle Verbindung (false = nicht verbunden).
func (c *Client) Send(e agentproto.Envelope) bool {
	c.connMu.Lock()
	conn, ctx := c.conn, c.connCtx
	c.connMu.Unlock()
	if conn == nil {
		return false
	}
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return wsjson.Write(wctx, conn, e) == nil
}

// DownloadRepoFile lädt eine Repository-Datei über die aktuelle Verbindung.
func (c *Client) DownloadRepoFile(ctx context.Context, sha string, offset int64, w interface{ Write([]byte) (int, error) }) error {
	c.connMu.Lock()
	hc := c.connHC
	c.connMu.Unlock()
	if hc == nil {
		return errors.New("keine Verbindung zum Server")
	}
	return c.downloadPath(ctx, hc, agentproto.PathFilePrefix+sha, offset, w)
}

// JobKey liefert den gemerkten Auftragsschlüssel.
func (c *Client) JobKey() ed25519.PublicKey {
	st, err := c.Store.LoadState()
	if err != nil || st.JobKey == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(st.JobKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}

// DeviceID liefert die eigene Geräte-ID.
func (c *Client) DeviceID() string {
	st, err := c.Store.LoadState()
	if err != nil {
		return ""
	}
	return st.DeviceID
}

// pinJobKey merkt sich den Auftragsschlüssel (nur, wenn noch keiner bekannt
// ist – etwa bei Agenten, die vor Einführung der Aufträge registriert wurden).
func (c *Client) pinJobKey(k string) {
	if k == "" {
		return
	}
	st, err := c.Store.LoadState()
	if err != nil {
		return
	}
	switch {
	case st.JobKey == "":
		st.JobKey = k
		if err := c.Store.SaveState(st); err == nil {
			c.Log.Info("Auftragsschlüssel des Servers gespeichert")
		}
	case st.JobKey != k:
		c.Log.Error("Server meldet einen anderen Auftragsschlüssel als bei der Registrierung – Aufträge werden abgelehnt")
	}
}
