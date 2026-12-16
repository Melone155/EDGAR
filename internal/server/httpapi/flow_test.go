package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const testPW = "ein-langes-passwort-1"

type client struct {
	t      *testing.T
	base   string
	origin string
	hc     *http.Client
	csrf   string
}

func newTestServer(t *testing.T) (*httptest.Server, *auth.Service) {
	t.Helper()
	return newTestServerWith(t, nil)
}

// newTestServerWith erlaubt, weitere Dienste zu setzen, bevor der Handler entsteht.
func newTestServerWith(t *testing.T, setup func(*Server)) (*httptest.Server, *auth.Service) {
	t.Helper()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{9}, 32)
	a := audit.New(pool, key)
	svc, err := auth.NewService(pool, a, key, time.Hour, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	u, _ := url.Parse("http://" + ts.Listener.Addr().String())
	cfg := &config.Config{PublicURL: u, SessionTTL: time.Hour, IdleTimeout: 30 * time.Minute}
	srv := &Server{Cfg: cfg, Pool: pool, Audit: a, Auth: svc, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if setup != nil {
		setup(srv)
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, svc
}

func newClient(t *testing.T, ts *httptest.Server) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, base: ts.URL, origin: ts.URL, hc: &http.Client{Jar: jar}}
}

// do sendet eine Anfrage; withCSRF steuert, ob das Token mitgeschickt wird.
func (c *client) do(method, path string, body any, withCSRF bool) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "GET" && c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if tok, ok := out["csrfToken"].(string); ok {
		c.csrf = tok
	}
	return resp.StatusCode, out
}

func errCode(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		return fmt.Sprint(e["code"])
	}
	return ""
}

func totpNow(secretB32 string) string {
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix())/30)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	s := m.Sum(nil)
	off := s[len(s)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[off:off+4])&0x7fffffff)%1000000)
}

func TestFullAdminFlowOverHTTP(t *testing.T) {
	ts, svc := newTestServer(t)
	c := newClient(t, ts)

	// Einrichtung
	if st, m := c.do("GET", "/api/v1/setup/status", nil, false); st != 200 || m["setupRequired"] != true {
		t.Fatalf("setup/status: %d %v", st, m)
	}
	code, _ := svc.PrepareSetupCode(context.Background())
	evil := newClient(t, ts)
	evil.origin = "https://boese.example"
	if st, m := evil.do("POST", "/api/v1/setup", map[string]string{"code": code, "username": "x", "password": testPW}, false); st != 403 || errCode(m) != "bad_origin" {
		t.Fatalf("fremde Herkunft: %d %v", st, m)
	}
	if st, m := c.do("POST", "/api/v1/setup", map[string]string{"code": code, "username": "anna", "displayName": "Anna", "password": testPW}, false); st != 201 {
		t.Fatalf("setup: %d %v", st, m)
	}

	// Login -> TOTP-Einrichtung
	if st, m := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "anna", "password": "falsch-falsch-falsch"}, false); st != 401 || errCode(m) != "invalid_credentials" {
		t.Fatalf("falsches Passwort: %d %v", st, m)
	}
	st, m := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "anna", "password": testPW}, false)
	if st != 200 || m["state"] != auth.StateTOTPEnrollRequired {
		t.Fatalf("login: %d %v", st, m)
	}
	if st, _ := c.do("GET", "/api/v1/admins", nil, false); st != 401 {
		t.Fatalf("halbe Sitzung darf nichts: %d", st)
	}
	if st, m := c.do("POST", "/api/v1/auth/totp/begin", nil, false); st != 403 || errCode(m) != "bad_csrf" {
		t.Fatalf("ohne CSRF: %d %v", st, m)
	}
	st, m = c.do("POST", "/api/v1/auth/totp/begin", nil, true)
	if st != 200 || !strings.HasPrefix(fmt.Sprint(m["qrPng"]), "data:image/png;base64,") {
		t.Fatalf("totp/begin: %d", st)
	}
	secret := fmt.Sprint(m["secret"])
	halfCookies := c.hc.Jar.Cookies(mustURL(ts.URL))
	st, m = c.do("POST", "/api/v1/auth/totp/confirm", map[string]string{"code": totpNow(secret)}, true)
	if st != 200 || m["state"] != auth.StateOK {
		t.Fatalf("totp/confirm: %d %v", st, m)
	}

	// Alte (halbe) Sitzung ist nach dem Wechsel ungültig.
	old := newClient(t, ts)
	old.hc.Jar.SetCookies(mustURL(ts.URL), halfCookies)
	if st, _ := old.do("GET", "/api/v1/me", nil, false); st != 401 {
		t.Fatalf("alte Sitzung gültig: %d", st)
	}

	// Voll angemeldet: Admin anlegen nur mit CSRF.
	newAdmin := map[string]string{"username": "bob", "initialPassword": testPW}
	if st, m := c.do("POST", "/api/v1/admins", newAdmin, false); st != 403 || errCode(m) != "bad_csrf" {
		t.Fatalf("Admin ohne CSRF: %d %v", st, m)
	}
	if st, m := c.do("POST", "/api/v1/admins", newAdmin, true); st != 201 {
		t.Fatalf("Admin anlegen: %d %v", st, m)
	}
	if st, m := c.do("POST", "/api/v1/admins", map[string]any{"username": "eve", "initialPassword": testPW, "isAdmin": true}, true); st != 400 {
		t.Fatalf("unbekanntes Feld akzeptiert: %d %v", st, m)
	}

	// Audit-Log prüfen
	st, m = c.do("POST", "/api/v1/audit/verify", nil, true)
	if st != 200 || m["ok"] != true {
		t.Fatalf("audit/verify: %d %v", st, m)
	}
	if st, m := c.do("GET", "/api/v1/audit?limit=5", nil, false); st != 200 || len(m["items"].([]any)) != 5 {
		t.Fatalf("audit list: %d %v", st, m)
	}

	// Sicherheits-Header
	resp, _ := c.hc.Get(ts.URL + "/api/v1/me")
	resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Header fehlen: %v", resp.Header)
	}

	// Abmelden
	if st, _ := c.do("POST", "/api/v1/auth/logout", nil, true); st != 204 {
		t.Fatalf("logout: %d", st)
	}
	if st, _ := c.do("GET", "/api/v1/me", nil, false); st != 401 {
		t.Fatalf("nach Logout noch angemeldet: %d", st)
	}
}

func TestLoginRateLimit(t *testing.T) {
	ts, _ := newTestServer(t)
	c := newClient(t, ts)
	limited := false
	for i := 0; i < 15; i++ {
		st, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "x", "password": "y"}, false)
		if st == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("keine Ratenbegrenzung nach 15 Versuchen")
	}
}

func TestUnknownAPIPathIsJSON404(t *testing.T) {
	ts, _ := newTestServer(t)
	resp, err := http.Get(ts.URL + "/api/v1/gibtsnicht")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }
