package desktop

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/httpapi"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
	webapp "github.com/Melone155/EDGAR/web/app"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

type memSecrets struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memSecrets) Get(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[id], nil
}
func (s *memSecrets) Set(id, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = v
	return nil
}
func (s *memSecrets) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

func TestNormalizeURL(t *testing.T) {
	ok := map[string]string{"edgar.example.com": "https://edgar.example.com", "https://edgar.example.com/": "https://edgar.example.com",
		"https://10.0.0.5:8443": "https://10.0.0.5:8443", "http://127.0.0.1:8080": "http://127.0.0.1:8080"}
	for in, want := range ok {
		if got, err := NormalizeURL(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"http://edgar.example.com", "https://u:p@xy", "https://xy/pfad", "ftp://xy", "https://"} {
		if _, err := NormalizeURL(in); err == nil {
			t.Errorf("%s sollte abgelehnt werden", in)
		}
	}
}

func TestProfileStore(t *testing.T) {
	s := &ProfileStore{Path: filepath.Join(t.TempDir(), "sub", "profile.json")}
	if l, err := s.List(); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	a, err := s.Save(Profile{Name: "Produktion", URL: "edgar.example.com"})
	if err != nil || a.ID == "" || a.URL != "https://edgar.example.com" {
		t.Fatal(a, err)
	}
	b, _ := s.Save(Profile{URL: "https://test.example.com"})
	if b.Name != "test.example.com" {
		t.Fatalf("Standardname: %q", b.Name)
	}
	a.Name = "Prod"
	if _, err := s.Save(a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(Profile{ID: "gibtsnicht", URL: "https://x"}); err == nil {
		t.Fatal("unbekannte ID gespeichert")
	}
	l, _ := s.List()
	if len(l) != 2 || l[0].Name != "Prod" {
		t.Fatalf("%+v", l)
	}
	_ = s.Delete(a.ID)
	if l, _ := s.List(); len(l) != 1 || l[0].ID != b.ID {
		t.Fatalf("%+v", l)
	}
}

// Server wie in main.go (ohne Agent-Teil) hinter dem Proxy des Clients.
func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{7}, 32)
	a := audit.New(pool, key)
	svc, err := auth.NewService(pool, a, key, time.Hour, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	pub, _ := url.Parse("http://" + ts.Listener.Addr().String())
	srv := &httpapi.Server{Cfg: &config.Config{PublicURL: pub, SessionTTL: time.Hour, IdleTimeout: 30 * time.Minute},
		Pool: pool, Audit: a, Auth: svc, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Web: webapp.Handler()}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	code, _ := svc.PrepareSetupCode(t.Context())
	if _, err := svc.Setup(t.Context(), auth.SetupInput{Code: code, Username: "anna", Password: "ein-sehr-langes-passwort-1"}, ""); err != nil {
		t.Fatal(err)
	}
	return ts
}

// webview simuliert die WebView: spricht nur mit dem Proxy, ohne eigene Cookies.
func webview(t *testing.T, p *Proxy, method, path string, body any, hdr map[string]string) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://wails.localhost"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "http://wails.localhost") // würde der Server ablehnen -> Proxy muss ersetzen
	req.Header.Set("Cookie", "edgar_sid=von-der-webview")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec.Result()
}

func decode(t *testing.T, r *http.Response) map[string]any {
	t.Helper()
	defer r.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	return m
}

func TestProxySessionInKeychain(t *testing.T) {
	ts := newServer(t)
	sec := &memSecrets{m: map[string]string{}}
	prof := Profile{ID: "p1", Name: "Test", URL: ts.URL}
	p := &Proxy{Secrets: sec}
	if r := webview(t, p, "GET", "/", nil, nil); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ohne Profil: %d", r.StatusCode)
	}
	if err := p.Connect(prof); err != nil {
		t.Fatal(err)
	}
	// Oberfläche kommt vom Server
	if r := webview(t, p, "GET", "/geraete", nil, nil); r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("Oberfläche: %d %s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	// Anmeldung: Cookie landet im Schlüsselbund, nicht in der WebView
	r := webview(t, p, "POST", "/api/v1/auth/login", map[string]string{"username": "anna", "password": "ein-sehr-langes-passwort-1"}, nil)
	me := decode(t, r)
	if r.StatusCode != 200 || me["state"] != "totp_enrollment_required" {
		t.Fatalf("Login über Proxy: %d %v", r.StatusCode, me)
	}
	if len(r.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("Set-Cookie an die WebView weitergegeben")
	}
	stored := sec.m["p1"]
	if !strings.HasPrefix(stored, "edgar_sid=") || strings.Contains(stored, "von-der-webview") {
		t.Fatalf("Schlüsselbund: %q", stored)
	}
	// Neuer Start des Clients: Sitzung aus dem Schlüsselbund
	p2 := &Proxy{Secrets: sec}
	_ = p2.Connect(prof)
	me = decode(t, webview(t, p2, "GET", "/api/v1/me", nil, nil))
	csrf, _ := me["csrfToken"].(string)
	if me["state"] != "totp_enrollment_required" || csrf == "" {
		t.Fatalf("Sitzung nicht wiederhergestellt: %v", me)
	}
	// Abmelden (mit CSRF-Token wie die Oberfläche) entfernt den Eintrag
	if r := webview(t, p2, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": csrf}); r.StatusCode >= 300 {
		t.Fatalf("Logout: %d", r.StatusCode)
	}
	if _, ok := sec.m["p1"]; ok {
		t.Fatal("Sitzung nach Abmelden noch im Schlüsselbund")
	}
	if r := webview(t, p2, "GET", "/api/v1/me", nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("nach Logout: %d", r.StatusCode)
	}
}

// SSO-Ablauf gegen einen Server-Stummel: Start leitet wie der echte Server
// auf die lokale Rückleitung, Austausch prüft den PKCE-Verifier.
func TestProxySSOViaSystemBrowser(t *testing.T) {
	var mu sync.Mutex
	challenges := map[string]string{}
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/oidc/entra/start":
			q := r.URL.Query()
			mu.Lock()
			challenges["einmalcode"] = q.Get("challenge")
			mu.Unlock()
			http.Redirect(w, r, "http://127.0.0.1:"+q.Get("desktop")+"/sso-callback?code=einmalcode", http.StatusFound)
		case "/api/v1/auth/desktop/exchange":
			var in struct{ Code, Verifier string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			ch := challenges[in.Code]
			mu.Unlock()
			if r.Header.Get("Origin") == "" || ch == "" || pkceS256(in.Verifier) != ch {
				http.Error(w, `{"error":{"message":"falsch"}}`, 400)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-edgar_sid", Value: "sitzung-aus-sso", Path: "/", Secure: true, MaxAge: 3600})
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer stub.Close()

	sec := &memSecrets{m: map[string]string{}}
	opened := make(chan string, 1)
	p := &Proxy{Secrets: sec, OpenURL: func(u string) error { opened <- u; return nil }}
	_ = p.Connect(Profile{ID: "p2", URL: stub.URL})

	r := webview(t, p, "GET", "/api/v1/auth/oidc/entra/start", nil, nil)
	page, _ := io.ReadAll(r.Body)
	m := strings.SplitN(string(page), "const flow = \"", 2)
	if r.StatusCode != 200 || len(m) != 2 {
		t.Fatalf("Warteseite: %d %s", r.StatusCode, page)
	}
	flow := m[1][:strings.Index(m[1], "\"")]
	start := <-opened
	if !strings.HasPrefix(start, stub.URL+"/api/v1/auth/oidc/entra/start?") {
		t.Fatalf("Browser-URL: %s", start)
	}
	// "Systembrowser": folgt den Weiterleitungen bis zur lokalen Rückleitung
	resp, err := http.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Anmeldung erfolgreich") {
		t.Fatalf("Rückleitungsseite: %s", body)
	}
	st := decode(t, webview(t, p, "GET", ssoStatusPath+"?flow="+url.QueryEscape(flow), nil, nil))
	if st["state"] != "done" {
		t.Fatalf("Status: %v", st)
	}
	if sec.m["p2"] != "__Host-edgar_sid=sitzung-aus-sso" {
		t.Fatalf("Schlüsselbund: %q", sec.m["p2"])
	}
}

func pkceS256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
