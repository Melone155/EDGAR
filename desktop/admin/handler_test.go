package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Melone155/EDGAR/internal/desktop"
)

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

func newClient(t *testing.T) (*client, *memSecrets) {
	dir := t.TempDir()
	sec := &memSecrets{m: map[string]string{}}
	c := &client{profiles: &desktop.ProfileStore{Path: filepath.Join(dir, "p.json")}, secrets: sec, state: filepath.Join(dir, "last.txt"), version: "test"}
	c.proxy = &desktop.Proxy{Secrets: sec, ErrorPage: errorPage}
	return c, sec
}

func do(t *testing.T, h http.Handler, method, path string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://wails.localhost"+path, rd)
	req.Header.Set("Accept", "text/html,application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return res, m
}

func TestLauncherAndConnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"version":"1.2.3"}`))
		default:
			_, _ = w.Write([]byte("<html>Oberfläche</html>"))
		}
	}))
	defer srv.Close()
	other := httptest.NewServer(http.NotFoundHandler()) // kein EDGAR-Server
	defer other.Close()

	c, sec := newClient(t)
	h := c.Handler()

	// Ohne Verbindung führt alles zur Startseite
	if res, _ := do(t, h, "GET", "/geraete", nil); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/__client/" {
		t.Fatalf("Umleitung: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	req := httptest.NewRequest("GET", "http://wails.localhost/__client/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Server wählen") {
		t.Fatalf("Startseite: %d", rec.Code)
	}

	// Profile anlegen (http nur für 127.0.0.1 erlaubt -> Testserver passt)
	_, p := do(t, h, "POST", "/__client/api/profiles", map[string]string{"name": "Test", "url": srv.URL})
	id, _ := p["id"].(string)
	_, bad := do(t, h, "POST", "/__client/api/profiles", map[string]string{"url": "http://server.example.com"})
	if id == "" || bad["error"] == nil {
		t.Fatalf("Profile: %v / %v", p, bad)
	}
	_, q := do(t, h, "POST", "/__client/api/profiles", map[string]string{"name": "Falsch", "url": other.URL})
	otherID, _ := q["id"].(string)

	// Verbinden mit einem Nicht-EDGAR-Server scheitert verständlich
	if res, m := do(t, h, "POST", "/__client/api/connect", map[string]string{"id": otherID}); res.StatusCode != 502 || !strings.Contains(m["error"].(map[string]any)["message"].(string), "kein EDGAR-Server") {
		t.Fatalf("falscher Server: %d %v", res.StatusCode, m)
	}
	// Richtiger Server
	if res, m := do(t, h, "POST", "/__client/api/connect", map[string]string{"id": id}); res.StatusCode != 200 || m["serverVersion"] != "1.2.3" {
		t.Fatalf("connect: %d %v", res.StatusCode, m)
	}
	if c.lastProfile() != id {
		t.Fatal("zuletzt verwendetes Profil nicht gemerkt")
	}
	req = httptest.NewRequest("GET", "http://wails.localhost/geraete", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "Oberfläche") {
		t.Fatalf("Proxy: %d %s", rec.Code, rec.Body.String())
	}
	// Neustart: verbindet automatisch mit dem zuletzt verwendeten Profil
	c2, _ := newClient(t)
	c2.profiles, c2.state = c.profiles, c.state
	if !c2.autoConnect() || c2.proxy.Current().ID != id {
		t.Fatal("kein automatisches Verbinden")
	}

	// Adresse ändern verwirft die gespeicherte Sitzung; Entfernen ebenso
	sec.m[id] = "edgar_sid=x"
	do(t, h, "POST", "/__client/api/profiles", map[string]string{"id": id, "name": "Test", "url": "https://neu.example.com"})
	if _, ok := sec.m[id]; ok {
		t.Fatal("Sitzung nach Adresswechsel nicht gelöscht")
	}
	sec.m[otherID] = "edgar_sid=y"
	if res, _ := do(t, h, "DELETE", "/__client/api/profiles/"+otherID, nil); res.StatusCode != 204 {
		t.Fatalf("Entfernen: %d", res.StatusCode)
	}
	if _, ok := sec.m[otherID]; ok {
		t.Fatal("Sitzung nach Entfernen noch gespeichert")
	}
}

func TestErrorPageWhenServerDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"version":"1"}`)) }))
	c, _ := newClient(t)
	h := c.Handler()
	_, p := do(t, h, "POST", "/__client/api/profiles", map[string]string{"url": srv.URL})
	do(t, h, "POST", "/__client/api/connect", map[string]string{"id": p["id"].(string)})
	srv.Close() // Server fällt aus
	req := httptest.NewRequest("GET", "http://wails.localhost/", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "Server wechseln") {
		t.Fatalf("Fehlerseite: %d %s", rec.Code, rec.Body.String())
	}
}
