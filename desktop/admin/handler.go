package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/desktop"
)

//go:embed launcher
var launcherFS embed.FS

const launcherPrefix = "/__client/"

// client verbindet Profilverwaltung (Startseite /__client/) und Proxy.
type client struct {
	profiles *desktop.ProfileStore
	proxy    *desktop.Proxy
	secrets  desktop.Secrets
	state    string // Datei mit dem zuletzt verwendeten Profil
	version  string
}

func (c *client) lastProfile() string {
	b, _ := os.ReadFile(c.state)
	return strings.TrimSpace(string(b))
}

func (c *client) setLastProfile(id string) {
	_ = os.MkdirAll(filepath.Dir(c.state), 0o700)
	_ = os.WriteFile(c.state, []byte(id), 0o600)
}

// autoConnect verbindet beim Start mit dem zuletzt verwendeten Profil.
func (c *client) autoConnect() bool {
	id := c.lastProfile()
	if id == "" {
		return false
	}
	p, err := c.profiles.Get(id)
	if err != nil {
		return false
	}
	return c.proxy.Connect(p) == nil
}

func (c *client) Handler() http.Handler {
	sub, _ := fs.Sub(launcherFS, "launcher")
	files := http.StripPrefix(launcherPrefix, http.FileServer(http.FS(sub)))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__client/api/profiles", c.listProfiles)
	mux.HandleFunc("POST /__client/api/profiles", c.saveProfile)
	mux.HandleFunc("DELETE /__client/api/profiles/{id}", c.deleteProfile)
	mux.HandleFunc("POST /__client/api/connect", c.connect)
	mux.HandleFunc("POST /__client/api/disconnect", c.disconnect)
	mux.Handle("GET /__client/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	}))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.proxy.Current() == nil {
			http.Redirect(w, r, launcherPrefix, http.StatusFound)
			return
		}
		c.proxy.ServeHTTP(w, r)
	}))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]string{"message": msg}})
}

func (c *client) listProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := c.profiles.List()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cur := ""
	if p := c.proxy.Current(); p != nil {
		cur = p.ID
	}
	writeJSON(w, 200, map[string]any{"items": list, "current": cur, "last": c.lastProfile(), "version": c.version})
}

func (c *client) saveProfile(w http.ResponseWriter, r *http.Request) {
	var p desktop.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&p); err != nil {
		writeErr(w, 400, "ungültige Angaben")
		return
	}
	old, _ := c.profiles.Get(p.ID)
	saved, err := c.profiles.Save(p)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Adresse geändert -> gespeicherte Sitzung gehört zum alten Server
	if old.ID != "" && old.URL != saved.URL && c.secrets != nil {
		_ = c.secrets.Delete(saved.ID)
	}
	writeJSON(w, 200, saved)
}

func (c *client) deleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if cur := c.proxy.Current(); cur != nil && cur.ID == id {
		c.proxy.Disconnect()
	}
	if c.secrets != nil {
		_ = c.secrets.Delete(id)
	}
	if err := c.profiles.Delete(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// connect prüft, ob unter der Adresse ein EDGAR-Server antwortet, und verbindet.
func (c *client) connect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		writeErr(w, 400, "ungültige Angaben")
		return
	}
	p, err := c.profiles.Get(in.ID)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	ver, err := probe(r.Context(), p.URL)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if err := c.proxy.Connect(p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	c.setLastProfile(p.ID)
	writeJSON(w, 200, map[string]string{"serverVersion": ver})
}

func (c *client) disconnect(w http.ResponseWriter, r *http.Request) {
	c.proxy.Disconnect()
	c.setLastProfile("")
	w.WriteHeader(http.StatusNoContent)
}

// probe fragt /api/v1/version ab und übersetzt typische Fehler verständlich.
func probe(ctx context.Context, base string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/version", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var unk x509.UnknownAuthorityError
		var host x509.HostnameError
		var rec tls.RecordHeaderError
		switch {
		case errors.As(err, &unk):
			return "", fmt.Errorf("Das Zertifikat des Servers ist nicht vertrauenswürdig. Ist das Firmen-Stammzertifikat auf diesem Rechner installiert?")
		case errors.As(err, &host):
			return "", fmt.Errorf("Das Zertifikat passt nicht zur Adresse (%s).", host.Host)
		case errors.As(err, &rec):
			return "", fmt.Errorf("Der Server spricht kein HTTPS unter dieser Adresse.")
		case errors.Is(err, context.DeadlineExceeded):
			return "", fmt.Errorf("Der Server antwortet nicht (Zeitüberschreitung). Netzwerk/VPN prüfen.")
		}
		return "", fmt.Errorf("Server nicht erreichbar: %v", err)
	}
	defer resp.Body.Close()
	var v struct {
		Version string `json:"version"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&v) != nil || v.Version == "" {
		return "", fmt.Errorf("Unter dieser Adresse antwortet kein EDGAR-Server (HTTP %d).", resp.StatusCode)
	}
	return v.Version, nil
}

// errorPage ersetzt die nackte Fehlermeldung des Proxys bei Seitenaufrufen.
func errorPage(msg string) string {
	return `<!doctype html><html lang="de"><meta charset="utf-8"><title>Server nicht erreichbar</title>
<link rel="stylesheet" href="/__client/style.css"><body class="center"><div class="card"><h1>Server nicht erreichbar</h1>
<p class="muted">` + html.EscapeString(msg) + `</p><p><a class="button primary" href="/">Erneut versuchen</a> <a class="button" href="/__client/">Server wechseln</a></p></div></body></html>`
}
