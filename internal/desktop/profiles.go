// Package desktop ist der Kern des Admin-Clients (Windows/macOS): Server-
// profile, Reverse-Proxy auf den gewählten Server (die Oberfläche kommt
// immer vom Server, dadurch identischer Funktionsumfang) und die Anmeldung
// per SSO über den Systembrowser. Die Desktop-Hülle (Wails) liegt in
// desktop/admin und enthält nur Fenster, Menü und Schlüsselbund.
package desktop

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Profile ist ein gespeicherter Server.
type Profile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"` // z. B. https://edgar.example.com
}

// Secrets speichert das Sitzungs-Cookie je Profil im Schlüsselbund des
// Betriebssystems (Windows-Anmeldeinformationsverwaltung, macOS-Schlüsselbund).
type Secrets interface {
	Get(profileID string) (string, error) // "" ohne Fehler, wenn nichts gespeichert ist
	Set(profileID, value string) error
	Delete(profileID string) error
}

var ErrBadProfile = errors.New("ungültiges Profil")

// NormalizeURL prüft die Server-Adresse. Erlaubt ist nur https, außer für
// localhost/127.0.0.1 (Entwicklung, Tests).
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: Adresse in der Form https://server.example.com angeben", ErrBadProfile)
	}
	host := u.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", fmt.Errorf("%w: nur https-Adressen sind erlaubt", ErrBadProfile)
	}
	return u.Scheme + "://" + u.Host, nil
}

// ProfileStore hält die Profile in einer JSON-Datei (ohne Geheimnisse).
type ProfileStore struct {
	Path string
	mu   sync.Mutex
}

// DefaultProfilePath: Benutzer-Konfigurationsordner/EDGAR/admin-profile.json
func DefaultProfilePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "EDGAR", "admin-profile.json"), nil
}

func (s *ProfileStore) List() ([]Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *ProfileStore) load() ([]Profile, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return []Profile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Profile
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("Profildatei %s beschädigt: %w", s.Path, err)
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	return list, nil
}

func (s *ProfileStore) save(list []Profile) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// Save legt ein Profil an (ID leer) oder ändert es.
func (s *ProfileStore) Save(p Profile) (Profile, error) {
	p.Name = strings.TrimSpace(p.Name)
	u, err := NormalizeURL(p.URL)
	if err != nil {
		return p, err
	}
	p.URL = u
	if p.Name == "" {
		p.Name = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	}
	if len(p.Name) > 100 {
		return p, fmt.Errorf("%w: Name zu lang", ErrBadProfile)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		return p, err
	}
	found := false
	for i := range list {
		if list[i].ID == p.ID && p.ID != "" {
			list[i], found = p, true
		}
	}
	if !found {
		if p.ID != "" {
			return p, fmt.Errorf("%w: unbekanntes Profil", ErrBadProfile)
		}
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		p.ID = hex.EncodeToString(b)
		list = append(list, p)
	}
	return p, s.save(list)
}

func (s *ProfileStore) Get(id string) (Profile, error) {
	list, err := s.List()
	if err != nil {
		return Profile{}, err
	}
	for _, p := range list {
		if p.ID == id {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("%w: unbekanntes Profil", ErrBadProfile)
}

func (s *ProfileStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	out := list[:0]
	for _, p := range list {
		if p.ID != id {
			out = append(out, p)
		}
	}
	return s.save(out)
}
