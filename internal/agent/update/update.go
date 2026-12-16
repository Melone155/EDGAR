// Package update führt signierte Selbstupdates des Agenten aus.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/release"
)

// TrustedKeys: öffentliche Update-Schlüssel (Base64, kommagetrennt),
// beim Bauen fest eingebaut:
//
//	-ldflags "-X github.com/Melone155/EDGAR/internal/agent/update.TrustedKeys=<base64>"
//
// Leer = der Agent installiert keine Updates.
var TrustedKeys = ""

// retryAfter: dieselbe Version frühestens nach dieser Zeit erneut versuchen.
const retryAfter = 6 * time.Hour

// Updater verarbeitet Update-Angebote des Servers.
type Updater struct {
	Dir            string // Arbeitsordner (im geschützten Datenverzeichnis)
	CurrentVersion string
	Log            *slog.Logger
	// Keys überschreibt TrustedKeys (für Tests).
	Keys []ed25519.PublicKey
	// Install startet die Installation (Standard: plattformabhängig).
	Install func(path string, m *release.Manifest) error

	mu sync.Mutex
}

// Download lädt eine Datei; offset > 0 = Fortsetzung (Range).
type Download func(ctx context.Context, releaseID string, offset int64, w io.Writer) error

// Report meldet den Stand an den Server.
type Report func(agentproto.UpdateResult)

func (u *Updater) keys() ([]ed25519.PublicKey, error) {
	if len(u.Keys) > 0 {
		return u.Keys, nil
	}
	return release.ParseKeys(TrustedKeys)
}

type attempts map[string]time.Time

func (u *Updater) attemptsPath() string { return filepath.Join(u.Dir, "attempts.json") }

func (u *Updater) loadAttempts() attempts {
	a := attempts{}
	if b, err := os.ReadFile(u.attemptsPath()); err == nil {
		_ = json.Unmarshal(b, &a)
	}
	return a
}

func (u *Updater) saveAttempt(version string) {
	a := u.loadAttempts()
	a[version] = time.Now()
	b, _ := json.Marshal(a)
	_ = os.WriteFile(u.attemptsPath(), b, 0o600)
}

// Handle prüft ein Angebot und installiert es gegebenenfalls.
// Läuft synchron; der Aufrufer startet es in einer eigenen Goroutine.
func (u *Updater) Handle(ctx context.Context, offer agentproto.UpdateOffer, dl Download, report Report) {
	if !u.mu.TryLock() {
		return // ein Update läuft bereits
	}
	defer u.mu.Unlock()

	keys, err := u.keys()
	if err != nil || len(keys) == 0 {
		u.Log.Warn("Update-Angebot ignoriert: keine Update-Schlüssel im Agenten eingebaut")
		report(agentproto.UpdateResult{Status: "rejected", Message: "Agent ohne Update-Schlüssel gebaut"})
		return
	}
	m, err := release.Verify(release.Signed{Payload: offer.Payload, Signature: offer.Signature}, keys)
	if err != nil {
		u.Log.Error("Update-Angebot mit ungültiger Signatur abgelehnt", "fehler", err)
		report(agentproto.UpdateResult{Status: "rejected", Message: "Signatur ungültig: " + err.Error()})
		return
	}
	switch {
	case m.OS != runtime.GOOS || m.Arch != runtime.GOARCH:
		report(agentproto.UpdateResult{Version: m.Version, Status: "rejected", Message: "falsches Betriebssystem oder falsche Architektur"})
		return
	case !release.Newer(m.Version, u.CurrentVersion):
		return // gleiche oder ältere Version: nichts tun (kein Downgrade)
	}
	if last, ok := u.loadAttempts()[m.Version]; ok && time.Since(last) < retryAfter {
		u.Log.Info("Update wird später erneut versucht", "version", m.Version, "letzter_versuch", last)
		return
	}

	u.Log.Info("Update wird geladen", "von", u.CurrentVersion, "auf", m.Version, "groesse", m.Size)
	path, err := u.fetch(ctx, offer.ReleaseID, m, dl)
	if err != nil {
		u.Log.Error("Update-Download fehlgeschlagen", "version", m.Version, "fehler", err)
		report(agentproto.UpdateResult{Version: m.Version, Status: "failed", Message: "Download: " + err.Error()})
		return
	}
	u.saveAttempt(m.Version)
	report(agentproto.UpdateResult{Version: m.Version, Status: "installing", Message: "Installation gestartet"})
	install := u.Install
	if install == nil {
		install = installPlatform
	}
	if err := install(path, m); err != nil {
		u.Log.Error("Update-Installation konnte nicht gestartet werden", "fehler", err)
		report(agentproto.UpdateResult{Version: m.Version, Status: "failed", Message: "Installation: " + err.Error()})
		return
	}
	u.Log.Info("Update-Installation gestartet, der Dienst wird gleich neu gestartet", "version", m.Version)
}

// fetch lädt die Datei (mit Fortsetzung) und prüft Größe und SHA-256.
func (u *Updater) fetch(ctx context.Context, releaseID string, m *release.Manifest, dl Download) (string, error) {
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return "", err
	}
	final := filepath.Join(u.Dir, m.SHA256+"."+m.Format)
	if ok, _ := verifyFile(final, m); ok {
		return final, nil // schon vorhanden und gültig
	}
	part := final + ".part"
	for attempt := 1; attempt <= 3; attempt++ {
		f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return "", err
		}
		off, _ := f.Seek(0, io.SeekEnd)
		if off > m.Size {
			f.Close()
			os.Remove(part)
			continue
		}
		err = dl(ctx, releaseID, off, &limitedWriter{w: f, left: m.Size - off})
		f.Close()
		if err == nil {
			break
		}
		if ctx.Err() != nil || attempt == 3 {
			return "", err
		}
		u.Log.Warn("Download unterbrochen, setze fort", "versuch", attempt, "fehler", err)
		time.Sleep(time.Duration(attempt) * 5 * time.Second)
	}
	ok, err := verifyFile(part, m)
	if err != nil {
		return "", err
	}
	if !ok {
		os.Remove(part)
		return "", errors.New("Prüfsumme oder Größe stimmt nicht mit dem signierten Manifest überein")
	}
	if err := os.Rename(part, final); err != nil {
		return "", err
	}
	u.cleanup(final)
	return final, nil
}

// cleanup entfernt alte Installationsdateien (nur die aktuelle bleibt).
func (u *Updater) cleanup(keep string) {
	entries, _ := os.ReadDir(u.Dir)
	for _, e := range entries {
		p := filepath.Join(u.Dir, e.Name())
		if p != keep && e.Name() != "attempts.json" && !e.IsDir() && filepath.Ext(e.Name()) != ".log" {
			_ = os.Remove(p)
		}
	}
}

func verifyFile(path string, m *release.Manifest) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return false, err
	}
	return n == m.Size && hex.EncodeToString(h.Sum(nil)) == m.SHA256, nil
}

// limitedWriter verhindert, dass ein Server mehr schreibt als angekündigt.
type limitedWriter struct {
	w    io.Writer
	left int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, fmt.Errorf("Server liefert mehr Daten als im Manifest angegeben")
	}
	n, err := l.w.Write(p)
	l.left -= int64(n)
	return n, err
}
