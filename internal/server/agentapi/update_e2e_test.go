package agentapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/update"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/release"
	"github.com/Melone155/EDGAR/internal/server/releases"
)

type installSpy struct {
	mu    sync.Mutex
	paths []string
	data  []byte
}

func (s *installSpy) install(path string, m *release.Manifest) error {
	b, _ := os.ReadFile(path)
	s.mu.Lock()
	s.paths, s.data = append(s.paths, path), b
	s.mu.Unlock()
	return nil
}

func (s *installSpy) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.paths) }

func signedRelease(t *testing.T, priv ed25519.PrivateKey, version string, content []byte) release.Signed {
	t.Helper()
	sum := sha256.Sum256(content)
	// Der Agent nimmt nur Pakete für sein eigenes System an -> passend zum Testrechner bauen.
	format := map[string]string{"windows": "msi", "darwin": "pkg"}[runtime.GOOS]
	if format == "" {
		format = "deb"
	}
	m := release.Manifest{Product: release.Product, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Format: format,
		File: "edgar-agent-" + version + "." + format, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content)), Created: time.Now().UTC()}
	s, err := release.Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	return *s
}

func TestSignedUpdateFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, foreignPriv, _ := ed25519.GenerateKey(rand.Reader)

	rel, err := releases.New(e.dev.Pool(), e.audit, t.TempDir(), []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Releases = rel

	content := bytes.Repeat([]byte("MSI-INHALT-"), 50_000) // ~550 KB
	// Upload mit fremdem Schlüssel und mit falscher Datei wird abgelehnt.
	if _, err := rel.Upload(ctx, admin, signedRelease(t, foreignPriv, "0.2.0", content), bytes.NewReader(content)); err != release.ErrSignature {
		t.Fatalf("fremder Schlüssel: %v", err)
	}
	if _, err := rel.Upload(ctx, admin, signedRelease(t, priv, "0.2.0", content), bytes.NewReader(append([]byte("X"), content[1:]...))); err != releases.ErrMismatch {
		t.Fatalf("falsche Datei: %v", err)
	}
	r, err := rel.Upload(ctx, admin, signedRelease(t, priv, "0.2.0", content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}

	// Agent mit eingebautem Schlüssel und Installations-Attrappe.
	spy := &installSpy{}
	a := e.newAgent(t, e.ca.CertPEM, "m-upd")
	info := a.c.Info()
	info.OSFamily, info.Arch = runtime.GOOS, runtime.GOARCH
	a.c.Info = func() agentproto.DeviceInfo { return info }
	a.c.Updater = &update.Updater{Dir: t.TempDir(), CurrentVersion: "0.1.0-test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Keys: []ed25519.PublicKey{pub}, Install: spy.install}
	id, err := a.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go a.c.Run(runCtx)
	waitFor(t, "online", func() bool { return e.hub.Online(id) })

	// Nicht freigegeben -> kein Update.
	time.Sleep(500 * time.Millisecond)
	if spy.count() != 0 {
		t.Fatal("Update ohne Freigabe installiert")
	}
	// Freigabe nur für Ring "test", Gerät ist "standard" -> kein Update.
	if err := rel.SetRollout(ctx, admin, r.ID, "test"); err != nil {
		t.Fatal(err)
	}
	e.srv.NotifyUpdates(ctx)
	time.Sleep(500 * time.Millisecond)
	if spy.count() != 0 {
		t.Fatal("Update an Gerät außerhalb des Testrings")
	}
	// Gerät in den Testring -> Update wird geladen, geprüft und installiert.
	if err := e.dev.SetUpdateRing(ctx, admin, id, "test"); err != nil {
		t.Fatal(err)
	}
	e.srv.NotifyUpdates(ctx)
	waitFor(t, "Installation gestartet", func() bool { return spy.count() == 1 })
	if !bytes.Equal(spy.data, content) {
		t.Fatal("installierte Datei weicht ab")
	}
	// Rückmeldung "installing" landet im Audit-Log.
	waitFor(t, "Audit-Eintrag", func() bool {
		items, _ := e.audit.List(ctx, 0, 20)
		for _, it := range items {
			if it.Action == releases.ActionResult && strings.Contains(string(it.Details), "installing") {
				return true
			}
		}
		return false
	})
	// Erneutes Angebot derselben Version: keine zweite Installation (Sperre 6 h).
	e.srv.NotifyUpdates(ctx)
	time.Sleep(500 * time.Millisecond)
	if spy.count() != 1 {
		t.Fatalf("%d Installationen statt 1", spy.count())
	}
}

func TestAgentRejectsForgedOffer(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	spy := &installSpy{}
	u := &update.Updater{Dir: t.TempDir(), CurrentVersion: "0.1.0", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Keys: []ed25519.PublicKey{pub}, Install: spy.install}
	s := signedRelease(t, attackerPriv, "9.9.9", []byte("schadcode"))
	var got []agentproto.UpdateResult
	downloaded := false
	u.Handle(context.Background(), agentproto.UpdateOffer{ReleaseID: "x", Payload: s.Payload, Signature: s.Signature},
		func(context.Context, string, int64, io.Writer) error { downloaded = true; return nil },
		func(r agentproto.UpdateResult) { got = append(got, r) })
	if downloaded || spy.count() != 0 || len(got) != 1 || got[0].Status != "rejected" {
		t.Fatalf("gefälschtes Angebot: download=%v installiert=%d meldungen=%+v", downloaded, spy.count(), got)
	}
}

func TestAgentIgnoresOlderVersion(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	spy := &installSpy{}
	u := &update.Updater{Dir: t.TempDir(), CurrentVersion: "1.0.0", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Keys: []ed25519.PublicKey{pub}, Install: spy.install}
	s := signedRelease(t, priv, "0.9.0", []byte("alt"))
	u.Handle(context.Background(), agentproto.UpdateOffer{Payload: s.Payload, Signature: s.Signature},
		func(context.Context, string, int64, io.Writer) error {
			t.Fatal("Download einer älteren Version")
			return nil
		},
		func(agentproto.UpdateResult) {})
	if spy.count() != 0 {
		t.Fatal("Downgrade installiert")
	}
}
