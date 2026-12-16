package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Backend ist die Verbindung zum Server (internal/agent/client).
type Backend interface {
	PatchScan(ctx context.Context, scan agentproto.UpdateScan) error
	PatchPolicy(ctx context.Context, known string) (*agentproto.UpdatePolicy, error) // nil, nil = unverändert
	PatchResults(ctx context.Context, res agentproto.PatchResults) error
	Online() bool
}

// Platform sucht und installiert Updates mit den Mitteln des Systems.
type Platform interface {
	Scan(ctx context.Context) (agentproto.UpdateScan, error)
	Install(ctx context.Context, ids []string, logf func(string)) ([]agentproto.PatchResult, bool, error)
	// Apply setzt Quelle (WSUS/apt-Proxy) und schaltet die automatische
	// Installation des Betriebssystems ab, wenn die Plattform steuert.
	Apply(p agentproto.UpdatePolicy) error
	Reboot(delay time.Duration, message string) error
}

const (
	scanInterval   = 6 * time.Hour
	policyInterval = 30 * time.Minute
	loopInterval   = 5 * time.Minute
)

type state struct {
	Policy     *agentproto.UpdatePolicy  `json:"policy"`
	LastScan   *agentproto.UpdateScan    `json:"lastScan"`
	LastWindow string                    `json:"lastWindow"`
	Pending    []agentproto.PatchResults `json:"pending"` // noch nicht gemeldete Ergebnisse
	ScanSent   bool                      `json:"scanSent"`
}

type Manager struct {
	Backend   Backend
	Platform  Platform
	StateFile string
	Log       *slog.Logger
	Now       func() time.Time

	op       sync.Mutex // Suche und Installation nie gleichzeitig
	mu       sync.Mutex
	st       state
	policyAt time.Time
	scanAt   time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// Load liest den gespeicherten Zustand (Richtlinie, letzte Suche).
func (m *Manager) Load() {
	b, err := os.ReadFile(m.StateFile)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = json.Unmarshal(b, &m.st)
	if m.st.LastScan != nil {
		if t, err := time.Parse(time.RFC3339, m.st.LastScan.ScannedAt); err == nil {
			m.scanAt = t
		}
	}
}

func (m *Manager) save() {
	if m.StateFile == "" {
		return
	}
	b, _ := json.Marshal(m.st)
	_ = os.MkdirAll(filepath.Dir(m.StateFile), 0o700)
	tmp := m.StateFile + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, m.StateFile)
	}
}

// Policy liefert die aktuelle Richtlinie (nil = noch keine).
func (m *Manager) Policy() *agentproto.UpdatePolicy {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Policy == nil {
		return nil
	}
	p := *m.st.Policy
	return &p
}

// RefreshPolicy holt die Richtlinie vom Server und wendet Quelle/Steuerung an.
func (m *Manager) RefreshPolicy(ctx context.Context) error {
	if !m.Backend.Online() {
		return errors.New("keine Verbindung zum Server")
	}
	m.mu.Lock()
	known := ""
	if m.st.Policy != nil {
		known = m.st.Policy.Version
	}
	m.mu.Unlock()
	p, err := m.Backend.PatchPolicy(ctx, known)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.policyAt = m.now()
	if p == nil {
		m.mu.Unlock()
		return nil
	}
	old := m.st.Policy
	m.st.Policy = p
	m.save()
	m.mu.Unlock()
	if old == nil || old.ControlWindowsUpdate != p.ControlWindowsUpdate || old.WSUSServer != p.WSUSServer || old.AptProxy != p.AptProxy {
		if err := m.Platform.Apply(*p); err != nil {
			m.log().Warn("Update-Einstellungen nicht angewendet", "fehler", err)
		}
	}
	m.log().Info("Update-Richtlinie aktualisiert", "ring", p.Ring, "freigegeben", len(p.Approved))
	return nil
}

// Scan sucht Updates und meldet das Ergebnis.
func (m *Manager) Scan(ctx context.Context) (agentproto.UpdateScan, error) {
	m.op.Lock()
	defer m.op.Unlock()
	return m.scanLocked(ctx)
}

func (m *Manager) scanLocked(ctx context.Context) (agentproto.UpdateScan, error) {
	sc, err := m.Platform.Scan(ctx)
	sc.ScannedAt = m.now().UTC().Format(time.RFC3339)
	if err != nil {
		sc.Error = err.Error()
		sc.Missing = nil
	}
	m.mu.Lock()
	if err == nil {
		m.st.LastScan = &sc
	}
	m.scanAt = m.now()
	m.st.ScanSent = false
	m.save()
	m.mu.Unlock()
	m.flush(ctx, &sc)
	if err != nil {
		m.log().Warn("Update-Suche fehlgeschlagen", "fehler", err)
		return sc, err
	}
	m.log().Info("Update-Suche abgeschlossen", "fehlend", len(sc.Missing), "quelle", sc.Source, "neustart_ausstehend", sc.RebootPending)
	_ = m.RefreshPolicy(ctx) // Freigaben richten sich nach den fehlenden Updates
	return sc, nil
}

// flush meldet ausstehende Ergebnisse und die letzte Suche.
func (m *Manager) flush(ctx context.Context, sc *agentproto.UpdateScan) {
	if !m.Backend.Online() {
		return
	}
	m.mu.Lock()
	pending := append([]agentproto.PatchResults(nil), m.st.Pending...)
	if sc == nil && !m.st.ScanSent && m.st.LastScan != nil {
		c := *m.st.LastScan
		sc = &c
	}
	m.mu.Unlock()
	sent := 0
	for _, p := range pending {
		if err := m.Backend.PatchResults(ctx, p); err != nil {
			break
		}
		sent++
	}
	scanOK := false
	if sc != nil {
		scanOK = m.Backend.PatchScan(ctx, *sc) == nil
	}
	m.mu.Lock()
	m.st.Pending = m.st.Pending[sent:]
	if scanOK {
		m.st.ScanSent = true
	}
	m.save()
	m.mu.Unlock()
}

// Summary beschreibt eine Installationsrunde.
type Summary struct {
	Attempted     int
	Installed     int
	Failed        int
	RebootPending bool
	Results       []agentproto.PatchResult
}

func (s Summary) String() string {
	if s.Attempted == 0 {
		return "keine freigegebenen Updates offen"
	}
	msg := fmt.Sprintf("%d von %d Updates installiert", s.Installed, s.Attempted)
	if s.Failed > 0 {
		msg += fmt.Sprintf(", %d fehlgeschlagen", s.Failed)
	}
	if s.RebootPending {
		msg += ", Neustart erforderlich"
	}
	return msg
}

// pendingApproved: freigegebene Updates, die laut letzter Suche fehlen.
func (m *Manager) pendingApproved(securityOnly bool) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Policy == nil || m.st.LastScan == nil {
		return nil
	}
	approved := map[string]bool{}
	for _, id := range m.st.Policy.Approved {
		approved[id] = true
	}
	var ids []string
	for _, u := range m.st.LastScan.Missing {
		if !approved[u.ID] {
			continue
		}
		if securityOnly && u.Classification != agentproto.ClassSecurity && u.Classification != agentproto.ClassCritical {
			continue
		}
		ids = append(ids, u.ID)
	}
	return ids
}

// InstallApproved installiert die freigegebenen, fehlenden Updates. Vorher
// wird gesucht und die Richtlinie aktualisiert, damit nur der aktuelle
// Stand gilt; danach wird erneut gesucht und gemeldet.
func (m *Manager) InstallApproved(ctx context.Context, securityOnly bool, logf func(string)) (Summary, error) {
	m.op.Lock()
	defer m.op.Unlock()
	if logf == nil {
		logf = func(string) {}
	}
	if _, err := m.scanLocked(ctx); err != nil {
		return Summary{}, fmt.Errorf("Update-Suche: %w", err)
	}
	if m.Policy() == nil {
		return Summary{}, errors.New("keine Update-Richtlinie vom Server (Verbindung?)")
	}
	ids := m.pendingApproved(securityOnly)
	if len(ids) == 0 {
		logf("keine freigegebenen Updates offen")
		return Summary{}, nil
	}
	logf(fmt.Sprintf("%d freigegebene Updates werden installiert", len(ids)))
	res, reboot, err := m.Platform.Install(ctx, ids, logf)
	sum := Summary{Attempted: len(ids), RebootPending: reboot, Results: res}
	for _, r := range res {
		if r.Result == "installed" {
			sum.Installed++
		} else {
			sum.Failed++
		}
	}
	if len(res) > 0 {
		m.mu.Lock()
		m.st.Pending = append(m.st.Pending, agentproto.PatchResults{Results: res, RebootPending: reboot})
		m.save()
		m.mu.Unlock()
	}
	if err != nil {
		m.flush(ctx, nil)
		return sum, err
	}
	m.log().Info("Updates installiert", "ergebnis", sum.String())
	if _, err := m.scanLocked(ctx); err != nil { // neuer Stand (meldet auch die Ergebnisse)
		m.flush(ctx, nil)
	}
	return sum, nil
}

// RebootIfAllowed startet neu, wenn der Ring das vorsieht.
func (m *Manager) RebootIfAllowed(sum Summary) {
	p := m.Policy()
	if p == nil || p.Reboot != "auto" || !sum.RebootPending {
		return
	}
	delay := time.Duration(p.RebootDelayMin) * time.Minute
	msg := fmt.Sprintf("Wegen installierter Updates wird der Computer in %d Minuten neu gestartet. Bitte speichern Sie Ihre Arbeit.", p.RebootDelayMin)
	if err := m.Platform.Reboot(delay, msg); err != nil {
		m.log().Warn("Neustart nach Updates nicht möglich", "fehler", err)
		return
	}
	m.log().Info("Neustart nach Updates geplant", "in_minuten", p.RebootDelayMin)
}

// Tick prüft, ob gesucht, die Richtlinie geholt oder im Wartungsfenster
// installiert werden muss (wird alle paar Minuten aufgerufen).
func (m *Manager) Tick(ctx context.Context) {
	now := m.now()
	m.mu.Lock()
	needScan := now.Sub(m.scanAt) >= scanInterval
	needPolicy := now.Sub(m.policyAt) >= policyInterval
	m.mu.Unlock()
	if needPolicy && m.Backend.Online() {
		if err := m.RefreshPolicy(ctx); err != nil && ctx.Err() == nil {
			m.log().Warn("Update-Richtlinie nicht abrufbar", "fehler", err)
		}
	}
	if needScan {
		_, _ = m.Scan(ctx)
	} else {
		m.flush(ctx, nil) // Nachmeldung nach Verbindungsabbruch
	}
	p := m.Policy()
	if p == nil || !InWindow(now, p.Window) {
		return
	}
	key := WindowKey(now, p.Window)
	m.mu.Lock()
	done := m.st.LastWindow == key
	m.mu.Unlock()
	if done || len(m.pendingApproved(false)) == 0 {
		return
	}
	m.mu.Lock()
	m.st.LastWindow = key // ein Versuch je Fenster
	m.save()
	m.mu.Unlock()
	m.log().Info("Wartungsfenster: freigegebene Updates werden installiert", "ring", p.Ring)
	sum, err := m.InstallApproved(ctx, false, nil)
	if err != nil {
		m.log().Warn("Installation im Wartungsfenster fehlgeschlagen", "fehler", err)
	}
	m.RebootIfAllowed(sum)
}

// Run ruft Tick regelmäßig auf (erste Suche kurz nach dem Start).
func (m *Manager) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
	}
	t := time.NewTicker(loopInterval)
	defer t.Stop()
	for {
		m.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
