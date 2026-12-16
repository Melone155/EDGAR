// Package exec führt Aufträge (signierte Aufgabenmanifeste) auf dem Gerät aus.
//
// Ablauf: Angebot prüfen (Signatur, Gerät, Ablauf, nicht schon ausgeführt)
// -> in die Warteschlange (Datei) -> nacheinander ausführen -> Protokoll
// und Ergebnis an den Server, bis er den Empfang bestätigt.
package exec

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// spoolEntry ist der dauerhafte Zustand einer Ausführung auf dem Gerät.
type spoolEntry struct {
	Offer    agentproto.JobOffer      `json:"offer"`
	Manifest *tasks.Manifest          `json:"-"`
	Received time.Time                `json:"received"`
	State    string                   `json:"state"` // queued | running | done
	Logs     []agentproto.JobLogEntry `json:"logs"`
	Done     *agentproto.JobDone      `json:"done,omitempty"`
}

// Runner verwaltet Warteschlange und Ausführung.
type Runner struct {
	Dir      string // Arbeitsverzeichnis (im geschützten Datenordner)
	Log      *slog.Logger
	DeviceID func() string
	JobKey   func() ed25519.PublicKey
	// Download lädt eine Repository-Datei (mit Fortsetzung ab offset).
	Download func(ctx context.Context, sha string, offset int64, w interface{ Write([]byte) (int, error) }) error
	// Send überträgt eine Nachricht an den Server (false = gerade nicht verbunden).
	Send func(agentproto.Envelope) bool
	// Observer erhält Fortschrittsmeldungen (optional, darf nicht blockieren).
	Observer func(RunEvent)
	// Updates: Update-Management für die Schritte updates.scan/updates.install (optional).
	Updates UpdateRunner
	// Security: Sicherheitsmodul für defender.*/bitlocker.*/security.report (optional).
	Security SecurityRunner
	obsOnce  sync.Once
	obsCh    chan RunEvent
	// Now ist austauschbar (Tests).
	Now func() time.Time

	mu      sync.Mutex
	wake    chan struct{}
	cancels map[string]context.CancelFunc
	started bool
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) spoolDir() string     { return filepath.Join(r.Dir, "queue") }
func (r *Runner) executedPath() string { return filepath.Join(r.Dir, "executed.json") }
func (r *Runner) path(id string) string {
	return filepath.Join(r.spoolDir(), id+".json")
}

// Start bereitet die Warteschlange vor und startet den Abarbeiter.
// Ausführungen, die beim letzten Beenden noch liefen, werden als
// fehlgeschlagen gemeldet (keine automatische Wiederaufnahme halb
// ausgeführter Installationen).
func (r *Runner) Start(ctx context.Context) error {
	if err := os.MkdirAll(r.spoolDir(), 0o700); err != nil {
		return err
	}
	r.mu.Lock()
	r.wake = make(chan struct{}, 1)
	r.cancels = map[string]context.CancelFunc{}
	r.started = true
	r.mu.Unlock()
	for _, e := range r.loadAll() {
		if e.State == "running" {
			r.Log.Warn("Ausführung wurde durch Neustart des Agenten unterbrochen", "ausfuehrung", e.Offer.ExecutionID)
			r.appendLog(e, agentproto.JobLogEntry{Kind: "error", Message: "Agent wurde während der Ausführung neu gestartet – Ausführung abgebrochen"})
			e.State, e.Done = "done", &agentproto.JobDone{ExecutionID: e.Offer.ExecutionID, Status: "failed", Message: "durch Neustart des Agenten unterbrochen", LogCount: len(e.Logs)}
			r.observe(RunEvent{ExecutionID: e.Offer.ExecutionID, Type: "done", Status: "failed", Message: e.Done.Message})
			_ = r.save(e)
		}
	}
	go r.loop(ctx)
	return nil
}

// Accept prüft ein Angebot und reiht es ein.
func (r *Runner) Accept(o agentproto.JobOffer) {
	reject := func(reason string) {
		r.Log.Warn("Auftrag abgelehnt", "ausfuehrung", o.ExecutionID, "grund", reason)
		e, _ := agentproto.Marshal(agentproto.TypeJobAck, "", agentproto.JobAck{ExecutionID: o.ExecutionID, Accepted: false, Reason: reason})
		r.Send(e)
	}
	m, err := tasks.VerifyManifest(tasks.Signed{Payload: o.Payload, Signature: o.Signature}, r.JobKey(), r.DeviceID(), r.now())
	if err != nil {
		reject(err.Error())
		return
	}
	if m.ExecutionID != o.ExecutionID {
		reject("Auftragsnummer stimmt nicht mit dem Manifest überein")
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, err := r.load(o.ExecutionID); err == nil {
		// Schon bekannt (erneute Zustellung): nur bestätigen bzw. Ergebnis erneut senden.
		r.ack(o.ExecutionID)
		if existing.State == "done" {
			go r.resend(existing)
		}
		return
	}
	if r.wasExecuted(o.ExecutionID) {
		reject("Auftrag wurde bereits ausgeführt (Wiederholung abgelehnt)")
		return
	}
	e := &spoolEntry{Offer: o, Manifest: m, Received: r.now(), State: "queued", Logs: []agentproto.JobLogEntry{}}
	if err := r.save(e); err != nil {
		reject("Auftrag konnte nicht gespeichert werden: " + err.Error())
		return
	}
	r.markExecuted(o.ExecutionID, m.Expires)
	r.ack(o.ExecutionID)
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Runner) ack(id string) {
	e, _ := agentproto.Marshal(agentproto.TypeJobAck, "", agentproto.JobAck{ExecutionID: id, Accepted: true})
	r.Send(e)
}

// Cancel bricht eine laufende Ausführung ab.
func (r *Runner) Cancel(id string) {
	r.mu.Lock()
	c := r.cancels[id]
	r.mu.Unlock()
	if c != nil {
		r.Log.Info("Ausführung wird auf Wunsch abgebrochen", "ausfuehrung", id)
		c()
	}
}

// DoneAcked: Server hat das Ergebnis gespeichert -> Zwischenspeicher löschen.
func (r *Runner) DoneAcked(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, err := r.load(id); err == nil && e.State == "done" {
		_ = os.Remove(r.path(id))
	}
}

// ResendAll überträgt alle unbestätigten Ergebnisse (nach Verbindungsaufbau).
func (r *Runner) ResendAll() {
	for _, e := range r.loadAll() {
		if e.State == "done" {
			r.resend(e)
		}
	}
}

func (r *Runner) resend(e *spoolEntry) {
	for i := 0; i < len(e.Logs); i += 200 {
		end := min(i+200, len(e.Logs))
		env, _ := agentproto.Marshal(agentproto.TypeJobLog, "", agentproto.JobLog{ExecutionID: e.Offer.ExecutionID, Entries: e.Logs[i:end]})
		if !r.Send(env) {
			return
		}
	}
	if e.Done != nil {
		env, _ := agentproto.Marshal(agentproto.TypeJobDone, "", *e.Done)
		r.Send(env)
	}
}

func (r *Runner) loop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		for {
			e := r.next()
			if e == nil {
				break
			}
			r.execute(ctx, e)
			if ctx.Err() != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-t.C:
		}
	}
}

// next liefert den ältesten wartenden Auftrag (abgelaufene werden verworfen).
func (r *Runner) next() *spoolEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.loadAll() {
		if e.State != "queued" {
			continue
		}
		if r.now().After(e.Manifest.Expires) {
			r.appendLog(e, agentproto.JobLogEntry{Kind: "error", Message: "Auftrag vor Beginn abgelaufen"})
			e.State, e.Done = "done", &agentproto.JobDone{ExecutionID: e.Offer.ExecutionID, Status: "failed", Message: "abgelaufen", LogCount: len(e.Logs)}
			r.observe(RunEvent{ExecutionID: e.Offer.ExecutionID, Type: "done", Status: "failed", Message: e.Done.Message})
			_ = r.save(e)
			go r.resend(e)
			continue
		}
		return e
	}
	return nil
}

// ---- Dateiablage ------------------------------------------------------------------

func (r *Runner) save(e *spoolEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp := r.path(e.Offer.ExecutionID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path(e.Offer.ExecutionID))
}

func (r *Runner) load(id string) (*spoolEntry, error) {
	b, err := os.ReadFile(r.path(id))
	if err != nil {
		return nil, err
	}
	var e spoolEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	// Manifest aus den signierten Bytes neu lesen (die Signatur wurde beim
	// Annehmen geprüft; die Datei liegt im geschützten Ordner).
	m, err := tasks.VerifyManifest(tasks.Signed{Payload: e.Offer.Payload, Signature: e.Offer.Signature}, r.JobKey(), r.DeviceID(), time.Time{})
	if err != nil {
		return nil, err
	}
	e.Manifest = m
	return &e, nil
}

func (r *Runner) loadAll() []*spoolEntry {
	entries, _ := os.ReadDir(r.spoolDir())
	var out []*spoolEntry
	for _, d := range entries {
		if !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		e, err := r.load(strings.TrimSuffix(d.Name(), ".json"))
		if err != nil {
			r.Log.Warn("Warteschlangeneintrag unlesbar – wird verworfen", "datei", d.Name(), "fehler", err)
			_ = os.Remove(filepath.Join(r.spoolDir(), d.Name()))
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Received.Before(out[j].Received) })
	return out
}

// executed: IDs bereits angenommener Aufträge bis zu ihrem Ablauf
// (Schutz gegen erneutes Abspielen).
func (r *Runner) executed() map[string]time.Time {
	m := map[string]time.Time{}
	if b, err := os.ReadFile(r.executedPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (r *Runner) wasExecuted(id string) bool { _, ok := r.executed()[id]; return ok }

func (r *Runner) markExecuted(id string, expires time.Time) {
	m := r.executed()
	now := r.now()
	for k, v := range m {
		if now.After(v.Add(24 * time.Hour)) {
			delete(m, k)
		}
	}
	m[id] = expires
	b, _ := json.Marshal(m)
	_ = os.WriteFile(r.executedPath(), b, 0o600)
}

// appendLog nummeriert und speichert einen Eintrag (Aufrufer hält ggf. den Lock).
func (r *Runner) appendLog(e *spoolEntry, l agentproto.JobLogEntry) agentproto.JobLogEntry {
	l.Seq = len(e.Logs)
	if l.Time == 0 {
		l.Time = r.now().UnixMilli()
	}
	e.Logs = append(e.Logs, l)
	return l
}

var errCanceled = errors.New("abgebrochen")
