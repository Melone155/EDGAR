// Package security ist das Sicherheitsmodul des Agenten: Status von
// Defender und Verschlüsselung erfassen und melden, Defender-Aktionen,
// BitLocker aktivieren/rotieren/anhalten. Wiederherstellungsschlüssel werden
// beim Server hinterlegt, BEVOR die Verschlüsselung startet.
package security

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Protector ist eine Wiederherstellungskennwort-Schutzvorrichtung. Password
// verlässt den Agenten nur zur Hinterlegung und wird nie protokolliert.
type Protector struct {
	ID       string `json:"id"`
	Password string `json:"pw"`
}

func (p Protector) String() string { return "Schutzvorrichtung " + p.ID } // nie das Kennwort ausgeben

// DefenderSettings: Änderungen an den Defender-Einstellungen (leer = unverändert).
type DefenderSettings struct {
	AddPaths         []string `json:"addPaths"`
	RemovePaths      []string `json:"removePaths"`
	AddExtensions    []string `json:"addExtensions"`
	RemoveExtensions []string `json:"removeExtensions"`
	AddProcesses     []string `json:"addProcesses"`
	RemoveProcesses  []string `json:"removeProcesses"`
	ScheduleDay      *int     `json:"scheduleDay"`  // 0 täglich, 1–7 So–Sa, 8 nie
	ScheduleTime     string   `json:"scheduleTime"` // HH:MM
	ScheduleType     string   `json:"scheduleType"` // quick | full
}

// EnableOptions für BitLocker.
type EnableOptions struct {
	Method        string // XtsAes256 | XtsAes128
	UsedSpaceOnly bool
	PIN           string // leer = nur TPM
}

// Platform kapselt das Betriebssystem.
type Platform interface {
	Collect(ctx context.Context) agentproto.SecurityState
	DefenderUpdate(ctx context.Context) error
	DefenderScan(ctx context.Context, full bool) error
	DefenderConfigure(ctx context.Context, s DefenderSettings) error
	RecoveryProtectors(ctx context.Context, mount string) ([]Protector, error)
	AddRecoveryProtector(ctx context.Context, mount string) (Protector, error)
	RemoveProtector(ctx context.Context, mount, id string) error
	EnableBitLocker(ctx context.Context, mount string, o EnableOptions) error
	SuspendBitLocker(ctx context.Context, mount string, rebootCount int) error
	ResumeBitLocker(ctx context.Context, mount string) error
}

// Backend ist die Verbindung zum Server.
type Backend interface {
	SecurityState(ctx context.Context, st agentproto.SecurityState) (*agentproto.SecurityStateAck, error)
	SecurityEscrow(ctx context.Context, k agentproto.EscrowKey) (*agentproto.EscrowAck, error)
}

// PINPrompt fragt den angemeldeten Benutzer nach einer PIN (Kiosk-App).
type PINPrompt func(ctx context.Context, mount string, minLen int) (string, error)

type Manager struct {
	Backend  Backend
	Platform Platform
	PIN      PINPrompt
	Log      *slog.Logger
	// Interval der regelmäßigen Meldung (Standard 6 h).
	Interval time.Duration

	mu      sync.Mutex // eine Sicherheitsaktion gleichzeitig
	rmu     sync.Mutex // Meldungen nacheinander (sonst überholt ein älterer Stand den neueren)
	refresh chan struct{}
	once    sync.Once
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func (m *Manager) init() { m.once.Do(func() { m.refresh = make(chan struct{}, 1) }) }

// Refresh bittet um eine baldige Meldung (z. B. auf Bitte des Servers).
func (m *Manager) Refresh() {
	m.init()
	select {
	case m.refresh <- struct{}{}:
	default:
	}
}

// Run meldet kurz nach dem Start, danach regelmäßig und auf Anforderung.
func (m *Manager) Run(ctx context.Context) {
	m.init()
	iv := m.Interval
	if iv <= 0 {
		iv = 6 * time.Hour
	}
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.refresh:
		}
		if err := m.Report(ctx); err != nil && ctx.Err() == nil {
			m.log().Warn("Sicherheitsstatus nicht gemeldet", "fehler", err)
			t.Reset(time.Minute) // bald erneut versuchen (z. B. noch keine Verbindung)
			continue
		}
		t.Reset(iv)
	}
}

// Report erfasst und meldet den Status und hinterlegt Wiederherstellungs-
// kennwörter, die der Server noch nicht hat (auch bei Geräten, die schon vor
// der Plattform verschlüsselt waren).
func (m *Manager) Report(ctx context.Context) error {
	m.rmu.Lock()
	defer m.rmu.Unlock()
	st := m.Platform.Collect(ctx)
	ack, err := m.Backend.SecurityState(ctx, st)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, id := range ack.Escrowed {
		have[normID(id)] = true
	}
	var errs []error
	for _, v := range st.Volumes {
		if v.Kind != "bitlocker" {
			continue
		}
		missing := false
		for _, id := range v.RecoveryIDs {
			if !have[normID(id)] {
				missing = true
			}
		}
		if !missing {
			continue
		}
		ps, err := m.Platform.RecoveryProtectors(ctx, v.Mount)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, p := range ps {
			if have[normID(p.ID)] {
				continue
			}
			if err := m.escrow(ctx, v.Mount, p); err != nil {
				errs = append(errs, err)
			} else {
				m.log().Info("BitLocker-Wiederherstellungsschlüssel hinterlegt", "laufwerk", v.Mount, "id", p.ID)
			}
		}
	}
	return errors.Join(errs...)
}

func normID(id string) string { return strings.ToUpper(strings.Trim(strings.TrimSpace(id), "{}")) }

// escrow hinterlegt ein Kennwort und verlangt die Bestätigung des Servers.
func (m *Manager) escrow(ctx context.Context, mount string, p Protector) error {
	var last error
	for i := 0; i < 3; i++ {
		ack, err := m.Backend.SecurityEscrow(ctx, agentproto.EscrowKey{Mount: mount, ProtectorID: normID(p.ID), RecoveryPassword: p.Password})
		if err == nil && ack != nil && ack.Stored {
			return nil
		}
		last = err
		if last == nil {
			last = errors.New("Server hat die Hinterlegung nicht bestätigt")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i+1) * 2 * time.Second):
		}
	}
	return fmt.Errorf("Hinterlegung des Wiederherstellungsschlüssels (%s) fehlgeschlagen: %w", p.ID, last)
}

// ---- Aktionen (Aufgabenschritte) ----------------------------------------------------

func str(p map[string]any, k string) string { s, _ := p[k].(string); return strings.TrimSpace(s) }
func boolean(p map[string]any, k string, def bool) bool {
	if b, ok := p[k].(bool); ok {
		return b
	}
	return def
}
func num(p map[string]any, k string, def int) int {
	if f, ok := p[k].(float64); ok {
		return int(f)
	}
	return def
}
func list(p map[string]any, k string) []string {
	var out []string
	if l, ok := p[k].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

var (
	hhmmRE  = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
	mountRE = regexp.MustCompile(`^[A-Za-z]:$`)
	pinRE   = regexp.MustCompile(`^\d{6,20}$`)
)

var dayNames = map[string]int{"daily": 0, "sun": 1, "mon": 2, "tue": 3, "wed": 4, "thu": 5, "fri": 6, "sat": 7, "never": 8}

// SecurityAction führt einen Sicherheitsschritt aus und meldet danach den Status.
func (m *Manager) SecurityAction(ctx context.Context, kind string, p map[string]any, logf func(string)) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if logf == nil {
		logf = func(string) {}
	}
	var msg string
	var err error
	switch kind {
	case "security.report":
		msg = "Sicherheitsstatus gemeldet"
	case "defender.update":
		err = m.Platform.DefenderUpdate(ctx)
		msg = "Defender-Signaturen aktualisiert"
	case "defender.scan":
		full := str(p, "scanType") == "full"
		logf(map[bool]string{true: "Vollständige Überprüfung gestartet (kann Stunden dauern)", false: "Schnellüberprüfung gestartet"}[full])
		err = m.Platform.DefenderScan(ctx, full)
		msg = map[bool]string{true: "Vollständige Überprüfung abgeschlossen", false: "Schnellüberprüfung abgeschlossen"}[full]
	case "defender.settings":
		var s DefenderSettings
		s, err = settingsFrom(p)
		if err == nil {
			err = m.Platform.DefenderConfigure(ctx, s)
			msg = "Defender-Einstellungen gesetzt"
		}
	case "bitlocker.enable":
		msg, err = m.enable(ctx, p, logf)
	case "bitlocker.rotate":
		msg, err = m.rotate(ctx, p, logf)
	case "bitlocker.suspend":
		var mount string
		if mount, err = m.mount(ctx, p); err == nil {
			n := num(p, "rebootCount", 1)
			if n < 0 || n > 15 {
				err = errors.New("Neustarts: 0–15 (0 = bis zum Fortsetzen)")
			} else if err = m.Platform.SuspendBitLocker(ctx, mount, n); err == nil {
				msg = fmt.Sprintf("BitLocker auf %s angehalten (%s)", mount, map[bool]string{true: "bis zum Fortsetzen", false: fmt.Sprintf("für %d Neustart(s)", n)}[n == 0])
			}
		}
	case "bitlocker.resume":
		var mount string
		if mount, err = m.mount(ctx, p); err == nil {
			if err = m.Platform.ResumeBitLocker(ctx, mount); err == nil {
				msg = "BitLocker-Schutz auf " + mount + " fortgesetzt"
			}
		}
	default:
		return "", fmt.Errorf("unbekannte Sicherheitsaktion %s", kind)
	}
	if rerr := m.Report(ctx); rerr != nil {
		if err == nil && kind == "security.report" {
			err = rerr
		}
		logf("Status konnte nicht gemeldet werden: " + rerr.Error())
	}
	return msg, err
}

func settingsFrom(p map[string]any) (DefenderSettings, error) {
	s := DefenderSettings{
		AddPaths: list(p, "addPaths"), RemovePaths: list(p, "removePaths"),
		AddExtensions: list(p, "addExtensions"), RemoveExtensions: list(p, "removeExtensions"),
		AddProcesses: list(p, "addProcesses"), RemoveProcesses: list(p, "removeProcesses"),
	}
	if d := str(p, "scheduleDay"); d != "" && d != "keep" {
		n, ok := dayNames[d]
		if !ok {
			return s, fmt.Errorf("Scan-Tag %q unbekannt", d)
		}
		s.ScheduleDay = &n
	}
	if t := str(p, "scheduleTime"); t != "" {
		if !hhmmRE.MatchString(t) {
			return s, fmt.Errorf("Scan-Uhrzeit %q: bitte HH:MM", t)
		}
		s.ScheduleTime = t
	}
	if t := str(p, "scheduleType"); t == "quick" || t == "full" {
		s.ScheduleType = t
	}
	for _, l := range [][]string{s.AddPaths, s.RemovePaths, s.AddExtensions, s.RemoveExtensions, s.AddProcesses, s.RemoveProcesses} {
		for _, x := range l {
			if len(x) > 260 || strings.ContainsAny(x, "\r\n\x00") {
				return s, fmt.Errorf("ungültiger Ausschluss %q", x)
			}
		}
	}
	return s, nil
}

// mount ermittelt das Laufwerk (Standard: Systemlaufwerk) und prüft BitLocker.
func (m *Manager) mount(ctx context.Context, p map[string]any) (string, error) {
	_, v, err := m.volume(ctx, str(p, "drive"))
	if err != nil {
		return "", err
	}
	return v.Mount, nil
}

func (m *Manager) volume(ctx context.Context, drive string) (agentproto.SecurityState, agentproto.EncVolume, error) {
	st := m.Platform.Collect(ctx)
	if drive != "" && !mountRE.MatchString(drive) {
		return st, agentproto.EncVolume{}, fmt.Errorf("Laufwerk %q: bitte im Format C:", drive)
	}
	for _, v := range st.Volumes {
		if v.Kind == "bitlocker" && ((drive == "" && v.OSVolume) || strings.EqualFold(v.Mount, drive)) {
			return st, v, nil
		}
	}
	if len(st.Errors) > 0 {
		return st, agentproto.EncVolume{}, fmt.Errorf("BitLocker-Status nicht lesbar: %s", strings.Join(st.Errors, "; "))
	}
	if drive == "" {
		drive = "Systemlaufwerk"
	}
	return st, agentproto.EncVolume{}, fmt.Errorf("%s: kein BitLocker-fähiges Laufwerk gefunden", drive)
}

func (m *Manager) enable(ctx context.Context, p map[string]any, logf func(string)) (string, error) {
	st, v, err := m.volume(ctx, str(p, "drive"))
	if err != nil {
		return "", err
	}
	o := EnableOptions{Method: str(p, "method"), UsedSpaceOnly: boolean(p, "usedSpaceOnly", true)}
	if o.Method == "" {
		o.Method = "XtsAes256"
	}
	if o.Method != "XtsAes256" && o.Method != "XtsAes128" {
		return "", fmt.Errorf("Verschlüsselungsverfahren %q nicht unterstützt", o.Method)
	}
	withPIN := str(p, "protector") == "tpmpin"
	if !v.OSVolume {
		return "", fmt.Errorf("%s: Aktivieren ist für das Systemlaufwerk vorgesehen (Datenlaufwerke folgen später)", v.Mount)
	}
	if st.TPM == nil || !st.TPM.Present || !st.TPM.Ready {
		return "", errors.New("kein betriebsbereites TPM – BitLocker wird nicht aktiviert (TPM im BIOS/UEFI einschalten)")
	}
	if v.Encrypted || v.Percent > 0 || v.Status == "EncryptionInProgress" {
		// Bereits (teilweise) verschlüsselt: nur sicherstellen, dass der Schlüssel hinterlegt ist.
		ps, err := m.Platform.RecoveryProtectors(ctx, v.Mount)
		if err != nil {
			return "", err
		}
		for _, pr := range ps {
			if err := m.escrow(ctx, v.Mount, pr); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("%s ist bereits verschlüsselt (%d %%); %d Wiederherstellungsschlüssel hinterlegt", v.Mount, v.Percent, len(ps)), nil
	}

	// 1. Wiederherstellungskennwort vorhanden oder neu anlegen
	ps, err := m.Platform.RecoveryProtectors(ctx, v.Mount)
	if err != nil {
		return "", err
	}
	if len(ps) == 0 {
		pr, err := m.Platform.AddRecoveryProtector(ctx, v.Mount)
		if err != nil {
			return "", fmt.Errorf("Wiederherstellungskennwort anlegen: %w", err)
		}
		logf("Wiederherstellungskennwort angelegt (" + pr.ID + ")")
		ps = []Protector{pr}
	}
	// 2. Hinterlegung – ohne Bestätigung keine Verschlüsselung
	for _, pr := range ps {
		if err := m.escrow(ctx, v.Mount, pr); err != nil {
			return "", fmt.Errorf("%w – Verschlüsselung wurde NICHT gestartet", err)
		}
	}
	logf(fmt.Sprintf("%d Wiederherstellungsschlüssel beim Server hinterlegt und bestätigt", len(ps)))
	// 3. PIN vom Benutzer (Kiosk-App)
	if withPIN {
		if m.PIN == nil {
			return "", errors.New("PIN-Abfrage nicht verfügbar")
		}
		logf("Warte auf PIN-Eingabe durch den angemeldeten Benutzer …")
		pctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		pin, err := m.PIN(pctx, v.Mount, 6)
		cancel()
		if err != nil {
			return "", fmt.Errorf("PIN-Eingabe: %w – Verschlüsselung wurde nicht gestartet", err)
		}
		if !pinRE.MatchString(pin) {
			return "", errors.New("PIN muss aus 6–20 Ziffern bestehen – Verschlüsselung wurde nicht gestartet")
		}
		o.PIN = pin
	}
	// 4. Verschlüsselung starten
	if err := m.Platform.EnableBitLocker(ctx, v.Mount, o); err != nil {
		return "", fmt.Errorf("BitLocker aktivieren: %w", err)
	}
	prot := "TPM"
	if withPIN {
		prot = "TPM + PIN"
	}
	return fmt.Sprintf("BitLocker auf %s aktiviert (%s, %s); Verschlüsselung läuft im Hintergrund", v.Mount, prot, o.Method), nil
}

func (m *Manager) rotate(ctx context.Context, p map[string]any, logf func(string)) (string, error) {
	_, v, err := m.volume(ctx, str(p, "drive"))
	if err != nil {
		return "", err
	}
	old, err := m.Platform.RecoveryProtectors(ctx, v.Mount)
	if err != nil {
		return "", err
	}
	pr, err := m.Platform.AddRecoveryProtector(ctx, v.Mount)
	if err != nil {
		return "", fmt.Errorf("neues Wiederherstellungskennwort: %w", err)
	}
	if err := m.escrow(ctx, v.Mount, pr); err != nil {
		// neues Kennwort ohne Hinterlegung wieder entfernen, alte bleiben gültig
		if rerr := m.Platform.RemoveProtector(ctx, v.Mount, pr.ID); rerr != nil {
			logf("Neues, nicht hinterlegtes Kennwort konnte nicht entfernt werden: " + rerr.Error())
		}
		return "", fmt.Errorf("%w – alte Wiederherstellungsschlüssel bleiben gültig", err)
	}
	logf("Neuer Wiederherstellungsschlüssel hinterlegt (" + pr.ID + ")")
	var errs []error
	for _, o := range old {
		if err := m.Platform.RemoveProtector(ctx, v.Mount, o.ID); err != nil {
			errs = append(errs, err)
		} else {
			logf("Alter Wiederherstellungsschlüssel entfernt (" + o.ID + ")")
		}
	}
	if len(errs) > 0 {
		return "", fmt.Errorf("neuer Schlüssel hinterlegt, alte nicht vollständig entfernt: %w", errors.Join(errs...))
	}
	return fmt.Sprintf("Wiederherstellungsschlüssel für %s erneuert (%d alte entfernt)", v.Mount, len(old)), nil
}
