package exec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// run ist der Kontext einer laufenden Ausführung.
type run struct {
	r    *Runner
	e    *spoolEntry
	ctx  context.Context
	vars map[string]string
	tmp  string // Arbeitsordner dieser Ausführung

	stepsTotal, stepsDone int // für Fortschrittsmeldungen (z. B. Kiosk)
}

// stepResult: Ergebnis eines Schritts.
type stepResult struct {
	Status  string // ok | failed
	Message string
	Data    map[string]any
}

func ok(msg string) stepResult    { return stepResult{Status: "ok", Message: msg} }
func failed(err error) stepResult { return stepResult{Status: "failed", Message: err.Error()} }
func failedf(f string, a ...any) stepResult {
	return stepResult{Status: "failed", Message: fmt.Sprintf(f, a...)}
}

func (r *Runner) execute(parent context.Context, e *spoolEntry) {
	id := e.Offer.ExecutionID
	ctx, cancel := context.WithCancel(parent)
	r.mu.Lock()
	r.cancels[id] = cancel
	e.State = "running"
	_ = r.save(e)
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		delete(r.cancels, id)
		r.mu.Unlock()
	}()

	start, _ := agentproto.Marshal(agentproto.TypeJobStart, "", agentproto.JobRef{ExecutionID: id})
	r.Send(start)
	m := e.Manifest
	r.Log.Info("Ausführung beginnt", "ausfuehrung", id, "aufgabe", m.TaskName, "version", m.Version)

	tmp := filepath.Join(r.Dir, "work", id)
	_ = os.MkdirAll(tmp, 0o700)
	defer os.RemoveAll(tmp)

	host, _ := os.Hostname()
	ru := &run{r: r, e: e, ctx: ctx, tmp: tmp, vars: map[string]string{
		"DEVICE_ID": m.DeviceID, "EXECUTION_ID": id, "TASK_NAME": m.TaskName, "HOSTNAME": host, "WORK_DIR": tmp,
	}}
	for k, v := range m.Params {
		if varName.MatchString(k) {
			ru.vars[k] = v
		}
	}
	ru.stepsTotal = countSteps(m.Steps)
	r.observe(RunEvent{ExecutionID: id, Type: "start", StepsTotal: ru.stepsTotal})
	ru.log(agentproto.JobLogEntry{Kind: "info", Message: fmt.Sprintf("Aufgabe „%s“ Version %d (%s) gestartet", m.TaskName, m.Version, m.Stage)})

	status, msg := "succeeded", "erfolgreich abgeschlossen"
	if err := ru.steps(m.Steps); err != nil {
		status, msg = "failed", err.Error()
		if errors.Is(err, errCanceled) || ctx.Err() != nil && parent.Err() == nil {
			status, msg = "canceled", "abgebrochen"
		}
	}
	ru.log(agentproto.JobLogEntry{Kind: "info", Status: status, Message: "Ausführung beendet: " + msg})

	r.mu.Lock()
	e.State = "done"
	e.Done = &agentproto.JobDone{ExecutionID: id, Status: status, Message: msg, LogCount: len(e.Logs)}
	_ = r.save(e)
	r.mu.Unlock()
	done, _ := agentproto.Marshal(agentproto.TypeJobDone, "", *e.Done)
	r.Send(done)
	r.observe(RunEvent{ExecutionID: id, Type: "done", StepsTotal: ru.stepsTotal, StepsDone: ru.stepsDone, Status: status, Message: msg})
	r.Log.Info("Ausführung beendet", "ausfuehrung", id, "status", status)
}

// log speichert und sendet einen Protokolleintrag.
func (ru *run) log(l agentproto.JobLogEntry) {
	ru.r.mu.Lock()
	l = ru.r.appendLog(ru.e, l)
	_ = ru.r.save(ru.e)
	ru.r.mu.Unlock()
	env, _ := agentproto.Marshal(agentproto.TypeJobLog, "", agentproto.JobLog{ExecutionID: ru.e.Offer.ExecutionID, Entries: []agentproto.JobLogEntry{l}})
	ru.r.Send(env)
}

// steps führt eine Schrittliste aus; Fehler ohne "Fehler ignorieren" beenden sie.
func (ru *run) steps(list []tasks.Step) error {
	for _, s := range list {
		if ru.ctx.Err() != nil {
			return errCanceled
		}
		if !s.Enabled {
			ru.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.end", Status: "skipped", Message: "deaktiviert"})
			continue
		}
		label := s.Type
		if t, ok := tasks.Lookup(s.Type); ok {
			label = t.Label
		} else if s.Type == "group" {
			label = "Aufgabe"
		}
		if s.Description != "" {
			label += ": " + s.Description
		}
		ru.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.start", Message: label})
		leaf := s.Type != "if" && s.Type != "group"
		if leaf {
			ru.r.observe(RunEvent{ExecutionID: ru.e.Offer.ExecutionID, Type: "step", StepsTotal: ru.stepsTotal, StepsDone: ru.stepsDone, StepLabel: label})
		}
		started := time.Now()

		var res stepResult
		switch {
		case s.Type == "group":
			res = ru.groupStep(s)
		case s.Type == "if":
			res = ru.ifStep(s)
		default:
			res = ru.dispatch(s)
		}
		dur := time.Since(started).Milliseconds()
		data, _ := json.Marshal(map[string]any{"dauerMs": dur, "details": res.Data})
		status := res.Status
		if status == "failed" && s.IgnoreError {
			status = "ignored"
		}
		ru.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.end", Status: status, Message: res.Message, Data: data})
		if leaf {
			ru.stepsDone++
		}
		if res.Status == "failed" && !s.IgnoreError {
			if ru.ctx.Err() != nil {
				return errCanceled
			}
			return fmt.Errorf("Schritt „%s“ fehlgeschlagen: %s", label, res.Message)
		}
	}
	return nil
}

// groupStep: Abschnitt eines Aufgabenpakets (eine Aufgabe mit eigenen Parametern).
func (ru *run) groupStep(s tasks.Step) stepResult {
	var p struct {
		TaskName string            `json:"taskName"`
		Params   map[string]string `json:"params"`
	}
	_ = json.Unmarshal(s.Params, &p)
	for k, v := range p.Params {
		if varName.MatchString(k) {
			ru.vars[k] = v
		}
	}
	if err := ru.steps(s.Then); err != nil {
		return failed(err)
	}
	return ok("Aufgabe abgeschlossen")
}

func (ru *run) ifStep(s tasks.Step) stepResult {
	var p struct {
		Condition string `json:"condition"`
		Negate    bool   `json:"negate"`
		Arg       string `json:"arg"`
	}
	if err := json.Unmarshal(s.Params, &p); err != nil {
		return failed(err)
	}
	arg := ru.expand(p.Arg)
	result, err := ru.condition(p.Condition, arg)
	if err != nil {
		return failed(err)
	}
	if p.Negate {
		result = !result
	}
	branch, list := "sonst", s.Else
	if result {
		branch, list = "dann", s.Then
	}
	ru.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "info", Message: fmt.Sprintf("Bedingung %s(%s) = %v → Zweig „%s“", p.Condition, arg, result, branch)})
	if err := ru.steps(list); err != nil {
		return failed(err)
	}
	return ok("Zweig „" + branch + "“ ausgeführt")
}

func (ru *run) condition(kind, arg string) (bool, error) {
	switch kind {
	case "file.exists":
		st, err := os.Stat(arg)
		return err == nil && !st.IsDir(), nil
	case "dir.exists":
		st, err := os.Stat(arg)
		return err == nil && st.IsDir(), nil
	case "os.is":
		return strings.EqualFold(arg, osName()), nil
	case "arch.is":
		return strings.EqualFold(arg, archName()), nil
	case "var.equals":
		k, v, found := strings.Cut(arg, "=")
		if !found {
			return false, errors.New("Wert muss NAME=WERT sein")
		}
		return ru.vars[strings.TrimSpace(k)] == v, nil
	case "freespace.gte":
		var gb float64
		if _, err := fmt.Sscan(arg, &gb); err != nil {
			return false, errors.New("Wert muss eine Zahl (GB) sein")
		}
		free, err := freeSystemGB()
		return err == nil && free >= gb, err
	case "registry.exists":
		return registryExists(arg)
	case "software.installed":
		return softwareInstalled(arg)
	}
	return false, fmt.Errorf("unbekannte Bedingung %q", kind)
}

var (
	varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	varRef  = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]{0,63})\}`)
)

// expand ersetzt ${NAME} durch Variablenwerte (nur in dafür vorgesehenen
// Feldern; Skripte erhalten Variablen als Umgebungsvariablen).
func (ru *run) expand(s string) string {
	return varRef.ReplaceAllStringFunc(s, func(m string) string {
		name := varRef.FindStringSubmatch(m)[1]
		if v, ok := ru.vars[name]; ok {
			return v
		}
		return m // unbekannt: unverändert lassen
	})
}

// env liefert die Umgebung für Skripte: Systemumgebung + EDGAR_VAR_*.
func (ru *run) env() []string {
	env := os.Environ()
	for k, v := range ru.vars {
		env = append(env, "EDGAR_VAR_"+k+"="+v)
	}
	return env
}

func (ru *run) setVar(name, value string) {
	if name == "" || !varName.MatchString(name) {
		return
	}
	if len(value) > 4000 {
		value = value[:4000]
	}
	ru.vars[name] = value
	ru.log(agentproto.JobLogEntry{Kind: "var", Message: name + " gesetzt", Data: mustJSON(map[string]string{"name": name, "value": value})})
}

func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func logEntry(kind, msg string) agentproto.JobLogEntry {
	return agentproto.JobLogEntry{Kind: kind, Message: msg}
}

// fileRef sucht eine Datei des Manifests.
func (ru *run) fileRef(sha string) (*tasks.FileRef, error) {
	for i := range ru.e.Manifest.Files {
		if ru.e.Manifest.Files[i].SHA256 == sha {
			return &ru.e.Manifest.Files[i], nil
		}
	}
	return nil, errors.New("Datei ist nicht Teil des Auftrags")
}
