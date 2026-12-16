package exec

import "github.com/Melone155/EDGAR/internal/tasks"

// RunEvent meldet den Fortschritt einer Ausführung an Beobachter im Agenten
// (z. B. den Software-Kiosk, der dem Benutzer den Stand zeigt).
type RunEvent struct {
	ExecutionID string
	Type        string // start | step | done
	StepsTotal  int    // ausführbare Schritte (ohne Wenn/Abschnitt)
	StepsDone   int
	StepLabel   string // bei Type "step": Bezeichnung des begonnenen Schritts
	Status      string // bei Type "done": succeeded | failed | canceled
	Message     string
}

// countSteps zählt die Schritte, die tatsächlich etwas tun.
func countSteps(list []tasks.Step) int {
	n := 0
	for _, s := range list {
		if !s.Enabled {
			continue
		}
		if s.Type == "if" || s.Type == "group" {
			n += countSteps(s.Then) + countSteps(s.Else)
			continue
		}
		n++
	}
	return n
}

const observerQueue = 1024

// observe übergibt die Meldung an den Beobachter – in der Reihenfolge, in
// der sie entstanden ist (eine Warteschlange, ein Zusteller), ohne die
// Ausführung aufzuhalten. Ist die Warteschlange voll (Beobachter hängt),
// werden Zwischenstände verworfen, Endmeldungen nie.
func (r *Runner) observe(ev RunEvent) {
	if r.Observer == nil {
		return
	}
	r.obsOnce.Do(func() {
		r.obsCh = make(chan RunEvent, observerQueue)
		go func() {
			for e := range r.obsCh {
				r.Observer(e)
			}
		}()
	})
	if ev.Type == "done" {
		r.obsCh <- ev
		return
	}
	select {
	case r.obsCh <- ev:
	default:
	}
}
