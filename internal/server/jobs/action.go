package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// ActionStep: ein Schritt einer Schnellaktion aus der Oberfläche.
type ActionStep struct {
	Type   string
	Params map[string]any
}

// CreateAction legt einen Auftrag mit festen Schritten an (Schnellaktionen
// wie „Defender-Scan“ oder „BitLocker aktivieren“). Nur Schritttypen aus der
// Erlaubnisliste des Aufrufers; die Plattform ergibt sich aus den Schritten.
func (s *Service) CreateAction(ctx context.Context, actor audit.Actor, name string, steps []ActionStep, deviceIDs []string) (*CreateResult, error) {
	if len(steps) == 0 {
		return nil, errors.New("keine Schritte")
	}
	sp := jobSpec{name: name, label: "Schnellaktion", stage: "released", source: "action"}
	var plats []string
	for i, st := range steps {
		t, ok := tasks.Lookup(st.Type)
		if !ok {
			return nil, fmt.Errorf("unbekannter Schritttyp %s", st.Type)
		}
		raw, err := json.Marshal(st.Params)
		if err != nil {
			return nil, err
		}
		step := tasks.Step{ID: fmt.Sprintf("a%d", i+1), Type: st.Type, Enabled: true, Description: t.Label, Params: raw}
		sp.steps = append(sp.steps, step)
		ps := make([]string, 0, len(t.Platforms))
		for _, p := range t.Platforms {
			ps = append(ps, string(p))
		}
		if i == 0 {
			plats = ps
			continue
		}
		var keep []string
		for _, p := range plats {
			if contains(ps, p) {
				keep = append(keep, p)
			}
		}
		plats = keep
	}
	sp.platforms = plats
	tp := make([]tasks.Platform, 0, len(plats))
	for _, p := range plats {
		tp = append(tp, tasks.Platform(p))
	}
	if _, err := tasks.Validate(sp.steps, tp); err != nil {
		return nil, err
	}
	var res *CreateResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		res, err = s.create(ctx, tx, actor, sp, CreateInput{DeviceIDs: deviceIDs, ValidDays: 7})
		return err
	})
	return finish(res, err)
}
