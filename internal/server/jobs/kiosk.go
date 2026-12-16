package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/server/audit"
)

// ErrKioskItemUnavailable: Eintrag existiert nicht, ist deaktiviert oder
// seine Aufgabe hat keine freigegebene Version. Bewusst ein gemeinsamer
// Fehler: Der Kiosk erfährt nicht, welche Aufgaben es sonst gibt.
var ErrKioskItemUnavailable = errors.New("Kiosk-Eintrag nicht verfügbar")

// KioskRun ist das Ergebnis eines Kiosk-Starts.
type KioskRun struct {
	JobID       string `json:"jobId"`
	ExecutionID string `json:"executionId"`
	TaskName    string `json:"taskName"`
}

// CreateForKiosk legt einen Auftrag für genau ein Gerät aus einem
// Kiosk-Eintrag an. Ausgeführt wird die freigegebene Version der Aufgabe mit
// den im Eintrag hinterlegten Parametern; der Kiosk kann weder Aufgabe noch
// Parameter beeinflussen. Plattform und Sperre des Geräts prüft create().
func (s *Service) CreateForKiosk(ctx context.Context, deviceID, itemID, user string) (*KioskRun, error) {
	var out *KioskRun
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var sp jobSpec
		var stepsJSON, paramsJSON []byte
		var vid, host string
		err := tx.QueryRow(ctx, `SELECT v.id::text, t.id::text, t.name, v.version, v.steps, v.files, t.platforms, i.params, coalesce(d.hostname, '')
			FROM kiosk_item i
			JOIN task t ON t.id = i.task_id AND t.archived_at IS NULL
			JOIN task_version v ON v.task_id = t.id AND v.status = 'released'
			LEFT JOIN device d ON d.id::text = $2
			WHERE i.id::text = $1 AND i.enabled`, itemID, deviceID).
			Scan(&vid, &sp.taskID, &sp.name, &sp.version, &stepsJSON, &sp.files, &sp.platforms, &paramsJSON, &host)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrKioskItemUnavailable
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(stepsJSON, &sp.steps); err != nil {
			return err
		}
		var params map[string]string
		_ = json.Unmarshal(paramsJSON, &params)
		sp.taskVersionID = &vid
		sp.stage = "released"
		sp.label = fmt.Sprintf("v%d · Kiosk", sp.version)
		sp.source, sp.kioskItemID, sp.kioskUser = "kiosk", &itemID, truncate(user, 200)
		actor := audit.Actor{Type: "device", ID: deviceID, Name: "Kiosk: " + truncate(user, 120) + " @ " + host}
		res, err := s.create(ctx, tx, actor, sp, CreateInput{DeviceIDs: []string{deviceID}, Params: params, ValidDays: 1})
		if errors.Is(err, errNoneAccepted) {
			return ErrKioskItemUnavailable // z. B. falsche Plattform oder Gerät gesperrt
		}
		if err != nil {
			return err
		}
		out = &KioskRun{JobID: res.JobID, ExecutionID: res.Executions[0], TaskName: sp.name}
		return nil
	})
	return out, err
}
