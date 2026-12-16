package patch

import (
	"context"
	"time"
)

// ScanUpdates und InstallUpdates verbinden den Manager mit den Schritten
// "updates.scan" / "updates.install" der Aufgaben (exec.UpdateRunner).

func (m *Manager) ScanUpdates(ctx context.Context) (int, error) {
	sc, err := m.Scan(ctx)
	return len(sc.Missing), err
}

// InstallUpdates: reboot = ring (Vorgabe des Rings) | never | now (bei Bedarf in 5 Minuten).
func (m *Manager) InstallUpdates(ctx context.Context, securityOnly bool, reboot string, logf func(string)) (string, bool, error) {
	sum, err := m.InstallApproved(ctx, securityOnly, logf)
	if err != nil {
		return sum.String(), true, err
	}
	switch reboot {
	case "ring":
		m.RebootIfAllowed(sum)
	case "now":
		if sum.RebootPending {
			if err := m.Platform.Reboot(5*time.Minute, "Wegen installierter Updates wird der Computer in 5 Minuten neu gestartet. Bitte speichern Sie Ihre Arbeit."); err != nil {
				logf("Neustart nicht möglich: " + err.Error())
			} else {
				logf("Neustart in 5 Minuten geplant")
			}
		}
	}
	return sum.String(), sum.Failed > 0, nil
}
