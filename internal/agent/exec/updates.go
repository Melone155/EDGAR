package exec

import (
	"context"
	"fmt"
)

// UpdateRunner ist das Update-Management des Agenten (internal/agent/patch).
// Installiert wird immer nur, was der Server für den Ring freigegeben hat.
type UpdateRunner interface {
	ScanUpdates(ctx context.Context) (missing int, err error)
	InstallUpdates(ctx context.Context, securityOnly bool, reboot string, logf func(string)) (summary string, failed bool, err error)
}

func (ru *run) updates(kind string, p params) stepResult {
	u := ru.r.Updates
	if u == nil {
		return failedf("Update-Management ist in diesem Agenten nicht verfügbar")
	}
	if kind == "updates.scan" {
		n, err := u.ScanUpdates(ru.ctx)
		if err != nil {
			return failed(err)
		}
		return ok(fmt.Sprintf("%d Updates verfügbar", n))
	}
	reboot := p.str("reboot")
	if reboot == "" {
		reboot = "ring"
	}
	sum, failedAny, err := u.InstallUpdates(ru.ctx, p.boolean("securityOnly"), reboot, func(s string) { ru.log(logEntry("info", s)) })
	if err != nil {
		return failed(err)
	}
	if failedAny {
		return failedf("%s", sum)
	}
	return ok(sum)
}
