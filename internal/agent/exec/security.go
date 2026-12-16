package exec

import "context"

// SecurityRunner ist das Sicherheitsmodul des Agenten (internal/agent/security):
// Defender-Aktionen, BitLocker aktivieren/rotieren/anhalten, Status melden.
type SecurityRunner interface {
	SecurityAction(ctx context.Context, kind string, p map[string]any, logf func(string)) (string, error)
}

func (ru *run) security(kind string, p params) stepResult {
	s := ru.r.Security
	if s == nil {
		return failedf("Sicherheitsmodul ist in diesem Agenten nicht verfügbar")
	}
	msg, err := s.SecurityAction(ru.ctx, kind, map[string]any(p), func(m string) { ru.log(logEntry("info", m)) })
	if err != nil {
		return failed(err)
	}
	return ok(msg)
}
