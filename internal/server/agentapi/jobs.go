package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"regexp"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

var shaPath = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pushJobs stellt offene Aufträge eines verbundenen Geräts zu.
func (s *Server) pushJobs(ctx context.Context, deviceID string, only []string) {
	if s.Jobs == nil {
		return
	}
	offers, err := s.Jobs.Offers(ctx, deviceID, only)
	if err != nil {
		s.Log.Warn("Aufträge laden fehlgeschlagen", "geraet", deviceID, "fehler", err)
		return
	}
	for _, o := range offers {
		e, _ := agentproto.Marshal(agentproto.TypeJobOffer, "", o)
		if !s.Hub.Send(deviceID, e) {
			return // nicht verbunden oder Warteschlange voll: beim nächsten Verbindungsaufbau
		}
	}
}

// PushJobs wird nach dem Anlegen eines Auftrags aufgerufen.
func (s *Server) PushJobs(ctx context.Context, deviceIDs []string) {
	for _, id := range deviceIDs {
		if s.Hub.Online(id) {
			s.pushJobs(ctx, id, nil)
		}
	}
}

// CancelRunning bittet den Agenten, eine laufende Ausführung abzubrechen.
func (s *Server) CancelRunning(deviceID, execID string) bool {
	e, _ := agentproto.Marshal(agentproto.TypeJobCancel, "", agentproto.JobRef{ExecutionID: execID})
	return s.Hub.Send(deviceID, e)
}

// handleJobMessage verarbeitet Rückmeldungen zu Aufträgen.
func (s *Server) handleJobMessage(ctx context.Context, deviceID string, in agentproto.Envelope) {
	if s.Jobs == nil {
		return
	}
	var err error
	switch in.Type {
	case agentproto.TypeJobAck:
		var a agentproto.JobAck
		if err = json.Unmarshal(in.Data, &a); err == nil {
			err = s.Jobs.Ack(ctx, deviceID, a)
		}
	case agentproto.TypeJobStart:
		var r agentproto.JobRef
		if err = json.Unmarshal(in.Data, &r); err == nil {
			err = s.Jobs.Started(ctx, deviceID, r.ExecutionID)
		}
	case agentproto.TypeJobLog:
		var l agentproto.JobLog
		if err = json.Unmarshal(in.Data, &l); err == nil {
			err = s.Jobs.AppendLog(ctx, deviceID, l)
		}
	case agentproto.TypeJobDone:
		var d agentproto.JobDone
		if err = json.Unmarshal(in.Data, &d); err == nil {
			var mine bool
			if mine, err = s.Jobs.Done(ctx, deviceID, d); err == nil && mine {
				ack, _ := agentproto.Marshal(agentproto.TypeJobDoneAck, "", agentproto.JobRef{ExecutionID: d.ExecutionID})
				s.Hub.Send(deviceID, ack)
			}
		}
	}
	if err != nil && ctx.Err() == nil {
		s.Log.Warn("Auftragsrückmeldung fehlerhaft", "geraet", deviceID, "typ", in.Type, "fehler", err)
	}
}

// handleRepoFile liefert eine Repository-Datei, aber nur, wenn ein offener
// Auftrag dieses Geräts sie benötigt. Unterstützt Range (Fortsetzung).
func (s *Server) handleRepoFile(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	if s.Jobs == nil || s.Repo == nil || !shaPath.MatchString(sha) {
		http.NotFound(w, r)
		return
	}
	id := leafCert(r).Subject.CommonName
	ok, err := s.Jobs.FileAllowed(r.Context(), id, sha)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "not_allowed", "kein offener Auftrag benötigt diese Datei")
		return
	}
	path, err := s.Repo.Path(sha)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.Log.Error("Repository-Datei fehlt", "sha256", sha, "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "Datei nicht verfügbar")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, sha, st.ModTime(), f)
}
