package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/releases"
)

// offerFor bestimmt das passende Update-Angebot für ein Gerät (nil = keins).
func (s *Server) offerFor(ctx context.Context, deviceID string) (*agentproto.Envelope, error) {
	if s.Releases == nil {
		return nil, nil
	}
	d, err := s.Devices.Get(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	r, err := s.Releases.Offer(ctx, d.OSFamily, d.Arch, d.AgentVersion, d.UpdateRing)
	if err != nil || r == nil {
		return nil, err
	}
	e, err := agentproto.Marshal(agentproto.TypeUpdateAvailable, "", agentproto.UpdateOffer{
		ReleaseID: r.ID, Payload: r.Signed.Payload, Signature: r.Signed.Signature, KeyID: r.Signed.KeyID,
	})
	return &e, err
}

// NotifyUpdates prüft für alle verbundenen Geräte, ob ein Update ansteht
// (z. B. nach Änderung einer Freigabe oder eines Rings).
func (s *Server) NotifyUpdates(ctx context.Context) {
	for _, id := range s.Hub.OnlineIDs() {
		e, err := s.offerFor(ctx, id)
		if err != nil {
			s.Log.Warn("Update-Angebot fehlgeschlagen", "geraet", id, "fehler", err)
			continue
		}
		if e != nil {
			s.Hub.Send(id, *e)
		}
	}
}

// handleReleaseFile liefert eine Agent-Version, aber nur, wenn sie für
// dieses Gerät freigegeben ist. Unterstützt Range-Anfragen (Wiederaufnahme).
func (s *Server) handleReleaseFile(w http.ResponseWriter, r *http.Request) {
	if s.Releases == nil {
		http.NotFound(w, r)
		return
	}
	id := leafCert(r).Subject.CommonName
	rel, err := s.Releases.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, releases.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	d, err := s.Devices.Get(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	allowed := rel.OS == d.OSFamily && rel.Arch == d.Arch &&
		(rel.Rollout == "all" || (rel.Rollout == "test" && d.UpdateRing == "test"))
	if !allowed {
		writeErr(w, http.StatusForbidden, "not_released", "Version für dieses Gerät nicht freigegeben")
		return
	}
	f, err := os.Open(s.Releases.Path(rel))
	if err != nil {
		s.Log.Error("Agent-Version fehlt in der Ablage", "release", rel.ID, "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "Datei nicht verfügbar")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-SHA256", rel.SHA256)
	http.ServeContent(w, r, rel.FileName, st.ModTime(), f)
}

// handleUpdateResult protokolliert Rückmeldungen des Agenten.
func (s *Server) handleUpdateResult(ctx context.Context, deviceID, ip string, data json.RawMessage) {
	var res agentproto.UpdateResult
	if json.Unmarshal(data, &res) != nil {
		return
	}
	msg := res.Message
	if len(msg) > 500 {
		msg = msg[:500]
	}
	status := strings.ToLower(res.Status)
	s.Log.Info("Update-Rückmeldung", "geraet", deviceID, "version", res.Version, "status", status, "meldung", msg)
	_ = s.Devices.Audit().Write(ctx, audit.Actor{Type: "agent", ID: deviceID, IP: ip}, releases.ActionResult,
		audit.Target{Type: "device", ID: deviceID}, map[string]string{"version": res.Version, "status": status, "meldung": msg})
}
