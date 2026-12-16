package agentapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// SecurityService: Sicherheitsstatus und Schlüssel-Hinterlegung (internal/server/security).
type SecurityService interface {
	StoreState(ctx context.Context, deviceID string, st agentproto.SecurityState) ([]string, error)
	Escrow(ctx context.Context, deviceID string, k agentproto.EscrowKey) (agentproto.EscrowAck, error)
}

func (s *Server) handleSecurityState(w http.ResponseWriter, r *http.Request) {
	if s.Security == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Sicherheitsmodul nicht eingerichtet")
		return
	}
	var st agentproto.SecurityState
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&st); err != nil || len(st.Volumes) > 64 {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültiger Sicherheitsstatus")
		return
	}
	id := leafCert(r).Subject.CommonName
	esc, err := s.Security.StoreState(r.Context(), id, st)
	if err != nil {
		s.Log.Warn("Sicherheitsstatus nicht gespeichert", "geraet", id, "fehler", err)
		writeErr(w, http.StatusBadRequest, "bad_request", "Sicherheitsstatus nicht gespeichert")
		return
	}
	writeJSON(w, http.StatusOK, agentproto.SecurityStateAck{Escrowed: esc})
}

func (s *Server) handleSecurityEscrow(w http.ResponseWriter, r *http.Request) {
	if s.Security == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Sicherheitsmodul nicht eingerichtet")
		return
	}
	var k agentproto.EscrowKey
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&k); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Anfrage")
		return
	}
	id := leafCert(r).Subject.CommonName
	ack, err := s.Security.Escrow(r.Context(), id, k)
	k.RecoveryPassword = "" // nicht länger als nötig im Speicher halten
	if err != nil {
		// Nie den Schlüssel protokollieren, nur Gerät und Schutzvorrichtung.
		s.Log.Warn("BitLocker-Schlüssel nicht hinterlegt", "geraet", id, "schutzvorrichtung", k.ProtectorID, "fehler", err)
		writeErr(w, http.StatusUnprocessableEntity, "escrow_failed", "Schlüssel nicht hinterlegt")
		return
	}
	writeJSON(w, http.StatusOK, ack)
}

// RequestSecurityRefresh bittet ein Gerät um einen aktuellen Sicherheitsstatus.
func (s *Server) RequestSecurityRefresh(deviceID string) bool {
	e, _ := agentproto.Marshal(agentproto.TypeSecurityRefresh, "", struct{}{})
	return s.Hub.Send(deviceID, e)
}
