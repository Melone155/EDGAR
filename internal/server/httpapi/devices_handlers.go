package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/devices"
)

// AgentHub ist der Teil des Agent-Hubs, den die Oberfläche braucht.
type AgentHub interface {
	Online(id string) bool
	Send(id string, e agentproto.Envelope) bool
}

func (s *Server) registerDeviceRoutes(mux *http.ServeMux) {
	if s.Devices == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/devices", s.requireAuth(s.handleListDevices))
	mux.HandleFunc("GET /api/v1/devices/{id}", s.requireAuth(s.handleGetDevice))
	mux.HandleFunc("POST /api/v1/devices/{id}/revoke", s.requireAuth(s.handleRevokeDevice))
	mux.HandleFunc("POST /api/v1/devices/{id}/unblock", s.requireAuth(s.handleUnblockDevice))
	mux.HandleFunc("POST /api/v1/devices/{id}/inventory", s.requireAuth(s.handleRequestInventory))

	mux.HandleFunc("GET /api/v1/enrollment-tokens", s.requireAuth(s.handleListTokens))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.requireAuth(s.handleCreateToken))
	mux.HandleFunc("POST /api/v1/enrollment-tokens/{id}/revoke", s.requireAuth(s.handleRevokeToken))
	mux.HandleFunc("GET /api/v1/agent/bootstrap", s.requireAuth(s.handleBootstrap))
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	all := r.URL.Query().Get("all") == "1"
	list, err := s.Devices.List(r.Context(), all)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	for _, d := range list {
		d.Online = s.Hub != nil && s.Hub.Online(d.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.Devices.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, devices.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	d.Online = s.Hub != nil && s.Hub.Online(d.ID)
	inv, at, err := s.Devices.Inventory(r.Context(), d.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "inventory": inv, "inventoryAt": at})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	err := s.Devices.Revoke(r.Context(), actor(r), r.PathValue("id"))
	if errors.Is(err, devices.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden oder bereits gesperrt")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUnblockDevice(w http.ResponseWriter, r *http.Request) {
	err := s.Devices.Unblock(r.Context(), actor(r), r.PathValue("id"))
	if errors.Is(err, devices.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden oder nicht gesperrt")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRequestInventory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.Agentless != nil {
		if ok, err := s.Agentless.Request(r.Context(), actor(r), id, "inventory"); err != nil {
			s.internalError(w, r, err)
			return
		} else if ok {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	if s.Hub == nil || !s.Hub.Send(id, agentproto.Envelope{Type: agentproto.TypeInventoryRequest}) {
		writeError(w, r, http.StatusConflict, "offline", "Gerät ist nicht verbunden")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	list, err := s.Devices.ListTokens(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Description string `json:"description"`
		ValidHours  int    `json:"validHours"`
		MaxUses     int    `json:"maxUses"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	plain, t, err := s.Devices.CreateToken(r.Context(), actor(r), in.Description, time.Duration(in.ValidHours)*time.Hour, in.MaxUses)
	if errors.Is(err, devices.ErrBadInput) {
		writeError(w, r, http.StatusBadRequest, "bad_request", "Gültigkeit 1–720 Stunden, Nutzungen 1–10000, Beschreibung max. 200 Zeichen")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	// Klartext nur in dieser Antwort.
	writeJSON(w, http.StatusCreated, map[string]any{"token": plain, "info": t})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.Devices.RevokeToken(r.Context(), actor(r), r.PathValue("id")); err != nil {
		if errors.Is(err, devices.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "not_found", "Token nicht gefunden oder bereits widerrufen")
			return
		}
		s.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleBootstrap liefert die Datei, die zusammen mit dem Agent-Paket
// verteilt wird (Server-Adresse + CA). Sie enthält kein Geheimnis.
func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	ca := s.Devices.CA()
	b, _ := json.MarshalIndent(map[string]string{"serverUrl": s.Cfg.AgentURL, "ca": ca.CertPEM}, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="bootstrap.json"`)
	w.Header().Set("X-CA-Fingerprint", ca.Fingerprint())
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}
