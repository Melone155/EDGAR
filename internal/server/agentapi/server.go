// Package agentapi ist der Agent-Port (Standard 8443): Registrierung,
// Zertifikatserneuerung, dauerhafter Kanal, Inventar-Upload.
package agentapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/server/releases"
	"github.com/Melone155/EDGAR/internal/server/repo"
)

const (
	heartbeatSec   = 60
	helloTimeout   = 10 * time.Second
	pingInterval   = 30 * time.Second
	maxMessage     = 1 << 20  // 1 MiB je WebSocket-Nachricht
	maxInventory   = 16 << 20 // 16 MiB Inventar
	maxEnrollBody  = 64 << 10
	enrollPerMin   = 30 // Registrierungen pro Minute (gesamt) als Schutz
	enrollPerIP    = 10
	sendQueueDepth = 32
)

// Server ist der Agent-Port.
type Server struct {
	Devices *devices.Service
	Hub     *Hub
	// Releases: signierte Agent-Versionen (nil = keine Updates)
	Releases *releases.Service
	// Jobs/Repo: Aufträge und Repository (nil = keine Aufträge)
	Jobs *jobs.Service
	Repo *repo.Service
	// Kiosk liefert den Kiosk-Katalog (nil = kein Kiosk)
	Kiosk KioskCatalog
	// Patches: Update-Management (nil = aus)
	Patches PatchService
	// Security: Sicherheitsstatus und BitLocker-Schlüssel (nil = aus)
	Security SecurityService
	Log      *slog.Logger
	// Addr z. B. ":8443"; Hosts: Namen/IPs für das Server-Zertifikat.
	Addr  string
	Hosts []string
	// EnrollPerMinute begrenzt Registrierungen (0 = Standard 30).
	EnrollPerMinute int
	// EnrollPerIP begrenzt Registrierungen je Absenderadresse und Minute
	// (0 = Standard 10), damit ein Rechner nicht die Grenze für alle aufbraucht.
	EnrollPerIP int

	enrollMu    sync.Mutex
	enrollTimes []enrollTry
	kioskLimit  kioskLimiter
	patchNotify patchNotifier
}

type ctxDevice struct{}

type enrollTry struct {
	at time.Time
	ip string
}

// TLSConfig: TLS 1.3, Client-Zertifikat optional (Pflicht wird pro Pfad
// geprüft; die Registrierung kommt naturgemäß ohne Zertifikat).
func (s *Server) TLSConfig() (*tls.Config, error) {
	ca := s.Devices.CA()
	cert, err := ca.ServerCert(s.Hosts)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    ca.Pool(),
	}, nil
}

// Handler liefert die Routen des Agent-Ports.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agentproto.PathEnroll, s.handleEnroll)
	mux.HandleFunc("POST "+agentproto.PathRenew, s.requireDevice(s.handleRenew))
	mux.HandleFunc("GET "+agentproto.PathConnect, s.requireDevice(s.handleConnect))
	mux.HandleFunc("POST "+agentproto.PathInventory, s.requireDevice(s.handleInventory))
	mux.HandleFunc("GET "+agentproto.PathReleasePrefix+"{id}/file", s.requireDevice(s.handleReleaseFile))
	mux.HandleFunc("GET "+agentproto.PathFilePrefix+"{sha}", s.requireDevice(s.handleRepoFile))
	mux.HandleFunc("GET "+agentproto.PathKioskCatalog, s.requireDevice(s.handleKioskCatalog))
	mux.HandleFunc("POST "+agentproto.PathKioskRun, s.requireDevice(s.handleKioskRun))
	mux.HandleFunc("POST "+agentproto.PathUpdatesScan, s.requireDevice(s.handleUpdatesScan))
	mux.HandleFunc("GET "+agentproto.PathUpdatesPolicy, s.requireDevice(s.handleUpdatesPolicy))
	mux.HandleFunc("POST "+agentproto.PathUpdatesResult, s.requireDevice(s.handleUpdatesResult))
	mux.HandleFunc("POST "+agentproto.PathSecurityState, s.requireDevice(s.handleSecurityState))
	mux.HandleFunc("POST "+agentproto.PathSecurityEscrow, s.requireDevice(s.handleSecurityEscrow))
	return mux
}

// ListenAndServe startet den Agent-Port mit TLS.
func (s *Server) ListenAndServe(ctx context.Context) error {
	tlsCfg, err := s.TLSConfig()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: s.Addr, Handler: s.Handler(), TLSConfig: tlsCfg,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug), // TLS-Handshake-Fehler nicht als Fehler loggen
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	s.Log.Info("Agent-Port gestartet", "adresse", s.Addr, "hosts", s.Hosts, "ca_fingerprint", s.Devices.CA().Fingerprint())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, agentproto.ErrorData{Code: code, Message: msg})
}

// requireDevice: gültiges Gerätezertifikat (von der CA signiert) UND in
// der Datenbank nicht widerrufen.
func (s *Server) requireDevice(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			writeErr(w, http.StatusUnauthorized, "no_cert", "Gerätezertifikat erforderlich")
			return
		}
		leaf := r.TLS.VerifiedChains[0][0]
		id, serial := leaf.Subject.CommonName, pki.SerialHex(leaf.SerialNumber)
		if err := s.Devices.Authorize(r.Context(), id, serial); err != nil {
			if !errors.Is(err, devices.ErrRevoked) {
				s.Log.Error("Geräteprüfung fehlgeschlagen", "fehler", err)
			}
			writeErr(w, http.StatusForbidden, "revoked", "Gerät oder Zertifikat widerrufen")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxDevice{}, leaf)))
	}
}

// leafCert liefert das geprüfte Gerätezertifikat (nur hinter requireDevice).
func leafCert(r *http.Request) *x509.Certificate {
	return r.Context().Value(ctxDevice{}).(*x509.Certificate)
}

// enrollAllowed begrenzt Registrierungen je Adresse und insgesamt (Schutz gegen Token-Raten).
func (s *Server) enrollAllowed(ip string) bool {
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	now, same := time.Now(), 0
	keep := s.enrollTimes[:0]
	for _, t := range s.enrollTimes {
		if now.Sub(t.at) < time.Minute {
			keep = append(keep, t)
			if t.ip == ip {
				same++
			}
		}
	}
	s.enrollTimes = keep
	limit := enrollPerMin
	if s.EnrollPerMinute > 0 {
		limit = s.EnrollPerMinute
	}
	perIP := enrollPerIP
	if s.EnrollPerIP > 0 {
		perIP = s.EnrollPerIP
	}
	if len(keep) >= limit || same >= perIP {
		return false
	}
	s.enrollTimes = append(s.enrollTimes, enrollTry{now, ip})
	return true
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.enrollAllowed(clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Registrierungen, bitte später erneut")
		return
	}
	var req agentproto.EnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxEnrollBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Anfrage")
		return
	}
	resp, err := s.Devices.Enroll(r.Context(), req, clientIP(r))
	switch {
	case errors.Is(err, devices.ErrTokenInvalid):
		s.Log.Warn("Registrierung mit ungültigem Token", "ip", clientIP(r), "hostname", req.Device.Hostname)
		writeErr(w, http.StatusForbidden, "token_invalid", err.Error())
	case errors.Is(err, devices.ErrBlocked):
		s.Log.Warn("Registrierung eines gesperrten Geräts abgewiesen", "ip", clientIP(r), "hostname", req.Device.Hostname)
		writeErr(w, http.StatusForbidden, "device_blocked", err.Error())
	case errors.Is(err, devices.ErrBadInput):
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Geräteangaben oder CSR")
	case err != nil:
		s.Log.Error("Registrierung fehlgeschlagen", "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
	default:
		if s.Jobs != nil {
			resp.JobKey = s.Jobs.PublicKeyB64()
		}
		s.Log.Info("Gerät registriert", "geraet", resp.DeviceID, "hostname", req.Device.Hostname, "ip", clientIP(r))
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	leaf := leafCert(r)
	var req agentproto.RenewRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxEnrollBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Anfrage")
		return
	}
	cert, err := s.Devices.Renew(r.Context(), leaf.Subject.CommonName, req.CSR, clientIP(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "CSR ungültig")
		return
	}
	writeJSON(w, http.StatusOK, agentproto.RenewResponse{Certificate: cert})
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	id := leafCert(r).Subject.CommonName
	var body struct {
		CollectedAt time.Time       `json:"collectedAt"`
		Data        json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInventory)).Decode(&body); err != nil || len(body.Data) == 0 || body.Data[0] != '{' {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültiges Inventar")
		return
	}
	if body.CollectedAt.IsZero() || body.CollectedAt.After(time.Now().Add(time.Hour)) {
		body.CollectedAt = time.Now()
	}
	if err := s.Devices.SaveInventory(r.Context(), id, body.CollectedAt, body.Data); err != nil {
		s.Log.Error("Inventar speichern fehlgeschlagen", "geraet", id, "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
