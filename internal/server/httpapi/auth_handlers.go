package httpapi

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"

	"rsc.io/qr"

	"github.com/Melone155/EDGAR/internal/server/auth"
)

// authResponse beschreibt den Anmeldezustand für die Oberfläche.
type authResponse struct {
	State      string     `json:"state"`
	CSRFToken  string     `json:"csrfToken"`
	AuthMethod string     `json:"authMethod,omitempty"`
	User       *auth.User `json:"user,omitempty"`
}

func (s *Server) registerAuthRoutes(mux *http.ServeMux) {
	loginLimit := newRateLimiter(10, 6e9) // 10 sofort, danach 1 je 6 s pro IP

	mux.HandleFunc("GET /api/v1/setup/status", s.handleSetupStatus)
	mux.HandleFunc("POST /api/v1/setup", s.limited(loginLimit, s.handleSetup))
	mux.HandleFunc("POST /api/v1/auth/login", s.limited(loginLimit, s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/mfa", s.limited(loginLimit, s.requireHalfSession(s.handleMFA)))
	mux.HandleFunc("POST /api/v1/auth/totp/begin", s.requireHalfSession(s.handleTOTPBegin))
	mux.HandleFunc("POST /api/v1/auth/totp/confirm", s.limited(loginLimit, s.requireHalfSession(s.handleTOTPConfirm)))
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/me", s.handleMe)
	// eigenes Limit: falsches altes Passwort darf nicht beliebig oft probiert werden
	mux.HandleFunc("POST /api/v1/me/password", s.limited(newRateLimiter(5, 12e9), s.requireAuth(s.handleChangePassword)))
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	req, err := s.Auth.SetupRequired(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"setupRequired": req})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var in auth.SetupInput
	if !readJSON(w, r, &in) {
		return
	}
	u, err := s.Auth.Setup(r.Context(), in, ClientIP(r.Context()))
	if err != nil {
		s.authError(w, r, err)
		return
	}
	s.Log.Info("Erst-Einrichtung abgeschlossen", "benutzer", u.Username)
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := s.Auth.Login(r.Context(), in.Username, in.Password, ClientIP(r.Context()), r.UserAgent())
	if err != nil {
		s.authError(w, r, err)
		return
	}
	s.respondAuth(w, res)
}

func (s *Server) handleMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	a := authFrom(r.Context())
	res, err := s.Auth.VerifyMFA(r.Context(), a.Token, in.Code, ClientIP(r.Context()), r.UserAgent())
	if err != nil {
		s.authError(w, r, err)
		return
	}
	s.respondAuth(w, res)
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	a := authFrom(r.Context())
	enr, err := s.Auth.BeginTOTPEnrollment(r.Context(), a.Token)
	if err != nil {
		s.authError(w, r, err)
		return
	}
	resp := map[string]string{"secret": enr.Secret, "uri": enr.URI}
	if code, err := qr.Encode(enr.URI, qr.M); err == nil {
		code.Scale = 6
		resp["qrPng"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	a := authFrom(r.Context())
	res, err := s.Auth.ConfirmTOTPEnrollment(r.Context(), a.Token, in.Code, ClientIP(r.Context()), r.UserAgent())
	if err != nil {
		s.authError(w, r, err)
		return
	}
	s.respondAuth(w, res)
}

// handleLogout funktioniert auch mit halber oder abgelaufener Sitzung.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	tok := s.sessionToken(r)
	act := actor(r)
	if sess, u, err := s.Auth.Authenticate(r.Context(), tok); err == nil {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(sess.CSRFToken)) != 1 {
			writeError(w, r, http.StatusForbidden, "bad_csrf", "CSRF-Token fehlt oder ist ungültig")
			return
		}
		act.Type, act.ID, act.Name = "admin", u.ID, u.Username
	}
	if tok != "" {
		if err := s.Auth.Logout(r.Context(), tok, act); err != nil {
			s.internalError(w, r, err)
			return
		}
	}
	s.clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// handleMe liefert den Anmeldezustand (auch für halbe Sitzungen, damit die
// Oberfläche weiß, welcher Schritt fehlt).
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, u, err := s.Auth.Authenticate(r.Context(), s.sessionToken(r))
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "unauthenticated", "nicht angemeldet")
		return
	}
	state := auth.StateOK
	switch {
	case !sess.MFAPassed && !u.TOTPEnabled:
		state = auth.StateTOTPEnrollRequired
	case !sess.MFAPassed:
		state = auth.StateMFARequired
	case u.MustChangePassword:
		state = auth.StatePasswordChange
	}
	writeJSON(w, http.StatusOK, authResponse{State: state, CSRFToken: sess.CSRFToken, AuthMethod: sess.AuthMethod, User: u})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	a := authFrom(r.Context())
	if err := s.Auth.ChangePassword(r.Context(), actor(r), a.Token, in.CurrentPassword, in.NewPassword); err != nil {
		s.authError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) respondAuth(w http.ResponseWriter, res *auth.Result) {
	if res.Token != "" {
		s.setSessionCookie(w, res.Token)
	}
	writeJSON(w, http.StatusOK, authResponse{State: res.State, CSRFToken: res.Session.CSRFToken, AuthMethod: res.Session.AuthMethod, User: res.User})
}

// authError übersetzt Fehler der Anmeldelogik in HTTP-Antworten.
func (s *Server) authError(w http.ResponseWriter, r *http.Request, err error) {
	type m struct {
		status int
		code   string
	}
	table := []struct {
		err error
		m   m
	}{
		{auth.ErrInvalidCredentials, m{http.StatusUnauthorized, "invalid_credentials"}},
		{auth.ErrLocked, m{http.StatusLocked, "locked"}},
		{auth.ErrInvalidCode, m{http.StatusUnauthorized, "invalid_code"}},
		{auth.ErrSetupDone, m{http.StatusConflict, "setup_done"}},
		{auth.ErrSetupCode, m{http.StatusForbidden, "bad_setup_code"}},
		{auth.ErrPasswordPolicy, m{http.StatusBadRequest, "weak_password"}},
		{auth.ErrPasswordWeak, m{http.StatusBadRequest, "weak_password"}},
		{auth.ErrPasswordReuse, m{http.StatusBadRequest, "weak_password"}},
		{auth.ErrBadUsername, m{http.StatusBadRequest, "bad_username"}},
		{auth.ErrUsernameTaken, m{http.StatusConflict, "username_taken"}},
		{auth.ErrSelf, m{http.StatusBadRequest, "self"}},
		{auth.ErrLastAdmin, m{http.StatusConflict, "last_admin"}},
		{auth.ErrWrongState, m{http.StatusConflict, "wrong_state"}},
		{auth.ErrNoSession, m{http.StatusUnauthorized, "unauthenticated"}},
		{auth.ErrNotFound, m{http.StatusNotFound, "not_found"}},
	}
	for _, e := range table {
		if errors.Is(err, e.err) {
			writeError(w, r, e.m.status, e.m.code, e.err.Error())
			return
		}
	}
	s.internalError(w, r, err)
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("interner Fehler", "request_id", RequestID(r.Context()), "pfad", r.URL.Path, "fehler", err)
	writeError(w, r, http.StatusInternalServerError, "internal", "interner Fehler")
}
