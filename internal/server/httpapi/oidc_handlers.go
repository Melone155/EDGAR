package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Melone155/EDGAR/internal/server/auth"
)

const oidcCookie = "edgar_oidc"

func (s *Server) registerOIDCRoutes(mux *http.ServeMux) {
	limit := newRateLimiter(20, 3e9)
	mux.HandleFunc("GET /api/v1/auth/oidc/providers", s.handleOIDCProviders)
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/start", s.limited(limit, s.handleOIDCStart))
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/callback", s.limited(limit, s.handleOIDCCallback))
	mux.HandleFunc("POST /api/v1/auth/desktop/exchange", s.limited(limit, s.handleDesktopExchange))
}

func (s *Server) handleOIDCProviders(w http.ResponseWriter, r *http.Request) {
	list := []auth.ProviderInfo{}
	if s.OIDC != nil {
		list = s.OIDC.Providers()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) oidcCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Value: value, Path: "/api/v1/auth/oidc/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.Cfg.SecureCookies(),
		// Lax: Das Cookie muss bei der Rückleitung vom Anbieter (Top-Level-GET) mitkommen.
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		s.oidcFail(w, r, auth.ErrOIDCUnknownProvider)
		return
	}
	desktop, ok := desktopParams(r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "bad_request", "desktop/challenge ungültig")
		return
	}
	redirect, cookie, err := s.OIDC.Start(r.Context(), r.PathValue("id"))
	if err != nil {
		s.oidcFail(w, r, err)
		return
	}
	s.oidcCookie(w, cookie, 600)
	if desktop != "" {
		s.desktopCookieSet(w, desktop, 600) // Anmeldung für den Admin-Client
	} else {
		s.desktopCookieSet(w, "", -1)
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, _ := r.Cookie(oidcCookie)
	s.oidcCookie(w, "", -1) // Zustand ist nur einmal verwendbar
	if s.OIDC == nil || c == nil {
		s.oidcFail(w, r, auth.ErrOIDCState)
		return
	}
	if e := q.Get("error"); e != "" {
		// Abbruch beim Anbieter (z. B. Benutzer hat abgelehnt).
		s.Log.Info("SSO beim Anbieter abgebrochen", "anbieter", r.PathValue("id"), "fehler", e)
		s.oidcFail(w, r, auth.ErrOIDCState)
		return
	}
	res, err := s.OIDC.Finish(r.Context(), r.PathValue("id"), c.Value, q.Get("state"), q.Get("code"), ClientIP(r.Context()), r.UserAgent())
	if err != nil {
		s.oidcFail(w, r, err)
		return
	}
	if port, challenge, ok := desktopTarget(r); ok {
		// Admin-Client: Sitzung nicht an den Browser, sondern per Einmalcode an den Client
		s.desktopCookieSet(w, "", -1)
		code := s.desktop.put(res.Token, challenge, time.Now())
		http.Redirect(w, r, loopbackURL(port, url.Values{"code": {code}}), http.StatusFound)
		return
	}
	s.setSessionCookie(w, res.Token)
	http.Redirect(w, r, "/", http.StatusFound)
}

// oidcFail leitet zur Anmeldeseite zurück; Details stehen nur im Server-Log.
func (s *Server) oidcFail(w http.ResponseWriter, r *http.Request, err error) {
	code := "sso_failed"
	switch {
	case errors.Is(err, auth.ErrOIDCNotAllowed):
		code = "sso_not_allowed"
	case errors.Is(err, auth.ErrOIDCInactive):
		code = "sso_inactive"
	case errors.Is(err, auth.ErrOIDCNameTaken):
		code = "sso_name_taken"
	case errors.Is(err, auth.ErrOIDCState):
		code = "sso_state"
	case errors.Is(err, auth.ErrOIDCUnknownProvider):
		code = "sso_unknown"
	default:
		s.Log.Error("SSO-Anmeldung fehlgeschlagen", "request_id", RequestID(r.Context()), "anbieter", r.PathValue("id"), "fehler", err)
	}
	if port, _, ok := desktopTarget(r); ok {
		s.desktopCookieSet(w, "", -1)
		http.Redirect(w, r, loopbackURL(port, url.Values{"error": {code}}), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/?ssoError="+url.QueryEscape(code), http.StatusFound)
}
