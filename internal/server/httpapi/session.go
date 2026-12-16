package httpapi

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
)

const csrfHeader = "X-CSRF-Token"

// cookieName: Mit HTTPS wird das Präfix __Host- genutzt. Der Browser
// erzwingt dann Secure, Path=/ und keine Domain (Cookie nicht von
// Subdomains setzbar).
func (s *Server) cookieName() string {
	if s.Cfg.SecureCookies() {
		return "__Host-edgar_sid"
	}
	return "edgar_sid"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: tok, Path: "/",
		MaxAge: int(s.Cfg.SessionTTL.Seconds()), HttpOnly: true,
		Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

// sameOrigin prüft bei ändernden Anfragen, dass sie von der eigenen
// Oberfläche kommen (Schutz gegen Cross-Site-Request-Forgery, zusätzlich
// zum CSRF-Token und SameSite-Cookie).
func (s *Server) sameOrigin(r *http.Request) bool {
	want := s.Cfg.PublicURL.Scheme + "://" + s.Cfg.PublicURL.Host
	if o := r.Header.Get("Origin"); o != "" {
		return o == want
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		return ref == want || strings.HasPrefix(ref, want+"/")
	}
	return false
}

func isUnsafe(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// withOriginCheck lehnt ändernde API-Anfragen fremder Herkunft ab.
func (s *Server) withOriginCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && isUnsafe(r.Method) && !s.sameOrigin(r) {
			writeError(w, r, http.StatusForbidden, "bad_origin", "Anfrage von fremder Herkunft abgelehnt")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- angemeldeter Benutzer im Kontext ----------------------------------------

type ctxAuthKey struct{}

type authInfo struct {
	Session *auth.Session
	User    *auth.User
	Token   string
}

func authFrom(ctx context.Context) *authInfo { a, _ := ctx.Value(ctxAuthKey{}).(*authInfo); return a }

// actor liefert den Audit-Akteur der aktuellen Anfrage.
func actor(r *http.Request) audit.Actor {
	a := authFrom(r.Context())
	if a == nil {
		return audit.Actor{Type: "anonymous", IP: ClientIP(r.Context())}
	}
	return audit.Actor{Type: "admin", ID: a.User.ID, Name: a.User.Username, IP: ClientIP(r.Context())}
}

// Erlaubte Pfade, solange das Passwort geändert werden muss.
var passwordChangeAllowed = map[string]bool{
	"/api/v1/me": true, "/api/v1/me/password": true, "/api/v1/auth/logout": true,
}

// requireAuth: voll angemeldete Sitzung (inkl. zweitem Faktor) und bei
// ändernden Anfragen ein gültiges CSRF-Token.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := s.sessionToken(r)
		sess, u, err := s.Auth.Authenticate(r.Context(), tok)
		if err != nil || !sess.MFAPassed {
			writeError(w, r, http.StatusUnauthorized, "unauthenticated", "Anmeldung erforderlich")
			return
		}
		if isUnsafe(r.Method) && subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(sess.CSRFToken)) != 1 {
			writeError(w, r, http.StatusForbidden, "bad_csrf", "CSRF-Token fehlt oder ist ungültig")
			return
		}
		if u.MustChangePassword && !passwordChangeAllowed[r.URL.Path] {
			writeError(w, r, http.StatusForbidden, auth.StatePasswordChange, "Bitte zuerst das Passwort ändern")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxAuthKey{}, &authInfo{Session: sess, User: u, Token: tok})))
	}
}

// requireHalfSession: Sitzung nach Passwort, zweiter Faktor steht aus.
// CSRF-Token ist auch hier Pflicht.
func (s *Server) requireHalfSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := s.sessionToken(r)
		sess, u, err := s.Auth.Authenticate(r.Context(), tok)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "unauthenticated", "Sitzung abgelaufen, bitte neu anmelden")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(sess.CSRFToken)) != 1 {
			writeError(w, r, http.StatusForbidden, "bad_csrf", "CSRF-Token fehlt oder ist ungültig")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxAuthKey{}, &authInfo{Session: sess, User: u, Token: tok})))
	}
}

// ---- Ratenbegrenzung für Anmelde-Endpunkte ------------------------------------

// rateLimiter: Token-Bucket pro Client-IP (im Speicher; bei mehreren
// API-Instanzen gilt das Limit je Instanz – für unser Mengengerüst genügt das).
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	burst   float64
	perSec  float64
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(burst int, per time.Duration) *rateLimiter {
	return &rateLimiter{buckets: map[string]*bucket{}, burst: float64(burst), perSec: 1 / per.Seconds()}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) > 10000 { // Speicher begrenzen
			l.buckets = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.perSec)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Server) limited(l *rateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(ClientIP(r.Context())) {
			w.Header().Set("Retry-After", "30")
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Zu viele Versuche, bitte kurz warten")
			return
		}
		next(w, r)
	}
}
