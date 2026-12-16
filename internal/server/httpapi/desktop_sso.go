package httpapi

// SSO für den Admin-Client (RFC 8252, "native apps"): Der Client öffnet den
// Systembrowser auf .../oidc/{id}/start?desktop=<port>&challenge=<S256>.
// Nach erfolgreicher Anmeldung leitet der Server den Browser nicht in die
// Oberfläche, sondern mit einem einmaligen, 60 s gültigen Code auf
// http://127.0.0.1:<port>/sso-callback um. Der Client tauscht den Code
// zusammen mit dem PKCE-Verifier gegen das Sitzungs-Cookie. Wer den Code
// abfängt, kann ohne den Verifier nichts damit anfangen; der Browser selbst
// erhält keine Sitzung.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	desktopCookie   = "edgar_desktop"
	desktopCodeTTL  = 60 * time.Second
	desktopMaxCodes = 1000
)

var challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type desktopHandoff struct {
	token     string
	challenge string
	expires   time.Time
}

type desktopStore struct {
	mu    sync.Mutex
	codes map[string]desktopHandoff
}

func (d *desktopStore) put(token, challenge string, now time.Time) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	code := base64.RawURLEncoding.EncodeToString(b)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.codes == nil {
		d.codes = map[string]desktopHandoff{}
	}
	for k, v := range d.codes { // Abgelaufene aufräumen, Menge begrenzen
		if now.After(v.expires) || len(d.codes) > desktopMaxCodes {
			delete(d.codes, k)
		}
	}
	d.codes[code] = desktopHandoff{token: token, challenge: challenge, expires: now.Add(desktopCodeTTL)}
	return code
}

// take liefert das Sitzungs-Token genau einmal, wenn Code und Verifier passen.
func (d *desktopStore) take(code, verifier string, now time.Time) (string, bool) {
	d.mu.Lock()
	h, ok := d.codes[code]
	delete(d.codes, code) // auch bei falschem Verifier verbraucht
	d.mu.Unlock()
	if !ok || now.After(h.expires) {
		return "", false
	}
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(h.challenge)) != 1 {
		return "", false
	}
	return h.token, true
}

// desktopTarget liest port und challenge aus der Start-Anfrage ("" = normaler Browser-Login).
func desktopParams(r *http.Request) (string, bool) {
	q := r.URL.Query()
	p, ch := q.Get("desktop"), q.Get("challenge")
	if p == "" && ch == "" {
		return "", true
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1024 || port > 65535 || !challengeRE.MatchString(ch) {
		return "", false
	}
	return strconv.Itoa(port) + ":" + ch, true
}

func (s *Server) desktopCookieSet(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: desktopCookie, Value: value, Path: "/api/v1/auth/oidc/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
}

// desktopTarget liefert Port und Challenge aus dem Cookie des Systembrowsers.
func desktopTarget(r *http.Request) (port, challenge string, ok bool) {
	c, err := r.Cookie(desktopCookie)
	if err != nil {
		return "", "", false
	}
	port, challenge, ok = strings.Cut(c.Value, ":")
	if n, err := strconv.Atoi(port); !ok || err != nil || n < 1024 || n > 65535 || !challengeRE.MatchString(challenge) {
		return "", "", false
	}
	return port, challenge, true
}

func loopbackURL(port string, q url.Values) string {
	return fmt.Sprintf("http://127.0.0.1:%s/sso-callback?%s", port, q.Encode())
}

func (s *Server) handleDesktopExchange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	tok, ok := s.desktop.take(in.Code, in.Verifier, time.Now())
	if !ok {
		writeError(w, r, http.StatusBadRequest, "invalid_code", "Anmeldecode ungültig oder abgelaufen – bitte erneut anmelden")
		return
	}
	s.setSessionCookie(w, tok)
	w.WriteHeader(http.StatusNoContent)
}
