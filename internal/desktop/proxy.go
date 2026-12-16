package desktop

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Proxy leitet alle Anfragen der eingebetteten WebView an den Server des
// aktiven Profils weiter. Das Sitzungs-Cookie bleibt dabei im Go-Teil: Die
// WebView sieht es nie (Set-Cookie wird entfernt), es liegt nur im
// Schlüsselbund und wird bei jeder Anfrage ergänzt. Für ändernde Anfragen
// setzt der Proxy den Origin-Header auf den Server, damit dessen
// CSRF-Prüfung greift; das CSRF-Token selbst schickt die Oberfläche wie im
// Browser mit.
type Proxy struct {
	Secrets Secrets
	Log     *slog.Logger
	// OpenURL öffnet eine Adresse im Systembrowser (für SSO).
	OpenURL func(string) error
	// Transport für Anfragen an den Server (Standard: System-Zertifikatsspeicher).
	Transport http.RoundTripper
	// ErrorPage liefert bei Seitenaufrufen eine verständliche HTML-Seite, wenn der Server nicht erreichbar ist.
	ErrorPage func(msg string) string

	mu      sync.RWMutex
	profile *Profile
	target  *url.URL
	session *http.Cookie
	rp      *httputil.ReverseProxy
	sso     ssoFlows
}

var ErrNotConnected = errors.New("kein Server gewählt")

// isSessionCookie erkennt das Sitzungs-Cookie (mit/ohne __Host-Präfix).
func isSessionCookie(name string) bool { return strings.TrimPrefix(name, "__Host-") == "edgar_sid" }

// Connect wählt das Profil und stellt eine gespeicherte Sitzung wieder her.
func (p *Proxy) Connect(prof Profile) error {
	u, err := url.Parse(prof.URL)
	if err != nil || u.Host == "" {
		return ErrBadProfile
	}
	var sess *http.Cookie
	if p.Secrets != nil {
		if v, err := p.Secrets.Get(prof.ID); err == nil && v != "" {
			if name, val, ok := strings.Cut(v, "="); ok && isSessionCookie(name) {
				sess = &http.Cookie{Name: name, Value: val}
			}
		} else if err != nil {
			p.log().Warn("Schlüsselbund nicht lesbar", "fehler", err)
		}
	}
	rp := &httputil.ReverseProxy{
		Rewrite:        p.rewrite,
		ModifyResponse: p.modifyResponse,
		Transport:      p.transport(),
		FlushInterval:  -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log().Warn("Server nicht erreichbar", "pfad", r.URL.Path, "fehler", err)
			if p.ErrorPage != nil && strings.Contains(r.Header.Get("Accept"), "text/html") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(p.ErrorPage(err.Error())))
				return
			}
			http.Error(w, "Server nicht erreichbar: "+err.Error(), http.StatusBadGateway)
		},
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := prof
	p.profile, p.target, p.session, p.rp = &pp, u, sess, rp
	return nil
}

// Disconnect trennt vom Server (die gespeicherte Sitzung bleibt erhalten).
func (p *Proxy) Disconnect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.profile, p.target, p.session, p.rp = nil, nil, nil, nil
}

// Current liefert das aktive Profil (nil = nicht verbunden).
func (p *Proxy) Current() *Profile {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.profile == nil {
		return nil
	}
	c := *p.profile
	return &c
}

func (p *Proxy) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

func (p *Proxy) transport() http.RoundTripper {
	if p.Transport != nil {
		return p.Transport
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 0 // große Uploads (Repository bis 8 GB)
	t.IdleConnTimeout = 90 * time.Second
	return t
}

func (p *Proxy) state() (*url.URL, *http.Cookie, *httputil.ReverseProxy, *Profile) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.target, p.session, p.rp, p.profile
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	target, sess, _, _ := p.state()
	pr.SetURL(target)
	pr.Out.Host = target.Host
	pr.Out.Header.Del("Cookie") // Cookies der WebView werden nie weitergegeben
	pr.Out.Header.Del("Referer")
	if sess != nil {
		pr.Out.AddCookie(sess)
	}
	if pr.In.Method != http.MethodGet && pr.In.Method != http.MethodHead {
		pr.Out.Header.Set("Origin", target.Scheme+"://"+target.Host)
	} else {
		pr.Out.Header.Del("Origin")
	}
	pr.Out.Header.Set("User-Agent", "EDGAR-Admin-Client")
}

// modifyResponse übernimmt Sitzungs-Cookies in den Schlüsselbund und
// entfernt alle Set-Cookie-Header vor der WebView.
func (p *Proxy) modifyResponse(resp *http.Response) error {
	p.absorbCookies(resp)
	resp.Header.Del("Set-Cookie")
	// Weiterleitungen auf den Server selbst relativ machen (bleiben im Fenster)
	if loc := resp.Header.Get("Location"); loc != "" {
		target, _, _, _ := p.state()
		if u, err := url.Parse(loc); err == nil && target != nil && u.Host == target.Host {
			resp.Header.Set("Location", u.RequestURI())
		}
	}
	return nil
}

func (p *Proxy) absorbCookies(resp *http.Response) {
	for _, c := range resp.Cookies() {
		if !isSessionCookie(c.Name) {
			continue
		}
		p.mu.Lock()
		prof := p.profile
		if c.MaxAge < 0 || c.Value == "" {
			p.session = nil
		} else {
			p.session = &http.Cookie{Name: c.Name, Value: c.Value}
		}
		p.mu.Unlock()
		if p.Secrets == nil || prof == nil {
			continue
		}
		var err error
		if c.MaxAge < 0 || c.Value == "" {
			err = p.Secrets.Delete(prof.ID)
		} else {
			err = p.Secrets.Set(prof.ID, c.Name+"="+c.Value)
		}
		if err != nil {
			p.log().Warn("Schlüsselbund nicht beschreibbar", "fehler", err)
		}
	}
}

// ServeHTTP: SSO-Start abfangen, sonst weiterleiten.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _, rp, prof := p.state()
	if rp == nil {
		http.Error(w, ErrNotConnected.Error(), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		if id, ok := ssoStartID(r.URL.Path); ok {
			p.startSSO(w, r, *prof, id)
			return
		}
		if r.URL.Path == ssoStatusPath {
			p.ssoStatus(w, r)
			return
		}
	}
	rp.ServeHTTP(w, r)
}

// Shutdown beendet laufende SSO-Rückleitungen.
func (p *Proxy) Shutdown(ctx context.Context) { p.sso.closeAll(ctx) }
