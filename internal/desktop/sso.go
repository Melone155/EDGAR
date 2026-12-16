package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SSO im Admin-Client (RFC 8252): Systembrowser statt eingebetteter
// Anmeldung, Rückleitung auf 127.0.0.1, Austausch mit PKCE.

const (
	ssoStatusPath = "/__client/sso-status"
	ssoTimeout    = 5 * time.Minute
)

func ssoStartID(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/api/v1/auth/oidc/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, "/start")
	return id, ok && id != "" && !strings.Contains(id, "/")
}

type ssoFlow struct {
	state string // pending | done | error
	err   string
	srv   *http.Server
}

type ssoFlows struct {
	mu    sync.Mutex
	flows map[string]*ssoFlow
}

func (f *ssoFlows) set(id string, fl *ssoFlow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flows == nil {
		f.flows = map[string]*ssoFlow{}
	}
	f.flows[id] = fl
}

func (f *ssoFlows) get(id string) (state, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fl, ok := f.flows[id]; ok {
		return fl.state, fl.err
	}
	return "unknown", ""
}

func (f *ssoFlows) finish(id, state, msg string) {
	f.mu.Lock()
	fl := f.flows[id]
	if fl != nil && fl.state == "pending" {
		fl.state, fl.err = state, msg
	}
	f.mu.Unlock()
	if fl != nil && fl.srv != nil {
		go func() { // nach der Antwort an den Browser beenden
			time.Sleep(time.Second)
			_ = fl.srv.Close()
		}()
	}
}

func (f *ssoFlows) closeAll(ctx context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, fl := range f.flows {
		if fl.srv != nil {
			_ = fl.srv.Shutdown(ctx)
		}
	}
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var ssoMessages = map[string]string{
	"sso_not_allowed": "Ihr Konto ist für die Plattform nicht freigegeben.",
	"sso_inactive":    "Ihr Konto ist deaktiviert.",
	"sso_name_taken":  "Ihr Benutzername ist bereits durch ein lokales Konto belegt.",
	"sso_state":       "Die Anmeldung ist abgelaufen oder wurde abgebrochen.",
	"sso_unknown":     "Unbekannter Anmeldeanbieter.",
}

// startSSO öffnet den Systembrowser und zeigt im Fenster eine Warteseite.
func (p *Proxy) startSSO(w http.ResponseWriter, r *http.Request, prof Profile, provider string) {
	if p.OpenURL == nil {
		http.Error(w, "SSO nicht verfügbar", http.StatusNotImplemented)
		return
	}
	verifier := randomString(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	flowID := randomString(16)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		http.Error(w, "Lokale Rückleitung nicht möglich: "+err.Error(), http.StatusInternalServerError)
		return
	}
	port := ln.Addr().(*net.TCPAddr).Port
	fl := &ssoFlow{state: "pending"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sso-callback", func(cw http.ResponseWriter, cr *http.Request) {
		q := cr.URL.Query()
		msg := ""
		if e := q.Get("error"); e != "" {
			msg = ssoMessages[e]
			if msg == "" {
				msg = "Die Anmeldung beim Anbieter ist fehlgeschlagen."
			}
		} else if err := p.exchange(cr.Context(), prof, q.Get("code"), verifier); err != nil {
			msg = err.Error()
		}
		cw.Header().Set("Content-Type", "text/html; charset=utf-8")
		cw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		if msg != "" {
			p.sso.finish(flowID, "error", msg)
			fmt.Fprint(cw, resultPage("Anmeldung fehlgeschlagen", msg))
			return
		}
		p.sso.finish(flowID, "done", "")
		fmt.Fprint(cw, resultPage("Anmeldung erfolgreich", "Sie können dieses Browserfenster schließen und zum Admin-Client zurückkehren."))
	})
	fl.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	p.sso.set(flowID, fl)
	go func() { _ = fl.srv.Serve(ln) }()
	go func() { // Zeitlimit
		time.Sleep(ssoTimeout)
		p.sso.finish(flowID, "error", "Zeitüberschreitung bei der Anmeldung.")
	}()

	start := strings.TrimRight(prof.URL, "/") + "/api/v1/auth/oidc/" + url.PathEscape(provider) + "/start?" +
		url.Values{"desktop": {fmt.Sprint(port)}, "challenge": {challenge}}.Encode()
	if err := p.OpenURL(start); err != nil {
		p.sso.finish(flowID, "error", "Browser konnte nicht geöffnet werden: "+err.Error())
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, waitingPage(flowID))
}

// exchange tauscht den Einmalcode gegen die Sitzung (landet im Schlüsselbund).
func (p *Proxy) exchange(ctx context.Context, prof Profile, code, verifier string) error {
	if code == "" {
		return fmt.Errorf("kein Anmeldecode erhalten")
	}
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(prof.URL, "/")+"/api/v1/auth/desktop/exchange", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", strings.TrimRight(prof.URL, "/"))
	resp, err := (&http.Client{Transport: p.transport(), Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("Server nicht erreichbar: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		var e struct {
			Error struct{ Message string } `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if e.Error.Message == "" {
			e.Error.Message = resp.Status
		}
		return fmt.Errorf("%s", e.Error.Message)
	}
	if cur := p.Current(); cur == nil || cur.ID != prof.ID {
		return fmt.Errorf("das Serverprofil wurde zwischenzeitlich gewechselt")
	}
	p.absorbCookies(resp)
	return nil
}

func (p *Proxy) ssoStatus(w http.ResponseWriter, r *http.Request) {
	state, msg := p.sso.get(r.URL.Query().Get("flow"))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"state": state, "error": msg})
}

const pageStyle = `body{font-family:"Segoe UI",system-ui,-apple-system,sans-serif;background:#f4f6fa;color:#1b2333;display:grid;place-items:center;min-height:100vh;margin:0}
.card{background:#fff;border:1px solid #dde3ec;border-radius:14px;padding:28px 32px;max-width:440px;box-shadow:0 4px 18px rgba(15,23,42,.08)}
h1{font-size:19px;margin:0 0 8px}p{line-height:1.5;color:#55607a}a{color:#2563eb}.err{color:#b91c1c}`

func resultPage(title, msg string) string {
	return `<!doctype html><html lang="de"><meta charset="utf-8"><title>` + html.EscapeString(title) + `</title><style>` + pageStyle +
		`</style><div class="card"><h1>` + html.EscapeString(title) + `</h1><p>` + html.EscapeString(msg) + `</p></div></html>`
}

// waitingPage fragt den Stand ab und kehrt danach in die Oberfläche zurück.
func waitingPage(flowID string) string {
	return `<!doctype html><html lang="de"><meta charset="utf-8"><title>Anmeldung im Browser</title><style>` + pageStyle + `</style>
<div class="card"><h1>Anmeldung im Browser</h1><p id="msg">Die Anmeldung wurde in Ihrem Standardbrowser geöffnet. Nach erfolgreicher Anmeldung geht es hier automatisch weiter.</p>
<p><a href="/">Abbrechen</a></p></div>
<script>
const flow = ` + jsString(flowID) + `;
async function poll() {
  try {
    const r = await (await fetch("` + ssoStatusPath + `?flow=" + encodeURIComponent(flow))).json();
    if (r.state === "done") { location.replace("/"); return; }
    if (r.state === "error" || r.state === "unknown") { const m = document.getElementById("msg"); m.className = "err"; m.textContent = r.error || "Anmeldung abgebrochen."; return; }
  } catch (e) {}
  setTimeout(poll, 1000);
}
poll();
</script></html>`
}

func jsString(s string) string { b, _ := json.Marshal(s); return string(b) }
