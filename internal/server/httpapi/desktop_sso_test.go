package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func pkcePair() (verifier, challenge string) {
	verifier = "ein-verifier-der-lang-genug-ist-0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// exchange tauscht den Code wie der Admin-Client (eigener Cookie-Speicher).
func (e *oidcEnv) exchange(t *testing.T, code, verifier string) (*http.Client, int) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar}
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/auth/desktop/exchange", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.ts.URL)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return hc, resp.StatusCode
}

func TestDesktopSSOHandoff(t *testing.T) {
	e := newOIDCEnv(t)
	verifier, challenge := pkcePair()
	claims := map[string]any{"sub": "u-5", "preferred_username": "dora", "groups": admins("edgar-admins")}
	loc, browser := e.ssoLoginQuery(t, claims, false, "?desktop=49152&challenge="+challenge)

	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" || u.Host != "127.0.0.1:49152" || u.Path != "/sso-callback" || u.Query().Get("code") == "" {
		t.Fatalf("Rückleitung an den Client: %s", loc)
	}
	// Der Systembrowser selbst bekommt keine Sitzung.
	if resp, _ := browser.Get(e.ts.URL + "/api/v1/me"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Browser hat eine Sitzung: %d", resp.StatusCode)
	}
	code := u.Query().Get("code")

	// Falscher Verifier: abgelehnt, und der Code ist danach verbraucht.
	if _, st := e.exchange(t, code, verifier+"x"); st != http.StatusBadRequest {
		t.Fatalf("falscher Verifier: %d", st)
	}
	if _, st := e.exchange(t, code, verifier); st != http.StatusBadRequest {
		t.Fatalf("Code nach Fehlversuch noch gültig: %d", st)
	}

	// Neuer Durchlauf: richtiger Verifier -> Sitzung im Client
	loc, _ = e.ssoLoginQuery(t, claims, false, "?desktop=49152&challenge="+challenge)
	u, _ = url.Parse(loc)
	client, st := e.exchange(t, u.Query().Get("code"), verifier)
	if st != http.StatusNoContent {
		t.Fatalf("Austausch: %d", st)
	}
	resp, _ := client.Get(e.ts.URL + "/api/v1/me")
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	resp.Body.Close()
	if me["state"] != "ok" || me["authMethod"] != "oidc" {
		t.Fatalf("me nach Austausch: %v", me)
	}
	// Einmalig: zweiter Austausch desselben Codes schlägt fehl.
	if _, st := e.exchange(t, u.Query().Get("code"), verifier); st != http.StatusBadRequest {
		t.Fatalf("Code zweimal verwendbar: %d", st)
	}
}

func TestDesktopSSOErrorGoesToClient(t *testing.T) {
	e := newOIDCEnv(t)
	_, challenge := pkcePair()
	loc, _ := e.ssoLoginQuery(t, map[string]any{"sub": "u-6", "preferred_username": "eve", "groups": "andere"}, false, "?desktop=50000&challenge="+challenge)
	if loc != "http://127.0.0.1:50000/sso-callback?error=sso_not_allowed" {
		t.Fatalf("Fehler-Rückleitung: %s", loc)
	}
}

func TestDesktopSSORejectsBadParams(t *testing.T) {
	e := newOIDCEnv(t)
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, q := range []string{"?desktop=80&challenge=" + strings.Repeat("a", 43), "?desktop=50000&challenge=kurz", "?desktop=x&challenge=" + strings.Repeat("a", 43)} {
		resp, err := hc.Get(e.ts.URL + "/api/v1/auth/oidc/testidp/start" + q)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d", q, resp.StatusCode)
		}
	}
	// Normale Browser-Anmeldung bleibt unverändert
	if loc, _ := e.ssoLogin(t, map[string]any{"sub": "u-7", "preferred_username": "fred", "groups": admins("edgar-admins")}, false); loc != "/" {
		t.Fatalf("Browser-Login: %s", loc)
	}
}
