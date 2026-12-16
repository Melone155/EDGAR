package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

// fakeIdP ist ein minimaler OIDC-Anbieter für Tests.
type fakeIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]pendingCode
	// wrongNonce: Anbieter liefert absichtlich eine falsche Nonce.
	wrongNonce bool
}

type pendingCode struct {
	nonce, challenge string
	claims           map[string]any
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: key, codes: map[string]pendingCode{}}
	mux := http.NewServeMux()
	// Echte Anbieter antworten mit application/json; ohne den Header liest
	// die OAuth2-Bibliothek die Token-Antwort als Formular.
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	iss := f.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "userinfo_endpoint": iss + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64.EncodeToString(key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		pc, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != pc.challenge {
			t.Logf("fakeIdP /token: code=%q gefunden=%v verifier=%q challenge=%q form=%v", r.Form.Get("code"), ok, r.Form.Get("code_verifier"), pc.challenge, r.Form)
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"iss": iss, "aud": "edgar", "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": pc.nonce}
		if f.wrongNonce {
			claims["nonce"] = "falsch"
		}
		for k, v := range pc.claims {
			claims[k] = v
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims)})
	})
	return f
}

func (f *fakeIdP) sign(claims map[string]any) string {
	b64 := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	in := b64.EncodeToString(hdr) + "." + b64.EncodeToString(pl)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	return in + "." + b64.EncodeToString(sig)
}

type oidcEnv struct {
	ts  *httptest.Server
	idp *fakeIdP
	svc *auth.Service
	log *audit.Log
}

func newOIDCEnv(t *testing.T) *oidcEnv {
	t.Helper()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{5}, 32)
	a := audit.New(pool, key)
	svc, err := auth.NewService(pool, a, key, time.Hour, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	idp := newFakeIdP(t)
	ts := httptest.NewUnstartedServer(nil)
	pub, _ := url.Parse("http://" + ts.Listener.Addr().String())
	o, err := auth.NewOIDC(svc, key, pub.String(), []config.OIDCProvider{{
		ID: "testidp", Name: "Test-IdP", Issuer: idp.srv.URL, ClientID: "edgar", ClientSecret: "geheim",
		Scopes: []string{"openid"}, UsernameClaim: "preferred_username", GroupsClaim: "groups", AllowedGroups: []string{"edgar-admins"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Cfg: &config.Config{PublicURL: pub, SessionTTL: time.Hour, IdleTimeout: 30 * time.Minute},
		Pool: pool, Audit: a, Auth: svc, OIDC: o, Log: slog.New(slog.NewTextHandler(tWriter{t}, nil))}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return &oidcEnv{ts: ts, idp: idp, svc: svc, log: a}
}

// ssoLogin durchläuft Start -> (simulierter Anbieter) -> Callback und
// liefert das Redirect-Ziel des Callbacks sowie den Client.
func (e *oidcEnv) ssoLogin(t *testing.T, claims map[string]any, tamperState bool) (string, *http.Client) {
	return e.ssoLoginQuery(t, claims, tamperState, "")
}

func (e *oidcEnv) ssoLoginQuery(t *testing.T, claims map[string]any, tamperState bool, startQuery string) (string, *http.Client) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := hc.Get(e.ts.URL + "/api/v1/auth/oidc/testidp/start" + startQuery)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != 302 || !strings.HasPrefix(loc.String(), e.idp.srv.URL+"/authorize") {
		t.Fatalf("start: %d %s", resp.StatusCode, loc)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		t.Fatalf("PKCE/Nonce fehlt: %s", loc)
	}
	code := "code-" + q.Get("state")[:8]
	e.idp.mu.Lock()
	e.idp.codes[code] = pendingCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), claims: claims}
	e.idp.mu.Unlock()

	state := q.Get("state")
	if tamperState {
		state = "manipuliert"
	}
	cb := q.Get("redirect_uri") + "?state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape(code)
	resp, err = hc.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location"), hc
}

func admins(groups ...any) []any { return groups }

// tWriter leitet Server-Logs in die Testausgabe (nur sichtbar bei Fehlern / -v).
type tWriter struct{ t *testing.T }

func (w tWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func TestOIDCProvisionAndLogin(t *testing.T) {
	e := newOIDCEnv(t)
	claims := map[string]any{"sub": "u-123", "preferred_username": "carla@example.com", "name": "Carla", "email": "carla@example.com", "groups": admins("andere", "edgar-admins")}
	loc, hc := e.ssoLogin(t, claims, false)
	if loc != "/" {
		t.Fatalf("Callback-Ziel: %s", loc)
	}
	resp, _ := hc.Get(e.ts.URL + "/api/v1/me")
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	resp.Body.Close()
	user, _ := me["user"].(map[string]any)
	if resp.StatusCode != 200 || me["state"] != "ok" || me["authMethod"] != "oidc" || user["username"] != "carla" || user["sso"] != true {
		t.Fatalf("me: %d %v", resp.StatusCode, me)
	}
	// Zweite Anmeldung: derselbe Benutzer, kein Duplikat.
	if loc, _ := e.ssoLogin(t, claims, false); loc != "/" {
		t.Fatalf("zweiter Login: %s", loc)
	}
	users, _ := e.svc.ListUsers(context.Background())
	if len(users) != 1 {
		t.Fatalf("%d Benutzer statt 1", len(users))
	}
	// Aus der Gruppe entfernt -> abgewiesen.
	claims["groups"] = admins("andere")
	if loc, _ := e.ssoLogin(t, claims, false); loc != "/?ssoError=sso_not_allowed" {
		t.Fatalf("ohne Gruppe: %s", loc)
	}
	if r, _ := e.log.Verify(context.Background()); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}

func TestOIDCRejectsUserWithoutGroup(t *testing.T) {
	e := newOIDCEnv(t)
	loc, _ := e.ssoLogin(t, map[string]any{"sub": "u-9", "preferred_username": "mallory", "groups": "andere"}, false)
	if loc != "/?ssoError=sso_not_allowed" {
		t.Fatalf("%s", loc)
	}
	if users, _ := e.svc.ListUsers(context.Background()); len(users) != 0 {
		t.Fatal("Benutzer trotz fehlender Gruppe angelegt")
	}
}

func TestOIDCRejectsTamperedState(t *testing.T) {
	e := newOIDCEnv(t)
	loc, _ := e.ssoLogin(t, map[string]any{"sub": "u-1", "preferred_username": "x1", "groups": admins("edgar-admins")}, true)
	if loc != "/?ssoError=sso_state" {
		t.Fatalf("%s", loc)
	}
}

func TestOIDCRejectsWrongNonce(t *testing.T) {
	e := newOIDCEnv(t)
	e.idp.wrongNonce = true
	loc, _ := e.ssoLogin(t, map[string]any{"sub": "u-1", "preferred_username": "x1", "groups": admins("edgar-admins")}, false)
	if loc != "/?ssoError=sso_state" {
		t.Fatalf("%s", loc)
	}
}

func TestOIDCDoesNotTakeOverLocalAccount(t *testing.T) {
	e := newOIDCEnv(t)
	ctx := context.Background()
	code, _ := e.svc.PrepareSetupCode(ctx)
	if _, err := e.svc.Setup(ctx, auth.SetupInput{Code: code, Username: "anna", Password: testPW}, ""); err != nil {
		t.Fatal(err)
	}
	loc, _ := e.ssoLogin(t, map[string]any{"sub": "u-77", "preferred_username": "anna", "groups": admins("edgar-admins")}, false)
	if loc != "/?ssoError=sso_name_taken" {
		t.Fatalf("%s", loc)
	}
}

func TestOIDCCallbackWithoutCookie(t *testing.T) {
	e := newOIDCEnv(t)
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(e.ts.URL + "/api/v1/auth/oidc/testidp/callback?state=x&code=y")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/?ssoError=sso_state" {
		t.Fatalf("%s", resp.Header.Get("Location"))
	}
}
