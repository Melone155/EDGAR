package auth

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/crypt"
)

// Fehler der SSO-Anmeldung (Codes gehen als Parameter an die Oberfläche).
var (
	ErrOIDCUnknownProvider = errors.New("unbekannter SSO-Anbieter")
	ErrOIDCState           = errors.New("SSO-Anmeldung abgelaufen oder ungültig, bitte erneut versuchen")
	ErrOIDCNotAllowed      = errors.New("Ihr Konto ist für die Plattform nicht freigegeben (Gruppe fehlt)")
	ErrOIDCNameTaken       = errors.New("Benutzername ist bereits durch ein lokales Konto belegt")
	ErrOIDCInactive        = errors.New("Ihr Konto ist deaktiviert")
)

const oidcFlowTTL = 10 * time.Minute

// OIDC verwaltet die SSO-Anbieter.
type OIDC struct {
	svc       *Service
	publicURL string
	box       *crypt.Box
	providers map[string]*oidcProvider
	order     []string
}

type oidcProvider struct {
	cfg    config.OIDCProvider
	client *http.Client

	mu       sync.Mutex
	provider *oidc.Provider // erst bei Bedarf geladen (Discovery)
}

// ProviderInfo ist das, was die Anmeldeseite anzeigt.
type ProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// flowState wird verschlüsselt im Browser-Cookie gehalten (kein
// Server-Speicher nötig, nicht manipulierbar).
type flowState struct {
	Provider string    `json:"p"`
	State    string    `json:"s"`
	Nonce    string    `json:"n"`
	Verifier string    `json:"v"`
	Expires  time.Time `json:"e"`
}

func NewOIDC(svc *Service, masterKey []byte, publicURL string, providers []config.OIDCProvider) (*OIDC, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeOIDCState))
	if err != nil {
		return nil, err
	}
	o := &OIDC{svc: svc, publicURL: strings.TrimRight(publicURL, "/"), box: box, providers: map[string]*oidcProvider{}}
	for _, c := range providers {
		hc, err := httpClient(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("OIDC %s: %w", c.ID, err)
		}
		o.providers[c.ID] = &oidcProvider{cfg: c, client: hc}
		o.order = append(o.order, c.ID)
	}
	return o, nil
}

func httpClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("caFile enthält kein gültiges PEM-Zertifikat")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}, nil
}

// Providers liefert die konfigurierten Anbieter in Konfigurationsreihenfolge.
func (o *OIDC) Providers() []ProviderInfo {
	out := []ProviderInfo{}
	for _, id := range o.order {
		out = append(out, ProviderInfo{ID: id, Name: o.providers[id].cfg.Name})
	}
	return out
}

func (o *OIDC) redirectURL(id string) string {
	return o.publicURL + "/api/v1/auth/oidc/" + id + "/callback"
}

// load führt die Discovery beim ersten Gebrauch durch (Anbieter muss beim
// Serverstart nicht erreichbar sein).
func (p *oidcProvider) load(ctx context.Context) (*oidc.Provider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return p.provider, nil
	}
	prov, err := oidc.NewProvider(oidc.ClientContext(ctx, p.client), p.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("Discovery %s: %w", p.cfg.Issuer, err)
	}
	p.provider = prov
	return prov, nil
}

func (o *OIDC) oauthConfig(p *oidcProvider, prov *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret,
		Endpoint: prov.Endpoint(), RedirectURL: o.redirectURL(p.cfg.ID), Scopes: p.cfg.Scopes,
	}
}

// Start erzeugt die Weiterleitungs-URL zum Anbieter und den verschlüsselten
// Zustand für das Cookie (state, nonce, PKCE-Verifier).
func (o *OIDC) Start(ctx context.Context, id string) (redirect string, cookie string, err error) {
	p := o.providers[id]
	if p == nil {
		return "", "", ErrOIDCUnknownProvider
	}
	prov, err := p.load(ctx)
	if err != nil {
		return "", "", err
	}
	st := flowState{Provider: id, State: randToken(24), Nonce: randToken(24), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(oidcFlowTTL)}
	b, _ := json.Marshal(st)
	cookie = encodeB64(o.box.Seal(b, []byte(id)))
	redirect = o.oauthConfig(p, prov).AuthCodeURL(st.State, oauth2.S256ChallengeOption(st.Verifier), oidc.Nonce(st.Nonce))
	return redirect, cookie, nil
}

// Claims sind die ausgewerteten Angaben des Anbieters.
type Claims struct {
	Issuer, Subject, Username, Name, Email string
	Groups                                 []string
}

// Finish prüft Rückkehr vom Anbieter und meldet den Benutzer an.
func (o *OIDC) Finish(ctx context.Context, id, cookie, state, code, ip, ua string) (*Result, error) {
	p := o.providers[id]
	if p == nil {
		return nil, ErrOIDCUnknownProvider
	}
	raw, err := decodeB64(cookie)
	if err != nil {
		return nil, ErrOIDCState
	}
	plain, err := o.box.Open(raw, []byte(id))
	if err != nil {
		return nil, ErrOIDCState
	}
	var st flowState
	if json.Unmarshal(plain, &st) != nil || st.Provider != id || time.Now().After(st.Expires) ||
		subtle.ConstantTimeCompare([]byte(st.State), []byte(state)) != 1 || code == "" {
		return nil, ErrOIDCState
	}
	prov, err := p.load(ctx)
	if err != nil {
		return nil, err
	}
	cctx := oidc.ClientContext(ctx, p.client)
	tok, err := o.oauthConfig(p, prov).Exchange(cctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return nil, fmt.Errorf("Token-Austausch: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, errors.New("Anbieter lieferte kein ID-Token")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: p.cfg.ClientID}).Verify(cctx, rawID)
	if err != nil {
		return nil, fmt.Errorf("ID-Token ungültig: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
		return nil, ErrOIDCState
	}
	var all map[string]any
	if err := idt.Claims(&all); err != nil {
		return nil, err
	}
	// Gruppen fehlen im ID-Token? Dann beim UserInfo-Endpunkt nachfragen.
	if _, ok := all[p.cfg.GroupsClaim]; !ok {
		if ui, err := prov.UserInfo(cctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			var extra map[string]any
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, exists := all[k]; !exists {
						all[k] = v
					}
				}
			}
		}
	}
	c := Claims{
		Issuer: idt.Issuer, Subject: idt.Subject,
		Username: claimString(all, p.cfg.UsernameClaim), Name: claimString(all, "name"),
		Email: claimString(all, "email"), Groups: claimStrings(all, p.cfg.GroupsClaim),
	}
	return o.svc.loginOIDC(ctx, p.cfg, c, ip, ua)
}

// loginOIDC ordnet die SSO-Identität einem Administrator zu. Bei jeder
// Anmeldung wird die Gruppenmitgliedschaft erneut geprüft: Wer beim
// Anbieter aus der Gruppe entfernt wird, kommt nicht mehr hinein.
func (s *Service) loginOIDC(ctx context.Context, p config.OIDCProvider, c Claims, ip, ua string) (*Result, error) {
	actor := audit.Actor{Type: "anonymous", Name: truncate(c.Username, 64), IP: ip}
	allowed := slices.ContainsFunc(c.Groups, func(g string) bool { return slices.Contains(p.AllowedGroups, g) })

	u, err := userByOIDC(ctx, s.pool, c.Issuer, c.Subject)
	switch {
	case err == nil:
		actor.ID = u.ID
		if !u.IsActive {
			_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"grund": "deaktiviert", "anbieter": p.ID})
			return nil, ErrOIDCInactive
		}
		if !allowed {
			_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"grund": "nicht mehr in erlaubter Gruppe", "anbieter": p.ID})
			return nil, ErrOIDCNotAllowed
		}
	case errors.Is(err, ErrNotFound):
		if !allowed {
			_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user"}, map[string]string{"grund": "nicht in erlaubter Gruppe", "anbieter": p.ID})
			return nil, ErrOIDCNotAllowed
		}
		u, err = s.provisionOIDC(ctx, p, c, ip)
		if err != nil {
			if errors.Is(err, ErrOIDCNameTaken) {
				_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user"}, map[string]string{"grund": "Benutzername lokal belegt", "anbieter": p.ID})
			}
			return nil, err
		}
	default:
		return nil, err
	}

	var res *Result
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tok, sess, err := createSession(ctx, tx, u.ID, "oidc", true, s.ttl, ip, ua)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET last_login_at = now(), display_name = CASE WHEN $2 <> '' THEN $2 ELSE display_name END, email = CASE WHEN $3 <> '' THEN $3 ELSE email END WHERE id::text = $1", u.ID, c.Name, c.Email); err != nil {
			return err
		}
		res = &Result{Token: tok, Session: sess, User: u, State: StateOK}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "admin", ID: u.ID, Name: u.Username, IP: ip}, audit.ActionLoginSuccess,
			audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"methode": "oidc", "anbieter": p.ID})
	})
	return res, err
}

var invalidNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// provisionOIDC legt einen neuen SSO-Administrator an.
func (s *Service) provisionOIDC(ctx context.Context, p config.OIDCProvider, c Claims, ip string) (*User, error) {
	name := c.Username
	if name == "" {
		name = c.Email
	}
	name = invalidNameChars.ReplaceAllString(strings.Split(name, "@")[0], "")
	if validUsername(name) != nil {
		return nil, fmt.Errorf("SSO-Anbieter liefert keinen brauchbaren Benutzernamen (%s)", p.UsernameClaim)
	}
	var u *User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		iss, sub := c.Issuer, c.Subject
		var err error
		u, err = insertUser(ctx, tx, NewUser{Username: name, DisplayName: c.Name, Email: c.Email, OIDCIssuer: &iss, OIDCSubject: &sub})
		if errors.Is(err, ErrUsernameTaken) {
			// Kein automatisches Verknüpfen mit einem gleichnamigen lokalen
			// Konto: sonst könnte ein SSO-Konto ein lokales übernehmen.
			return ErrOIDCNameTaken
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "system", Name: "SSO " + p.ID, IP: ip}, audit.ActionUserCreated,
			audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"benutzer": u.Username, "art": "sso", "anbieter": p.ID})
	})
	return u, err
}

func encodeB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decodeB64(s string) ([]byte, error) {
	if len(s) > 4096 {
		return nil, errors.New("zu lang")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func claimString(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// claimStrings akzeptiert eine Liste oder einen einzelnen Wert.
func claimStrings(m map[string]any, k string) []string {
	switch v := m[k].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
