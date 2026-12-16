package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// OIDCProvider beschreibt einen SSO-Anbieter (z. B. Pocket ID, Entra ID).
type OIDCProvider struct {
	// ID erscheint in URLs: /api/v1/auth/oidc/<id>/start
	ID   string `json:"id"`
	Name string `json:"name"` // Beschriftung des Anmeldeknopfs
	// Issuer: z. B. https://id.example.com oder
	// https://login.microsoftonline.com/<tenant-id>/v2.0
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientId"`
	// ClientSecretFile: Datei mit dem Client-Secret (leer = öffentlicher
	// Client nur mit PKCE).
	ClientSecretFile string   `json:"clientSecretFile"`
	Scopes           []string `json:"scopes"`
	// UsernameClaim: Claim für den Benutzernamen neuer Admins
	// (Standard: preferred_username).
	UsernameClaim string `json:"usernameClaim"`
	// GroupsClaim: Claim mit den Gruppen (Standard: groups). Bei Entra ID
	// enthält er die Objekt-IDs der Gruppen.
	GroupsClaim string `json:"groupsClaim"`
	// AllowedGroups: Nur Mitglieder dieser Gruppen dürfen sich anmelden
	// bzw. werden automatisch als Admin angelegt. Pflichtfeld, weil es nur
	// eine Rolle mit Vollzugriff gibt.
	AllowedGroups []string `json:"allowedGroups"`
	// CAFile: zusätzliches Root-Zertifikat (PEM), falls der Anbieter ein
	// internes Zertifikat nutzt.
	CAFile string `json:"caFile"`

	ClientSecret string `json:"-"`
}

var providerID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// LoadOIDC liest EDGAR_OIDC_CONFIG_FILE (JSON: {"providers":[...]}).
// Ohne Datei ist SSO aus und nur die lokale Anmeldung möglich.
func LoadOIDC(path string) ([]OIDCProvider, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("OIDC-Konfiguration: %w", err)
	}
	var f struct {
		Providers []OIDCProvider `json:"providers"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("OIDC-Konfiguration ungültig: %w", err)
	}
	var errs []error
	seen := map[string]bool{}
	for i := range f.Providers {
		p := &f.Providers[i]
		pfx := fmt.Sprintf("OIDC-Anbieter %d (%s): ", i+1, p.ID)
		if !providerID.MatchString(p.ID) || seen[p.ID] {
			errs = append(errs, errors.New(pfx+"id fehlt, ist doppelt oder ungültig (a-z, 0-9, -)"))
		}
		seen[p.ID] = true
		if u, err := url.Parse(p.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, errors.New(pfx+"issuer muss eine https-Adresse sein"))
		}
		if p.ClientID == "" {
			errs = append(errs, errors.New(pfx+"clientId fehlt"))
		}
		if len(p.AllowedGroups) == 0 {
			errs = append(errs, errors.New(pfx+"allowedGroups ist Pflicht (sonst könnte jeder Benutzer des Anbieters Admin werden)"))
		}
		if p.Name == "" {
			p.Name = p.ID
		}
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"openid", "profile", "email", "groups"}
		}
		if p.UsernameClaim == "" {
			p.UsernameClaim = "preferred_username"
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		if p.ClientSecretFile != "" {
			s, err := os.ReadFile(p.ClientSecretFile)
			if err != nil {
				errs = append(errs, errors.New(pfx+"clientSecretFile nicht lesbar"))
			}
			p.ClientSecret = strings.TrimSpace(string(s))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return f.Providers, nil
}
