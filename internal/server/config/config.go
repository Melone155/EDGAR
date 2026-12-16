// Package config liest die Server-Konfiguration aus Umgebungsvariablen.
//
// Geheimnisse werden NICHT direkt in Variablen erwartet, sondern als Datei
// (Docker-Secrets): Für jede Variable X mit Geheimnis gibt es X_FILE.
package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/release"
	"github.com/Melone155/EDGAR/internal/server/agentpkg"
)

type Config struct {
	// HTTPAddr: Adresse für Weboberfläche und API (hinter dem Reverse Proxy).
	HTTPAddr string
	// PublicURL: Adresse, unter der Admins die Plattform aufrufen
	// (z. B. https://edgar.example.com). Wird für OIDC und Cookies gebraucht.
	PublicURL *url.URL
	// DatabaseURL: PostgreSQL-Verbindung (Passwort aus EDGAR_DB_PASSWORD_FILE).
	DatabaseURL string
	// MasterKey: 32 Byte, verschlüsselt Geheimnisse in der Datenbank
	// (z. B. TOTP-Schlüssel). Aus EDGAR_MASTER_KEY_FILE (Base64).
	MasterKey []byte
	// TrustedProxies: nur von diesen Adressen wird X-Forwarded-For geglaubt.
	TrustedProxies []netip.Prefix
	LogLevel       slog.Level
	// SessionTTL: maximale Lebensdauer einer Sitzung; IdleTimeout: Abmeldung
	// nach Inaktivität.
	SessionTTL  time.Duration
	IdleTimeout time.Duration
	// OIDCProviders: SSO-Anbieter aus EDGAR_OIDC_CONFIG_FILE (leer = kein SSO).
	OIDCProviders []OIDCProvider

	// AgentAddr: Adresse des Agent-Ports (TLS, Gerätezertifikate).
	AgentAddr string
	// AgentHosts: DNS-Namen/IPs, unter denen Agenten den Server erreichen
	// (landen im Server-Zertifikat des Agent-Ports).
	AgentHosts []string
	// AgentURL: Adresse, die in die Bootstrap-Datei der Agenten kommt.
	AgentURL string

	// DataDir: beschreibbares Verzeichnis (Agent-Versionen, später Repository).
	DataDir string
	// AgentPackagesDir: mitgelieferte Installationspakete (EDGAR_AGENT_PACKAGES_DIR).
	AgentPackagesDir string
	// UpdateKeys: öffentliche Schlüssel, mit denen Agent-Versionen signiert
	// sein müssen (EDGAR_UPDATE_PUBLIC_KEYS, Base64, kommagetrennt).
	UpdateKeys []ed25519.PublicKey

	// NVDAPIKey: optionaler API-Schlüssel der NVD (EDGAR_NVD_API_KEY_FILE),
	// erlaubt schnelleres Laden der Schwachstellen für Drittsoftware.
	NVDAPIKey string
}

// Load liest die Konfiguration. getenv ist für Tests austauschbar.
func Load(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	var errs []error
	c := &Config{
		HTTPAddr:    def(getenv("EDGAR_HTTP_ADDR"), ":8080"),
		SessionTTL:  12 * time.Hour,
		IdleTimeout: 30 * time.Minute,
	}

	pub := def(getenv("EDGAR_PUBLIC_URL"), "http://localhost:8080")
	u, err := url.Parse(pub)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("EDGAR_PUBLIC_URL ungültig: %q", pub))
	} else {
		u.Path = strings.TrimRight(u.Path, "/")
		c.PublicURL = u
	}

	dbURL := getenv("EDGAR_DB_URL")
	if dbURL == "" {
		errs = append(errs, errors.New("EDGAR_DB_URL fehlt"))
	} else if pw, err := secret(getenv, "EDGAR_DB_PASSWORD"); err != nil {
		errs = append(errs, err)
	} else {
		dbURL, err = withPassword(dbURL, pw)
		if err != nil {
			errs = append(errs, err)
		}
		c.DatabaseURL = dbURL
	}

	if mk, err := secret(getenv, "EDGAR_MASTER_KEY"); err != nil {
		errs = append(errs, err)
	} else if mk == "" {
		errs = append(errs, errors.New("EDGAR_MASTER_KEY_FILE fehlt (32 Byte, Base64)"))
	} else if key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(mk)); err != nil || len(key) != 32 {
		errs = append(errs, errors.New("Master-Key muss 32 Byte (Base64) lang sein"))
	} else {
		c.MasterKey = key
	}

	for _, s := range strings.Split(getenv("EDGAR_TRUSTED_PROXIES"), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if a, err2 := netip.ParseAddr(s); err2 == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				errs = append(errs, fmt.Errorf("EDGAR_TRUSTED_PROXIES: %q ungültig", s))
				continue
			}
		}
		c.TrustedProxies = append(c.TrustedProxies, p.Masked())
	}

	switch strings.ToLower(def(getenv("EDGAR_LOG_LEVEL"), "info")) {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		errs = append(errs, errors.New("EDGAR_LOG_LEVEL: debug|info|warn|error"))
	}

	c.AgentAddr = def(getenv("EDGAR_AGENT_ADDR"), ":8443")
	for _, h := range strings.Split(getenv("EDGAR_AGENT_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			c.AgentHosts = append(c.AgentHosts, h)
		}
	}
	if len(c.AgentHosts) == 0 && c.PublicURL != nil {
		c.AgentHosts = []string{c.PublicURL.Hostname()}
	}
	c.AgentURL = getenv("EDGAR_AGENT_URL")
	if c.AgentURL == "" && len(c.AgentHosts) > 0 {
		c.AgentURL = "https://" + c.AgentHosts[0] + ":8443"
	}
	if u, err := url.Parse(c.AgentURL); c.AgentURL != "" && (err != nil || u.Scheme != "https") {
		errs = append(errs, errors.New("EDGAR_AGENT_URL muss eine https-Adresse sein"))
	}

	c.DataDir = def(getenv("EDGAR_DATA_DIR"), "/var/lib/edgar")
	c.AgentPackagesDir = def(getenv("EDGAR_AGENT_PACKAGES_DIR"), agentpkg.DefaultDir)
	if keys, err := release.ParseKeys(getenv("EDGAR_UPDATE_PUBLIC_KEYS")); err != nil {
		errs = append(errs, fmt.Errorf("EDGAR_UPDATE_PUBLIC_KEYS: %w", err))
	} else {
		c.UpdateKeys = keys
	}

	if k, err := secret(getenv, "EDGAR_NVD_API_KEY"); err != nil {
		errs = append(errs, err)
	} else {
		c.NVDAPIKey = strings.TrimSpace(k)
	}

	if p, err := LoadOIDC(getenv("EDGAR_OIDC_CONFIG_FILE")); err != nil {
		errs = append(errs, err)
	} else {
		c.OIDCProviders = p
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c, nil
}

// SecureCookies: Cookies nur über HTTPS senden, wenn die öffentliche
// Adresse HTTPS ist (Normalfall hinter dem Reverse Proxy).
func (c *Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// secret liest NAME_FILE (bevorzugt). NAME direkt ist nur für Entwicklung
// erlaubt und wird mit Warnung akzeptiert.
func secret(getenv func(string) string, name string) (string, error) {
	if f := getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE nicht lesbar: %w", name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	if v := getenv(name); v != "" {
		slog.Warn("Geheimnis direkt aus Umgebungsvariable gelesen, bitte *_FILE verwenden", "variable", name)
		return v, nil
	}
	return "", nil
}

func withPassword(dbURL, pw string) (string, error) {
	if pw == "" {
		return dbURL, nil
	}
	u, err := url.Parse(dbURL)
	if err != nil || u.User == nil {
		return "", errors.New("EDGAR_DB_URL muss die Form postgres://benutzer@host:5432/db haben")
	}
	u.User = url.UserPassword(u.User.Username(), pw)
	return u.String(), nil
}
