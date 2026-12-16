package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func writeSecret(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	c, err := Load(env(map[string]string{
		"EDGAR_PUBLIC_URL":       "https://edgar.example.com/",
		"EDGAR_DB_URL":           "postgres://edgar@postgres:5432/edgar?sslmode=disable",
		"EDGAR_DB_PASSWORD_FILE": writeSecret(t, "p@ss:wort/"),
		"EDGAR_MASTER_KEY_FILE":  writeSecret(t, key),
		"EDGAR_TRUSTED_PROXIES":  "192.0.2.0/24, 10.0.0.1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SecureCookies() || c.PublicURL.String() != "https://edgar.example.com" {
		t.Errorf("PublicURL: %v", c.PublicURL)
	}
	if !strings.Contains(c.DatabaseURL, "p%40ss%3Awort%2F@postgres") {
		t.Errorf("Passwort nicht korrekt eingesetzt: %s", c.DatabaseURL)
	}
	if len(c.TrustedProxies) != 2 || len(c.MasterKey) != 32 {
		t.Errorf("Proxies=%v Key=%d", c.TrustedProxies, len(c.MasterKey))
	}
}

func TestLoadCollectsAllErrors(t *testing.T) {
	_, err := Load(env(map[string]string{
		"EDGAR_PUBLIC_URL":      "ftp://x",
		"EDGAR_MASTER_KEY_FILE": writeSecret(t, "zu-kurz"),
		"EDGAR_LOG_LEVEL":       "laut",
	}))
	if err == nil {
		t.Fatal("kein Fehler")
	}
	for _, want := range []string{"PUBLIC_URL", "DB_URL", "Master-Key", "LOG_LEVEL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Fehlermeldung ohne %q: %v", want, err)
		}
	}
}
