// Package config hält den dauerhaften Zustand des Agenten.
//
// Dateien im Datenverzeichnis (nur SYSTEM/root):
//
//	bootstrap.json  Server-Adresse + CA-Zertifikat (aus dem Installationspaket)
//	state.json      Geräte-ID nach erfolgreicher Registrierung
//	device.key      privater Schlüssel (Windows: per DPAPI geschützt, siehe keystore_*.go)
//	device.crt      Gerätezertifikat
package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Bootstrap kommt mit dem Installationspaket bzw. aus der Oberfläche.
type Bootstrap struct {
	// ServerURL des Agent-Ports, z. B. https://edgar-agent.example.com:8443
	ServerURL string `json:"serverUrl"`
	// CA: PEM der Geräte-CA. Der Agent vertraut für den Agent-Kanal
	// ausschließlich dieser CA.
	CA string `json:"ca"`
}

type State struct {
	DeviceID   string    `json:"deviceId"`
	EnrolledAt time.Time `json:"enrolledAt"`
	// JobKey: öffentlicher Auftragsschlüssel des Servers (Base64), bei der
	// Registrierung gemerkt; andere Schlüssel werden nicht akzeptiert.
	JobKey string `json:"jobKey,omitempty"`
}

// Store greift auf das Datenverzeichnis zu.
type Store struct {
	Dir string
	// SkipACL: Verzeichnisrechte nicht einschränken (nur für Tests als
	// normaler Benutzer; der Dienst läuft immer mit Einschränkung).
	SkipACL bool
}

// ErrNotEnrolled: Agent ist noch nicht registriert.
var ErrNotEnrolled = errors.New("Agent ist noch nicht registriert")

func (s *Store) path(name string) string { return filepath.Join(s.Dir, name) }

// Init legt das Datenverzeichnis mit eingeschränkten Rechten an.
func (s *Store) Init() error {
	_, err := s.Secure()
	return err
}

// Secure wie Init und nennt dazu Ordner und Dateien, die nicht vom Agenten
// stammten und deshalb beiseite geschoben oder gelöscht wurden. Muss laufen,
// bevor der Agent aus dem Verzeichnis liest oder hineinschreibt.
func (s *Store) Secure() (foreign []string, err error) {
	if s.SkipACL {
		return nil, os.MkdirAll(s.Dir, 0o700)
	}
	return secureDir(s.Dir)
}

func (s *Store) LoadBootstrap() (*Bootstrap, error) {
	var b Bootstrap
	if err := readJSON(s.path("bootstrap.json"), &b); err != nil {
		return nil, err
	}
	return &b, b.Validate()
}

func (s *Store) SaveBootstrap(b *Bootstrap) error {
	if err := b.Validate(); err != nil {
		return err
	}
	return writeJSON(s.path("bootstrap.json"), b)
}

// Validate prüft Adresse und CA.
func (b *Bootstrap) Validate() error {
	u, err := url.Parse(b.ServerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("serverUrl muss eine https-Adresse sein")
	}
	if _, err := parseCert(b.CA); err != nil {
		return fmt.Errorf("CA ungültig: %w", err)
	}
	return nil
}

// CAPool liefert einen Pool nur mit der Geräte-CA.
func (b *Bootstrap) CAPool() *x509.CertPool {
	p := x509.NewCertPool()
	c, _ := parseCert(b.CA)
	p.AddCert(c)
	return p
}

func (s *Store) LoadState() (*State, error) {
	var st State
	if err := readJSON(s.path("state.json"), &st); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	if st.DeviceID == "" {
		return nil, ErrNotEnrolled
	}
	return &st, nil
}

func (s *Store) SaveState(st *State) error { return writeJSON(s.path("state.json"), st) }

// NewKeyAndCSR erzeugt ein neues Schlüsselpaar und eine CSR. Der Schlüssel
// wird erst gespeichert, wenn das passende Zertifikat vorliegt (SaveIdentity).
func NewKeyAndCSR(hostname string) (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: hostname}}, key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// SaveIdentity speichert Schlüssel und Zertifikat (atomar je Datei).
func (s *Store) SaveIdentity(key *ecdsa.PrivateKey, certPEM string) error {
	cert, err := parseCert(certPEM)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return errors.New("Zertifikat passt nicht zum Schlüssel")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	protected, err := protectKey(der)
	if err != nil {
		return err
	}
	if err := writeFile(s.path("device.key"), protected); err != nil {
		return err
	}
	return writeFile(s.path("device.crt"), []byte(certPEM))
}

// Identity lädt Schlüssel und Zertifikat als TLS-Client-Zertifikat.
func (s *Store) Identity() (*tls.Certificate, *x509.Certificate, error) {
	protected, err := os.ReadFile(s.path("device.key"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, ErrNotEnrolled
		}
		return nil, nil, err
	}
	der, err := unprotectKey(protected)
	if err != nil {
		return nil, nil, fmt.Errorf("Geräteschlüssel nicht lesbar: %w", err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	certPEM, err := os.ReadFile(s.path("device.crt"))
	if err != nil {
		return nil, nil, err
	}
	cert, err := parseCert(string(certPEM))
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, cert, nil
}

func parseCert(p string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("kein PEM-Zertifikat")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, b)
}

// writeFile schreibt atomar (temporäre Datei + Umbenennen), damit ein
// Stromausfall keine halbe Datei hinterlässt.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
