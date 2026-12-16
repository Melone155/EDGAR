// Package pki verwaltet die interne Geräte-CA.
//
// Die CA stellt aus:
//   - Gerätezertifikate (Client-Zertifikate der Agenten, 90 Tage)
//   - das Server-Zertifikat für den Agent-Port (1 Jahr, bei jedem Start neu)
//
// Agenten vertrauen ausschließlich dieser CA (Pinning); das Firmen- oder
// ein öffentliches Zertifikat am Reverse Proxy spielt für den Agent-Kanal
// keine Rolle.
package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/crypt"
)

const (
	caValidity     = 10 * 365 * 24 * time.Hour
	serverValidity = 365 * 24 * time.Hour
	// DeviceValidity: Gerätezertifikate werden ab RenewBefore vor Ablauf erneuert.
	DeviceValidity = 90 * 24 * time.Hour
	RenewBefore    = 30 * 24 * time.Hour
	clockSkew      = 5 * time.Minute
)

// CA ist die geladene Geräte-CA.
type CA struct {
	Cert    *x509.Certificate
	CertPEM string
	key     *ecdsa.PrivateKey
}

// LoadOrCreate lädt die CA oder legt sie beim allerersten Start an.
func LoadOrCreate(ctx context.Context, pool *pgxpool.Pool, masterKey []byte) (*CA, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeCAKey))
	if err != nil {
		return nil, err
	}
	var certPEM string
	var keyEnc []byte
	err = pool.QueryRow(ctx, "SELECT cert_pem, key_enc FROM pki_ca WHERE id = 1").Scan(&certPEM, &keyEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		ca, keyDER, err := newCA()
		if err != nil {
			return nil, err
		}
		// ON CONFLICT: Starten zwei Instanzen gleichzeitig, gewinnt eine;
		// danach wird von der Datenbank gelesen.
		if _, err := pool.Exec(ctx, "INSERT INTO pki_ca (id, cert_pem, key_enc) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
			ca.CertPEM, box.Seal(keyDER, []byte("pki_ca"))); err != nil {
			return nil, err
		}
		return LoadOrCreate(ctx, pool, masterKey)
	}
	if err != nil {
		return nil, err
	}
	keyDER, err := box.Open(keyEnc, []byte("pki_ca"))
	if err != nil {
		return nil, fmt.Errorf("CA-Schlüssel nicht lesbar (Master-Key geändert?): %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return nil, errors.New("CA-Zertifikat beschädigt")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, CertPEM: certPEM, key: key}, nil
}

func newCA() (*CA, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "EDGAR Geraete-CA", Organization: []string{"EDGAR"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return &CA{Cert: cert, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key: key}, keyDER, nil
}

// Fingerprint ist der SHA-256 des CA-Zertifikats (zur Anzeige/Prüfung).
func (ca *CA) Fingerprint() string {
	s := sha256.Sum256(ca.Cert.Raw)
	return hex.EncodeToString(s[:])
}

// Pool liefert einen CertPool nur mit dieser CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// ServerCert stellt das TLS-Zertifikat für den Agent-Port aus.
// hosts: DNS-Namen und/oder IP-Adressen, unter denen Agenten den Server erreichen.
func (ca *CA) ServerCert(hosts []string) (tls.Certificate, error) {
	if len(hosts) == 0 {
		return tls.Certificate{}, errors.New("keine Hostnamen für das Agent-Zertifikat")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: hosts[0], Organization: []string{"EDGAR"}},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(serverValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key}, nil
}

// IssuedCert beschreibt ein ausgestelltes Gerätezertifikat.
type IssuedCert struct {
	PEM       string
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// SignDevice prüft die CSR des Agenten und stellt ein Client-Zertifikat
// aus. CN = Geräte-ID; der Server ordnet Verbindungen ausschließlich über
// die Seriennummer bzw. CN zu, nicht über Angaben des Agenten.
func (ca *CA) SignDevice(csrPEM, deviceID string) (*IssuedCert, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("CSR fehlt oder ist kein PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CSR ungültig: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR-Signatur ungültig: %w", err)
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() {
			return nil, errors.New("nur ECDSA P-256/P-384 erlaubt")
		}
	default:
		return nil, errors.New("nur ECDSA-Schlüssel erlaubt")
	}
	now := time.Now()
	serial := randSerial()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: deviceID, Organization: []string{"EDGAR Geraet"}},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(DeviceValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return &IssuedCert{
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Serial:    SerialHex(serial),
		NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
	}, nil
}

// SerialHex formatiert eine Seriennummer einheitlich.
func SerialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}
