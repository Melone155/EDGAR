// Package release beschreibt signierte Agent-Versionen.
//
// Eine Version besteht aus der Installationsdatei (z. B. MSI) und einem
// signierten Manifest. Signiert wird offline mit einem Ed25519-Schlüssel
// (Werkzeug: cmd/edgar-release). Der Agent kennt die öffentlichen
// Schlüssel fest eingebaut und installiert nur, was damit signiert ist –
// auch ein kompromittierter Server kann so keine fremde Software verteilen.
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Manifest beschreibt eine Installationsdatei.
type Manifest struct {
	Product string    `json:"product"` // immer "edgar-agent"
	Version string    `json:"version"` // x.y.z
	OS      string    `json:"os"`      // windows | linux | darwin
	Arch    string    `json:"arch"`    // amd64 | arm64
	Format  string    `json:"format"`  // msi | deb | pkg
	File    string    `json:"file"`    // Dateiname
	SHA256  string    `json:"sha256"`  // hex
	Size    int64     `json:"size"`
	Created time.Time `json:"created"`
}

const Product = "edgar-agent"

// Signed ist die übertragene Form: Payload = exakte Manifest-Bytes, die
// signiert wurden (keine erneute Serialisierung vor der Prüfung).
type Signed struct {
	Payload   string `json:"payload"`   // Base64 der Manifest-JSON-Bytes
	Signature string `json:"signature"` // Base64 der Ed25519-Signatur
	KeyID     string `json:"keyId"`     // erste 8 Byte des öffentlichen Schlüssels (hex), nur zur Anzeige
}

// Sign signiert ein Manifest.
func Sign(m Manifest, priv ed25519.PrivateKey) (*Signed, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Signed{
		Payload:   base64.StdEncoding.EncodeToString(b),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b)),
		KeyID:     KeyID(pub),
	}, nil
}

// KeyID ist eine kurze Kennung eines öffentlichen Schlüssels.
func KeyID(pub ed25519.PublicKey) string { return fmt.Sprintf("%x", []byte(pub)[:8]) }

// ErrSignature: Signatur passt zu keinem vertrauenswürdigen Schlüssel.
var ErrSignature = errors.New("Signatur ungültig oder Schlüssel nicht vertrauenswürdig")

// Verify prüft die Signatur gegen die vertrauenswürdigen Schlüssel und
// liefert das Manifest.
func Verify(s Signed, trusted []ed25519.PublicKey) (*Manifest, error) {
	if len(trusted) == 0 {
		return nil, errors.New("keine vertrauenswürdigen Update-Schlüssel konfiguriert")
	}
	payload, err1 := base64.StdEncoding.DecodeString(s.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(s.Signature)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize || len(payload) > 16<<10 {
		return nil, ErrSignature
	}
	ok := false
	for _, k := range trusted {
		if ed25519.Verify(k, payload, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, ErrSignature
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, ErrSignature
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// ErrInvalid: Manifest-Felder ungültig.
var ErrInvalid = errors.New("Manifest ungültig")

// Validate prüft die Felder.
func (m Manifest) Validate() error {
	if err := m.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

func (m Manifest) validate() error {
	switch {
	case m.Product != Product:
		return errors.New("Manifest: falsches Produkt")
	case ParseVersion(m.Version) == nil:
		return errors.New("Manifest: Version muss x.y.z sein")
	case m.OS != "windows" && m.OS != "linux" && m.OS != "darwin":
		return errors.New("Manifest: unbekanntes Betriebssystem")
	case m.Arch != "amd64" && m.Arch != "arm64":
		return errors.New("Manifest: unbekannte Architektur")
	case m.Format != "msi" && m.Format != "deb" && m.Format != "pkg":
		return errors.New("Manifest: unbekanntes Format")
	case len(m.SHA256) != 64 || strings.Trim(strings.ToLower(m.SHA256), "0123456789abcdef") != "":
		return errors.New("Manifest: SHA-256 ungültig")
	case m.Size <= 0 || m.Size > 1<<30:
		return errors.New("Manifest: Größe ungültig")
	case m.File == "" || strings.ContainsAny(m.File, `/\:`) || len(m.File) > 200:
		return errors.New("Manifest: Dateiname ungültig")
	}
	return nil
}

// ParseKeys liest kommagetrennte Base64-Schlüssel (32 Byte).
func ParseKeys(s string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ungültiger öffentlicher Schlüssel %q", p)
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

// ParseVersion zerlegt "x.y.z" (optional mit führendem v und Anhang
// "-…"); nil bei ungültiger Angabe.
func ParseVersion(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1_000_000 {
			return nil
		}
		out[i] = n
	}
	return out
}

// Newer meldet, ob a neuer als b ist. Unlesbare Versionen gelten als 0.0.0.
func Newer(a, b string) bool {
	pa, pb := ParseVersion(a), ParseVersion(b)
	if pa == nil {
		return false
	}
	if pb == nil {
		pb = []int{0, 0, 0}
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}
