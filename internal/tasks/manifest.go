package tasks

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// FileRef ist eine für den Auftrag benötigte Repository-Datei.
type FileRef struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
}

// Manifest ist der signierte Auftrag für genau ein Gerät.
type Manifest struct {
	ExecutionID string            `json:"executionId"`
	DeviceID    string            `json:"deviceId"`
	TaskID      string            `json:"taskId"`
	TaskName    string            `json:"taskName"`
	Version     int               `json:"version"`
	Stage       string            `json:"stage"` // test | released
	Steps       []Step            `json:"steps"`
	Files       []FileRef         `json:"files"`
	Params      map[string]string `json:"params"` // Startwerte der Variablen
	Created     time.Time         `json:"created"`
	Expires     time.Time         `json:"expires"`
}

// Signed ist die übertragene Form (exakt die signierten Bytes).
type Signed struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// SignManifest signiert ein Manifest mit dem Auftragsschlüssel des Servers.
func SignManifest(m *Manifest, priv ed25519.PrivateKey) (Signed, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Payload: base64.StdEncoding.EncodeToString(b), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}, nil
}

var (
	ErrBadSignature = errors.New("Auftragssignatur ungültig")
	ErrWrongDevice  = errors.New("Auftrag ist für ein anderes Gerät bestimmt")
	ErrExpired      = errors.New("Auftrag ist abgelaufen")
)

// VerifyManifest prüft Signatur, Zielgerät und Ablaufzeit.
func VerifyManifest(s Signed, pub ed25519.PublicKey, deviceID string, now time.Time) (*Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("kein Auftragsschlüssel bekannt")
	}
	payload, err1 := base64.StdEncoding.DecodeString(s.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(s.Signature)
	if err1 != nil || err2 != nil || !ed25519.Verify(pub, payload, sig) {
		return nil, ErrBadSignature
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, ErrBadSignature
	}
	if m.DeviceID != deviceID {
		return nil, ErrWrongDevice
	}
	if now.After(m.Expires) {
		return nil, ErrExpired
	}
	return &m, nil
}
