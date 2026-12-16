// Package crypt bündelt die symmetrische Kryptografie des Servers.
//
// Aus dem Master-Key (32 Byte, Docker-Secret) werden pro Zweck eigene
// Schlüssel abgeleitet, damit ein Schlüssel nie für zwei Zwecke dient.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Zwecke für abgeleitete Schlüssel. Nie ändern, sonst sind Daten unlesbar.
const (
	PurposeTOTP       = "edgar/totp-secret/v1"
	PurposeAuditChain = "edgar/audit-chain/v1"
	PurposeOIDCState  = "edgar/oidc-state/v1"
	PurposeCAKey      = "edgar/pki-ca-key/v1"
	PurposeJobKey     = "edgar/job-signing-key/v1"
	// PurposeBitLockerKEK verschlüsselt die Datenschlüssel (DEK) der BitLocker-Wiederherstellungsschlüssel.
	PurposeBitLockerKEK = "edgar/bitlocker-kek/v1"
	// PurposeOSDSecrets verschlüsselt Token, Kennwörter und Domänenbeitritts-Daten je OS-Installation.
	PurposeOSDSecrets = "edgar/osd-secrets/v1"
	// PurposeSSHKey verschlüsselt die SSH-Client-Schlüssel der agentlosen Geräte.
	PurposeSSHKey = "edgar/ssh-client-key/v1"
)

// Derive leitet per HKDF-SHA256 einen 32-Byte-Schlüssel für purpose ab.
func Derive(master []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, master, nil, purpose, 32)
	if err != nil {
		panic(err) // nur bei ungültiger Länge möglich
	}
	return k
}

// Box verschlüsselt kleine Geheimnisse mit AES-256-GCM.
type Box struct{ aead cipher.AEAD }

func NewBox(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal liefert nonce||ciphertext. aad bindet den Geheimtext an einen
// Kontext (z. B. Benutzer-ID), damit er nicht in einen anderen Datensatz
// kopiert werden kann.
func (b *Box) Seal(plain, aad []byte) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return b.aead.Seal(nonce, nonce, plain, aad)
}

func (b *Box) Open(sealed, aad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("Geheimtext zu kurz")
	}
	return b.aead.Open(nil, sealed[:n], sealed[n:], aad)
}
