// Package auth implementiert die Anmeldung der Administratoren:
// lokale Konten (Argon2id + TOTP) und SSO per OIDC.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id-Parameter nach OWASP-Empfehlung (m=64 MiB, t=3, p=2).
// Werden sie später erhöht, bleiben alte Hashes gültig (Parameter stehen im
// Hash) und werden bei der nächsten Anmeldung neu berechnet.
type argonParams struct {
	memoryKiB uint32
	time      uint32
	threads   uint8
	keyLen    uint32
	saltLen   int
}

var defaultArgon = argonParams{memoryKiB: 64 * 1024, time: 3, threads: 2, keyLen: 32, saltLen: 16}

// MinPasswordLen gilt für lokale Konten (NIST SP 800-63B: Länge vor Komplexität).
const MinPasswordLen = 12

// ErrPasswordPolicy wird bei zu schwachen Passwörtern geliefert.
var ErrPasswordPolicy = fmt.Errorf("Passwort muss mindestens %d Zeichen lang sein", MinPasswordLen)

// ErrPasswordWeak: lang genug, aber leicht zu erraten (ASVS 2.1.7).
var ErrPasswordWeak = errors.New("Passwort ist zu leicht zu erraten: kein Benutzername, kein häufiges Passwort, nicht nur Ziffern, mindestens 5 verschiedene Zeichen")

// ErrPasswordReuse: neues Passwort gleich dem bisherigen.
var ErrPasswordReuse = errors.New("neues Passwort muss sich vom alten unterscheiden")

// commonBases sind Wortstämme häufiger Passwörter. Besteht ein Passwort nach
// Entfernen von Ziffern und Sonderzeichen nur aus einem davon (z. B.
// „Sommer2026!!!“), gilt es als leicht zu erraten.
var commonBases = map[string]bool{
	"passwort": true, "password": true, "kennwort": true, "geheim": true, "secret": true,
	"qwertz": true, "qwerty": true, "qwertzuiop": true, "qwertyuiop": true, "asdfgh": true, "asdfghjkl": true, "yxcvbnm": true,
	"admin": true, "administrator": true, "root": true, "test": true, "abc": true, "abcdef": true, "abcdefgh": true,
	"welcome": true, "willkommen": true, "hallo": true, "letmein": true, "start": true, "changeme": true,
	"sommer": true, "winter": true, "fruehling": true, "herbst": true, "januar": true, "dezember": true,
	"edgar": true, "plattform": true, "firma": true, "bank": true, "sparkasse": true, "volksbank": true,
}

// CheckPasswordPolicy prüft die Mindestanforderungen (NIST SP 800-63B:
// Länge vor Komplexität, dazu eine Sperrliste leicht erratbarer Passwörter).
func CheckPasswordPolicy(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	if n < MinPasswordLen || n > 256 {
		return ErrPasswordPolicy
	}
	lower := strings.ToLower(pw)
	distinct := map[rune]bool{}
	var letters strings.Builder
	for _, r := range lower {
		distinct[r] = true
		if unicode.IsLetter(r) {
			letters.WriteRune(r)
		}
	}
	l := strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss").Replace(letters.String())
	switch {
	case len(distinct) < 5,
		l == "",
		commonBases[l],
		utf8.RuneCountInString(username) >= 3 && strings.Contains(lower, strings.ToLower(username)):
		return ErrPasswordWeak
	}
	return nil
}

// HashPassword liefert einen Hash im PHC-Format:
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>
func HashPassword(pw string) (string, error) {
	return hashWith(pw, defaultArgon)
}

func hashWith(pw string, p argonParams) (string, error) {
	salt := make([]byte, p.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, p.time, p.memoryKiB, p.threads, p.keyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.memoryKiB, p.time, p.threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword prüft pw gegen den gespeicherten Hash. needsRehash
// meldet, dass der Hash mit schwächeren als den aktuellen Parametern
// erzeugt wurde.
func VerifyPassword(pw, encoded string) (ok, needsRehash bool, err error) {
	p, salt, want, err := parsePHC(encoded)
	if err != nil {
		return false, false, err
	}
	got := argon2.IDKey([]byte(pw), salt, p.time, p.memoryKiB, p.threads, uint32(len(want)))
	ok = subtle.ConstantTimeCompare(got, want) == 1
	needsRehash = p.memoryKiB < defaultArgon.memoryKiB || p.time < defaultArgon.time
	return ok, needsRehash, nil
}

func parsePHC(s string) (argonParams, []byte, []byte, error) {
	var p argonParams
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return p, nil, nil, errors.New("unbekanntes Hash-Format")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return p, nil, nil, errors.New("unbekannte Argon2-Version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memoryKiB, &p.time, &p.threads); err != nil {
		return p, nil, nil, errors.New("ungültige Argon2-Parameter")
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) < 16 {
		return p, nil, nil, errors.New("ungültiger Hash")
	}
	return p, salt, key, nil
}

// dummyHash dient dazu, bei unbekannten Benutzernamen gleich lange zu
// rechnen wie bei bekannten (keine Benutzer-Erkennung über die Antwortzeit).
var dummyHash, _ = HashPassword("dummy-password-for-timing")

// BurnTime rechnet einen Hash, ohne ein Ergebnis zu nutzen.
func BurnTime(pw string) { _, _, _ = VerifyPassword(pw, dummyHash) }
