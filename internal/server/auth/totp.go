package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP nach RFC 6238 mit den Parametern, die alle gängigen
// Authenticator-Apps verstehen: SHA-1, 6 Stellen, 30 Sekunden.
const (
	totpDigits = 6
	totpPeriod = 30
	// totpSkew: ein Zeitschritt Toleranz vor/zurück (Uhrabweichung).
	totpSkew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret erzeugt einen zufälligen 160-Bit-Schlüssel.
func NewTOTPSecret() ([]byte, error) {
	s := make([]byte, 20)
	_, err := rand.Read(s)
	return s, err
}

// TOTPSecretText ist der Schlüssel zum Abtippen in eine App.
func TOTPSecretText(secret []byte) string { return b32.EncodeToString(secret) }

// TOTPURI liefert die otpauth://-Adresse für den QR-Code.
func TOTPURI(secret []byte, issuer, account string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", TOTPSecretText(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// totpAt berechnet den Code für einen Zeitschritt (RFC 4226, Abschnitt 5.3).
func totpAt(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// VerifyTOTP prüft einen Code und liefert den verwendeten Zeitschritt.
// Der Aufrufer muss den Zeitschritt speichern und Codes mit einem
// Zeitschritt <= dem zuletzt verwendeten ablehnen (Schutz gegen
// Wiederverwendung eines abgefangenen Codes).
func VerifyTOTP(secret []byte, code string, now time.Time) (step uint64, ok bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := uint64(now.Unix()) / totpPeriod
	for d := -totpSkew; d <= totpSkew; d++ {
		s := cur + uint64(d)
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, s, totpDigits)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}
