// Package security verwaltet den Sicherheitsstatus der Geräte (Defender,
// Verschlüsselung) und hinterlegt BitLocker-Wiederherstellungsschlüssel.
package security

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var (
	guidRE     = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	recoveryRE = regexp.MustCompile(`^\d{6}(-\d{6}){7}$`)
)

// NormalizeProtectorID: "{abcd…}" -> "ABCD…" (BitLocker zeigt die ID mit Klammern).
func NormalizeProtectorID(id string) (string, bool) {
	id = strings.ToUpper(strings.Trim(strings.TrimSpace(id), "{}"))
	return id, guidRE.MatchString(id)
}

// ErrBadRecoveryPassword: das Kennwort hat nicht das BitLocker-Format.
var ErrBadRecoveryPassword = errors.New("Wiederherstellungskennwort ungültig")

// CheckRecoveryPassword prüft das Format eines BitLocker-Wiederherstellungs-
// kennworts: 8 Blöcke mit je 6 Ziffern; jeder Block ist durch 11 teilbar und
// kleiner als 720896 (= 65536 × 11), denn er kodiert 16 Bit des Schlüssels.
// So werden Tipp- und Übertragungsfehler vor dem Speichern erkannt.
func CheckRecoveryPassword(pw string) (string, error) {
	pw = strings.TrimSpace(pw)
	if !recoveryRE.MatchString(pw) {
		return "", ErrBadRecoveryPassword
	}
	for _, b := range strings.Split(pw, "-") {
		n, _ := strconv.Atoi(b)
		if n%11 != 0 || n >= 720896 {
			return "", ErrBadRecoveryPassword
		}
	}
	return pw, nil
}
