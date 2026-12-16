package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundtrip(t *testing.T) {
	h, err := HashPassword("korrekt-pferd-batterie")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("Format: %s", h)
	}
	if ok, rehash, err := VerifyPassword("korrekt-pferd-batterie", h); err != nil || !ok || rehash {
		t.Fatalf("richtig: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, _ := VerifyPassword("falsch", h); ok {
		t.Fatal("falsches Passwort akzeptiert")
	}
	h2, _ := HashPassword("korrekt-pferd-batterie")
	if h == h2 {
		t.Fatal("gleiches Salz bei zwei Hashes")
	}
}

func TestWeakParamsNeedRehash(t *testing.T) {
	h, _ := hashWith("geheimgeheim1", argonParams{memoryKiB: 8 * 1024, time: 1, threads: 1, keyLen: 32, saltLen: 16})
	ok, rehash, err := VerifyPassword("geheimgeheim1", h)
	if err != nil || !ok || !rehash {
		t.Fatalf("ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

func TestRejectsMalformedHash(t *testing.T) {
	for _, h := range []string{"", "klartext", "$argon2i$v=19$m=1,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=x$a$b"} {
		if _, _, err := VerifyPassword("x", h); err == nil {
			t.Errorf("akzeptiert: %q", h)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if CheckPasswordPolicy("kurz", "") != ErrPasswordPolicy {
		t.Error("kurzes Passwort akzeptiert")
	}
	if err := CheckPasswordPolicy("äöüßéäöüßéäö", ""); err != nil { // 12 Zeichen, zählt Runen
		t.Errorf("12 Umlaute abgelehnt: %v", err)
	}
	for _, ok := range []string{"ein-langes-passwort-1", "Pferd Batterie Klammer", "Sommer im Harz 2026"} {
		if err := CheckPasswordPolicy(ok, "anna"); err != nil {
			t.Errorf("%q abgelehnt: %v", ok, err)
		}
	}
	for _, weak := range []string{"ääääääääääää", "123456789012", "Sommer2026!!!", "Passwort1234", "QWERTZ123456", "Frühling2026!", "anna-mein-konto", "abcabcabcabc"} {
		if CheckPasswordPolicy(weak, "Anna") != ErrPasswordWeak {
			t.Errorf("%q akzeptiert", weak)
		}
	}
}

// Testvektoren aus RFC 6238, Anhang B (SHA-1, 8 Stellen).
func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	cases := map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	}
	for ts, want := range cases {
		if got := totpAt(secret, uint64(ts)/30, 8); got != want {
			t.Errorf("t=%d: %s, erwartet %s", ts, got, want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_700_000_000, 0)
	code := totpAt(secret, uint64(now.Unix())/30, 6)
	if _, ok := VerifyTOTP(secret, code, now); !ok {
		t.Fatal("aktueller Code abgelehnt")
	}
	if _, ok := VerifyTOTP(secret, code[:3]+" "+code[3:], now.Add(30*time.Second)); !ok {
		t.Fatal("Code mit Leerzeichen / ein Schritt Abweichung abgelehnt")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(90*time.Second)); ok {
		t.Fatal("zu alter Code akzeptiert")
	}
	if _, ok := VerifyTOTP(secret, "12345", now); ok {
		t.Fatal("5-stelliger Code akzeptiert")
	}
}

func TestTOTPURI(t *testing.T) {
	u := TOTPURI([]byte("12345678901234567890"), "EDGAR", "anna")
	if !strings.HasPrefix(u, "otpauth://totp/EDGAR:anna?") || !strings.Contains(u, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Fatalf("URI: %s", u)
	}
}
