package osd

import (
	"crypto/rand"
	"crypto/sha512"
	"strconv"
	"strings"
)

// SHA-512-crypt ("$6$", Spezifikation von Ulrich Drepper) für Kennwort-Hashes
// in Debian-Preseed und Ubuntu-autoinstall: Die Antwortdatei enthält so nie
// das Kennwort im Klartext.

const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// SHA512Crypt berechnet den Hash; rounds 0 = Standard (5000, ohne Angabe).
func SHA512Crypt(password, salt string, rounds int) string {
	explicit := rounds != 0
	if rounds == 0 {
		rounds = 5000
	}
	rounds = max(1000, min(rounds, 999999999))
	if len(salt) > 16 {
		salt = salt[:16]
	}
	pw, s := []byte(password), []byte(salt)

	b := sha512.New()
	b.Write(pw)
	b.Write(s)
	b.Write(pw)
	db := b.Sum(nil)

	a := sha512.New()
	a.Write(pw)
	a.Write(s)
	i := len(pw)
	for ; i > 64; i -= 64 {
		a.Write(db)
	}
	a.Write(db[:i])
	for i = len(pw); i > 0; i >>= 1 {
		if i&1 != 0 {
			a.Write(db)
		} else {
			a.Write(pw)
		}
	}
	da := a.Sum(nil)

	dp := sha512.New()
	for range len(pw) {
		dp.Write(pw)
	}
	p := repeat(dp.Sum(nil), len(pw))

	ds := sha512.New()
	for range 16 + int(da[0]) {
		ds.Write(s)
	}
	sb := repeat(ds.Sum(nil), len(s))

	c := da
	for r := 0; r < rounds; r++ {
		h := sha512.New()
		if r&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if r%3 != 0 {
			h.Write(sb)
		}
		if r%7 != 0 {
			h.Write(p)
		}
		if r&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$6$")
	if explicit {
		out.WriteString("rounds=" + strconv.Itoa(rounds) + "$")
	}
	out.WriteString(salt)
	out.WriteByte('$')
	enc := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for ; n > 0; n-- {
			out.WriteByte(itoa64[w&0x3f])
			w >>= 6
		}
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51},
		{31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	for _, o := range order {
		enc(c[o[0]], c[o[1]], c[o[2]], 4)
	}
	enc(0, 0, c[63], 2)
	return out.String()
}

func repeat(src []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, src[:min(len(src), n-len(out))]...)
	}
	return out
}

// HashPassword erzeugt einen $6$-Hash mit zufälligem Salz und 100 000 Runden.
func HashPassword(pw string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	salt := make([]byte, 16)
	for i, x := range b {
		salt[i] = itoa64[int(x)%64]
	}
	return SHA512Crypt(pw, string(salt), 100000)
}

// RandomPassword: 20 Zeichen ohne verwechselbare Zeichen, mit Ziffer und Sonderzeichen.
func RandomPassword() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	const special = "-_.!+"
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	out := make([]byte, 20)
	for i, x := range b {
		out[i] = alpha[int(x)%len(alpha)]
	}
	out[5] = special[int(b[5])%len(special)]
	out[12] = "23456789"[int(b[12])%8]
	out[17] = special[int(b[17])%len(special)]
	return string(out)
}
