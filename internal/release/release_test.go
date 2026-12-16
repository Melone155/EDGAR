package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func manifest() Manifest {
	return Manifest{Product: Product, Version: "1.2.3", OS: "windows", Arch: "amd64", Format: "msi",
		File: "edgar-agent-1.2.3-x64.msi", SHA256: strings.Repeat("ab", 32), Size: 1234, Created: time.Now().UTC()}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := Sign(manifest(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := Verify(*s, []ed25519.PublicKey{otherPub, pub}); err != nil || m.Version != "1.2.3" {
		t.Fatalf("gültige Signatur abgelehnt: %v", err)
	}
	if _, err := Verify(*s, []ed25519.PublicKey{otherPub}); err != ErrSignature {
		t.Fatalf("fremder Schlüssel akzeptiert: %v", err)
	}
	// Manifest nachträglich verändern (z. B. andere Prüfsumme) -> abgelehnt
	raw, _ := base64.StdEncoding.DecodeString(s.Payload)
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["sha256"] = strings.Repeat("cd", 32)
	b, _ := json.Marshal(m)
	tampered := *s
	tampered.Payload = base64.StdEncoding.EncodeToString(b)
	if _, err := Verify(tampered, []ed25519.PublicKey{pub}); err != ErrSignature {
		t.Fatalf("verändertes Manifest akzeptiert: %v", err)
	}
	// Mit anderem Schlüssel signiert -> abgelehnt
	s2, _ := Sign(manifest(), otherPriv)
	if _, err := Verify(*s2, []ed25519.PublicKey{pub}); err != ErrSignature {
		t.Fatal("Signatur eines fremden Schlüssels akzeptiert")
	}
}

func TestValidate(t *testing.T) {
	bad := []func(*Manifest){
		func(m *Manifest) { m.Version = "1.2" },
		func(m *Manifest) { m.File = `..\evil.msi` },
		func(m *Manifest) { m.SHA256 = "xyz" },
		func(m *Manifest) { m.OS = "beos" },
		func(m *Manifest) { m.Product = "anderes" },
		func(m *Manifest) { m.Size = 0 },
	}
	for i, f := range bad {
		m := manifest()
		f(&m)
		if m.Validate() == nil {
			t.Errorf("Fall %d akzeptiert", i)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.2.4", "1.2.3", true}, {"1.10.0", "1.9.9", true}, {"2.0.0", "1.99.99", true},
		{"1.2.3", "1.2.3", false}, {"1.2.2", "1.2.3", false},
		{"0.1.5", "0.0.0-dev", true}, {"unsinn", "1.0.0", false}, {"v1.0.1", "1.0.0", true},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestParseKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k := base64.StdEncoding.EncodeToString(pub)
	keys, err := ParseKeys(" " + k + " , " + k)
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v %d", err, len(keys))
	}
	if _, err := ParseKeys("kurz"); err == nil {
		t.Fatal("ungültiger Schlüssel akzeptiert")
	}
}
