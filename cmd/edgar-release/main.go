// edgar-release signiert Agent-Versionen (offline, beim Release-Verantwortlichen).
//
//	edgar-release keygen --out <ordner>
//	    Erzeugt den Update-Signaturschlüssel. Der private Schlüssel
//	    (update-signing.key) bleibt offline (Tresor/USB-Stick). Der
//	    öffentliche Schlüssel wird beim Bauen in den Agenten eingebaut und
//	    in der Server-Konfiguration hinterlegt.
//
//	edgar-release sign --key update-signing.key --file edgar-agent-1.2.3-x64.msi --version 1.2.3
//	    Erzeugt <datei>.sig.json (Manifest + Signatur) zum Hochladen.
//
//	edgar-release verify --pub <base64> --file <datei> --sig <datei>.sig.json
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: edgar-release keygen|sign|verify (Details: siehe Quelltext-Kopf bzw. docs/agent-updates.md)")
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", ".", "Zielordner")
	_ = fs.Parse(args)
	path := filepath.Join(*out, "update-signing.key")
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s existiert bereits – wird nicht überschrieben", path)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(filepath.Join(*out, "update-signing.pub"), []byte(b64+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf(`Schlüssel erzeugt.
  Privat (OFFLINE aufbewahren, nie auf den Server): %s
  Öffentlich: %s
  Schlüssel-ID: %s

Den öffentlichen Schlüssel eintragen:
  - Server (.env):  EDGAR_UPDATE_PUBLIC_KEYS=%s
  - Agent-Build:    -ldflags "-X github.com/Melone155/EDGAR/internal/agent/update.TrustedKeys=%s"
                    (CI: Repository-Variable AGENT_UPDATE_PUBLIC_KEYS)
`, path, b64, release.KeyID(pub), b64, b64)
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("Schlüsseldatei ist kein PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("kein Ed25519-Schlüssel")
	}
	return priv, nil
}

func fileHash(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "privater Schlüssel (update-signing.key)")
	file := fs.String("file", "", "Installationsdatei (.msi/.deb/.pkg)")
	ver := fs.String("version", "", "Version x.y.z (muss zur Datei passen)")
	osName := fs.String("os", "windows", "windows|linux|darwin")
	arch := fs.String("arch", "amd64", "amd64|arm64")
	_ = fs.Parse(args)
	if *keyPath == "" || *file == "" || *ver == "" {
		return errors.New("--key, --file und --version sind Pflicht")
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	sum, size, err := fileHash(*file)
	if err != nil {
		return err
	}
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(*file)), ".")
	m := release.Manifest{Product: release.Product, Version: strings.TrimPrefix(*ver, "v"), OS: *osName, Arch: *arch, Format: format,
		File: filepath.Base(*file), SHA256: sum, Size: size, Created: time.Now().UTC().Truncate(time.Second)}
	s, err := release.Sign(m, priv)
	if err != nil {
		return err
	}
	out := *file + ".sig.json"
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	fmt.Printf("Signiert: %s\n  Version %s, %s/%s, %d Bytes, SHA-256 %s\n  Schlüssel-ID %s\n", out, m.Version, m.OS, m.Arch, m.Size, m.SHA256, s.KeyID)
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubs := fs.String("pub", "", "öffentliche(r) Schlüssel, Base64, kommagetrennt")
	file := fs.String("file", "", "Installationsdatei")
	sigPath := fs.String("sig", "", "Signaturdatei (.sig.json)")
	_ = fs.Parse(args)
	keys, err := release.ParseKeys(*pubs)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	var s release.Signed
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	m, err := release.Verify(s, keys)
	if err != nil {
		return err
	}
	sum, size, err := fileHash(*file)
	if err != nil {
		return err
	}
	if sum != m.SHA256 || size != m.Size {
		return errors.New("Datei passt nicht zum Manifest (Prüfsumme oder Größe abweichend)")
	}
	fmt.Printf("OK: %s %s (%s/%s) – Signatur und Prüfsumme gültig\n", m.Product, m.Version, m.OS, m.Arch)
	return nil
}
