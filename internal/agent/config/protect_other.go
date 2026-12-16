//go:build !windows

package config

// Unter Linux/macOS schützt das Datenverzeichnis (0700, root) den Schlüssel.
// (macOS-Keychain kann später ergänzt werden.)
func protectKey(der []byte) ([]byte, error) { return der, nil }
func unprotectKey(b []byte) ([]byte, error) { return b, nil }
func restrictDir(dir string) error          { return nil }
