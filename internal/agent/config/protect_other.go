//go:build !windows

package config

import "os"

// Unter Linux/macOS schützt das Datenverzeichnis (0700, root) den Schlüssel.
// (macOS-Keychain kann später ergänzt werden.)
func protectKey(der []byte) ([]byte, error) { return der, nil }
func unprotectKey(b []byte) ([]byte, error) { return b, nil }

// secureDir: Der Ordner darüber gehört root, andere können hier nichts vorab anlegen.
func secureDir(dir string) ([]string, error) { return nil, os.MkdirAll(dir, 0o700) }
