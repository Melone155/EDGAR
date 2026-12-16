package main

import (
	"errors"

	"github.com/zalando/go-keyring"
)

// keychain speichert Sitzungen im Schlüsselbund des Betriebssystems:
// Windows-Anmeldeinformationsverwaltung bzw. macOS-Schlüsselbund.
type keychain struct{}

const keychainService = "EDGAR Admin-Client"

func (keychain) Get(id string) (string, error) {
	v, err := keyring.Get(keychainService, id)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", nil
	}
	return v, err
}

func (keychain) Set(id, v string) error { return keyring.Set(keychainService, id, v) }

func (keychain) Delete(id string) error {
	err := keyring.Delete(keychainService, id)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}
