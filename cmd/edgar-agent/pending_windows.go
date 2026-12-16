//go:build windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/Melone155/EDGAR/internal/agent/config"
)

// Vom MSI hinterlegte Registrierungsdaten (Schlüssel nur SYSTEM/Administratoren).
const pendingKey = `SOFTWARE\EDGAR\Agent`

// pendingEnrollment liest Bootstrap (Base64-JSON) und Token, die das MSI
// aus den Eigenschaften BOOTSTRAP und ENROLLTOKEN geschrieben hat.
func pendingEnrollment() (*config.Bootstrap, string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, pendingKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, "", errNoPending
	}
	defer k.Close()
	b64, _, _ := k.GetStringValue("Bootstrap")
	token, _, _ := k.GetStringValue("EnrollToken")
	if strings.TrimSpace(b64) == "" || strings.TrimSpace(token) == "" {
		pkg, _, _ := k.GetStringValue("Package")
		return parsePackageValue(pkg)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, "", errors.New("BOOTSTRAP ist kein gültiges Base64")
	}
	var boot config.Bootstrap
	if err := json.Unmarshal(raw, &boot); err != nil {
		return nil, "", errors.New("BOOTSTRAP enthält kein gültiges JSON")
	}
	return &boot, strings.TrimSpace(token), nil
}

// clearPendingToken entfernt das Token nach erfolgreicher Registrierung.
// Der Bootstrap bleibt stehen (kein Geheimnis, hilft bei Fehlersuche).
func clearPendingToken() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, pendingKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue("EnrollToken")
	_ = k.DeleteValue("Package")
}
