package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/config"
)

var errNoPending = errors.New("keine vorbereitete Registrierung")

var errNotEnrolled = errors.New("nicht registriert und keine Registrierungsdaten vom Installationspaket (BOOTSTRAP/ENROLLTOKEN)")

// ensureEnrolled: Ist der Agent noch nicht registriert, aber hat das
// Installationspaket Bootstrap und Token hinterlegt, registriert er sich
// selbst (mit Wiederholung, falls der Server noch nicht erreichbar ist).
func ensureEnrolled(ctx context.Context, log *slog.Logger) error {
	st := store()
	if _, err := st.LoadState(); err == nil {
		clearPendingToken() // z. B. nach einem Update mit einem Paket, das den Schlüssel enthält
		return nil
	} else if !errors.Is(err, config.ErrNotEnrolled) {
		return err
	}
	boot, token, err := pendingEnrollment()
	if err != nil {
		return err
	}
	if err := st.Init(); err != nil {
		return err
	}
	if err := st.SaveBootstrap(boot); err != nil {
		return err
	}
	wait := 30 * time.Second
	for {
		id, err := newClient(log).Enroll(ctx, token)
		if err == nil {
			clearPendingToken()
			log.Info("automatisch registriert", "geraet", id, "server", boot.ServerURL)
			return nil
		}
		log.Warn("automatische Registrierung fehlgeschlagen", "fehler", err, "naechster_versuch_s", int(wait.Seconds()))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		if wait < 30*time.Minute {
			wait *= 2
		}
	}
}

// pendingData: vorbereitete Registrierung, im .deb als enroll.json, im MSI als
// Base64 im Registrierungswert "Package".
type pendingData struct {
	Bootstrap string `json:"bootstrap"` // Base64 der bootstrap.json (wie BOOTSTRAP beim MSI)
	Token     string `json:"token"`
}

func parsePending(b []byte) (*config.Bootstrap, string, error) {
	var p pendingData
	if err := json.Unmarshal(b, &p); err != nil || strings.TrimSpace(p.Bootstrap) == "" || strings.TrimSpace(p.Token) == "" {
		return nil, "", errNoPending
	}
	boot, err := decodeBootstrap(p.Bootstrap)
	if err != nil {
		return nil, "", err
	}
	return boot, strings.TrimSpace(p.Token), nil
}

// packageSlot: Kennung und Füllzeichen im MSI (siehe internal/server/agentpkg).
const packageSlot = "EDGAR-PAKET:"

func parsePackageValue(v string) (*config.Bootstrap, string, error) {
	v, ok := strings.CutPrefix(v, packageSlot)
	if v = strings.TrimRight(v, "."); !ok || v == "" { // MSI ohne eingebaute Registrierung
		return nil, "", errNoPending
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, "", errors.New("Registrierungsdaten im MSI beschädigt")
	}
	return parsePending(raw)
}

// decodeBootstrap liest die Bootstrap-Daten in der Base64-Form, die die
// Oberfläche für MSI (BOOTSTRAP) und Linux (--bootstrap-b64) anzeigt.
func decodeBootstrap(b64 string) (*config.Bootstrap, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, errors.New("Bootstrap ist kein gültiges Base64")
	}
	var boot config.Bootstrap
	if err := json.Unmarshal(raw, &boot); err != nil {
		return nil, errors.New("Bootstrap enthält kein gültiges JSON")
	}
	return &boot, nil
}
