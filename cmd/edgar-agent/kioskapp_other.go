//go:build !windows

package main

import (
	"context"
	"log/slog"
	"time"
)

const kioskDelay = 0

// showKioskAfterUpdate: Unter Linux läuft die Kiosk-App bei Updates weiter.
func showKioskAfterUpdate(context.Context, *slog.Logger, time.Duration, string) {}
