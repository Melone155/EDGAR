//go:build darwin

package patch

import (
	"context"
	"errors"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// macOS ist zurückgestellt (ohne Apple Developer ID / MDM).
type System struct{}

func NewSystem() Platform { return System{} }

var errMac = errors.New("Update-Management für macOS ist zurückgestellt")

func (System) Scan(context.Context) (agentproto.UpdateScan, error) {
	return agentproto.UpdateScan{}, errMac
}
func (System) Install(context.Context, []string, func(string)) ([]agentproto.PatchResult, bool, error) {
	return nil, false, errMac
}
func (System) Apply(agentproto.UpdatePolicy) error { return nil }
func (System) Reboot(time.Duration, string) error  { return errMac }
