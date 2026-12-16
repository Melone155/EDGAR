//go:build linux

package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// System: apt (Debian/Ubuntu).
type System struct{}

func NewSystem() Platform { return System{} }

const (
	proxyConf   = "/etc/apt/apt.conf.d/90edgar-proxy"
	controlConf = "/etc/apt/apt.conf.d/52edgar-steuerung"
	rebootFile  = "/var/run/reboot-required"
)

func run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", "NEEDRESTART_MODE=a")
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("%s: Zeitlimit von %v überschritten", name, timeout)
	}
	return string(out), err
}

func rebootPending() bool { _, err := os.Stat(rebootFile); return err == nil }

func (System) Scan(ctx context.Context) (agentproto.UpdateScan, error) {
	if out, err := run(ctx, 15*time.Minute, "apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=600"); err != nil {
		return agentproto.UpdateScan{}, fmt.Errorf("apt-get update: %v %s", err, lastLines(out, 5))
	}
	out, err := run(ctx, 5*time.Minute, "apt", "list", "--upgradable")
	if err != nil {
		return agentproto.UpdateScan{}, fmt.Errorf("apt list: %v %s", err, lastLines(out, 5))
	}
	return agentproto.UpdateScan{Source: "apt", RebootPending: rebootPending(), Missing: ParseAptUpgradable(out)}, nil
}

func (System) Install(ctx context.Context, ids []string, logf func(string)) ([]agentproto.PatchResult, bool, error) {
	targets := make([]string, 0, len(ids))
	for _, id := range ids {
		pv, ok := AptTarget(id)
		if !ok {
			return nil, false, fmt.Errorf("ungültige Update-ID %q", id)
		}
		targets = append(targets, pv)
	}
	logf("apt-get install --only-upgrade: " + strings.Join(targets, ", "))
	args := append([]string{"install", "--only-upgrade", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
		"-o", "DPkg::Lock::Timeout=600", "--"}, targets...)
	out, err := run(ctx, 3*time.Hour, "apt-get", args...)
	logf(lastLines(out, 40))
	if err != nil && ctx.Err() != nil {
		return nil, false, err
	}
	// Ergebnis je Paket über die installierte Version prüfen
	res := make([]agentproto.PatchResult, 0, len(targets))
	for i, pv := range targets {
		name, ver, _ := strings.Cut(pv, "=")
		got, _ := run(ctx, time.Minute, "dpkg-query", "-W", "-f", "${Version}", "--", name)
		r := agentproto.PatchResult{ID: ids[i], Result: "installed"}
		if strings.TrimSpace(got) != ver {
			r.Result = "failed"
			r.Message = "installierte Version " + strings.TrimSpace(got)
			if err != nil {
				r.Message += " (" + err.Error() + ")"
			}
		}
		res = append(res, r)
	}
	return res, rebootPending(), nil
}

// Apply: apt-Proxy und Abschalten von unattended-upgrades, wenn die Plattform steuert.
func (System) Apply(p agentproto.UpdatePolicy) error {
	var errs []error
	if p.AptProxy != "" {
		errs = append(errs, os.WriteFile(proxyConf, []byte("// verwaltet vom EDGAR-Agenten\nAcquire::http::Proxy \""+p.AptProxy+"\";\n"), 0o644))
	} else if err := os.Remove(proxyConf); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if p.ControlWindowsUpdate {
		errs = append(errs, os.WriteFile(controlConf, []byte("// verwaltet vom EDGAR-Agenten: Updates installiert nur EDGAR (Freigaben je Ring)\nAPT::Periodic::Unattended-Upgrade \"0\";\n"), 0o644))
	} else if err := os.Remove(controlConf); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (System) Reboot(delay time.Duration, message string) error {
	min := int((delay + time.Minute - 1) / time.Minute)
	out, err := run(context.Background(), time.Minute, "shutdown", "-r", "+"+strconv.Itoa(min), message)
	if err != nil {
		return fmt.Errorf("shutdown: %v %s", err, strings.TrimSpace(out))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
