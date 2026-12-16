package agentless

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/inventory"
	"github.com/Melone155/EDGAR/internal/agent/patch"
	"github.com/Melone155/EDGAR/internal/agentproto"
)

const maxInventoryOutput = 32 << 20

// collectInventory führt das Inventar-Skript aus. tzOffset: Versatz der
// Ortszeit des Zielsystems in Minuten (für das Wartungsfenster).
func (m *remote) collectInventory(ctx context.Context, now time.Time) (*inventory.Inventory, int, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, code, err := m.run(cctx, "ROOTMODE="+m.mode+" sh -s", strings.NewReader(inventory.RemoteScript), maxInventoryOutput)
	if err != nil {
		return nil, 0, fmt.Errorf("Inventar: %w", err)
	}
	sec := inventory.SplitSections(out)
	if _, ok := sec["end"]; !ok {
		return nil, 0, fmt.Errorf("Inventar: Skript abgebrochen (Exit-Code %d): %s", code, lastLines(out, 5))
	}
	inv := inventory.FromLinuxSections(sec, now)
	if m.mode == rootNone {
		inv.Errors = append(inv.Errors, "Stufe „Nur Inventar“: Speicherriegel und Seriennummer brauchen Root-Rechte")
	}
	tz, _ := inventory.ParseTZOffset(sec["tzoffset"])
	return inv, tz, nil
}

// Paketverwaltung nicht interaktiv, Konfigurationsdateien bleiben bei Konflikten erhalten.
const aptEnv = "env LC_ALL=C DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=a "
const aptOpts = "-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=600"

// scanUpdates sucht fehlende Pakete. Ohne Root-Rechte werden die
// Paketlisten nicht aktualisiert (es gilt der Stand der systemeigenen
// Aktualisierung, z. B. apt-daily.timer).
func (m *remote) scanUpdates(ctx context.Context, now time.Time) agentproto.UpdateScan {
	sc := agentproto.UpdateScan{ScannedAt: now.UTC().Format(time.RFC3339), Source: "apt (SSH)", Missing: []agentproto.UpdateInfo{}}
	if m.mode == rootNone {
		sc.Source = "apt (SSH, Paketlisten vom System)"
	} else if out, code, err := m.root(ctx, aptEnv+"apt-get update -q -o DPkg::Lock::Timeout=600", 15*time.Minute); err != nil || code != 0 {
		sc.Error = "apt-get update: " + errText(err, code, out)
		return sc
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out, code, err := m.run(cctx, "LC_ALL=C apt list --upgradable 2>/dev/null; echo; test -e /var/run/reboot-required && echo EDGAR_REBOOT_REQUIRED", nil, 8<<20)
	if err != nil || code != 0 {
		sc.Error = "apt list: " + errText(err, code, out)
		return sc
	}
	sc.RebootPending = strings.Contains(out, "EDGAR_REBOOT_REQUIRED")
	sc.Missing = patch.ParseAptUpgradable(out)
	return sc
}

// installUpdates installiert die angegebenen Paketversionen und prüft das
// Ergebnis je Paket über die installierte Version.
func (m *remote) installUpdates(ctx context.Context, ids []string, logf func(string)) ([]agentproto.PatchResult, bool, error) {
	targets := make([]string, 0, len(ids))
	for _, id := range ids {
		pv, ok := patch.AptTarget(id)
		if !ok {
			return nil, false, fmt.Errorf("ungültige Update-ID %q", id)
		}
		targets = append(targets, pv)
	}
	quoted := make([]string, len(targets))
	names := make([]string, len(targets))
	for i, pv := range targets {
		quoted[i] = q(pv)
		n, _, _ := strings.Cut(pv, "=")
		names[i] = q(n)
	}
	logf("apt-get install --only-upgrade: " + strings.Join(targets, ", "))
	out, code, err := m.root(ctx, aptEnv+"apt-get install --only-upgrade "+aptOpts+" -- "+strings.Join(quoted, " "), 3*time.Hour)
	logf(lastLines(out, 40))
	if err != nil && ctx.Err() != nil {
		return nil, false, err
	}
	installErr := ""
	if err != nil || code != 0 {
		installErr = errText(err, code, "")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	vout, _, _ := m.run(cctx, "LC_ALL=C dpkg-query -W -f '${Package}\\t${Version}\\n' -- "+strings.Join(names, " ")+" 2>/dev/null; test -e /var/run/reboot-required && echo EDGAR_REBOOT_REQUIRED", nil, 1<<20)
	have := map[string]string{}
	for _, l := range strings.Split(vout, "\n") {
		if n, v, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok {
			have[strings.Split(n, ":")[0]] = v
			have[n] = v
		}
	}
	res := make([]agentproto.PatchResult, 0, len(targets))
	for i, pv := range targets {
		name, ver, _ := strings.Cut(pv, "=")
		r := agentproto.PatchResult{ID: ids[i], Result: "installed"}
		if got := have[name]; got != ver {
			r.Result, r.Message = "failed", "installierte Version "+got
			if installErr != "" {
				r.Message += " (" + installErr + ")"
			}
		}
		res = append(res, r)
	}
	return res, strings.Contains(vout, "EDGAR_REBOOT_REQUIRED"), nil
}

// applyAptConfig: apt-Proxy und Abschalten von unattended-upgrades wie beim Agenten.
func (m *remote) applyAptConfig(ctx context.Context, p agentproto.UpdatePolicy) error {
	if m.mode == rootNone {
		return nil
	}
	if strings.ContainsAny(p.AptProxy, "\"\n\\;") {
		return errors.New("apt-Proxy enthält unzulässige Zeichen")
	}
	const proxy, control = "/etc/apt/apt.conf.d/90edgar-proxy", "/etc/apt/apt.conf.d/52edgar-steuerung"
	var b strings.Builder
	if p.AptProxy != "" {
		b.WriteString("printf '%s\\n' " + q("// verwaltet von EDGAR (agentlos)") + " " + q("Acquire::http::Proxy \""+p.AptProxy+"\";") + " > " + proxy + "; ")
	} else {
		b.WriteString("rm -f " + proxy + "; ")
	}
	if p.ControlWindowsUpdate {
		b.WriteString("printf '%s\\n' " + q("// verwaltet von EDGAR: Updates installiert nur EDGAR (Freigaben je Ring)") + " " + q("APT::Periodic::Unattended-Upgrade \"0\";") + " > " + control)
	} else {
		b.WriteString("rm -f " + control)
	}
	out, code, err := m.root(ctx, b.String(), time.Minute)
	if err != nil || code != 0 {
		return errors.New("apt-Einstellungen: " + errText(err, code, out))
	}
	return nil
}

// reboot plant einen Neustart in delay (auf volle Minuten aufgerundet).
func (m *remote) reboot(ctx context.Context, delay time.Duration, message string) error {
	min := int((delay + time.Minute - 1) / time.Minute)
	out, code, err := m.root(ctx, "shutdown -r +"+strconv.Itoa(min)+" "+q(message), time.Minute)
	if err != nil || code != 0 {
		return errors.New("shutdown: " + errText(err, code, out))
	}
	return nil
}

func errText(err error, code int, out string) string {
	if err != nil {
		return err.Error()
	}
	s := fmt.Sprintf("Exit-Code %d", code)
	if t := lastLines(out, 5); t != "" {
		s += ": " + t
	}
	return s
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
