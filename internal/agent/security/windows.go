//go:build windows

package security

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// System ist die Windows-Umsetzung (Defender-Modul, BitLocker-Modul, TPM).
type System struct{}

func NewSystem() Platform { return System{} }

// powershell führt ein Skript aus; env enthält die Parameter. Die Ausgabe
// wird nie protokolliert (sie kann Wiederherstellungskennwörter enthalten).
func powershell(ctx context.Context, script string, env []string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sysDir, `WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("Zeitlimit von %v überschritten", timeout)
	}
	if err != nil && out.Len() == 0 {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return nil, fmt.Errorf("powershell: %v %s", err, msg)
	}
	return trimBOM(out.Bytes()), nil
}

// call führt ein Aktionsskript aus und wertet {"error": …} aus.
func call(ctx context.Context, script string, env []string, timeout time.Duration, out any) error {
	b, err := powershell(ctx, script, env, timeout)
	if err != nil {
		return err
	}
	var e struct {
		Error string `json:"error"`
	}
	if len(b) > 0 && b[0] == '{' && json.Unmarshal(b, &e) == nil && e.Error != "" {
		return errors.New(strings.TrimSpace(e.Error))
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("Ausgabe nicht lesbar: %w", err)
		}
	}
	return nil
}

func (System) Collect(ctx context.Context) agentproto.SecurityState {
	now := time.Now().UTC().Format(time.RFC3339)
	out, err := powershell(ctx, collectScript, nil, 3*time.Minute)
	if err != nil {
		return agentproto.SecurityState{CollectedAt: now, Volumes: []agentproto.EncVolume{}, Errors: []string{err.Error()}}
	}
	return parseWindows(out, now)
}

func (System) DefenderUpdate(ctx context.Context) error {
	return call(ctx, defenderUpdateScript, nil, 30*time.Minute, nil)
}

func (System) DefenderScan(ctx context.Context, full bool) error {
	t, timeout := "QuickScan", 2*time.Hour
	if full {
		t, timeout = "FullScan", 24*time.Hour
	}
	return call(ctx, defenderScanScript, []string{"EDGAR_SCAN_TYPE=" + t}, timeout, nil)
}

func (System) DefenderConfigure(ctx context.Context, s DefenderSettings) error {
	b, _ := json.Marshal(s)
	return call(ctx, defenderConfigScript, []string{"EDGAR_SEC_ARGS=" + string(b)}, 5*time.Minute, nil)
}

func mountEnv(mount string) string { return "EDGAR_BL_MOUNT=" + mount }

func (System) RecoveryProtectors(ctx context.Context, mount string) ([]Protector, error) {
	b, err := powershell(ctx, protectorsScript, []string{mountEnv(mount)}, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	var e struct {
		Error string `json:"error"`
	}
	if len(b) > 0 && b[0] == '{' && json.Unmarshal(b, &e) == nil && e.Error != "" {
		return nil, errors.New(e.Error)
	}
	return parseProtectors(b)
}

func (System) AddRecoveryProtector(ctx context.Context, mount string) (Protector, error) {
	var p Protector
	err := call(ctx, addRecoveryScript, []string{mountEnv(mount)}, 2*time.Minute, &p)
	p.ID = normID(p.ID)
	return p, err
}

func (System) RemoveProtector(ctx context.Context, mount, id string) error {
	return call(ctx, removeProtectorScript, []string{mountEnv(mount), "EDGAR_BL_ID={" + normID(id) + "}"}, 2*time.Minute, nil)
}

func (System) EnableBitLocker(ctx context.Context, mount string, o EnableOptions) error {
	env := []string{mountEnv(mount), "EDGAR_BL_METHOD=" + o.Method}
	if o.UsedSpaceOnly {
		env = append(env, "EDGAR_BL_USEDONLY=1")
	}
	if o.PIN != "" {
		env = append(env, "EDGAR_BL_PIN="+o.PIN)
	}
	return call(ctx, enableScript, env, 10*time.Minute, nil)
}

func (System) SuspendBitLocker(ctx context.Context, mount string, rebootCount int) error {
	return call(ctx, suspendScript, []string{mountEnv(mount), "EDGAR_BL_REBOOTS=" + strconv.Itoa(rebootCount)}, 2*time.Minute, nil)
}

func (System) ResumeBitLocker(ctx context.Context, mount string) error {
	return call(ctx, resumeScript, []string{mountEnv(mount)}, 2*time.Minute, nil)
}
