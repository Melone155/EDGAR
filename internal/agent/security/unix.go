//go:build !windows

package security

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// System: Linux (LUKS über lsblk/cryptsetup, TPM über sysfs) und macOS
// (FileVault über fdesetup). Defender und BitLocker gibt es hier nicht.
type System struct{}

func NewSystem() Platform { return System{} }

var errWindowsOnly = errors.New("nur unter Windows verfügbar")

func run(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

func (System) Collect(ctx context.Context) agentproto.SecurityState {
	st := agentproto.SecurityState{CollectedAt: time.Now().UTC().Format(time.RFC3339), Volumes: []agentproto.EncVolume{}}
	switch runtime.GOOS {
	case "linux":
		out, err := run(ctx, "lsblk", "-J", "-o", "NAME,PATH,TYPE,FSTYPE,MOUNTPOINT")
		if err != nil {
			st.Errors = append(st.Errors, "lsblk: "+err.Error())
		} else if ms, err := parseLsblk([]byte(out)); err != nil {
			st.Errors = append(st.Errors, "lsblk: "+err.Error())
		} else {
			st.Volumes = linuxVolumes(ms, func(mapper string) string {
				o, err := run(ctx, "cryptsetup", "status", mapper)
				if err != nil {
					return ""
				}
				return parseCryptsetupCipher(o)
			})
		}
		if _, err := os.Stat("/sys/class/tpm/tpm0"); err == nil {
			v, _ := os.ReadFile("/sys/class/tpm/tpm0/tpm_version_major")
			st.TPM = &agentproto.TPMState{Present: true, Ready: true, Version: strings.TrimSpace(string(v))}
		} else {
			st.TPM = &agentproto.TPMState{}
		}
	case "darwin":
		out, err := run(ctx, "/usr/bin/fdesetup", "status")
		if err != nil {
			st.Errors = append(st.Errors, "fdesetup: "+err.Error())
		} else {
			st.Volumes = append(st.Volumes, parseFdesetup(out))
		}
	}
	return st
}

func (System) DefenderUpdate(context.Context) error                            { return errWindowsOnly }
func (System) DefenderScan(context.Context, bool) error                        { return errWindowsOnly }
func (System) DefenderConfigure(context.Context, DefenderSettings) error       { return errWindowsOnly }
func (System) RecoveryProtectors(context.Context, string) ([]Protector, error) { return nil, nil }
func (System) AddRecoveryProtector(context.Context, string) (Protector, error) {
	return Protector{}, errWindowsOnly
}
func (System) RemoveProtector(context.Context, string, string) error        { return errWindowsOnly }
func (System) EnableBitLocker(context.Context, string, EnableOptions) error { return errWindowsOnly }
func (System) SuspendBitLocker(context.Context, string, int) error          { return errWindowsOnly }
func (System) ResumeBitLocker(context.Context, string) error                { return errWindowsOnly }
