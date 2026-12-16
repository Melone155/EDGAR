//go:build linux

package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// userCtx ist der Kontext des angemeldeten Benutzers für einen Schritt.
type userCtx struct {
	uid, gid uint32
	groups   []uint32
	env      []string
	dir      string // Skripte und Programme des Agenten: gehört root, für den Benutzer nur betretbar
	work     string // Arbeitsordner, gehört dem Benutzer; der Agent schreibt hier nie
	name     string
}

func (u *userCtx) Close() {
	if u == nil {
		return
	}
	_ = os.RemoveAll(u.dir)
}

// ErrNoUser: Es ist kein Benutzer angemeldet.
var ErrNoUser = errors.New("kein Benutzer angemeldet – Schritt „als Benutzer“ nicht möglich")

// activeUser ermittelt über logind die aktive Benutzersitzung (grafisch
// bevorzugt) und liefert Name, UID sowie DISPLAY/WAYLAND_DISPLAY.
func activeUser(ctx context.Context) (name string, uid int, display, wayland string, err error) {
	run := func(args ...string) string {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, _ := osexec.CommandContext(c, "loginctl", args...).Output()
		return string(out)
	}
	best := -1
	for _, line := range strings.Split(run("list-sessions", "--no-legend"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		props := map[string]string{}
		for _, l := range strings.Split(run("show-session", f[0], "-p", "Active", "-p", "Class", "-p", "Name", "-p", "User", "-p", "Type", "-p", "Display"), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				props[k] = v
			}
		}
		if props["Active"] != "yes" || props["Class"] != "user" {
			continue
		}
		score := 1
		if props["Type"] == "x11" || props["Type"] == "wayland" {
			score = 2
		}
		if score > best {
			best = score
			name, display = props["Name"], props["Display"]
			uid, _ = strconv.Atoi(props["User"])
			if props["Type"] == "wayland" {
				wayland = "wayland-0"
			}
		}
	}
	if best < 0 || name == "" || uid == 0 {
		return "", 0, "", "", ErrNoUser
	}
	return name, uid, display, wayland, nil
}

func (ru *run) newUserCtx() (*userCtx, error) {
	name, uid, display, wayland, err := activeUser(ru.ctx)
	if err != nil {
		return nil, err
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, fmt.Errorf("Benutzer %s: %w", name, err)
	}
	gid, _ := strconv.Atoi(u.Gid)
	uc := &userCtx{uid: uint32(uid), gid: uint32(gid), name: u.Username}
	if ids, err := u.GroupIds(); err == nil {
		for _, g := range ids {
			if n, err := strconv.Atoi(g); err == nil {
				uc.groups = append(uc.groups, uint32(n))
			}
		}
	}
	if err := uc.makeDirs(""); err != nil {
		return nil, err
	}
	runtimeDir := fmt.Sprintf("/run/user/%d", uid)
	uc.env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "SHELL=/bin/sh",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=" + os.Getenv("LANG"),
		"XDG_RUNTIME_DIR=" + runtimeDir, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus"}
	if display != "" {
		uc.env = append(uc.env, "DISPLAY="+display)
	}
	if wayland != "" {
		uc.env = append(uc.env, "WAYLAND_DISPLAY="+wayland)
	}
	return uc, nil
}

// makeDirs legt die beiden Ordner an. Könnte der Benutzer in den Ordner
// schreiben, in dem der Agent (root) Dateien ablegt, ließe sich der Agent über
// Verknüpfungen auf fremde Dateien umlenken. Daher zwei Ordner.
func (u *userCtx) makeDirs(base string) error {
	dir, err := os.MkdirTemp(base, "edgar-user-")
	if err != nil {
		return err
	}
	work := filepath.Join(dir, "work")
	if err = os.Mkdir(work, 0o700); err == nil {
		if err = os.Chown(work, int(u.uid), int(u.gid)); err == nil {
			err = os.Chmod(dir, 0o711)
		}
	}
	if err != nil {
		os.RemoveAll(dir)
		return err
	}
	u.dir, u.work = dir, work
	return nil
}

// applyUser startet den Prozess mit den Rechten des Benutzers.
func applyUser(cmd *osexec.Cmd, u *userCtx) {
	cmd.Dir = u.work
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: u.uid, Gid: u.gid, Groups: u.groups}, Setpgid: true}
}

// ownFile übergibt eine fertige Datei an den Benutzer (Skript, Programm). Sie
// liegt in einem Ordner von root und wird danach nicht mehr angefasst.
func ownFile(path string, u *userCtx) error {
	if u == nil {
		return nil
	}
	return os.Chown(path, int(u.uid), int(u.gid))
}
