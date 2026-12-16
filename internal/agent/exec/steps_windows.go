//go:build windows

package exec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.org/x/text/encoding/charmap"
)

var procGetOEMCP = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP")

func osName() string   { return "windows" }
func archName() string { return runtime.GOARCH }

// prepareCmd: kein Konsolenfenster öffnen.
func prepareCmd(cmd *osexec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
	cmd.SysProcAttr.HideWindow = true
}

// setRawCmdLine übergibt Parameter unverändert (Installer erwarten oft
// eigene Anführungszeichen-Regeln, z. B. PROPERTY="Wert mit Leerzeichen").
func setRawCmdLine(cmd *osexec.Cmd, path, raw string) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CmdLine = `"` + path + `" ` + raw
}

// decodeOutput: UTF-8 bleibt, sonst OEM-Codepage (CMD-Ausgabe) umwandeln.
func decodeOutput(b []byte) string {
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(b) {
		return string(b)
	}
	cm := charmap.CodePage850
	if cp, _, _ := procGetOEMCP.Call(); cp == 437 {
		cm = charmap.CodePage437
	}
	if s, err := cm.NewDecoder().Bytes(b); err == nil {
		return string(s)
	}
	return string(b)
}

func sysDir() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\Windows\System32`
	}
	return d
}

func (ru *run) script(kind string, p params) stepResult {
	user, err := ru.userFor(p)
	if err != nil {
		return failed(err)
	}
	defer user.Close()
	switch kind {
	case "script.powershell":
		// UTF-8 mit BOM, damit Windows PowerShell 5.1 Umlaute im Skript korrekt liest;
		// Ausgabe ebenfalls UTF-8.
		body := "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n$OutputEncoding = [System.Text.Encoding]::UTF8\r\n$ProgressPreference = 'SilentlyContinue'\r\n" + p.str("script")
		path, err := ru.writeScript("step.ps1", append([]byte{0xEF, 0xBB, 0xBF}, []byte(body)...), user)
		if err != nil {
			return failed(err)
		}
		dir := sysDir()
		if !p.boolean("use64bit") && runtime.GOARCH == "amd64" {
			dir = filepath.Join(filepath.Dir(dir), "SysWOW64")
		}
		ps := filepath.Join(dir, `WindowsPowerShell\v1.0\powershell.exe`)
		res, err := ru.runProc(ps, []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path}, "", timeout(p, 600), ru.envFor(user), user)
		return ru.finishProc(p, res, err)
	case "script.cmd":
		path, err := ru.writeScript("step.cmd", []byte(strings.ReplaceAll(p.str("script"), "\n", "\r\n")), user)
		if err != nil {
			return failed(err)
		}
		res, err := ru.runProc(filepath.Join(sysDir(), "cmd.exe"), nil, `/d /c "`+path+`"`, timeout(p, 600), ru.envFor(user), user)
		return ru.finishProc(p, res, err)
	}
	return failedf("%s ist unter Windows nicht verfügbar", kind)
}

func (ru *run) msi(kind string, p params) stepResult {
	logPath := filepath.Join(ru.tmp, "msi.log")
	var raw string
	if kind == "msi.install" {
		src, ref, err := ru.cached(p.str("file"))
		if err != nil {
			return failed(err)
		}
		name := filepath.Base(ref.Name)
		if !strings.EqualFold(filepath.Ext(name), ".msi") {
			name += ".msi"
		}
		local := filepath.Join(ru.tmp, name)
		if err := copyFile(src, local); err != nil {
			return failed(err)
		}
		raw = fmt.Sprintf(`/i "%s" /qn /norestart /l*v "%s" %s`, local, logPath, ru.expand(p.str("properties")))
	} else {
		raw = fmt.Sprintf(`/x %s /qn /norestart /l*v "%s"`, p.str("productCode"), logPath)
	}
	res, err := ru.runProc(filepath.Join(sysDir(), "msiexec.exe"), nil, raw, timeout(p, 3600), ru.env(), nil)
	r := ru.finishProc(p, res, err)
	if r.Status == "failed" {
		if tail := msiLogTail(logPath, 40); tail != "" {
			ru.log(logEntry("output", "Ende des MSI-Protokolls:\n"+tail))
		}
	}
	if res != nil && res.ExitCode == 3010 {
		r.Message += " – Neustart erforderlich"
	}
	return r
}

// msiLogTail liest die letzten Zeilen eines MSI-Protokolls (UTF-16LE).
func msiLogTail(path string, lines int) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 2 {
		return ""
	}
	var s string
	if b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
		}
		s = string(utf16.Decode(u))
	} else {
		s = decodeOutput(b)
	}
	all := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func (ru *run) exeRun(p params) stepResult {
	user, err := ru.userFor(p)
	if err != nil {
		return failed(err)
	}
	defer user.Close()
	path := ru.expand(p.str("path"))
	if sha := p.str("file"); sha != "" {
		src, ref, err := ru.cached(sha)
		if err != nil {
			return failed(err)
		}
		// Unter Originalnamen ablegen (manche Installer prüfen ihren Dateinamen).
		dir := ru.tmp
		if user != nil {
			dir = user.dir
		}
		path = filepath.Join(dir, filepath.Base(ref.Name))
		if err := copyFile(src, path); err != nil {
			return failed(err)
		}
	}
	args := ru.expand(p.str("args"))
	res, err := ru.runProc(path, nil, args, timeout(p, 3600), ru.envFor(user), user)
	return ru.finishProc(p, res, err)
}

// ---- Registry --------------------------------------------------------------------------

func parseKey(full string, view64 bool) (registry.Key, string, uint32, error) {
	full = strings.Trim(strings.ReplaceAll(full, "/", `\`), `\ `)
	root, rest, _ := strings.Cut(full, `\`)
	var k registry.Key
	switch strings.ToUpper(root) {
	case "HKLM", "HKEY_LOCAL_MACHINE":
		k = registry.LOCAL_MACHINE
	case "HKCU", "HKEY_CURRENT_USER":
		k = registry.CURRENT_USER // Achtung: als SYSTEM ist das das Profil von SYSTEM
	case "HKU", "HKEY_USERS":
		k = registry.USERS
	case "HKCR", "HKEY_CLASSES_ROOT":
		k = registry.CLASSES_ROOT
	default:
		return 0, "", 0, fmt.Errorf("unbekannter Registry-Stamm %q (HKLM, HKCU, HKU, HKCR)", root)
	}
	access := uint32(registry.WOW64_64KEY)
	if !view64 {
		access = registry.WOW64_32KEY
	}
	return k, rest, access, nil
}

// protectedKeys dürfen nie als Ganzes gelöscht werden.
var protectedKeys = []string{"", "software", "system", "software\\microsoft", "software\\wow6432node", "software\\policies",
	"system\\currentcontrolset", "software\\microsoft\\windows", "software\\microsoft\\windows\\currentversion", "software\\classes"}

func (ru *run) registrySet(p params) stepResult {
	root, path, view, err := parseKey(ru.expand(p.str("key")), p.boolean("view64"))
	if err != nil {
		return failed(err)
	}
	k, _, err := registry.CreateKey(root, path, registry.SET_VALUE|view)
	if err != nil {
		return failed(err)
	}
	defer k.Close()
	name, val := ru.expand(p.str("name")), ru.expand(p.str("value"))
	switch p.str("valueType") {
	case "REG_EXPAND_SZ":
		err = k.SetExpandStringValue(name, val)
	case "REG_DWORD":
		var n uint64
		if n, err = strconv.ParseUint(strings.TrimSpace(val), 0, 32); err == nil {
			err = k.SetDWordValue(name, uint32(n))
		}
	case "REG_QWORD":
		var n uint64
		if n, err = strconv.ParseUint(strings.TrimSpace(val), 0, 64); err == nil {
			err = k.SetQWordValue(name, n)
		}
	case "REG_MULTI_SZ":
		err = k.SetStringsValue(name, strings.Split(val, "|"))
	default:
		err = k.SetStringValue(name, val)
	}
	if err != nil {
		return failed(err)
	}
	return ok(fmt.Sprintf("%s\\%s = %s", p.str("key"), name, val))
}

func (ru *run) registryDelete(p params) stepResult {
	root, path, view, err := parseKey(ru.expand(p.str("key")), p.boolean("view64"))
	if err != nil {
		return failed(err)
	}
	name := ru.expand(p.str("name"))
	if name != "" {
		k, err := registry.OpenKey(root, path, registry.SET_VALUE|view)
		if errors.Is(err, registry.ErrNotExist) {
			return ok("Schlüssel nicht vorhanden")
		}
		if err != nil {
			return failed(err)
		}
		defer k.Close()
		if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return failed(err)
		}
		return ok("Wert gelöscht: " + name)
	}
	for _, pk := range protectedKeys {
		if strings.EqualFold(strings.Trim(path, `\`), pk) {
			return failedf("Löschen des Schlüssels %q verweigert (geschützt)", path)
		}
	}
	if err := deleteKeyTree(root, path, view); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return failed(err)
	}
	return ok("Schlüssel gelöscht: " + path)
}

func deleteKeyTree(root registry.Key, path string, view uint32) error {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|view)
	if err != nil {
		return err
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		if err := deleteKeyTree(root, path+`\`+s, view); err != nil {
			return err
		}
	}
	return registry.DeleteKey(root, path)
}

// registryExists: "SCHLÜSSEL" oder "SCHLÜSSEL::WERTNAME".
func registryExists(arg string) (bool, error) {
	key, value, hasValue := strings.Cut(arg, "::")
	root, path, view, err := parseKey(key, true)
	if err != nil {
		return false, err
	}
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|view)
	if err != nil {
		return false, nil
	}
	defer k.Close()
	if !hasValue {
		return true, nil
	}
	_, _, err = k.GetValue(value, nil)
	return err == nil || errors.Is(err, registry.ErrShortBuffer), nil
}

// softwareInstalled: Teil des Anzeigenamens (ohne Groß-/Kleinschreibung).
func softwareInstalled(name string) (bool, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false, errors.New("Softwarename fehlt")
	}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.ENUMERATE_SUB_KEYS|view)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		for _, s := range subs {
			ak, err := registry.OpenKey(k, s, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			dn, _, _ := ak.GetStringValue("DisplayName")
			ak.Close()
			if dn != "" && strings.Contains(strings.ToLower(dn), name) {
				k.Close()
				return true, nil
			}
		}
		k.Close()
	}
	return false, nil
}

func freeSystemGB() (float64, error) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	p, _ := windows.UTF16PtrFromString(drive + `\`)
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, nil, nil); err != nil {
		return 0, err
	}
	return float64(free) / 1e9, nil
}

// ---- Dienste und Neustart ------------------------------------------------------------------

func (ru *run) serviceControl(p params) stepResult {
	m, err := mgr.Connect()
	if err != nil {
		return failed(err)
	}
	defer m.Disconnect()
	name := ru.expand(p.str("name"))
	s, err := m.OpenService(name)
	if err != nil {
		return failedf("Dienst %q nicht gefunden: %v", name, err)
	}
	defer s.Close()
	var done []string
	if st := p.str("startType"); st != "" {
		cfg, err := s.Config()
		if err != nil {
			return failed(err)
		}
		cfg.StartType = map[string]uint32{"auto": mgr.StartAutomatic, "manual": mgr.StartManual, "disabled": mgr.StartDisabled}[st]
		if err := s.UpdateConfig(cfg); err != nil {
			return failed(err)
		}
		done = append(done, "Starttyp "+st)
	}
	wait := func(want svc.State) error {
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			st, err := s.Query()
			if err != nil {
				return err
			}
			if st.State == want {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return fmt.Errorf("Dienst hat den Zustand nicht innerhalb von 60 s erreicht")
	}
	stop := func() error {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return err
		}
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		return wait(svc.Stopped)
	}
	start := func() error {
		st, err := s.Query()
		if err != nil || st.State == svc.Running {
			return err
		}
		if err := s.Start(); err != nil {
			return err
		}
		return wait(svc.Running)
	}
	switch p.str("action") {
	case "start":
		err = start()
	case "stop":
		err = stop()
	case "restart":
		if err = stop(); err == nil {
			err = start()
		}
	}
	if err != nil {
		return failed(err)
	}
	if a := p.str("action"); a != "none" && a != "" {
		done = append(done, a)
	}
	return ok(name + ": " + strings.Join(done, ", "))
}

func (ru *run) reboot(p params) stepResult {
	delay := p.num("delaySec", 300)
	args := []string{"/r", "/t", strconv.Itoa(delay), "/d", "p:4:1"}
	if msg := p.str("message"); msg != "" {
		args = append(args, "/c", msg)
	}
	res, err := ru.runProc(filepath.Join(sysDir(), "shutdown.exe"), args, "", time.Minute, ru.env(), nil)
	if err != nil {
		return failed(err)
	}
	if res.ExitCode != 0 {
		return failedf("shutdown.exe: Exit-Code %d %s", res.ExitCode, strings.TrimSpace(res.Output))
	}
	return ok(fmt.Sprintf("Neustart in %d Sekunden geplant", delay))
}

// apt/deb gibt es nur unter Linux.
func (ru *run) apt(string, params) stepResult { return failedf("apt gibt es nur unter Linux") }
func (ru *run) debInstall(params) stepResult  { return failedf(".deb-Pakete gibt es nur unter Linux") }
