package agentless

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/inventory"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// Ausführung von Aufträgen auf agentlosen Geräten. Das Manifest ist wie
// beim Agenten signiert und wird vor der Ausführung geprüft (Gerät,
// Ablauf, Signatur), damit nur angelegte Aufträge laufen.

type execution struct {
	s        *Service
	c        *conn
	ctx      context.Context
	id       string
	m        *tasks.Manifest
	vars     map[string]string
	dir      string // Arbeitsordner auf dem Zielsystem
	seq      int
	upload   map[string]string // sha -> Pfad im Arbeitsordner
	names    map[string]string // sha -> Dateiname
	archName string
}

type stepResult struct {
	Status  string // ok | failed
	Message string
	Data    map[string]any
}

func ok(msg string) stepResult    { return stepResult{Status: "ok", Message: msg} }
func failed(err error) stepResult { return stepResult{Status: "failed", Message: err.Error()} }
func failedf(f string, a ...any) stepResult {
	return stepResult{Status: "failed", Message: fmt.Sprintf(f, a...)}
}

var errCanceled = errors.New("abgebrochen")

type pending struct{ id, payload, signature string }

// pendingExecutions: offene Ausführungen eines agentlosen Geräts.
func (s *Service) pendingExecutions(ctx context.Context, deviceID string) ([]pending, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, payload, signature FROM execution
		WHERE device_id::text=$1 AND status IN ('pending','delivered') AND expires_at > now() ORDER BY created_at`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.payload, &p.signature); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// runExecution führt eine Ausführung aus und meldet Protokoll und Ergebnis.
func (s *Service) runExecution(parent context.Context, c *conn, p pending) error {
	m, err := tasks.VerifyManifest(tasks.Signed{Payload: p.payload, Signature: p.signature}, s.Jobs.Pub, c.t.id, s.now())
	if err != nil {
		return s.Jobs.Ack(parent, c.t.id, agentproto.JobAck{ExecutionID: p.id, Accepted: false, Reason: err.Error()})
	}
	if m.ExecutionID != p.id {
		return s.Jobs.Ack(parent, c.t.id, agentproto.JobAck{ExecutionID: p.id, Accepted: false, Reason: "Manifest gehört zu einer anderen Ausführung"})
	}
	if err := tasks.CheckAgentless(m.Steps); err != nil {
		return s.Jobs.Ack(parent, c.t.id, agentproto.JobAck{ExecutionID: p.id, Accepted: false, Reason: err.Error()})
	}
	if err := s.Jobs.Ack(parent, c.t.id, agentproto.JobAck{ExecutionID: p.id, Accepted: true}); err != nil {
		return err
	}
	if err := s.Jobs.Started(parent, c.t.id, p.id); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go s.watchCancel(ctx, cancel, p.id)

	e := &execution{s: s, c: c, ctx: ctx, id: p.id, m: m, upload: map[string]string{}, names: map[string]string{},
		vars: map[string]string{"DEVICE_ID": m.DeviceID, "EXECUTION_ID": p.id, "TASK_NAME": m.TaskName, "HOSTNAME": c.t.host}}
	for k, v := range m.Params {
		if varName.MatchString(k) {
			e.vars[k] = v
		}
	}
	e.log(agentproto.JobLogEntry{Kind: "info", Message: fmt.Sprintf("Aufgabe „%s“ Version %d (%s) gestartet (agentlos über SSH, %s@%s)", m.TaskName, m.Version, m.Stage, c.t.user, c.t.address)})

	status, msg := "succeeded", "erfolgreich abgeschlossen"
	if dir, err := c.workDir(ctx); err != nil {
		status, msg = "failed", err.Error()
	} else {
		e.dir = dir
		e.vars["WORK_DIR"] = dir
		defer c.removeDir(dir)
		if err := e.steps(m.Steps); err != nil {
			status, msg = "failed", err.Error()
			if errors.Is(err, errCanceled) || (ctx.Err() != nil && parent.Err() == nil) {
				status, msg = "canceled", "abgebrochen"
			}
		}
	}
	if parent.Err() != nil {
		// Worker wird beendet: Ergebnis trotzdem festhalten (sonst bliebe "running")
		status, msg = "failed", "Server wurde während der Ausführung beendet"
	}
	e.log(agentproto.JobLogEntry{Kind: "info", Status: status, Message: "Ausführung beendet: " + msg})
	dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer dcancel()
	_, err = s.Jobs.Done(dctx, c.t.id, agentproto.JobDone{ExecutionID: p.id, Status: status, Message: msg, LogCount: e.seq})
	return err
}

// watchCancel bricht ab, sobald ein Administrator den Abbruch anfordert.
func (s *Service) watchCancel(ctx context.Context, cancel func(), execID string) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var stop bool
		if err := s.pool.QueryRow(ctx, "SELECT cancel_requested_at IS NOT NULL OR status <> 'running' FROM execution WHERE id::text=$1", execID).Scan(&stop); err == nil && stop {
			cancel()
			return
		}
	}
}

func (e *execution) log(l agentproto.JobLogEntry) {
	l.Seq = e.seq
	e.seq++
	if l.Time == 0 {
		l.Time = time.Now().UnixMilli()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.s.Jobs.AppendLog(ctx, e.c.t.id, agentproto.JobLog{ExecutionID: e.id, Entries: []agentproto.JobLogEntry{l}}); err != nil {
		e.s.log().Warn("agentlos: Protokoll nicht gespeichert", "ausfuehrung", e.id, "fehler", err)
	}
}

func (e *execution) steps(list []tasks.Step) error {
	for _, s := range list {
		if e.ctx.Err() != nil {
			return errCanceled
		}
		if !s.Enabled {
			e.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.end", Status: "skipped", Message: "deaktiviert"})
			continue
		}
		label := s.Type
		if t, ok := tasks.Lookup(s.Type); ok {
			label = t.Label
		} else if s.Type == "group" {
			label = "Aufgabe"
		}
		if s.Description != "" {
			label += ": " + s.Description
		}
		e.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.start", Message: label})
		started := time.Now()
		var res stepResult
		switch s.Type {
		case "group":
			res = e.group(s)
		case "if":
			res = e.ifStep(s)
		default:
			res = e.dispatch(s)
		}
		data, _ := json.Marshal(map[string]any{"dauerMs": time.Since(started).Milliseconds(), "details": res.Data})
		status := res.Status
		if status == "failed" && s.IgnoreError {
			status = "ignored"
		}
		e.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "step.end", Status: status, Message: res.Message, Data: data})
		if res.Status == "failed" && !s.IgnoreError {
			if e.ctx.Err() != nil {
				return errCanceled
			}
			return fmt.Errorf("Schritt „%s“ fehlgeschlagen: %s", label, res.Message)
		}
	}
	return nil
}

func (e *execution) group(s tasks.Step) stepResult {
	var p struct {
		Params map[string]string `json:"params"`
	}
	_ = json.Unmarshal(s.Params, &p)
	for k, v := range p.Params {
		if varName.MatchString(k) {
			e.vars[k] = v
		}
	}
	if err := e.steps(s.Then); err != nil {
		return failed(err)
	}
	return ok("Aufgabe abgeschlossen")
}

func (e *execution) ifStep(s tasks.Step) stepResult {
	var p struct {
		Condition string `json:"condition"`
		Negate    bool   `json:"negate"`
		Arg       string `json:"arg"`
	}
	if err := json.Unmarshal(s.Params, &p); err != nil {
		return failed(err)
	}
	arg := e.expand(p.Arg)
	result, err := e.condition(p.Condition, arg)
	if err != nil {
		return failed(err)
	}
	if p.Negate {
		result = !result
	}
	branch, list := "sonst", s.Else
	if result {
		branch, list = "dann", s.Then
	}
	e.log(agentproto.JobLogEntry{StepID: s.ID, Kind: "info", Message: fmt.Sprintf("Bedingung %s(%s) = %v → Zweig „%s“", p.Condition, arg, result, branch)})
	if err := e.steps(list); err != nil {
		return failed(err)
	}
	return ok("Zweig „" + branch + "“ ausgeführt")
}

// test führt "test <flag> <pfad>" mit Root-Rechten aus.
func (e *execution) test(flag, p string) (bool, error) {
	_, code, err := e.c.root(e.ctx, "test "+flag+" "+q(p), time.Minute)
	if err != nil {
		return false, err
	}
	return code == 0, nil
}

func (e *execution) condition(kind, arg string) (bool, error) {
	switch kind {
	case "file.exists":
		return e.test("-f", arg)
	case "dir.exists":
		return e.test("-d", arg)
	case "os.is":
		return strings.EqualFold(arg, "linux"), nil
	case "arch.is":
		if e.archName == "" {
			out, _, err := e.c.run(e.ctx, "uname -m", nil, 1024)
			if err != nil {
				return false, err
			}
			e.archName = inventory.GoArch(out)
		}
		return strings.EqualFold(arg, e.archName), nil
	case "var.equals":
		k, v, found := strings.Cut(arg, "=")
		if !found {
			return false, errors.New("Wert muss NAME=WERT sein")
		}
		return e.vars[strings.TrimSpace(k)] == v, nil
	case "freespace.gte":
		var gb float64
		if _, err := fmt.Sscan(arg, &gb); err != nil {
			return false, errors.New("Wert muss eine Zahl (GB) sein")
		}
		out, code, err := e.c.run(e.ctx, "df -P -k / | tail -n 1", nil, 4096)
		if err != nil || code != 0 {
			return false, fmt.Errorf("freier Speicher nicht lesbar: %s", errText(err, code, out))
		}
		f := strings.Fields(out)
		if len(f) < 4 {
			return false, errors.New("freier Speicher nicht lesbar")
		}
		kb, _ := strconv.ParseFloat(f[3], 64)
		return kb*1024/1e9 >= gb, nil
	case "software.installed":
		name := strings.TrimSpace(arg)
		if !pkgRE.MatchString(name) {
			return false, fmt.Errorf("ungültiger Paketname %q", name)
		}
		out, _, err := e.c.run(e.ctx, "dpkg-query -W -f '${db:Status-Abbrev}' -- "+q(name)+" 2>/dev/null", nil, 1024)
		if err != nil {
			return false, err
		}
		return strings.HasPrefix(strings.TrimSpace(out), "ii"), nil
	}
	return false, fmt.Errorf("Bedingung %q geht ohne Agent nicht", kind)
}

var (
	varName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	varRef    = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]{0,63})\}`)
	pkgRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]*(:[a-z0-9]+)?(=[A-Za-z0-9.+~:\-]+)?$`)
	serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@\-]*$`)
	interpRE  = regexp.MustCompile(`^/[A-Za-z0-9/_.+-]{1,200}$`)
)

func (e *execution) expand(s string) string {
	return varRef.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := e.vars[varRef.FindStringSubmatch(m)[1]]; ok {
			return v
		}
		return m
	})
}

// env: Variablen als EDGAR_VAR_* (wie beim Agenten).
func (e *execution) env() map[string]string {
	env := map[string]string{"LC_ALL": "C"}
	for k, v := range e.vars {
		env["EDGAR_VAR_"+k] = v
	}
	return env
}

func (e *execution) setVar(name, value string) {
	if name == "" || !varName.MatchString(name) {
		return
	}
	if len(value) > 4000 {
		value = value[:4000]
	}
	e.vars[name] = value
	b, _ := json.Marshal(map[string]string{"name": name, "value": value})
	e.log(agentproto.JobLogEntry{Kind: "var", Message: name + " gesetzt", Data: b})
}

func (e *execution) output(out string) {
	if strings.TrimSpace(out) != "" {
		e.log(agentproto.JobLogEntry{Kind: "output", Message: out})
	}
}

type params map[string]any

func (p params) str(k string) string   { s, _ := p[k].(string); return s }
func (p params) boolean(k string) bool { b, _ := p[k].(bool); return b }
func (p params) num(k string, def int) int {
	if f, ok := p[k].(float64); ok {
		return int(f)
	}
	return def
}
func (p params) list(k string) []string {
	var out []string
	if l, ok := p[k].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}
func (p params) codes() []int {
	var out []int
	for _, s := range p.list("successCodes") {
		if n, err := strconv.Atoi(s); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []int{0}
	}
	return out
}
func timeout(p params, def int) time.Duration {
	n := p.num("timeoutSec", def)
	if n <= 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

func (e *execution) dispatch(s tasks.Step) stepResult {
	var p params
	if err := json.Unmarshal(s.Params, &p); err != nil {
		return failed(err)
	}
	if p.str("runAs") == "user" {
		return failedf("„Ausführen als angemeldeter Benutzer“ geht nur mit Agent")
	}
	switch s.Type {
	case "var.set":
		e.setVar(p.str("name"), e.expand(p.str("value")))
		return ok("")
	case "script.shell":
		return e.script(p)
	case "exe.run":
		return e.exeRun(p)
	case "apt.install", "apt.remove":
		return e.apt(s.Type, p)
	case "deb.install":
		return e.debInstall(p)
	case "service.control":
		return e.serviceControl(p)
	case "file.download":
		return e.fileDownload(p)
	case "file.delete":
		return e.fileDelete(p)
	case "file.copy":
		return e.fileCopy(p)
	case "reboot.request":
		min := (p.num("delaySec", 300) + 59) / 60
		if err := e.c.reboot(e.ctx, time.Duration(min)*time.Minute, p.str("message")); err != nil {
			return failed(err)
		}
		return ok(fmt.Sprintf("Neustart in %d Minute(n) geplant", min))
	case "updates.scan":
		n, err := e.s.scanAndStore(e.ctx, e.c)
		if err != nil {
			return failed(err)
		}
		return ok(fmt.Sprintf("%d Updates verfügbar", n))
	case "updates.install":
		reboot := p.str("reboot")
		if reboot == "" {
			reboot = "ring"
		}
		sum, err := e.s.installApproved(e.ctx, e.c, p.boolean("securityOnly"), reboot, func(m string) { e.log(agentproto.JobLogEntry{Kind: "info", Message: m}) })
		if err != nil {
			return failed(err)
		}
		if sum.Failed > 0 {
			return failedf("%s", sum)
		}
		return ok(sum.String())
	}
	return failedf("Schritt %s geht ohne Agent nicht", s.Type)
}

// finish wertet Exit-Code und Ausgabe aus und setzt ggf. Variablen.
func (e *execution) finish(p params, out string, code int, err error) stepResult {
	e.output(out)
	if err != nil {
		if e.ctx.Err() != nil {
			return failed(errCanceled)
		}
		return failed(err)
	}
	if code == 124 || code == 137 {
		e.log(agentproto.JobLogEntry{Kind: "info", Message: "Exit-Code " + strconv.Itoa(code) + ": vermutlich Zeitlimit überschritten"})
	}
	e.setVar(p.str("exitCodeVar"), strconv.Itoa(code))
	e.setVar(p.str("outputVar"), strings.TrimSpace(out))
	data := map[string]any{"exitCode": code}
	for _, c := range p.codes() {
		if c == code {
			return stepResult{Status: "ok", Message: fmt.Sprintf("Exit-Code %d", code), Data: data}
		}
	}
	return stepResult{Status: "failed", Message: fmt.Sprintf("Exit-Code %d (erwartet: %v)", code, p.codes()), Data: data}
}

func (e *execution) script(p params) stepResult {
	interp := p.str("interpreter")
	if interp == "" {
		interp = "/bin/sh"
	}
	if !interpRE.MatchString(interp) {
		return failedf("ungültiger Interpreter %q", interp)
	}
	file := path.Join(e.dir, fmt.Sprintf("step-%d.sh", e.seq))
	if err := e.c.uploadBytes(e.ctx, file, []byte(p.str("script"))); err != nil {
		return failed(err)
	}
	out, code, err := e.c.root(e.ctx, "cd "+q(e.dir)+" && "+envPrefix(e.env())+q(interp)+" "+q(file), timeout(p, 600))
	return e.finish(p, out, code, err)
}

func (e *execution) exeRun(p params) stepResult {
	prog := e.expand(p.str("path"))
	if sha := p.str("file"); sha != "" {
		f, err := e.repoFile(sha)
		if err != nil {
			return failed(err)
		}
		prog = f
		if _, code, err := e.c.run(e.ctx, "chmod 700 "+q(prog), nil, 1024); err != nil || code != 0 {
			return failedf("chmod: %s", errText(err, code, ""))
		}
	}
	if prog == "" {
		return failedf("kein Programm angegeben")
	}
	cmd := "cd " + q(e.dir) + " && " + envPrefix(e.env()) + q(prog)
	for _, a := range splitArgs(e.expand(p.str("args"))) {
		cmd += " " + q(a)
	}
	out, code, err := e.c.root(e.ctx, cmd, timeout(p, 3600))
	return e.finish(p, out, code, err)
}

func splitArgs(s string) []string {
	var out []string
	cur, quote, has := "", rune(0), false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, has = r, true
		case quote == 0 && r == ' ':
			if cur != "" || has {
				out, cur, has = append(out, cur), "", false
			}
		default:
			cur += string(r)
		}
	}
	if cur != "" || has {
		out = append(out, cur)
	}
	return out
}

func (e *execution) apt(kind string, p params) stepResult {
	pkgs := p.list("packages")
	if len(pkgs) == 0 {
		return failedf("keine Pakete angegeben")
	}
	quoted := make([]string, len(pkgs))
	for i, pk := range pkgs {
		if !pkgRE.MatchString(pk) {
			return failedf("ungültiger Paketname %q", pk)
		}
		quoted[i] = q(pk)
	}
	if kind == "apt.install" && p.boolean("update") {
		out, code, err := e.c.root(e.ctx, aptEnv+"apt-get update -q -o DPkg::Lock::Timeout=600", 10*time.Minute)
		if err != nil || code != 0 {
			e.output(out)
			return failedf("apt-get update fehlgeschlagen (%s)", errText(err, code, ""))
		}
	}
	verb, sub := "installiert", "install --no-install-recommends"
	if kind == "apt.remove" {
		verb, sub = "entfernt", "remove"
		if p.boolean("purge") {
			sub = "purge"
		}
	}
	out, code, err := e.c.root(e.ctx, aptEnv+"apt-get "+sub+" "+aptOpts+" -- "+strings.Join(quoted, " "), timeout(p, 3600))
	e.output(out)
	if err != nil {
		return failed(err)
	}
	if code != 0 {
		return stepResult{Status: "failed", Message: fmt.Sprintf("apt-get Exit-Code %d", code), Data: map[string]any{"exitCode": code}}
	}
	return ok(verb + ": " + strings.Join(pkgs, ", "))
}

func (e *execution) debInstall(p params) stepResult {
	f, err := e.repoFile(p.str("file"))
	if err != nil {
		return failed(err)
	}
	if !strings.HasSuffix(strings.ToLower(f), ".deb") {
		return failedf("%s ist keine .deb-Datei", path.Base(f))
	}
	// apt liest die Datei als Benutzer _apt -> Kopie in einem für alle lesbaren Ordner
	cmd := `d=$(mktemp -d) && chmod 755 "$d" && cp -- ` + q(f) + ` "$d/paket.deb" && chmod 644 "$d/paket.deb" && ` +
		aptEnv + `apt-get install ` + aptOpts + ` "$d/paket.deb"; rc=$?; rm -rf -- "$d"; exit $rc`
	out, code, err := e.c.root(e.ctx, cmd, timeout(p, 3600))
	e.output(out)
	if err != nil {
		return failed(err)
	}
	if code != 0 {
		return stepResult{Status: "failed", Message: fmt.Sprintf("apt-get Exit-Code %d", code), Data: map[string]any{"exitCode": code}}
	}
	return ok(path.Base(f) + " installiert")
}

func (e *execution) serviceControl(p params) stepResult {
	name := e.expand(p.str("name"))
	if !serviceRE.MatchString(name) {
		return failedf("ungültiger Dienstname %q", name)
	}
	if !strings.Contains(name, ".") {
		name += ".service"
	}
	sc := func(args ...string) error {
		out, code, err := e.c.root(e.ctx, "systemctl "+strings.Join(args, " ")+" -- "+q(name), 5*time.Minute)
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("systemctl %s: %s", args[0], strings.TrimSpace(out))
		}
		return nil
	}
	var done []string
	switch p.str("startType") {
	case "auto":
		if err := sc("enable"); err != nil {
			return failed(err)
		}
		done = append(done, "Starttyp automatisch")
	case "manual":
		if err := sc("disable"); err != nil {
			return failed(err)
		}
		done = append(done, "Starttyp manuell")
	case "disabled":
		_ = sc("disable")
		if err := sc("mask"); err != nil {
			return failed(err)
		}
		done = append(done, "deaktiviert (maskiert)")
	}
	if a := p.str("action"); a == "start" || a == "stop" || a == "restart" {
		if err := sc(a); err != nil {
			return failed(err)
		}
		done = append(done, map[string]string{"start": "gestartet", "stop": "beendet", "restart": "neu gestartet"}[a])
	}
	if len(done) == 0 {
		return ok("keine Änderung")
	}
	return ok(name + ": " + strings.Join(done, ", "))
}

// repoFile überträgt eine Datei des Auftrags (einmal je Ausführung) in den Arbeitsordner.
func (e *execution) repoFile(sha string) (string, error) {
	if p, ok := e.upload[sha]; ok {
		return p, nil
	}
	var ref *tasks.FileRef
	for i := range e.m.Files {
		if e.m.Files[i].SHA256 == sha {
			ref = &e.m.Files[i]
		}
	}
	if ref == nil {
		return "", errors.New("Datei ist nicht Teil des Auftrags")
	}
	if e.s.RepoPath == nil {
		return "", errors.New("Repository nicht verfügbar")
	}
	local, err := e.s.RepoPath(sha)
	if err != nil {
		return "", err
	}
	f, err := os.Open(local)
	if err != nil {
		return "", fmt.Errorf("Repository-Datei: %w", err)
	}
	defer f.Close()
	name := path.Base(strings.ReplaceAll(ref.Name, "\\", "/"))
	if name == "." || name == "/" || name == "" {
		name = sha
	}
	dst := path.Join(e.dir, fmt.Sprintf("%d-%s", len(e.upload), name))
	e.log(agentproto.JobLogEntry{Kind: "info", Message: fmt.Sprintf("Übertrage %s (%d Bytes)", ref.Name, ref.Size)})
	if err := e.c.upload(e.ctx, dst, f, sha); err != nil {
		return "", err
	}
	e.upload[sha], e.names[sha] = dst, name
	return dst, nil
}

func (e *execution) fileDownload(p params) stepResult {
	src, err := e.repoFile(p.str("file"))
	if err != nil {
		return failed(err)
	}
	dir := e.expand(p.str("target"))
	if !strings.HasPrefix(dir, "/") {
		return failedf("Zielordner muss ein absoluter Pfad sein: %q", dir)
	}
	dst := path.Join(dir, e.names[p.str("file")])
	cmd := "mkdir -p -- " + q(dir) + " && "
	if !p.boolean("overwrite") {
		cmd += "if [ -e " + q(dst) + " ]; then echo EDGAR_EXISTS; exit 0; fi; "
	}
	cmd += "cp -- " + q(src) + " " + q(dst) + ".edgar-tmp && chmod 644 -- " + q(dst) + ".edgar-tmp && mv -f -- " + q(dst) + ".edgar-tmp " + q(dst)
	out, code, err := e.c.root(e.ctx, cmd, 10*time.Minute)
	if err != nil || code != 0 {
		return failedf("%s", errText(err, code, out))
	}
	if strings.Contains(out, "EDGAR_EXISTS") {
		return ok("Datei existiert bereits, nicht überschrieben: " + dst)
	}
	return stepResult{Status: "ok", Message: dst + " geladen (Prüfsumme geprüft)", Data: map[string]any{"pfad": dst}}
}

// isDangerousPath verhindert Katastrophen durch Tippfehler oder leere Variablen.
func isDangerousPath(p string) bool {
	c := strings.TrimSuffix(path.Clean(strings.TrimSpace(p)), "/")
	if c == "" || c == "." || len(c) <= 3 || !strings.HasPrefix(c, "/") {
		return true
	}
	for _, bad := range []string{"/bin", "/boot", "/etc", "/usr", "/var", "/home", "/lib", "/lib64", "/opt", "/root", "/sbin", "/srv", "/proc", "/sys", "/dev", "/run", "/tmp"} {
		if c == bad || c == bad+"/*" {
			return true
		}
	}
	return false
}

func (e *execution) fileDelete(p params) stepResult {
	target := e.expand(p.str("path"))
	if isDangerousPath(target) {
		return failedf("Löschen von %q verweigert (Systempfad oder kein absoluter Pfad)", target)
	}
	// Treffer auflisten (Platzhalter nur im letzten Teil, find -name), dann einzeln löschen.
	list := "find " + q(target) + " -maxdepth 0 -printf '%y\\t%p\\n' 2>/dev/null"
	if base := path.Base(target); strings.ContainsAny(base, "*?") {
		list = "find " + q(path.Dir(target)) + " -mindepth 1 -maxdepth 1 -name " + q(base) + " -printf '%y\\t%p\\n' 2>/dev/null"
	}
	out, _, err := e.c.root(e.ctx, list, 5*time.Minute)
	if err != nil {
		return failed(err)
	}
	var files, dirs []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		typ, pth, found := strings.Cut(l, "\t")
		if !found || isDangerousPath(pth) {
			continue
		}
		if typ == "d" {
			dirs = append(dirs, pth)
		} else {
			files = append(files, pth)
		}
	}
	if len(dirs) > 0 && !p.boolean("recursive") {
		return failedf("%s ist ein Ordner (\"Ordner mit Inhalt löschen\" nicht gesetzt)", dirs[0])
	}
	all := append(files, dirs...)
	if len(all) == 0 {
		return ok("nichts zu löschen (nicht vorhanden)")
	}
	cmd := "rm -rf --"
	for _, f := range all {
		cmd += " " + q(f)
	}
	if out, code, err := e.c.root(e.ctx, cmd, 30*time.Minute); err != nil || code != 0 {
		return failedf("%s", errText(err, code, out))
	}
	return ok(fmt.Sprintf("%d Element(e) gelöscht", len(all)))
}

func (e *execution) fileCopy(p params) stepResult {
	src, dst := e.expand(p.str("source")), e.expand(p.str("target"))
	ow := "0"
	if p.boolean("overwrite") {
		ow = "1"
	}
	cmd := "src=" + q(src) + "; dst=" + q(dst) + "; " +
		`[ -d "$dst" ] && dst="$dst/$(basename -- "$src")"; ` +
		`if [ -e "$dst" ] && [ ` + ow + ` != 1 ]; then echo "EDGAR_EXISTS $dst"; exit 0; fi; cp -- "$src" "$dst" && echo "EDGAR_COPIED $dst"`
	out, code, err := e.c.root(e.ctx, cmd, 30*time.Minute)
	if err != nil || code != 0 {
		return failedf("%s", errText(err, code, out))
	}
	if strings.Contains(out, "EDGAR_EXISTS") {
		return ok("Ziel existiert, nicht überschrieben: " + strings.TrimSpace(strings.SplitN(out, "EDGAR_EXISTS", 2)[1]))
	}
	return ok(src + " → " + dst)
}
