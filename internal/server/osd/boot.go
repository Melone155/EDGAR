package osd

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/osd/dhcp"
	"github.com/Melone155/EDGAR/internal/osd/tftp"
)

// Runtime ist der OSD-Dienst: beantwortet PXE (DHCP-Proxy), liefert
// Bootdateien (TFTP/HTTP) und Antwortdateien, nimmt Fortschritt entgegen.
type Runtime struct {
	S    *Service
	Base string // http://<OSD-IP>:<Port>, wie die Clients den Dienst erreichen
	IP   net.IP
	// Bootstrap liefert Base64 der bootstrap.json (Server-Adresse + CA).
	Bootstrap func(ctx context.Context) (string, error)
	// AgentPackage liefert den Pfad des aktuellen Agent-Pakets (os: windows|linux, format: msi|deb).
	AgentPackage func(ctx context.Context, osName, format string) (string, error)
	// AptProxy: apt-Proxy aus den Update-Einstellungen (optional).
	AptProxy func(ctx context.Context) string
	// Enroll erzeugt ein Einmal-Registrierungstoken.
	Enroll func(ctx context.Context, desc string) (plain, id string, err error)
	Log    *slog.Logger

	mu   sync.Mutex
	byIP map[string]string // Client-IP -> Zuweisung (aus TFTP/HTTP mit MAC)
}

func (r *Runtime) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// row: offene Zuweisung mit Vorlage und Geheimnissen.
type row struct {
	Assignment
	tpl Template
	sec secrets
}

func (r *Runtime) load(ctx context.Context, where string, args ...any) (*row, error) {
	q := `SELECT ` + asgCols + `, a.secrets_enc, ` + tplCols + ` FROM osd_assignment a JOIN osd_template t ON t.id = a.template_id
		WHERE a.expires_at > $1 AND ` + where + ` ORDER BY a.created_at DESC LIMIT 1`
	var x row
	var enc []byte
	t := &x.tpl
	err := r.S.pool.QueryRow(ctx, q, append([]any{r.S.now()}, args...)...).Scan(
		&x.ID, &x.MAC, &x.UUID, &x.Hostname, &x.TemplateID, &x.Template, &x.OS, &x.State, &x.Progress, &x.Message, &x.ClientIP, &x.DeviceID,
		&x.CreatedBy, &x.CreatedAt, &x.StartedAt, &x.FinishedAt, &x.ExpiresAt, &x.LastEventAt, &enc,
		&t.ID, &t.Name, &t.OS, &t.BootMedia, &t.ImageMedia, &t.ImageIndex, &t.Locale, &t.Keyboard, &t.Timezone, &t.AdminUser, &t.InstallDrivers, &t.ProductKey, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if x.sec, err = r.S.open(x.ID, enc); err != nil {
		return nil, err
	}
	return &x, nil
}

// forBoot: Zuweisung, für die (noch) gebootet werden darf.
func (r *Runtime) forBoot(ctx context.Context, mac, uuid string) (*row, error) {
	return r.load(ctx, `a.state IN ('pending','booting') AND ((a.mac <> '' AND a.mac = $2) OR (a.uuid <> '' AND a.uuid = $3))`, mac, uuid)
}

func (r *Runtime) byToken(ctx context.Context, token string) (*row, error) {
	if len(token) < 20 || len(token) > 100 {
		return nil, ErrToken
	}
	x, err := r.load(ctx, `a.state IN ('pending','booting','installing','finalizing') AND a.token_hash = $2`, hashToken(token))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrToken
	}
	return x, err
}

// transition setzt den Zustand vorwärts (nie zurück) und schreibt ein Ereignis.
func (r *Runtime) transition(ctx context.Context, id, state string, progress int, stage, msg, ip string) {
	order := map[string]int{StatePending: 0, StateBooting: 1, StateInstalling: 2, StateFinalizing: 3, StateFailed: 9}
	err := pgx.BeginFunc(ctx, r.S.pool, func(tx pgx.Tx) error {
		var cur string
		if err := tx.QueryRow(ctx, "SELECT state FROM osd_assignment WHERE id::text=$1 FOR UPDATE", id).Scan(&cur); err != nil {
			return err
		}
		if cur == StateDone || cur == StateFailed || cur == StateCanceled {
			return nil
		}
		set := cur
		if state != "" && order[state] > order[cur] {
			set = state
		}
		var fin any
		if set == StateFailed {
			fin = r.S.now()
		}
		if _, err := tx.Exec(ctx, `UPDATE osd_assignment SET state=$2, progress=GREATEST(progress, $3), message=CASE WHEN $4 <> '' THEN $4 ELSE message END,
			started_at=coalesce(started_at, $5), client_ip=CASE WHEN $6 <> '' THEN $6 ELSE client_ip END, finished_at=coalesce($7, finished_at) WHERE id::text=$1`,
			id, set, max(0, min(progress, 100)), clip(msg, 500), r.S.now(), ip, fin); err != nil {
			return err
		}
		return r.S.eventTx(ctx, tx, id, stage, msg)
	})
	if err != nil {
		r.log().Warn("OSD: Zustand nicht gespeichert", "zuweisung", id, "fehler", err)
	}
}

func (r *Runtime) rememberIP(ip, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byIP == nil {
		r.byIP = map[string]string{}
	}
	r.byIP[ip] = id
}

// ---- DHCP ------------------------------------------------------------------------------

// DHCPBoot entscheidet, ob und womit ein PXE-Client gebootet wird. nil = keine Antwort.
func (r *Runtime) DHCPBoot(ctx context.Context, p *dhcp.Packet) *dhcp.Boot {
	if !p.IsPXE() {
		return nil
	}
	mac, uuid := p.MAC(), p.GUID()
	x, err := r.forBoot(ctx, mac, uuid)
	if errors.Is(err, ErrNotFound) {
		r.S.RecordSeen(ctx, mac, uuid, p.Arch(), p.VendorClass())
		return nil
	}
	if err != nil {
		r.log().Warn("OSD: Zuweisung nicht lesbar", "fehler", err)
		return nil
	}
	if !p.UEFIx64() {
		r.transition(ctx, x.ID, "", 0, "nicht unterstützt", fmt.Sprintf("Firmware-Architektur %d: nur UEFI x64 wird unterstützt (BIOS/Legacy-Boot im Setup abschalten)", p.Arch()), "")
		return nil
	}
	name := strings.SplitN(x.tpl.BootMedia, "/", 2)[1]
	b := &dhcp.Boot{ServerIP: r.IP}
	switch {
	case x.tpl.OS == "windows" && p.IsHTTPBoot():
		r.transition(ctx, x.ID, "", 0, "nicht unterstützt", "Windows-Installation braucht PXE-Boot (nicht HTTP-Boot)", "")
		return nil
	case x.tpl.OS == "windows":
		b.File = "winpe/" + name + "/bootmgfw.efi"
		b.BCDPath = `\winpe\` + name + `\BCD`
	case p.IsHTTPBoot():
		b.File = r.Base + "/osd/boot/linux/" + name + "/shimx64.efi"
	default:
		b.File = "linux/" + name + "/shimx64.efi"
	}
	if p.MessageType() == dhcp.Discover {
		how := "PXE"
		if p.IsHTTPBoot() {
			how = "HTTP-Boot"
		}
		r.transition(ctx, x.ID, StateBooting, 2, "Netzwerkstart", how+" (UEFI x64) – Bootdatei "+b.File, "")
	}
	return b
}

// ---- TFTP ------------------------------------------------------------------------------

var (
	grubMACRE = regexp.MustCompile(`^(?:edgar-|grub\.cfg-01-)([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})(?:\.cfg)?$`)
)

// TFTPOpen liefert Bootdateien aus winpe/ und linux/ sowie die virtuellen grub.cfg-Dateien.
func (r *Runtime) TFTPOpen(remote *net.UDPAddr, p string) (*tftp.File, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if cfg, ok := r.virtualGrub(ctx, remote.IP.String(), p, ""); ok {
		b := []byte(cfg)
		return &tftp.File{R: strings.NewReader(cfg), Size: int64(len(b))}, nil
	}
	full, err := r.S.Resolve(p, "winpe", "linux")
	if err != nil {
		return nil, tftp.ErrFileNotFound
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, tftp.ErrFileNotFound
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &tftp.File{R: f, Size: fi.Size(), Close: func() { f.Close() }}, nil
}

// OnTFTPTransfer meldet wichtige Schritte als Ereignis (WinPE geladen, Kernel geladen).
func (r *Runtime) OnTFTPTransfer(remote *net.UDPAddr, p string, size int64, err error) {
	base := strings.ToLower(path.Base(p))
	if err != nil || (base != "boot.wim" && base != "vmlinuz" && base != "linux") {
		return
	}
	r.mu.Lock()
	id := r.byIP[remote.IP.String()]
	r.mu.Unlock()
	if id == "" {
		return
	}
	msg := "WinPE geladen"
	if base != "boot.wim" {
		msg = "Linux-Kernel geladen"
	}
	r.transition(context.Background(), id, StateBooting, 5, "Netzwerkstart", fmt.Sprintf("%s (%d MB)", msg, size>>20), "")
}

// virtualGrub erzeugt grub.cfg-Dateien. prefix: "" (TFTP) oder "/osd/boot" (HTTP).
func (r *Runtime) virtualGrub(ctx context.Context, ip, p, prefix string) (string, bool) {
	base := strings.ToLower(path.Base(p))
	if m := grubMACRE.FindStringSubmatch(base); m != nil {
		mac := strings.ReplaceAll(m[1], "-", ":")
		x, err := r.forBoot(ctx, mac, "")
		if err != nil || x.tpl.OS == "windows" {
			return LocalBootGrub, true
		}
		if r.answersElsewhere(ctx, x, ip, "Bootmenü") {
			return LocalBootGrub, true
		}
		r.rememberIP(ip, x.ID)
		med, err := r.S.medium(x.tpl.BootMedia)
		if err != nil {
			r.transition(ctx, x.ID, "", 0, "Fehler", "Bootmedium "+x.tpl.BootMedia+" nicht gefunden", ip)
			return LocalBootGrub, true
		}
		in := RenderInput{Base: r.Base, Token: x.sec.Token, Hostname: x.Hostname, Tpl: x.tpl, Medium: med, BootPrefix: prefix}
		cfg, err := in.GrubConfig()
		if err != nil {
			r.transition(ctx, x.ID, "", 0, "Fehler", "Bootmenü: "+err.Error(), ip)
			return LocalBootGrub, true
		}
		r.transition(ctx, x.ID, StateBooting, 4, "Netzwerkstart", "Bootmenü geladen (GRUB)", ip)
		return cfg, true
	}
	if base == "grub.cfg" {
		return GenericGrub, true
	}
	return "", false
}

// ---- HTTP ------------------------------------------------------------------------------

// Handler liefert die HTTP-Schnittstelle des OSD-Dienstes.
func (r *Runtime) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /osd/boot/{path...}", r.handleBoot)
	mux.HandleFunc("POST /osd/v1/winpe/plan", r.handlePlan)
	mux.HandleFunc("GET /osd/t/{token}/{file}", r.handleTokenFile)
	mux.HandleFunc("POST /osd/t/{token}/progress", r.handleProgress)
	mux.HandleFunc("GET /osd/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	return mux
}

func clientIP(req *http.Request) string {
	h, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return h
}

func (r *Runtime) handleBoot(w http.ResponseWriter, req *http.Request) {
	p, ok := tftp.NormalizePath(req.PathValue("path"))
	if !ok {
		http.NotFound(w, req)
		return
	}
	if cfg, ok := r.virtualGrub(req.Context(), clientIP(req), p, "/osd/boot"); ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, cfg)
		return
	}
	full, err := r.S.Resolve(p, "winpe", "linux")
	if err != nil {
		http.NotFound(w, req)
		return
	}
	serveFile(w, req, full)
}

func serveFile(w http.ResponseWriter, req *http.Request, full string) {
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, req)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "Fehler", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, req, fi.Name(), fi.ModTime(), f) // mit Range (Fortsetzen großer Images)
}

// Plan ist die Anweisung für das WinPE-Installationsskript.
type Plan struct {
	AssignmentID string `json:"assignmentId"`
	Hostname     string `json:"hostname"`
	Token        string `json:"token"`
	ImageURL     string `json:"imageUrl"`
	ImageFile    string `json:"imageFile"`
	ImageIndex   int    `json:"imageIndex"`
	DriversURL   string `json:"driversUrl,omitempty"`
	DriversPath  string `json:"driversPath,omitempty"`
	UnattendURL  string `json:"unattendUrl"`
	SetupURL     string `json:"setupCompleteUrl"`
	AgentURL     string `json:"agentUrl"`
	ProgressURL  string `json:"progressUrl"`
}

func (r *Runtime) handlePlan(w http.ResponseWriter, req *http.Request) {
	var in struct {
		MACs         []string `json:"macs"`
		UUID         string   `json:"uuid"`
		Manufacturer string   `json:"manufacturer"`
		Model        string   `json:"model"`
		Serial       string   `json:"serial"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 16<<10)).Decode(&in); err != nil || len(in.MACs) > 32 {
		http.Error(w, "ungültige Anfrage", http.StatusBadRequest)
		return
	}
	uuid, _ := NormalizeUUID(in.UUID)
	var x *row
	var err error
	for _, m := range append(in.MACs, "") {
		mac, ok := NormalizeMAC(m)
		if !ok || (mac == "" && uuid == "") {
			continue
		}
		x, err = r.load(req.Context(), `a.state IN ('pending','booting','installing') AND ((a.mac <> '' AND a.mac = $2) OR (a.uuid <> '' AND a.uuid = $3))`, mac, uuid)
		if err == nil {
			break
		}
	}
	if x == nil || x.tpl.OS != "windows" {
		http.Error(w, "Für dieses Gerät gibt es keinen Windows-Installationsauftrag.", http.StatusNotFound)
		return
	}
	if r.answersElsewhere(req.Context(), x, clientIP(req), "Installationsplan") {
		http.Error(w, "Zuweisung ist an eine andere Adresse gebunden", http.StatusForbidden)
		return
	}
	img, err := r.S.medium(x.tpl.ImageMedia)
	if err != nil || img.Image == "" {
		r.transition(req.Context(), x.ID, StateFailed, 0, "Fehler", "Windows-Image "+x.tpl.ImageMedia+" nicht gefunden", clientIP(req))
		http.Error(w, "Windows-Image fehlt auf dem Server", http.StatusConflict)
		return
	}
	tu := r.Base + "/osd/t/" + x.sec.Token
	p := Plan{AssignmentID: x.ID, Hostname: x.Hostname, Token: x.sec.Token, ImageURL: tu + "/image", ImageFile: img.Image, ImageIndex: x.tpl.ImageIndex,
		UnattendURL: tu + "/unattend.xml", SetupURL: tu + "/setupcomplete.cmd", AgentURL: tu + "/agent.msi", ProgressURL: tu + "/progress"}
	msg := fmt.Sprintf("WinPE gestartet (%s %s, Seriennummer %s)", clip(in.Manufacturer, 80), clip(in.Model, 80), clip(in.Serial, 60))
	if x.tpl.InstallDrivers {
		if d := r.S.driverDir(in.Manufacturer, in.Model); d != "" {
			p.DriversPath = d
			p.DriversURL = tu + "/drivers.zip?path=" + url.QueryEscape(d)
			msg += "; Treiber: " + d
		} else {
			msg += "; keine Treiber für dieses Modell hinterlegt"
		}
	}
	r.rememberIP(clientIP(req), x.ID)
	r.transition(req.Context(), x.ID, StateInstalling, 8, "Installation", msg, clientIP(req))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(p)
}

// answerFiles enthalten Geheimnisse und dürfen nur begrenzt oft abgerufen werden.
var answerFiles = map[string]bool{"unattend.xml": true, "setupcomplete.cmd": true, "preseed.cfg": true, "user-data": true, "finish.sh": true}

// bindAnswers bindet die Antwortdateien an die erste Adresse, die sie abruft.
// PXE kennt kein Geheimnis des Geräts, MAC und UUID lassen sich fälschen: Der
// Zweite bekommt nichts, und der Administrator sieht die Meldung. Gebunden wird
// erst hier, weil sich die Adresse zwischen Firmware und Installationssystem
// ändern kann.
func (r *Runtime) bindAnswers(ctx context.Context, x *row, ip, what string) bool {
	var bound string
	err := r.S.pool.QueryRow(ctx, "UPDATE osd_assignment SET answer_ip = CASE WHEN answer_ip = '' THEN $2 ELSE answer_ip END WHERE id::text=$1 RETURNING answer_ip", x.ID, ip).Scan(&bound)
	if err != nil {
		r.log().Warn("OSD: Adresse nicht gespeichert", "zuweisung", x.ID, "fehler", err)
		return false
	}
	// Der Linux-Installer kann nach dem Laden der Antwortdatei das Netzwerk neu einrichten und
	// eine andere Adresse bekommen. Das Abschlussskript darf deshalb beim ersten Abruf wechseln.
	if bound != ip && what == "finish.sh" && x.State != StateFinalizing {
		tag, err := r.S.pool.Exec(ctx, "UPDATE osd_assignment SET answer_ip=$2 WHERE id::text=$1 AND answer_ip=$3 AND state <> 'finalizing'", x.ID, ip, bound)
		if err == nil && tag.RowsAffected() == 1 {
			r.transition(ctx, x.ID, "", 0, "Warnung", fmt.Sprintf("Adresse während der Installation gewechselt: %s → %s. Gehören nicht beide zu diesem Gerät, Installation abbrechen.", bound, ip), "")
			return true
		}
	}
	return r.sameClient(ctx, x, bound, ip, what)
}

// answersElsewhere: Wurden die Antwortdateien schon an eine andere Adresse
// ausgeliefert? Dann gibt es auch kein Installations-Token mehr.
func (r *Runtime) answersElsewhere(ctx context.Context, x *row, ip, what string) bool {
	var bound string
	if err := r.S.pool.QueryRow(ctx, "SELECT answer_ip FROM osd_assignment WHERE id::text=$1", x.ID).Scan(&bound); err != nil {
		return true
	}
	return bound != "" && !r.sameClient(ctx, x, bound, ip, what)
}

func (r *Runtime) sameClient(ctx context.Context, x *row, bound, ip, what string) bool {
	if bound == ip {
		return true
	}
	r.log().Warn("OSD: Abruf von fremder Adresse abgewiesen", "zuweisung", x.ID, "datei", what, "adresse", ip, "gebunden", bound)
	r.transition(ctx, x.ID, "", 0, "Warnung", fmt.Sprintf("%s von %s abgewiesen: Die Antwortdateien gingen bereits an %s. "+
		"Gehört eine der Adressen nicht zu diesem Gerät, Installation abbrechen, Kennwort und Registrierung als bekannt ansehen. Sonst Zuweisung abbrechen und wiederholen.", what, ip, bound), "")
	return false
}

func (r *Runtime) countFetch(ctx context.Context, id string) bool {
	var n int
	err := r.S.pool.QueryRow(ctx, "UPDATE osd_assignment SET answer_fetches = answer_fetches + 1 WHERE id::text=$1 RETURNING answer_fetches", id).Scan(&n)
	return err == nil && n <= MaxAnswerFetches*3
}

// ensureEnroll erzeugt beim ersten Bedarf ein Einmal-Registrierungstoken.
func (r *Runtime) ensureEnroll(ctx context.Context, x *row) error {
	if x.sec.EnrollToken != "" {
		return nil
	}
	if r.Enroll == nil {
		return errors.New("Registrierung nicht eingerichtet")
	}
	plain, tid, err := r.Enroll(ctx, "OS-Deployment: "+x.Hostname)
	if err != nil {
		return err
	}
	x.sec.EnrollToken = plain
	_, err = r.S.pool.Exec(ctx, "UPDATE osd_assignment SET secrets_enc=$2, enroll_token_id=$3 WHERE id::text=$1", x.ID, r.S.seal(x.ID, x.sec), tid)
	return err
}

func (r *Runtime) render(ctx context.Context, x *row) (RenderInput, error) {
	in := RenderInput{Base: r.Base, Token: x.sec.Token, Hostname: x.Hostname, Tpl: x.tpl, Password: x.sec.AdminPassword, ODJ: x.sec.ODJ, EnrollToken: x.sec.EnrollToken}
	if r.AptProxy != nil {
		in.AptProxy = r.AptProxy(ctx)
	}
	if r.Bootstrap != nil {
		b, err := r.Bootstrap(ctx)
		if err != nil {
			return in, err
		}
		in.Bootstrap = b
	}
	return in, nil
}

func (r *Runtime) handleTokenFile(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	x, err := r.byToken(ctx, req.PathValue("token"))
	if err != nil {
		http.Error(w, "Installations-Token ungültig oder abgelaufen", http.StatusForbidden)
		return
	}
	file := req.PathValue("file")
	ip := clientIP(req)
	fail := func(msg string, err error) {
		r.log().Warn("OSD: "+msg, "zuweisung", x.ID, "fehler", err)
		r.transition(ctx, x.ID, "", 0, "Fehler", msg+": "+err.Error(), ip)
		http.Error(w, msg, http.StatusInternalServerError)
	}
	if answerFiles[file] && !r.bindAnswers(ctx, x, ip, file) {
		http.Error(w, "Zuweisung ist an eine andere Adresse gebunden", http.StatusForbidden)
		return
	}
	if answerFiles[file] && !r.countFetch(ctx, x.ID) {
		r.transition(ctx, x.ID, "", 0, "gesperrt", "Antwortdateien zu oft abgerufen – Zuweisung wiederholen", ip)
		http.Error(w, "zu viele Abrufe", http.StatusForbidden)
		return
	}
	text := func(s string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, s)
	}
	linux := x.tpl.OS == "ubuntu" || x.tpl.OS == "debian"
	switch {
	case file == "unattend.xml" && x.tpl.OS == "windows":
		in, err := r.render(ctx, x)
		if err != nil {
			fail("Antwortdatei", err)
			return
		}
		s, err := in.Unattend()
		if err != nil {
			fail("Antwortdatei", err)
			return
		}
		text(s)
	case file == "setupcomplete.cmd" && x.tpl.OS == "windows":
		if err := r.ensureEnroll(ctx, x); err != nil {
			fail("Registrierungstoken", err)
			return
		}
		in, err := r.render(ctx, x)
		if err == nil {
			var s string
			if s, err = in.SetupComplete(); err == nil {
				text(s)
				return
			}
		}
		fail("SetupComplete", err)
	case file == "preseed.cfg" && x.tpl.OS == "debian", file == "user-data" && x.tpl.OS == "ubuntu":
		in, err := r.render(ctx, x)
		if err != nil {
			fail("Antwortdatei", err)
			return
		}
		var s string
		if file == "preseed.cfg" {
			s, err = in.Preseed()
		} else {
			s, err = in.UserData()
		}
		if err != nil {
			fail("Antwortdatei", err)
			return
		}
		r.transition(ctx, x.ID, StateInstalling, 10, "Installation", "Installationsprogramm hat die Antwortdatei geladen", ip)
		text(s)
	case file == "meta-data" && x.tpl.OS == "ubuntu":
		text(RenderInput{Hostname: x.Hostname}.MetaData(x.ID))
	case file == "vendor-data" && x.tpl.OS == "ubuntu":
		text("")
	case file == "finish.sh" && linux:
		if err := r.ensureEnroll(ctx, x); err != nil {
			fail("Registrierungstoken", err)
			return
		}
		in, err := r.render(ctx, x)
		if err == nil {
			var s string
			if s, err = in.Finish(); err == nil {
				r.transition(ctx, x.ID, StateFinalizing, 90, "Abschluss", "Betriebssystem installiert, Agent wird eingerichtet", ip)
				text(s)
				return
			}
		}
		fail("Abschlussskript", err)
	case file == "image" && x.tpl.OS == "windows":
		img, err := r.S.medium(x.tpl.ImageMedia)
		if err != nil || img.Image == "" {
			http.NotFound(w, req)
			return
		}
		full, err := r.S.Resolve(x.tpl.ImageMedia+"/"+img.Image, "windows")
		if err != nil {
			http.NotFound(w, req)
			return
		}
		serveFile(w, req, full)
	case file == "drivers.zip" && x.tpl.OS == "windows":
		p, ok := tftp.NormalizePath(req.URL.Query().Get("path"))
		if !ok || !strings.HasPrefix(strings.ToLower(p), "drivers/") || strings.Count(p, "/") != 2 {
			http.NotFound(w, req)
			return
		}
		r.serveZip(w, req, p)
	case file == "agent.msi" && x.tpl.OS == "windows", file == "agent.deb" && linux:
		osName, format := "windows", "msi"
		if linux {
			osName, format = "linux", "deb"
		}
		if r.AgentPackage == nil {
			http.NotFound(w, req)
			return
		}
		full, err := r.AgentPackage(ctx, osName, format)
		if err != nil {
			fail("Agent-Paket", err)
			return
		}
		serveFile(w, req, full)
	default:
		http.NotFound(w, req)
	}
}

// serveZip packt einen Treiberordner beim Abruf (Verzeichnis unterhalb drivers/).
func (r *Runtime) serveZip(w http.ResponseWriter, req *http.Request, rel string) {
	parts := strings.Split(rel, "/")
	dir := r.S.MediaDir
	for _, p := range parts {
		n, ok := lookup(dir, p)
		if !ok {
			http.NotFound(w, req)
			return
		}
		dir = filepath.Join(dir, n)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	zw := zip.NewWriter(w)
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		relp, _ := filepath.Rel(dir, p)
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		zf, err := zw.Create(filepath.ToSlash(relp))
		if err != nil {
			return err
		}
		_, err = io.Copy(zf, f)
		return err
	})
	_ = zw.Close()
}

func (r *Runtime) handleProgress(w http.ResponseWriter, req *http.Request) {
	x, err := r.byToken(req.Context(), req.PathValue("token"))
	if err != nil {
		http.Error(w, "Installations-Token ungültig oder abgelaufen", http.StatusForbidden)
		return
	}
	var in struct {
		Stage   string `json:"stage"`
		Percent int    `json:"percent"`
		Message string `json:"message"`
	}
	req.Body = http.MaxBytesReader(w, req.Body, 8<<10)
	if strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			http.Error(w, "ungültig", http.StatusBadRequest)
			return
		}
	} else {
		if err := req.ParseForm(); err != nil {
			http.Error(w, "ungültig", http.StatusBadRequest)
			return
		}
		in.Stage, in.Message = req.PostForm.Get("stage"), req.PostForm.Get("message")
		in.Percent, _ = strconv.Atoi(req.PostForm.Get("percent"))
	}
	state, label := "", "Installation"
	switch in.Stage {
	case "installing":
		state = StateInstalling
	case "finalizing":
		state, label = StateFinalizing, "Abschluss"
		in.Percent = max(in.Percent, 90)
	case "failed":
		state, label = StateFailed, "Fehler"
	case "log":
		label = "Meldung"
	default:
		http.Error(w, "unbekannte Phase", http.StatusBadRequest)
		return
	}
	r.transition(req.Context(), x.ID, state, in.Percent, label, strings.TrimSpace(in.Message), clientIP(req))
	w.WriteHeader(http.StatusNoContent)
}

// ---- Abschluss und Zeitlimits ----------------------------------------------------------

// CheckCompleted markiert Installationen als fertig, sobald sich der Agent mit
// dem Registrierungstoken der Zuweisung angemeldet hat, und beendet hängende
// bzw. abgelaufene Zuweisungen.
func (s *Service) CheckCompleted(ctx context.Context) (int, error) {
	done := 0
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE osd_assignment a SET state='done', progress=100, device_id=d.id, finished_at=$1,
				message='Agent registriert – Installation abgeschlossen'
			FROM device d WHERE a.state IN ('installing','finalizing') AND a.enroll_token_id IS NOT NULL AND d.enrolled_token = a.enroll_token_id
			RETURNING a.id::text, d.hostname`, s.now())
		if err != nil {
			return err
		}
		type ev struct{ id, host string }
		var evs []ev
		for rows.Next() {
			var e ev
			if err := rows.Scan(&e.id, &e.host); err != nil {
				rows.Close()
				return err
			}
			evs = append(evs, e)
		}
		rows.Close()
		for _, e := range evs {
			if err := s.eventTx(ctx, tx, e.id, "fertig", "Agent registriert als "+e.host); err != nil {
				return err
			}
			done++
		}
		// hängende Installationen und abgelaufene Zuweisungen
		for _, c := range []struct{ where, state, msg string }{
			{`state='finalizing' AND coalesce((SELECT max(at) FROM osd_event e WHERE e.assignment_id = a.id), created_at) < $1::timestamptz - interval '4 hours'`, StateFailed, "Agent hat sich nicht innerhalb von 4 Stunden registriert"},
			{`state IN ('booting','installing') AND coalesce((SELECT max(at) FROM osd_event e WHERE e.assignment_id = a.id), created_at) < $1::timestamptz - interval '6 hours'`, StateFailed, "keine Rückmeldung seit 6 Stunden"},
			{`state='pending' AND expires_at < $1::timestamptz`, StateCanceled, "abgelaufen, ohne dass das Gerät per Netzwerk gestartet wurde"},
		} {
			rows, err := tx.Query(ctx, `UPDATE osd_assignment a SET state=$2, message=$3, finished_at=$1 WHERE `+c.where+` RETURNING id::text`, s.now(), c.state, c.msg)
			if err != nil {
				return err
			}
			var ids []string
			for rows.Next() {
				var id string
				_ = rows.Scan(&id)
				ids = append(ids, id)
			}
			rows.Close()
			for _, id := range ids {
				if err := s.eventTx(ctx, tx, id, stateLabel(c.state), c.msg); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return done, err
}
