package osd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"text/template"
	"unicode/utf16"
)

// RenderInput: alles, was eine Antwortdatei braucht.
type RenderInput struct {
	Base        string // http://<OSD-IP>:<Port>
	Token       string
	Hostname    string
	Tpl         Template
	Password    string // lokaler Admin (Klartext nur für Windows-unattend, sonst Hash)
	ODJ         string
	EnrollToken string // Registrierungstoken (Einmal-Token)
	Bootstrap   string // Base64 der bootstrap.json (Server-Adresse + CA, kein Geheimnis)
	AptProxy    string
	Medium      *Medium // Bootmedium (Linux: Kernel/initrd/ISO)
	// BootPrefix: Pfadpräfix für Kernel/initrd in grub.cfg ("" = TFTP-Wurzel, "/osd/boot" = HTTP-Boot)
	BootPrefix string
}

func (in RenderInput) TokenURL() string { return in.Base + "/osd/t/" + in.Token }

// Windows-Zeitzonen (IANA -> Windows-ID); andere Zeitzonen sind für Windows-Vorlagen nicht erlaubt.
var windowsTZ = map[string]string{
	"Europe/Berlin": "W. Europe Standard Time", "Europe/Vienna": "W. Europe Standard Time", "Europe/Zurich": "W. Europe Standard Time",
	"Europe/Amsterdam": "W. Europe Standard Time", "Europe/Rome": "W. Europe Standard Time", "Europe/Stockholm": "W. Europe Standard Time",
	"Europe/Luxembourg": "W. Europe Standard Time", "Europe/Paris": "Romance Standard Time", "Europe/Brussels": "Romance Standard Time",
	"Europe/Madrid": "Romance Standard Time", "Europe/Copenhagen": "Romance Standard Time", "Europe/Warsaw": "Central European Standard Time",
	"Europe/Prague": "Central Europe Standard Time", "Europe/Budapest": "Central Europe Standard Time", "Europe/London": "GMT Standard Time",
	"Europe/Dublin": "GMT Standard Time", "Europe/Lisbon": "GMT Standard Time", "Europe/Helsinki": "FLE Standard Time", "Europe/Athens": "GTB Standard Time",
	"Europe/Istanbul": "Turkey Standard Time", "Europe/Moscow": "Russian Standard Time", "UTC": "UTC", "Etc/UTC": "UTC",
	"America/New_York": "Eastern Standard Time", "America/Chicago": "Central Standard Time", "America/Denver": "Mountain Standard Time",
	"America/Los_Angeles": "Pacific Standard Time", "Asia/Tokyo": "Tokyo Standard Time", "Asia/Shanghai": "China Standard Time", "Asia/Kolkata": "India Standard Time",
}

// WindowsTimezone liefert die Windows-ID oder "".
func WindowsTimezone(iana string) string { return windowsTZ[iana] }

// Tastatur (Linux-Kürzel) -> Windows-Eingabegebietsschema.
var windowsInput = map[string]string{"de": "de-DE", "ch": "de-CH", "at": "de-AT", "us": "en-US", "gb": "en-GB", "fr": "fr-FR", "it": "it-IT", "es": "es-ES", "nl": "nl-NL", "pl": "pl-PL"}

func posixLocale(l string) string { return strings.ReplaceAll(l, "-", "_") + ".UTF-8" }

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// unattendPassword: Format der Antwortdatei mit PlainText=false
// (Base64 von UTF-16LE(Kennwort + "Password")). Das ist nur eine Verschleierung;
// geschützt wird die Datei durch das Installations-Token, die Abrufgrenze und
// das Löschen nach der Installation.
func unattendPassword(pw string) string {
	u := utf16.Encode([]rune(pw + "Password"))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

var funcs = template.FuncMap{
	"x":     xmlText,
	"j":     func(s string) string { b, _ := json.Marshal(s); return string(b) },
	"sq":    func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" },
	"posix": posixLocale,
}

const comp = `processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"`

var unattendTpl = template.Must(template.New("u").Funcs(funcs).Parse(`<?xml version="1.0" encoding="utf-8"?>
<!-- EDGAR OS-Deployment: {{x .Hostname}} (wird nach der Installation gelöscht) -->
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" ` + comp + `>
      <ComputerName>{{x .Hostname}}</ComputerName>
      <TimeZone>{{x .WinTZ}}</TimeZone>{{if .Tpl.ProductKey}}
      <ProductKey>{{x .Tpl.ProductKey}}</ProductKey>{{end}}
    </component>
    <component name="Microsoft-Windows-Deployment" ` + comp + `>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>{{if .ODJ}}
    <component name="Microsoft-Windows-UnattendedJoin" ` + comp + `>
      <Identification>
        <Provisioning>
          <AccountData>{{x .ODJ}}</AccountData>
        </Provisioning>
      </Identification>
    </component>{{end}}
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" ` + comp + `>
      <InputLocale>{{x .Input}}</InputLocale>
      <SystemLocale>{{x .Tpl.Locale}}</SystemLocale>
      <UILanguage>{{x .Tpl.Locale}}</UILanguage>
      <UserLocale>{{x .Tpl.Locale}}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" ` + comp + `>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{{x .Tpl.AdminUser}}</Name>
            <DisplayName>{{x .Tpl.AdminUser}}</DisplayName>
            <Group>Administrators</Group>
            <Password>
              <Value>{{.PwEnc}}</Value>
              <PlainText>false</PlainText>
            </Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <TimeZone>{{x .WinTZ}}</TimeZone>
    </component>
  </settings>
</unattend>
`))

func (in RenderInput) Unattend() (string, error) {
	tz := WindowsTimezone(in.Tpl.Timezone)
	if tz == "" {
		return "", fmt.Errorf("Zeitzone %s ist für Windows nicht zugeordnet", in.Tpl.Timezone)
	}
	input := windowsInput[strings.SplitN(in.Tpl.Keyboard, "-", 2)[0]]
	if input == "" {
		input = in.Tpl.Locale
	}
	var b bytes.Buffer
	err := unattendTpl.Execute(&b, map[string]any{"Hostname": in.Hostname, "Tpl": in.Tpl, "WinTZ": tz, "Input": input, "ODJ": in.ODJ, "PwEnc": unattendPassword(in.Password)})
	return b.String(), err
}

var setupCompleteTpl = template.Must(template.New("s").Parse(`@echo off
rem EDGAR OS-Deployment: Agent installieren. Enthaelt ein Einmal-Registrierungstoken
rem und loescht sich nach der Ausfuehrung selbst. Protokoll nur mit Meldungen und
rem Fehlern (/liwe): Ein ausfuehrliches (/l*v) enthielte das Token.
set U={{.URL}}
curl.exe -fsS -o NUL -d "stage=finalizing&message=Agent wird installiert" %U%/progress
msiexec /i "%~dp0edgar-agent.msi" /qn /norestart BOOTSTRAP={{.Bootstrap}} ENROLLTOKEN={{.Enroll}} /liwe "%WINDIR%\Temp\edgar-agent-install.log"
set RC=%ERRORLEVEL%
if "%RC%"=="0" del /q "%WINDIR%\Temp\edgar-agent-install.log" 2>NUL
curl.exe -fsS -o NUL -d "stage=finalizing&message=Agent-Installation beendet (Code %RC%)" %U%/progress
del /q "%WINDIR%\Panther\unattend.xml" 2>NUL
del /q "%WINDIR%\Panther\Unattend\unattend.xml" 2>NUL
del /q "%~dp0edgar-agent.msi" 2>NUL
del /q "%~f0"
`))

func (in RenderInput) SetupComplete() (string, error) {
	// Nur Zeichen, die in cmd keine Sonderbedeutung haben (Base64, URL-sicher).
	for _, v := range []string{in.Bootstrap, in.EnrollToken, in.TokenURL()} {
		if strings.ContainsAny(v, "&|<>^%\"' \r\n") {
			return "", fmt.Errorf("unzulässige Zeichen für cmd")
		}
	}
	var b bytes.Buffer
	err := setupCompleteTpl.Execute(&b, map[string]string{"URL": in.TokenURL(), "Bootstrap": in.Bootstrap, "Enroll": in.EnrollToken})
	return strings.ReplaceAll(b.String(), "\n", "\r\n"), err
}

var preseedTpl = template.Must(template.New("p").Funcs(funcs).Parse(`# EDGAR OS-Deployment: {{.Hostname}} (Debian)
d-i debian-installer/locale string {{posix .Tpl.Locale}}
d-i keyboard-configuration/xkb-keymap select {{.Tpl.Keyboard}}
d-i netcfg/choose_interface select auto
d-i netcfg/get_hostname string {{.Hostname}}
d-i netcfg/get_domain string
d-i netcfg/hostname string {{.Hostname}}
d-i hw-detect/load_firmware boolean true
d-i mirror/country string manual
d-i mirror/http/hostname string deb.debian.org
d-i mirror/http/directory string /debian
d-i mirror/http/proxy string {{.AptProxy}}
d-i passwd/root-login boolean false
d-i passwd/user-fullname string {{.Tpl.AdminUser}}
d-i passwd/username string {{.Tpl.AdminUser}}
d-i passwd/user-password-crypted password {{.Hash}}
d-i clock-setup/utc boolean true
d-i time/zone string {{.Tpl.Timezone}}
d-i clock-setup/ntp boolean true
d-i partman/early_command string debconf-set partman-auto/disk "$(list-devices disk | head -n1)"
d-i partman-auto/method string lvm
d-i partman-auto-lvm/guided_size string max
d-i partman-lvm/device_remove_lvm boolean true
d-i partman-md/device_remove_md boolean true
d-i partman-lvm/confirm boolean true
d-i partman-lvm/confirm_nooverwrite boolean true
d-i partman-auto/choose_recipe select atomic
d-i partman-efi/non_efi_system boolean true
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
tasksel tasksel/first multiselect standard, ssh-server
d-i pkgsel/upgrade select full-upgrade
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string default
d-i preseed/late_command string wget -q -O /tmp/edgar-finish.sh {{.Finish}} && sh /tmp/edgar-finish.sh /target
d-i finish-install/reboot_in_progress note
`))

func (in RenderInput) Preseed() (string, error) {
	if strings.ContainsAny(in.AptProxy+in.Hostname, " \n\r") {
		return "", fmt.Errorf("unzulässige Zeichen")
	}
	var b bytes.Buffer
	err := preseedTpl.Execute(&b, map[string]any{"Hostname": in.Hostname, "Tpl": in.Tpl, "AptProxy": in.AptProxy, "Hash": HashPassword(in.Password), "Finish": in.TokenURL() + "/finish.sh"})
	return b.String(), err
}

var userDataTpl = template.Must(template.New("ud").Funcs(funcs).Parse(`#cloud-config
# EDGAR OS-Deployment: {{.Hostname}} (Ubuntu autoinstall)
autoinstall:
  version: 1
  interactive-sections: []
  locale: {{j (posix .Tpl.Locale)}}
  keyboard:
    layout: {{j .Tpl.Keyboard}}
  timezone: {{j .Tpl.Timezone}}
  identity:
    hostname: {{j .Hostname}}
    username: {{j .Tpl.AdminUser}}
    password: {{j .Hash}}
  ssh:
    install-server: true
    allow-pw: true
  storage:
    layout:
      name: lvm{{if .AptProxy}}
  apt:
    proxy: {{j .AptProxy}}{{end}}
  late-commands:
    - {{j .Fetch}}
    - "sh /target/tmp/edgar-finish.sh /target"
  shutdown: reboot
`))

func (in RenderInput) UserData() (string, error) {
	var b bytes.Buffer
	fetch := "curl -fsS -o /target/tmp/edgar-finish.sh " + in.TokenURL() + "/finish.sh"
	err := userDataTpl.Execute(&b, map[string]any{"Hostname": in.Hostname, "Tpl": in.Tpl, "AptProxy": in.AptProxy, "Hash": HashPassword(in.Password), "Fetch": fetch})
	return b.String(), err
}

func (in RenderInput) MetaData(assignmentID string) string {
	return "instance-id: edgar-" + assignmentID + "\nlocal-hostname: " + in.Hostname + "\n"
}

var finishTpl = template.Must(template.New("f").Funcs(funcs).Parse(`#!/bin/sh
# EDGAR OS-Deployment: Agent installieren (enthaelt ein Einmal-Registrierungstoken).
T="${1:-/target}"
U={{sq .URL}}
report() { wget -q -O /dev/null --post-data="stage=$1&message=$2" "$U/progress" 2>/dev/null || curl -fsS -o /dev/null -d "stage=$1&message=$2" "$U/progress" 2>/dev/null || true; }
dl() { wget -q -O "$2" "$1" 2>/dev/null || curl -fsS -o "$2" "$1"; }
report finalizing "Agent+wird+installiert"
if ! dl "$U/agent.deb" "$T/tmp/edgar-agent.deb"; then report failed "Agent-Paket+nicht+ladbar"; exit 0; fi
mkdir -p "$T/etc/edgar-agent"
( umask 077; printf '%s' {{sq .Enroll}} > "$T/etc/edgar-agent/enroll.json" )
if chroot "$T" dpkg -i /tmp/edgar-agent.deb; then
  report finalizing "Agent+installiert,+Neustart"
else
  report failed "Agent-Installation+fehlgeschlagen"
fi
rm -f "$T/tmp/edgar-agent.deb"
`))

func (in RenderInput) Finish() (string, error) {
	enroll, _ := json.Marshal(map[string]string{"bootstrap": in.Bootstrap, "token": in.EnrollToken})
	var b bytes.Buffer
	err := finishTpl.Execute(&b, map[string]string{"URL": in.TokenURL(), "Enroll": string(enroll)})
	return b.String(), err
}

// GrubConfig: Bootmenü für Linux (Kernel/initrd über TFTP bzw. HTTP).
func (in RenderInput) GrubConfig() (string, error) {
	m := in.Medium
	if m == nil || m.Kernel == "" || m.Initrd == "" {
		return "", fmt.Errorf("Bootmedium unvollständig")
	}
	dir := in.BootPrefix + "/" + m.Path
	var args string
	switch in.Tpl.OS {
	case "ubuntu":
		if m.ISO == "" {
			return "", fmt.Errorf("Ubuntu-ISO fehlt")
		}
		args = fmt.Sprintf(`ip=dhcp url=%s/osd/boot/%s/%s autoinstall "ds=nocloud;s=%s/" cloud-config-url=/dev/null ---`, in.Base, m.Path, m.ISO, in.TokenURL())
	case "debian":
		args = fmt.Sprintf(`auto=true priority=critical url=%s/preseed.cfg hostname=%s domain= locale=%s keymap=%s interface=auto netcfg/dhcp_timeout=60 ---`,
			in.TokenURL(), in.Hostname, posixLocale(in.Tpl.Locale), in.Tpl.Keyboard)
	default:
		return "", fmt.Errorf("kein Linux")
	}
	label := map[string]string{"ubuntu": "Ubuntu", "debian": "Debian"}[in.Tpl.OS]
	return fmt.Sprintf(`set timeout=3
set default=0
menuentry "EDGAR: %s auf %s installieren (Daten werden geloescht)" {
  echo "Lade Installationsprogramm ..."
  linux %s/%s %s
  initrd %s/%s
}
menuentry "Von Festplatte starten" {
  exit
}
`, label, in.Hostname, dir, m.Kernel, args, dir, m.Initrd), nil
}

// GenericGrub: lädt die gerätespezifische Konfiguration anhand der MAC.
const GenericGrub = `# EDGAR OS-Deployment
set timeout=1
if [ -n "$net_default_mac" ]; then
  configfile "$prefix/edgar-$net_default_mac.cfg"
fi
echo "Kein Installationsauftrag fuer dieses Geraet."
sleep 5
exit
`

// LocalBootGrub: keine (mehr) offene Installation -> zurück zur Firmware (nächstes Startgerät).
const LocalBootGrub = "# EDGAR: keine offene Installation\nset timeout=0\nexit\n"
