// Software-Kiosk: läuft im Benutzerkontext (Autostart, Symbol im Infobereich
// bzw. in der Menüleiste), zeigt den Katalog des Agenten und startet
// Einträge. Ausgeführt wird ausschließlich vom Agenten (SYSTEM/root) über
// einen vom Server signierten Auftrag; die App kann nur Eintrags-IDs senden.
//
//	edgar-kiosk            Fenster öffnen
//	edgar-kiosk --tray     nur Symbol (Autostart bei der Anmeldung)
//
// Entwicklung: EDGAR_DEV=1 verbindet mit \\.\pipe\edgar-kiosk-dev bzw.
// /tmp/edgar-kiosk-dev.sock und akzeptiert einen Agenten ohne Systemrechte.
package main

import (
	"embed"
	"log"
	"os"
	"runtime"
	"slices"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/Melone155/EDGAR/desktop/brand"
	"github.com/Melone155/EDGAR/internal/kioskipc"
)

//go:embed frontend
var assets embed.FS

// version wird beim Bauen gesetzt (-ldflags "-X main.version=...").
var version = "dev"

// Schlüssel für die Kommunikation zwischen zwei Instanzen der App auf
// demselben Rechner (nur Startparameter, keine Geheimnisse).
var instanceKey = [32]byte{
	0x6b, 0x69, 0x6f, 0x73, 0x6b, 0x2d, 0x70, 0x6c, 0x61, 0x74, 0x74, 0x66, 0x6f, 0x72, 0x6d, 0x2d,
	0x73, 0x69, 0x6e, 0x67, 0x6c, 0x65, 0x2d, 0x69, 0x6e, 0x73, 0x74, 0x61, 0x6e, 0x63, 0x65, 0x32,
}

func main() {
	opts := kioskipc.DialOptions{}
	if os.Getenv("EDGAR_DEV") == "1" {
		opts.AllowUnprivilegedServer = true
		opts.Address = "/tmp/edgar-kiosk-dev.sock"
		if runtime.GOOS == "windows" {
			opts.Address = `\\.\pipe\edgar-kiosk-dev`
		}
		log.Printf("ENTWICKLUNGSBETRIEB: Agent ohne Systemrechte wird akzeptiert (%s)", opts.Address)
	}
	trayOnly := slices.Contains(os.Args[1:], "--tray")

	svc := &KioskService{dial: opts}
	var window *application.WebviewWindow
	showWindow := func() {
		window.Show()
		window.Restore()
		window.Focus()
	}

	app := application.New(application.Options{
		Name:        "Software-Kiosk",
		Description: "Software und Hilfsmittel selbst installieren",
		Icon:        brand.Icon,
		Services:    []application.Service{application.NewService(svc)},
		Assets:      application.AssetOptions{Handler: application.BundledAssetFileServer(assets)},
		Mac: application.MacOptions{
			// Kein Dock-Symbol, nur Menüleiste (wie ein Hilfsprogramm).
			ActivationPolicy: application.ActivationPolicyAccessory,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID:      "io.github.melone155.edgar.kiosk",
			EncryptionKey: instanceKey,
			// Zweiter Start (z. B. Klick auf die Verknüpfung) öffnet das vorhandene Fenster.
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				if window != nil {
					showWindow()
				}
			},
		},
	})
	svc.app = app
	svc.show = func() {
		if window != nil {
			showWindow()
		}
	}

	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:      "kiosk",
		Title:     "Software-Kiosk",
		Width:     1040,
		Height:    720,
		MinWidth:  420,
		MinHeight: 480,
		URL:       "/",
		Hidden:    trayOnly,
	})
	// Schließen versteckt das Fenster nur; die App bleibt im Infobereich.
	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		window.Hide()
		e.Cancel()
	})

	tray := app.SystemTray.New()
	tray.SetTooltip("Software-Kiosk")
	if runtime.GOOS == "darwin" {
		tray.SetTemplateIcon(brand.MenuBar)
	} else {
		tray.SetIcon(brand.Icon)
	}
	menu := app.NewMenu()
	menu.Add("Kiosk öffnen").OnClick(func(*application.Context) { showWindow() })
	menu.AddSeparator()
	menu.Add("Beenden").OnClick(func(*application.Context) { app.Quit() })
	tray.SetMenu(menu)
	tray.OnClick(showWindow)

	go showInTaskbar()

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
