// Admin-Client für Windows und macOS.
//
// Das Fenster zeigt die Weboberfläche des gewählten Servers – unverändert,
// dadurch hat der Client immer genau den Funktionsumfang des Servers. Der
// Client ergänzt: Serverprofile, Sitzung im Schlüsselbund (bleibt über
// Neustarts erhalten, die WebView sieht das Cookie nie), SSO über den
// Systembrowser (RFC 8252) und das Vertrauen in Firmenzertifikate über den
// Zertifikatsspeicher des Betriebssystems.
package main

import (
	"context"
	"log"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/Melone155/EDGAR/desktop/brand"
	"github.com/Melone155/EDGAR/internal/desktop"
)

// version wird beim Bauen gesetzt (-ldflags "-X main.version=...").
var version = "dev"

var instanceKey = [32]byte{
	0x70, 0x6c, 0x61, 0x74, 0x74, 0x66, 0x6f, 0x72, 0x6d, 0x2d, 0x61, 0x64, 0x6d, 0x69, 0x6e, 0x2d,
	0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x2d, 0x73, 0x69, 0x6e, 0x67, 0x6c, 0x65, 0x2d, 0x31, 0x21,
}

func main() {
	profPath, err := desktop.DefaultProfilePath()
	if err != nil {
		log.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var app *application.App
	c := &client{
		profiles: &desktop.ProfileStore{Path: profPath},
		secrets:  keychain{},
		state:    filepath.Join(filepath.Dir(profPath), "admin-zuletzt.txt"),
		version:  version,
	}
	c.proxy = &desktop.Proxy{
		Secrets:   c.secrets,
		Log:       logger,
		ErrorPage: errorPage,
		OpenURL:   func(u string) error { return app.Browser.OpenURL(u) },
	}
	start := launcherPrefix
	if c.autoConnect() {
		start = "/"
	}

	var window *application.WebviewWindow
	app = application.New(application.Options{
		Name:        "EDGAR Admin",
		Description: "Verwaltung von EDGAR (Geräte, Softwareverteilung, Updates)",
		Icon:        brand.Icon,
		Assets:      application.AssetOptions{Handler: c.Handler()},
		Mac:         application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID:      "io.github.melone155.edgar.admin",
			EncryptionKey: instanceKey,
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				if window != nil {
					window.Show()
					window.Restore()
					window.Focus()
				}
			},
		},
		OnShutdown: func() { c.proxy.Shutdown(context.Background()) },
	})

	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:      "admin",
		Title:     "EDGAR Admin",
		Width:     1400,
		Height:    900,
		MinWidth:  900,
		MinHeight: 600,
		URL:       start,
	})

	menu := app.NewMenu()
	if isMac() {
		menu.AddRole(application.AppMenu)
	}
	server := menu.AddSubmenu("Server")
	server.Add("Server wechseln …").SetAccelerator("CmdOrCtrl+Shift+S").OnClick(func(*application.Context) { window.SetURL(launcherPrefix) })
	server.Add("Übersicht").SetAccelerator("CmdOrCtrl+Shift+H").OnClick(func(*application.Context) { window.SetURL("/") })
	server.Add("Neu laden").SetAccelerator("CmdOrCtrl+R").OnClick(func(*application.Context) { window.Reload() })
	if !isMac() {
		server.AddSeparator()
		server.Add("Beenden").OnClick(func(*application.Context) { app.Quit() })
	}
	menu.AddRole(application.EditMenu) // Kopieren/Einfügen (unter macOS nur damit)
	help := menu.AddSubmenu("Hilfe")
	help.Add("Über EDGAR Admin").OnClick(func(*application.Context) {
		app.Dialog.Info().SetTitle("EDGAR Admin").SetMessage("Admin-Client, Version " + version + "\n\nZeigt die Weboberfläche des gewählten Servers. Sitzungen liegen im Schlüsselbund des Betriebssystems.").Show()
	})
	app.Menu.Set(menu)

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
