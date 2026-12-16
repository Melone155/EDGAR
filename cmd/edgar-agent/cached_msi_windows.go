package main

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const msiProducts = `SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products`

// protectCachedMSI beschränkt die von Windows Installer aufbewahrte Kopie des
// Agent-MSI (C:\Windows\Installer) auf SYSTEM und Administratoren: Sie enthält
// den Registrierungsschlüssel und wäre sonst für alle Benutzer lesbar.
// Die Kopie wird erst kurz nach dem Dienststart eingetragen, daher anfangs jede
// Sekunde ein Versuch. Bis dahin ist sie lesbar, das lässt sich im MSI nicht ändern.
func protectCachedMSI(ctx context.Context, log *slog.Logger) {
	for i := range 80 {
		wait := time.Second
		if i >= 60 {
			wait = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if path := cachedMSI(); path != "" {
			if err := restrictFile(path); err != nil {
				log.Warn("Rechte der MSI-Kopie nicht gesetzt", "datei", path, "fehler", err)
				continue
			}
			return
		}
	}
}

func cachedMSI() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, msiProducts, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	for _, n := range names {
		p, err := registry.OpenKey(k, n+`\InstallProperties`, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		name, _, _ := p.GetStringValue("DisplayName")
		path, _, _ := p.GetStringValue("LocalPackage")
		p.Close()
		if name == "EDGAR Agent" && path != "" {
			return path
		}
	}
	return ""
}

func restrictFile(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
