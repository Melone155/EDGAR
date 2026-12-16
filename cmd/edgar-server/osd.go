package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/agentpkg"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/server/releases"
)

// osdMediaDir: Medienverzeichnis (gemeinsam mit API/Worker, damit die
// Oberfläche die Medien prüfen kann).
func osdMediaDir(cfg *config.Config) string {
	if d := os.Getenv("EDGAR_OSD_MEDIA"); d != "" {
		return d
	}
	return filepath.Join(cfg.DataDir, "osd", "media")
}

// runOSD startet die Rolle "osd": DHCP-Proxy, TFTP und HTTP-Boot. Braucht
// Host-Netz (network_mode: host) im PXE-VLAN.
func runOSD(ctx context.Context, cfg *config.Config, log *slog.Logger, pool *pgxpool.Pool, a *audit.Log) error {
	ip := net.ParseIP(os.Getenv("EDGAR_OSD_IP"))
	if ip == nil || ip.To4() == nil {
		return errors.New("EDGAR_OSD_IP fehlt: IPv4-Adresse des OSD-Hosts im PXE-Netz")
	}
	port := 8090
	if v := os.Getenv("EDGAR_OSD_HTTP_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return errors.New("EDGAR_OSD_HTTP_PORT ungültig")
		}
		port = p
	}
	svc, err := osd.New(pool, a, cfg.MasterKey, osdMediaDir(cfg))
	if err != nil {
		return err
	}
	ca, err := pki.LoadOrCreate(ctx, pool, cfg.MasterKey)
	if err != nil {
		return err
	}
	devSvc := devices.NewService(pool, a, ca)
	relSvc, err := releases.New(pool, a, filepath.Join(cfg.DataDir, "releases"), cfg.UpdateKeys)
	if err != nil {
		return err
	}
	pkgs, err := agentpkg.Scan(cfg.AgentPackagesDir)
	if err != nil {
		log.Warn("mitgelieferte Agent-Pakete nicht lesbar", "fehler", err)
	}
	boot, _ := json.Marshal(map[string]string{"serverUrl": cfg.AgentURL, "ca": ca.CertPEM})
	rt := &osd.Runtime{S: svc, IP: ip, Base: fmt.Sprintf("http://%s:%d", ip, port), Log: log.With("bereich", "osd"),
		Bootstrap: func(context.Context) (string, error) { return base64.StdEncoding.EncodeToString(boot), nil },
		AgentPackage: func(ctx context.Context, osName, format string) (string, error) {
			r, err := relSvc.Offer(ctx, osName, "amd64", "0.0.0", "all")
			if err != nil {
				return "", err
			}
			if r == nil || r.Format != format { // keine freigegebene Version: mitgeliefertes Paket
				for _, p := range pkgs {
					if p.Kind == "agent" && p.OS == osName && p.Arch == "amd64" {
						return p.Path(), nil
					}
				}
				return "", fmt.Errorf("keine freigegebene Agent-Version (%s/%s) – unter Agent-Updates hochladen und für alle freigeben", osName, format)
			}
			return relSvc.Path(r), nil
		},
		AptProxy: func(ctx context.Context) string {
			var raw []byte
			if pool.QueryRow(ctx, "SELECT value FROM setting WHERE key='updates.settings'").Scan(&raw) != nil {
				return ""
			}
			var st struct {
				AptProxy string `json:"aptProxy"`
			}
			_ = json.Unmarshal(raw, &st)
			return st.AptProxy
		},
		Enroll: func(ctx context.Context, desc string) (string, string, error) {
			plain, t, err := devSvc.CreateToken(ctx, audit.Actor{Type: "system", Name: "OS-Deployment"}, desc, 48*time.Hour, 1)
			if err != nil {
				return "", "", err
			}
			return plain, t.ID, nil
		},
	}
	return rt.Run(ctx, osd.RunOptions{HTTPAddr: fmt.Sprintf(":%d", port), ProxyDHCP: os.Getenv("EDGAR_OSD_PROXYDHCP") != "off"})
}
