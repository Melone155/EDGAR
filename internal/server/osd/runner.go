package osd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Melone155/EDGAR/internal/osd/dhcp"
	"github.com/Melone155/EDGAR/internal/osd/tftp"
	"github.com/Melone155/EDGAR/internal/version"
)

const statusKey = "osd.status"

// RunOptions für den OSD-Dienst.
type RunOptions struct {
	HTTPAddr  string // z. B. ":8090"
	ProxyDHCP bool   // DHCP-Proxy (Ports 67/4011); aus, wenn der DHCP-Server Option 66/67 selbst setzt
	TFTPAddr  string // Standard ":69"
}

// Status: Lebenszeichen des OSD-Dienstes (für die Oberfläche).
type Status struct {
	Running   bool       `json:"running"`
	IP        string     `json:"ip"`
	Base      string     `json:"base"`
	ProxyDHCP bool       `json:"proxyDhcp"`
	Version   string     `json:"version"`
	StartedAt *time.Time `json:"startedAt"`
	At        *time.Time `json:"at"` // nil = noch nie gestartet
	MediaDir  string     `json:"mediaDir"`
}

func (s *Service) Status(ctx context.Context) (Status, error) {
	var st Status
	var raw []byte
	err := s.pool.QueryRow(ctx, "SELECT value FROM setting WHERE key=$1", statusKey).Scan(&raw)
	if err != nil {
		return st, nil // noch nie gestartet
	}
	_ = json.Unmarshal(raw, &st)
	st.Running = st.At != nil && s.now().Sub(*st.At) < 2*time.Minute
	return st, nil
}

func (r *Runtime) heartbeat(ctx context.Context, st Status) {
	now := r.S.now()
	st.At = &now
	raw, _ := json.Marshal(st)
	_, _ = r.S.pool.Exec(ctx, `INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1,$2,now(),'osd')
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, statusKey, raw)
}

// Run startet DHCP-Proxy, TFTP und HTTP und läuft bis ctx endet.
func (r *Runtime) Run(ctx context.Context, o RunOptions) error {
	if r.IP == nil || r.IP.To4() == nil {
		return errors.New("EDGAR_OSD_IP fehlt oder ist keine IPv4-Adresse")
	}
	if o.TFTPAddr == "" {
		o.TFTPAddr = ":69"
	}
	g, ctx := errgroup.WithContext(ctx)
	st := Status{IP: r.IP.String(), Base: r.Base, ProxyDHCP: o.ProxyDHCP, Version: version.Version, MediaDir: r.S.MediaDir}
	started := r.S.now()
	st.StartedAt = &started

	tc, err := net.ListenPacket("udp4", o.TFTPAddr)
	if err != nil {
		return fmt.Errorf("TFTP %s: %w", o.TFTPAddr, err)
	}
	ts := &tftp.Server{Open: r.TFTPOpen, OnTransfer: r.OnTFTPTransfer, Log: r.log()}
	g.Go(func() error { return ts.Serve(ctx, tc) })

	hs := &http.Server{Addr: o.HTTPAddr, Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second}
	g.Go(func() error {
		go func() { <-ctx.Done(); _ = hs.Shutdown(context.Background()) }()
		if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})

	if o.ProxyDHCP {
		for _, port := range []int{67, 4011} {
			c, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
			if err != nil {
				return fmt.Errorf("DHCP-Proxy Port %d: %w (läuft auf diesem Host ein DHCP-Server?)", port, err)
			}
			g.Go(func() error { return r.serveDHCP(ctx, c, port) })
		}
	}
	g.Go(func() error {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			r.heartbeat(ctx, st)
			if _, err := r.S.CheckCompleted(ctx); err != nil && ctx.Err() == nil {
				r.log().Warn("OSD: Abschlussprüfung fehlgeschlagen", "fehler", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
		}
	})
	r.log().Info("OSD-Dienst gestartet", "ip", r.IP.String(), "http", o.HTTPAddr, "proxy_dhcp", o.ProxyDHCP, "medien", r.S.MediaDir)
	return g.Wait()
}

func (r *Runtime) serveDHCP(ctx context.Context, c net.PacketConn, port int) error {
	go func() { <-ctx.Done(); c.Close() }()
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		p, err := dhcp.Parse(buf[:n])
		if err != nil || p.Op != 1 || !p.IsPXE() {
			continue
		}
		mt := p.MessageType()
		if (port == 67 && mt != dhcp.Discover) || (port == 4011 && mt != dhcp.Request && mt != dhcp.Inform) {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		b := r.DHCPBoot(dctx, p)
		cancel()
		if b == nil {
			continue
		}
		reply, err := dhcp.Reply(p, *b)
		if err != nil {
			continue
		}
		out, err := reply.Marshal()
		if err != nil {
			r.log().Warn("OSD: DHCP-Antwort", "fehler", err)
			continue
		}
		dst := from
		if port == 67 {
			if gi := p.GIAddr.To4(); gi != nil && !gi.Equal(net.IPv4zero) {
				dst = &net.UDPAddr{IP: gi, Port: 67} // über DHCP-Relay
			} else {
				dst = &net.UDPAddr{IP: net.IPv4bcast, Port: 68} // Client hat noch keine Adresse
			}
		}
		if _, err := c.WriteTo(out, dst); err != nil {
			r.log().Warn("OSD: DHCP-Antwort nicht gesendet", "fehler", err)
		}
	}
}
