package inventory

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"
)

func TestVirtualization(t *testing.T) {
	cases := map[[2]string]string{
		{"VMware, Inc.", "VMware20,1"}:               "VMware",
		{"Microsoft Corporation", "Virtual Machine"}: "Hyper-V",
		{"LENOVO", "21HD"}:                           "",
		{"QEMU", "Standard PC (Q35)"}:                "QEMU/KVM",
	}
	for in, want := range cases {
		if got := virtualization(in[0], in[1]); got != want {
			t.Errorf("%v: %q, erwartet %q", in, got, want)
		}
	}
}

// Liest das echte Inventar dieses Rechners (nur lesende Abfragen).
func TestCollectLocal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	raw, err := Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var inv Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	t.Logf("Dauer %v, %d Bytes, Fehler: %v", time.Since(start).Round(time.Millisecond), len(raw), inv.Errors)
	t.Logf("Rechner: %s | %s %s | Virt.: %q | RAM %d MB", inv.Computer.Hostname, inv.Computer.Manufacturer, inv.Computer.Model, inv.Computer.Virtualization, inv.Computer.TotalMemoryMB)
	t.Logf("OS: %s %s (%s, Build %s) | CPUs %d | Laufwerke %d | NICs %d | Software %d | Hotfixes %d | Dienste %d",
		inv.OS.Name, inv.OS.DisplayVersion, inv.OS.Architecture, inv.OS.Build, len(inv.CPUs), len(inv.Volumes), len(inv.Network), len(inv.Software), len(inv.Hotfixes), len(inv.Services))
	if inv.Computer.Hostname == "" || inv.Schema != SchemaVersion {
		t.Fatal("Grunddaten fehlen")
	}
	if runtime.GOOS == "windows" && (inv.OS.Name == "" || len(inv.CPUs) == 0 || len(inv.Software) == 0 || len(inv.Services) == 0) {
		t.Fatal("Windows-Inventar unvollständig")
	}
}
