package main

import (
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

// Ohne Registrierungsdaten muss der Dienst weiterlaufen und warten. Beendet er
// sich, meldet Windows Installer einen Startfehler und bricht die Installation ab.
func TestServiceWaitsForEnrollment(t *testing.T) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, pendingKey, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		k.Close()
		t.Skip("auf diesem Rechner ist ein Agent eingerichtet")
	}
	t.Setenv("ProgramData", t.TempDir())
	req, status, exit := make(chan svc.ChangeRequest), make(chan svc.Status, 10), make(chan uint32, 1)
	go func() {
		_, code := handler{secure: func() ([]string, error) { return nil, nil }}.Execute(nil, req, status)
		exit <- code
	}()
	select {
	case code := <-exit:
		t.Fatalf("Dienst hat sich beendet (Code %d)", code)
	case <-time.After(3 * time.Second):
	}
	req <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("Stopp: Code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dienst reagiert nicht auf Stopp")
	}
}
