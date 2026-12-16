package inventory

import "testing"

func TestU16(t *testing.T) {
	if got := u16([]int32{'D', 'E', 'L', 0, 'x'}); got != "DEL" {
		t.Fatalf("u16: %q", got)
	}
}

func TestSafeWMI(t *testing.T) {
	if err := safeWMI(func() error { panic("Typfehler") }); err == nil {
		t.Fatal("Panic muss als Fehler zurückkommen")
	}
}
