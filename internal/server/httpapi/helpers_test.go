package httpapi

import (
	"crypto/ecdsa"
	"testing"

	"github.com/Melone155/EDGAR/internal/agent/config"
)

func mustCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, csr, err := config.NewKeyAndCSR("test")
	if err != nil {
		t.Fatal(err)
	}
	return k, csr
}
