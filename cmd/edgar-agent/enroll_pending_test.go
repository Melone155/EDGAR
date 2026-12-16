package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestParsePackageValue(t *testing.T) {
	for _, v := range []string{"", "EDGAR-PAKET:" + strings.Repeat(".", 8000), "etwas anderes"} {
		if _, _, err := parsePackageValue(v); !errors.Is(err, errNoPending) {
			t.Errorf("%.20q: %v, erwartet errNoPending", v, err)
		}
	}
	if _, _, err := parsePackageValue("EDGAR-PAKET:%%%..."); err == nil || errors.Is(err, errNoPending) {
		t.Errorf("beschädigte Daten: %v", err)
	}
	boot := base64.StdEncoding.EncodeToString([]byte(`{"serverUrl":"https://edgar.test:8443","ca":"PEM"}`))
	v := base64.StdEncoding.EncodeToString([]byte(`{"bootstrap":"` + boot + `","token":"pt_abc"}`))
	b, tok, err := parsePackageValue("EDGAR-PAKET:" + v + strings.Repeat(".", 50))
	if err != nil {
		t.Fatal(err)
	}
	if tok != "pt_abc" || b.ServerURL != "https://edgar.test:8443" {
		t.Fatalf("%+v %q", b, tok)
	}
}
