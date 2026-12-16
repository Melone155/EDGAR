package vuln

import "testing"

func TestCompareDeb(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1:1.0", "2.0", 1},        // Epoche
		{"1.0~rc1", "1.0", -1},     // Tilde vor Ende
		{"1.0~rc1", "1.0~rc2", -1}, //
		{"3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4", -1},
		{"3.0.15-1~deb12u1", "3.0.15-1", -1},
		{"3.0.14-1~deb12u2", "3.0.15-1~deb12u1", -1},
		{"2.36-9+deb12u7", "2.36-9+deb12u10", -1},
		{"1.2.3a", "1.2.3", 1}, // Buchstabe nach Ende
		{"1.0-1", "1.0-1+b1", -1},
		{"7.88.1-10+deb12u5", "7.88.1-10+deb12u5", 0},
		{"0", "1.0", -1},
	}
	for _, c := range cases {
		if got := sign(CompareDeb(c.a, c.b)); got != c.want {
			t.Errorf("CompareDeb(%q, %q) = %d, erwartet %d", c.a, c.b, got, c.want)
		}
		if got := sign(CompareDeb(c.b, c.a)); got != -c.want {
			t.Errorf("CompareDeb(%q, %q) nicht antisymmetrisch", c.b, c.a)
		}
	}
}

func TestCompareGeneric(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"131.0.6778.86", "131.0.6778.108", -1},
		{"24.08", "24.07", 1},
		{"8.7.1", "8.7", 1},
		{"8.7.0", "8.7", 0},
		{"2.47.0.windows.1", "2.47.0", 1},
		{"1.2.3a", "1.2.3b", -1},
		{"v3.4", "3.4.0", 0},
	}
	for _, c := range cases {
		if got := sign(CompareGeneric(c.a, c.b)); got != c.want {
			t.Errorf("CompareGeneric(%q, %q) = %d, erwartet %d", c.a, c.b, got, c.want)
		}
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
