// Package vuln ist das Schwachstellenmanagement: Feeds laden (OSV für
// Debian/Ubuntu, MSRC für Windows, NVD für Drittsoftware), mit Inventar und
// Update-Stand der Geräte abgleichen, Berichte.
package vuln

import (
	"strconv"
	"strings"
)

// CompareDeb vergleicht zwei Debian-Paketversionen nach den Regeln von
// dpkg (Epoche:Upstream-Revision, "~" sortiert vor allem, auch vor dem Ende).
// Ergebnis < 0, 0, > 0.
func CompareDeb(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := debPart(ua, ub); c != 0 {
		return c
	}
	return debPart(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, _ = strconv.Atoi(v[:i])
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// order: Gewicht eines Zeichens im nicht-numerischen Teil (dpkg: ~ < Ende < Buchstaben < Sonstiges).
func order(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func debPart(a, b string) int {
	for a != "" || b != "" {
		// nicht-numerischer Teil
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			var ac, bc int
			if a != "" {
				ac = order(a[0])
			}
			if b != "" {
				bc = order(b[0])
			}
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			if a != "" {
				a = a[1:]
			}
			if b != "" {
				b = b[1:]
			}
		}
		// numerischer Teil
		var na, nb string
		na, a = takeDigits(a)
		nb, b = takeDigits(b)
		na, nb = strings.TrimLeft(na, "0"), strings.TrimLeft(nb, "0")
		if len(na) != len(nb) {
			if len(na) < len(nb) {
				return -1
			}
			return 1
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func takeDigits(s string) (string, string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// CompareGeneric vergleicht Programmversionen wie "131.0.6778.86", "24.08",
// "8.7.1", "2.47.0.windows.1": Teile an Punkten/Bindestrichen, Zahlen
// numerisch, Text lexikalisch, fehlende Teile = 0.
func CompareGeneric(a, b string) int {
	pa, pb := genericParts(a), genericParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xerr := strconv.ParseUint(x, 10, 64)
		yn, yerr := strconv.ParseUint(y, 10, 64)
		if x == "" {
			xn, xerr = 0, nil
		}
		if y == "" {
			yn, yerr = 0, nil
		}
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		default:
			if c := strings.Compare(strings.ToLower(x), strings.ToLower(y)); c != 0 {
				return c
			}
		}
	}
	return 0
}

func genericParts(v string) []string {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	var out []string
	cur := ""
	flush := func() {
		if cur != "" {
			out = append(out, cur)
			cur = ""
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.' || c == '-' || c == '_' || c == ' ' || c == '+':
			flush()
		case cur != "" && isDigit(c) != isDigit(cur[len(cur)-1]): // 1a2 -> 1, a, 2
			flush()
			cur = string(c)
		default:
			cur += string(c)
		}
	}
	flush()
	return out
}
