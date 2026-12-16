package vuln_test

import (
	"context"
	"testing"
	"time"
)

// Ein veralteter Build zeigt auch Lücken früherer Monate, ohne dass eine Update-Suche vorliegt.
func TestWindowsBuildFindings(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `INSERT INTO vuln (id, severity) VALUES ('CVE-2025-1001','high'), ('CVE-2025-1002','high'), ('CVE-2025-1003','high');
		INSERT INTO vuln_build (vuln_id, build, server, fixed_rev, kb) VALUES
			('CVE-2025-1001', 26100, true, 2894, 'KB5050009'), ('CVE-2025-1002', 26100, true, 4349, 'KB5060842'),
			('CVE-2025-1003', 26100, false, 4349, 'KB5060842'), ('CVE-2025-1003', 20348, true, 9999, 'KB5060526')`); err != nil {
		t.Fatal(err)
	}
	inv := func(build string) map[string]any {
		return map[string]any{"os": map[string]any{"name": "Microsoft Windows Server 2025 Datacenter", "build": build}}
	}
	id := f.device(t, "srv", "windows", "Windows Server 2025", inv("26100.1742"))
	for _, c := range []struct {
		build string
		want  int
	}{{"26100.1742", 2}, {"26100.2894", 1}, {"26100.4349", 0}, {"", 0}} {
		f.now = f.now.Add(time.Minute)
		f.inventory(t, id, inv(c.build))
		if _, err := f.s.Match(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := f.s.DeviceFindings(ctx, id)
		if err != nil || len(got) != c.want {
			t.Fatalf("%q: %+v %v", c.build, got, err)
		}
		if c.want == 1 && (got[0].VulnID != "CVE-2025-1002" || got[0].FixedBy != "KB5060842" || got[0].Confidence != "sicher" || got[0].Installed != "Build 26100.2894") {
			t.Errorf("%+v", got[0])
		}
	}
}
