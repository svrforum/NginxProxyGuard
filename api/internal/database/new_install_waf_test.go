package database

import (
	"os"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// A new install logs what its sites would block; an existing one is left as it
// is. So the default is seeded by the file that runs once, on an empty database,
// and by nothing that runs on an upgrade.
func TestOnlyANewInstallStartsWithTheWAF(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const insert = "INSERT INTO public.global_waf (id, enabled, mode, paranoia_level, anomaly_threshold)\nVALUES ('" +
		model.SeededGlobalWAFID + "', true, 'detection', 1, 5)"
	if !strings.Contains(read("migrations/001_init.sql"), insert) {
		t.Error("001_init.sql does not seed the default, or not as the restore looks for it")
	}
	upgrade := read("migration.go")
	for _, name := range []string{"INSERT INTO public.global_waf (", "INSERT INTO global_waf (", "911100", "920420", "920450", "922120"} {
		if strings.Contains(upgrade, name) {
			t.Errorf("migration.go has %q: every upgraded install would change", name)
		}
	}
}
