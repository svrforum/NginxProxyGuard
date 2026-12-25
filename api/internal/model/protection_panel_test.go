package model

import (
	"fmt"
	"os"
	"regexp"
	"testing"
)

// The panel edits the values behind a level in a form, before the server sees
// them, so it holds the table too. The two must name the same values.
func TestLevelsOfThePanel(t *testing.T) {
	src, err := os.ReadFile("../../../ui/src/components/protection/levels.ts")
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile(`(?m)^  (\w+): \{ exploits: (true|false), sensitivity: (\d+), score: (\d+) \},$`).FindAllStringSubmatch(string(src), -1)
	if len(rows) != 4 {
		t.Fatalf("found %d levels in levels.ts, want 4", len(rows))
	}
	for _, row := range rows {
		v, ok := ValuesOfProtection(row[1], WAFStateLogOnly)
		if !ok {
			t.Errorf("the panel has a level %q the server does not know", row[1])
			continue
		}
		want := fmt.Sprint(v.BlockExploits, 0, 0)
		if v.WAFEnabled {
			want = fmt.Sprint(v.BlockExploits, v.WAFParanoiaLevel, v.WAFAnomalyThreshold)
		}
		if got := row[2] + " " + row[3] + " " + row[4]; got != want {
			t.Errorf("%s: the panel says %q, the server %q", row[1], got, want)
		}
	}
}
