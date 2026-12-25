package handler

import (
	"slices"
	"testing"
)

func TestWithAddress(t *testing.T) {
	list := []string{"# home", "192.0.2.0/24", " 198.51.100.7 ", "Home.Example.net"}
	for _, tc := range []struct {
		address string
		add     bool
		want    []string
	}{
		{"203.0.113.9", true, append(slices.Clone(list), "203.0.113.9")},
		{"198.51.100.7", true, nil}, // there already
		{"198.51.100.7", false, []string{list[0], list[1], list[3]}},
		{"192.0.2.9/24", false, []string{list[0], list[2], list[3]}}, // the same range, written differently
		{"home.example.net", false, list[:3]},
		{"192.0.2.1", false, nil}, // inside the range is not the range
	} {
		got, changed := withAddress(list, tc.address, tc.add)
		if changed != (tc.want != nil) || changed && !slices.Equal(got, tc.want) {
			t.Errorf("%s add=%v: %q, changed %v; want %q", tc.address, tc.add, got, changed, tc.want)
		}
	}
	if got, _ := withAddress([]string{"192.0.2.1"}, "192.0.2.1", false); got == nil {
		t.Error("an emptied list must not be nil: nil keeps what is stored")
	}
}
