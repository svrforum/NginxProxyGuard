package model

import (
	"maps"
	"testing"
)

func TestProtectionOf(t *testing.T) {
	on := &GlobalWAF{Enabled: true, Mode: "blocking", ParanoiaLevel: 1, AnomalyThreshold: 5}
	off := &GlobalWAF{Enabled: false, Mode: "detection", ParanoiaLevel: 1, AnomalyThreshold: 5}
	odd := &GlobalWAF{Enabled: true, Mode: "detection", ParanoiaLevel: 3, AnomalyThreshold: 4}
	cases := []struct {
		name   string
		global *GlobalWAF
		host   ProxyHost
		level  string
		waf    string
		source string
	}{
		{"made in the UI before v2.76.0", on, ProxyHost{BlockExploits: true}, ProtectionMinimal, WAFStateOff, ProtectionFromHost},
		{"made since, default off", off, ProxyHost{BlockExploits: true, WAFUseGlobal: true}, ProtectionMinimal, WAFStateOff, ProtectionFromDefault},
		{"made since, default blocks", on, ProxyHost{BlockExploits: true, WAFUseGlobal: true}, ProtectionNormal, WAFStateBlocking, ProtectionFromDefault},
		{"stale own columns of a host that follows", off, ProxyHost{BlockExploits: true, WAFUseGlobal: true, WAFEnabled: true, WAFMode: "blocking", WAFParanoiaLevel: 2, WAFAnomalyThreshold: 5}, ProtectionMinimal, WAFStateOff, ProtectionFromDefault},
		{"script with the least fields", on, ProxyHost{}, ProtectionOff, WAFStateOff, ProtectionFromHost},
		{"logs only", off, ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}, ProtectionNormal, WAFStateLogOnly, ProtectionFromHost},
		{"strong", off, ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "blocking", WAFParanoiaLevel: 2, WAFAnomalyThreshold: 5}, ProtectionStrong, WAFStateBlocking, ProtectionFromHost},
		{"an expert's values", off, ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "blocking", WAFParanoiaLevel: 3, WAFAnomalyThreshold: 4}, ProtectionCustom, WAFStateBlocking, ProtectionFromHost},
		{"WAF without exploit blocking", off, ProxyHost{WAFEnabled: true, WAFMode: "blocking", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}, ProtectionCustom, WAFStateBlocking, ProtectionFromHost},
		{"a mode that only looks like logging blocks", off, ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "DetectionOnly", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}, ProtectionNormal, WAFStateBlocking, ProtectionFromHost},
		{"no numbers stored: nginx gets 1 and 5", off, ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "blocking"}, ProtectionNormal, WAFStateBlocking, ProtectionFromHost},
		{"follows a default with other values", odd, ProxyHost{BlockExploits: true, WAFUseGlobal: true}, ProtectionCustom, WAFStateLogOnly, ProtectionFromDefault},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.host
			p := ProtectionOf(tc.global, &tc.host)
			if p == nil || p.Level != tc.level || p.WAF != tc.waf || p.Source != tc.source {
				t.Fatalf("got %+v, want %s / %s / %s", p, tc.level, tc.waf, tc.source)
			}
			if (p.WAF == WAFStateOff) != (p.Sensitivity == 0 && p.Score == 0) {
				t.Errorf("numbers belong to a WAF that runs: %+v", p)
			}
			if tc.host.WAFEnabled != before.WAFEnabled || tc.host.WAFMode != before.WAFMode || tc.host.WAFParanoiaLevel != before.WAFParanoiaLevel {
				t.Error("the stored values changed")
			}
		})
	}
	if ProtectionOf(on, &ProxyHost{ProxyType: ProxyTypeStream}) != nil || ProtectionOf(on, nil) != nil {
		t.Error("a TCP/UDP host has no level")
	}
}

// Every name gives back values that are read as the same name.
func TestLevelsAndTheirValues(t *testing.T) {
	for _, level := range []string{ProtectionOff, ProtectionMinimal, ProtectionNormal, ProtectionStrong} {
		for _, state := range []string{WAFStateLogOnly, WAFStateBlocking} {
			v, ok := ValuesOfProtection(level, state)
			if !ok {
				t.Fatalf("%s has no values", level)
			}
			got := ProtectionOf(nil, v.With(&ProxyHost{WAFUseGlobal: true}))
			if got.Level != level || got.Source != ProtectionFromHost {
				t.Errorf("%s reads back as %+v", level, got)
			}
			if v.WAFEnabled && got.WAF != state {
				t.Errorf("%s, %s runs as %s", level, state, got.WAF)
			}
		}
	}
	for _, name := range []string{ProtectionCustom, "", "high"} {
		if _, ok := ValuesOfProtection(name, WAFStateLogOnly); ok {
			t.Errorf("%q must stand for no values", name)
		}
	}
}

// Somebody who may read the hosts and not the WAF is not told what the defaults
// for all hosts are, whatever the column of a host would give away.
func TestOverviewWithoutDefaults(t *testing.T) {
	o := &ProtectionOverview{Default: &HostProtection{Level: ProtectionNormal}, Defaults: map[string]bool{"country": true}, Hosts: []ProtectionOverviewHost{
		{States: map[string]string{"country": StateDefaultOn, "bots": StateDefaultOff, "cloud": StateOn, "headers": StateOff}},
		{},
	}}
	o.WithoutDefaults()
	want := map[string]string{"country": StateDefault, "bots": StateDefault, "cloud": StateOn, "headers": StateOff}
	if o.Default != nil || o.Defaults != nil || !maps.Equal(o.Hosts[0].States, want) {
		t.Errorf("%+v", o)
	}
}

func TestProtectionWithoutDefault(t *testing.T) {
	global := &GlobalWAF{Enabled: true, Mode: "blocking", ParanoiaLevel: 2, AnomalyThreshold: 5}
	follows := ProtectionOf(global, &ProxyHost{WAFUseGlobal: true, BlockExploits: true})
	if follows.Level != ProtectionStrong {
		t.Fatalf("%+v", follows)
	}
	got := follows.WithoutDefault()
	if want := (HostProtection{Level: ProtectionHidden, WAF: WAFStateBlocking, BlockExploits: true, Source: ProtectionFromDefault}); *got != want {
		t.Errorf("%+v, want %+v", *got, want)
	}
	if got.Matches(ProtectionStrong) || !got.Matches(WAFStateBlocking) {
		t.Error("the filter tells the level")
	}
	own := ProtectionOf(global, &ProxyHost{BlockExploits: true, WAFEnabled: true, WAFMode: "blocking", WAFParanoiaLevel: 2, WAFAnomalyThreshold: 5})
	if own.WithoutDefault() != own || (*HostProtection)(nil).WithoutDefault() != nil {
		t.Error("a host's own settings are for who may read hosts")
	}
	if !own.SameWAF(follows) {
		t.Error("the same WAF with values from elsewhere")
	}
}

func TestUndoOnlyWhatIsStillThere(t *testing.T) {
	h := &ProxyHost{ID: "6e706700-0000-4000-8000-0000000000aa", WAFMode: "blocking", WAFEnabled: true, WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}
	was, now := StoredProtection{WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}, StoredProtectionOf(h)
	undo := ChangeProtectionRequest{Values: map[string]StoredProtection{h.ID: was}, Expected: map[string]StoredProtection{h.ID: now}}
	if _, err := undo.Validate(); err != nil || undo.ChangedSince(h) {
		t.Errorf("%v", err)
	}
	h.BlockExploits = true
	if !undo.ChangedSince(h) {
		t.Error("changed by somebody else, and the undo goes over it")
	}
	if undo.Expected = nil; undo.ChangedSince(h) {
		t.Error("without expected values an undo asks nothing")
	}
	if _, err := (&ChangeProtectionRequest{HostIDs: []string{h.ID}, Level: ProtectionNormal, Expected: map[string]StoredProtection{h.ID: now}}).Validate(); err == nil {
		t.Error("expected goes with values")
	}
}
