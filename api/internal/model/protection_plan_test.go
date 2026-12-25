package model

import (
	"reflect"
	"testing"
)

const planHost = "6f0c6f0e-0000-4000-8000-000000000001"

func TestPlanProtection(t *testing.T) {
	blocks := &GlobalWAF{Enabled: true, Mode: "blocking", ParanoiaLevel: 1, AnomalyThreshold: 5}
	off := &GlobalWAF{Mode: "detection", ParanoiaLevel: 1, AnomalyThreshold: 5}
	minimal := StoredProtection{BlockExploits: true, WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}
	own := func(mode string, sensitivity, score int) StoredProtection {
		return StoredProtection{BlockExploits: true, WAFEnabled: true, WAFMode: mode, WAFParanoiaLevel: sensitivity, WAFAnomalyThreshold: score}
	}
	bare := StoredProtection{WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}
	follows := minimal
	follows.WAFUseGlobal = true

	cases := []struct {
		name    string
		global  *GlobalWAF
		from    StoredProtection
		req     ChangeProtectionRequest
		uploads bool
		to      StoredProtection
		notes   []string
	}{
		{name: "the WAF starts by logging", global: off, from: minimal, req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("detection", 1, 5)},
		{name: "a script's host gets exploit blocking too", global: off, from: bare, req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("detection", 1, 5)},
		{name: "blocking at once is said", global: off, from: minimal, req: ChangeProtectionRequest{Level: ProtectionNormal, WAF: WAFStateBlocking}, to: own("blocking", 1, 5), notes: []string{NoteBlocksUnseen}},
		{name: "logged, then blocking", global: off, from: own("detection", 1, 5), req: ChangeProtectionRequest{Level: ProtectionNormal, WAF: WAFStateBlocking}, to: own("blocking", 1, 5), notes: []string{NoteStartsBlocking}},
		{name: "a lower sensitivity goes on blocking", global: off, from: own("blocking", 2, 5), req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("blocking", 1, 5)},
		{name: "a higher one logs first, which stops the blocking", global: off, from: own("blocking", 1, 5), req: ChangeProtectionRequest{Level: ProtectionStrong}, to: own("detection", 2, 5), notes: []string{NoteStopsBlocking}},
		{name: "a stricter score logs first too", global: off, from: own("blocking", 1, 20), req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("detection", 1, 5), notes: []string{NoteStopsBlocking}},
		{name: "a mode that only looks like logging blocks, so it stays", global: off, from: own("DetectionOnly", 1, 5), req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("blocking", 1, 5)},
		{name: "a host that follows a blocking default gets a level of its own and goes on blocking", global: blocks, from: follows, req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("blocking", 1, 5)},
		{name: "only from logging to blocking, whatever the values", global: off, from: own("detection", 3, 4), req: ChangeProtectionRequest{WAF: WAFStateBlocking}, to: own("blocking", 3, 4), notes: []string{NoteStartsBlocking}},
		{name: "a follower switches on its own with the values it runs", global: &GlobalWAF{Enabled: true, Mode: "detection", ParanoiaLevel: 2, AnomalyThreshold: 5}, from: follows, req: ChangeProtectionRequest{WAF: WAFStateBlocking}, to: own("blocking", 2, 5), notes: []string{NoteStartsBlocking}},
		{name: "and back to logging", global: off, from: own("blocking", 1, 5), req: ChangeProtectionRequest{WAF: WAFStateLogOnly}, to: own("detection", 1, 5), notes: []string{NoteStopsBlocking}},
		{name: "off", global: off, from: own("blocking", 1, 5), req: ChangeProtectionRequest{Level: ProtectionOff}, to: bare, notes: []string{NoteStopsBlocking, NoteExploitsOff}},
		{name: "following a default that blocks", global: blocks, from: minimal, req: ChangeProtectionRequest{UseDefault: true}, to: follows, notes: []string{NoteBlocksUnseen}},
		{name: "following keeps exploit blocking off and says so", global: off, from: bare, req: ChangeProtectionRequest{UseDefault: true}, to: func() StoredProtection { v := bare; v.WAFUseGlobal = true; return v }(), notes: []string{NoteExploitsStay}},
		{name: "unless it is asked for", global: off, from: bare, req: ChangeProtectionRequest{UseDefault: true, BlockExploits: true}, to: follows},
		{name: "uploads that go straight on are named", global: off, from: minimal, uploads: true, req: ChangeProtectionRequest{Level: ProtectionNormal}, to: own("detection", 1, 5), notes: []string{NoteHoldsUploads}},
		{name: "but not when the WAF ran before", global: off, from: own("detection", 1, 5), uploads: true, req: ChangeProtectionRequest{Level: ProtectionStrong}, to: own("detection", 2, 5)},
		{name: "undo brings back an expert's values", global: off, from: own("detection", 1, 5), req: ChangeProtectionRequest{Values: map[string]StoredProtection{planHost: own("blocking", 3, 4)}}, to: own("blocking", 3, 4), notes: []string{NoteStartsBlocking}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.from.With(&ProxyHost{ID: planHost, DomainNames: []string{"a.example.com"}, Enabled: true})
			c, to, ok := tc.req.PlanProtection(tc.global, h, tc.uploads)
			if !ok || to != tc.to {
				t.Fatalf("ok %v, got %+v, want %+v", ok, to, tc.to)
			}
			if c.Stored != tc.from || c.Name != "a.example.com" {
				t.Errorf("the answer does not carry what the host had: %+v", c)
			}
			if !reflect.DeepEqual(c.Notes, tc.notes) {
				t.Errorf("notes %v, want %v", c.Notes, tc.notes)
			}
			// And back again.
			undo := ChangeProtectionRequest{Values: map[string]StoredProtection{planHost: c.Stored}}
			if _, back, _ := undo.PlanProtection(tc.global, to.With(h), tc.uploads); back != tc.from {
				t.Errorf("undo gives %+v, want %+v", back, tc.from)
			}
		})
	}

	block := ChangeProtectionRequest{WAF: WAFStateBlocking}
	if _, _, ok := block.PlanProtection(off, minimal.With(&ProxyHost{ID: planHost}), false); ok {
		t.Error("a host without a WAF has nothing to switch to blocking")
	}
	same := ChangeProtectionRequest{Level: ProtectionNormal}
	if _, _, ok := same.PlanProtection(off, own("blocking", 1, 5).With(&ProxyHost{ID: planHost}), false); ok {
		t.Error("a host that has these values already is not changed")
	}
}

func TestValidateChangeProtection(t *testing.T) {
	good := StoredProtection{WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}
	for name, tc := range map[string]struct {
		req ChangeProtectionRequest
		ok  bool
	}{
		"a level":              {ChangeProtectionRequest{HostIDs: []string{planHost, planHost}, Level: "normal"}, true},
		"the default":          {ChangeProtectionRequest{HostIDs: []string{planHost}, UseDefault: true}, true},
		"undo":                 {ChangeProtectionRequest{Values: map[string]StoredProtection{planHost: good}}, true},
		"nothing asked":        {ChangeProtectionRequest{HostIDs: []string{planHost}}, false},
		"only the WAF":         {ChangeProtectionRequest{HostIDs: []string{planHost}, WAF: "blocking"}, true},
		"two ways":             {ChangeProtectionRequest{HostIDs: []string{planHost}, UseDefault: true, Level: "normal"}, false},
		"custom is no request": {ChangeProtectionRequest{HostIDs: []string{planHost}, Level: "custom"}, false},
		"no host":              {ChangeProtectionRequest{Level: "normal"}, false},
		"not an id":            {ChangeProtectionRequest{HostIDs: []string{"1 OR 1=1"}, Level: "normal"}, false},
		"unknown waf state":    {ChangeProtectionRequest{HostIDs: []string{planHost}, Level: "normal", WAF: "on"}, false},
		"values out of range":  {ChangeProtectionRequest{Values: map[string]StoredProtection{planHost: {WAFMode: "detection", WAFParanoiaLevel: 9, WAFAnomalyThreshold: 5}}}, false},
	} {
		ids, err := tc.req.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if tc.ok && len(ids) != 1 {
			t.Errorf("%s: %v", name, ids)
		}
	}
}
