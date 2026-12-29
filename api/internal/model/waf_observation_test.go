package model

import (
	"slices"
	"testing"
)

func TestJudgeObservationGroups(t *testing.T) {
	rules := func(ids ...int64) (out []WAFObservedRule) {
		for _, id := range ids {
			out = append(out, WAFObservedRule{RuleID: id})
		}
		return out
	}
	for _, c := range []struct {
		name       string
		g          WAFObservationGroup
		allPrivate bool
		spread     int
		verdict    string
		reasons    []string
	}{
		{"an upload of a photo app from the sofa", WAFObservationGroup{Rules: rules(200002), Requests: 11, Accepted: 11, FromHome: 11, Days: 5}, false, 1, ObservedNormal, []string{ReasonAnswered, ReasonProtocol, ReasonFromHome, ReasonSeveralDays}},
		{"posts with an image, over days", WAFObservationGroup{Rules: rules(941160), Requests: 8, Accepted: 8, Days: 2}, false, 1, ObservedNormal, []string{ReasonAnswered, ReasonSeveralDays}},
		{"answered once: nobody can tell", WAFObservationGroup{Rules: rules(942100, 942190), Requests: 1, Accepted: 1, Days: 1}, false, 1, ObservedUnsure, []string{ReasonAnswered}},
		{"home counts only when others come from elsewhere", WAFObservationGroup{Rules: rules(942100), Requests: 3, Accepted: 3, FromHome: 3, Days: 1}, true, 1, ObservedUnsure, []string{ReasonAnswered}},
		{"addresses the site does not have", WAFObservationGroup{Rules: rules(930120), Requests: 268, Unknown: 260, Days: 7}, false, 2, ObservedAttack, []string{ReasonUnknown}},
		{"refused by the site itself", WAFObservationGroup{Rules: rules(942100), Requests: 10, Refused: 9, Accepted: 1}, false, 1, ObservedAttack, []string{ReasonRefused}},
		{"a scanner that was answered", WAFObservationGroup{Rules: rules(913100), Requests: 5, Accepted: 5, Days: 3}, false, 1, ObservedAttack, []string{ReasonScanner}},
		{"one of many findings of its visitors", WAFObservationGroup{Rules: rules(941100), Requests: 5, Accepted: 5, Days: 1}, false, 6, ObservedAttack, []string{ReasonManyFindings}},
		{"nothing to say about it", WAFObservationGroup{Rules: rules(941100), Requests: 3, Accepted: 2, Days: 1}, false, 1, ObservedUnsure, []string{}},
		{"half and half", WAFObservationGroup{Rules: rules(932100), Requests: 10, Accepted: 5, Unknown: 5, Days: 3}, false, 1, ObservedUnsure, []string{ReasonSeveralDays}},
	} {
		c.g.Judge(c.allPrivate, c.spread)
		if c.g.Verdict != c.verdict || !slices.Equal(c.g.Reasons, c.reasons) {
			t.Errorf("%s: %s %v, want %s %v", c.name, c.g.Verdict, c.g.Reasons, c.verdict, c.reasons)
		}
		if c.g.Reasons == nil {
			t.Errorf("%s: no list of reasons, the page would get null", c.name)
		}
	}
}
