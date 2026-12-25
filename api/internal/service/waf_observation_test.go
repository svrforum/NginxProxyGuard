package service

import (
	"slices"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// A recorded request belongs to the host nginx served it with.
func TestNamesOfHosts(t *testing.T) {
	hosts := []model.ProxyHost{
		{ID: "wild", DomainNames: []string{"*.example.com"}},
		{ID: "app", DomainNames: []string{"App.example.com", "app.example.org"}},
		{ID: "deep", DomainNames: []string{"*.dev.example.com"}},
		{ID: "tcp", ProxyType: model.ProxyTypeStream, DomainNames: []string{"db.example.com"}},
	}
	names := map[string]model.WAFObservation{"app.example.com": {}, "app.example.org": {}, "x.example.com": {}, "y.dev.example.com": {}, "db.example.com": {}, "example.com": {}, "192.0.2.1": {}}
	got := namesOf(names, hosts)
	for id, want := range map[string][]string{"wild": {"db.example.com", "x.example.com"}, "app": {"app.example.com", "app.example.org"}, "deep": {"y.dev.example.com"}, "tcp": nil} {
		slices.Sort(got[id])
		if !slices.Equal(got[id], want) {
			t.Errorf("%s: %v, want %v", id, got[id], want)
		}
	}
}

func TestOfferException(t *testing.T) {
	rule := func(ids ...int64) (out []model.WAFObservedRule) {
		for _, id := range ids {
			out = append(out, model.WAFObservedRule{RuleID: id})
		}
		return out
	}
	set := func(names ...string) map[string]bool {
		out := map[string]bool{}
		for _, n := range names {
			out[n] = true
		}
		return out
	}
	for _, c := range []struct {
		name       string
		g          model.WAFObservationGroup
		arguments  map[string]bool
		scope      string // "" when nothing is offered
		value      string
		unreadable bool
	}{
		{"every rule found it in one argument", model.WAFObservationGroup{Rules: rule(941160, 941320), Path: "/posts", Paths: 1, Segment: "posts"}, set("content"), "param", "content", false},
		{"two arguments", model.WAFObservationGroup{Rules: rule(941160), Path: "/posts", Paths: 1, Segment: "posts"}, set("content", "title"), "uri", "/posts", false},
		{"a rule about the request itself", model.WAFObservationGroup{Rules: rule(911100), Path: "/dav/a", Paths: 7, Segment: "dav"}, set(""), "uri", "/dav", false},
		{"the front page is the whole site", model.WAFObservationGroup{Rules: rule(942100), Path: "/", Paths: 1}, set(""), "host", "", false},
		{"an address no scope can hold", model.WAFObservationGroup{Rules: rule(942100), Path: `/a"b`, Paths: 1, Segment: `a"b`}, set(""), "host", "", false},
		{"a body that could not be read", model.WAFObservationGroup{Rules: rule(200002, 920400), Path: "/upload", Paths: 1, Segment: "upload"}, set(""), "", "", true},
		{"a rule of NPG's own, which no exception is stored for", model.WAFObservationGroup{Rules: rule(941160, 1002), Path: "/x", Paths: 1, Segment: "x"}, set("content"), "", "", false},
	} {
		offer, unreadable := offerException(&c.g, c.arguments)
		if unreadable != c.unreadable || (offer == nil) != (c.scope == "") || offer != nil && (offer.ScopeType != c.scope || offer.ScopeValue != c.value || len(offer.RuleIDs) != len(c.g.Rules)) {
			t.Errorf("%s: %+v, %v", c.name, offer, unreadable)
		}
	}
}

func TestWithOwnNames(t *testing.T) {
	host := &model.ProxyHost{DomainNames: []string{"Blog.example.com", "www.example.com", "*.example.com"}}
	if got := withOwnNames([]string{"www.example.com", "a.example.com"}, host); !slices.Equal(got, []string{"www.example.com", "a.example.com", "blog.example.com"}) {
		t.Errorf("%v", got)
	}
}
