package service

import (
	"context"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/model"
)

// A clone takes its names and backend from the request, and they end up in the
// nginx config: they are checked as for a new host. Nothing may be stored.
func TestCloneChecksWhatTheRequestSets(t *testing.T) {
	const sourceID = "00000000-0000-4000-8000-0000000002c1"
	container := "app"
	for name, c := range map[string]struct {
		req model.CloneProxyHostRequest
		err string // "" when the request is fine
	}{
		"an address":              {model.CloneProxyHostRequest{ForwardHost: "192.0.2.10"}, ""},
		"an IPv6 address":         {model.CloneProxyHostRequest{ForwardHost: "[2001:db8::1]"}, ""},
		"a name and a scheme":     {model.CloneProxyHostRequest{ForwardHost: "app.internal", ForwardScheme: "https"}, ""},
		"a container":             {model.CloneProxyHostRequest{ForwardHost: "looked up", ForwardContainerName: &container}, ""},
		"more than an address":    {model.CloneProxyHostRequest{ForwardHost: "192.0.2.10; } server {"}, "invalid forward_host"},
		"a line break":            {model.CloneProxyHostRequest{ForwardHost: "192.0.2.10\n"}, "invalid forward_host"},
		"more than a scheme":      {model.CloneProxyHostRequest{ForwardScheme: "http; }"}, "invalid forward_scheme"},
		"a name that is no name":  {model.CloneProxyHostRequest{DomainNames: []string{"a.example.com;"}}, "invalid proxy name"},
		"a stream name for a web": {model.CloneProxyHostRequest{DomainNames: []string{"my db"}}, "invalid proxy name"},
	} {
		t.Run(name, func(t *testing.T) {
			names := c.req.DomainNames
			if names == nil {
				names = []string{"copy.example.com"}
			}
			err := validateCloneRequest(&c.req, names, false)
			if c.err == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("err = %v, want %q", err, c.err)
			}
			// And through Clone, which has read the source and nothing else.
			s, mock, _ := newRejectingHostService(t)
			source := savedHostRow(sourceID, "http", "app.example.com", 0)
			mock.ExpectQuery(`SELECT id, COALESCE\(proxy_type`).WithArgs(sourceID).
				WillReturnRows(sqlmock.NewRows(positionalColumns(len(source))).AddRow(source...))
			c.req.DomainNames = names
			if _, err := s.Clone(context.Background(), sourceID, &c.req); err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("Clone: %v, want %q", err, c.err)
			}
		})
	}
}
