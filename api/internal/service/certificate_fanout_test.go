package service

import (
	"context"
	"database/sql/driver"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
)

// refusingNginx takes every host but the ones whose first domain is listed,
// and names the file as nginx -t does.
type refusingNginx struct {
	NginxManager
	refuse map[string]error
	taken  []string
}

func (n *refusingNginx) RegenerateConfigsAtomicWithRedirects(_ context.Context, renders []nginx.HostConfigRender, _ []*model.RedirectHost, _ bool) error {
	n.taken = nil
	for _, r := range renders {
		if err := n.refuse[r.Data.Host.DomainNames[0]]; err != nil {
			return err
		}
		n.taken = append(n.taken, r.Data.Host.DomainNames[0])
	}
	return nil
}

// statusLog takes every argument it is asked about, more than once for one
// statement, and remembers it.
type statusLog map[string]bool

func (l statusLog) Match(v driver.Value) bool {
	l[v.(string)] = true
	return true
}

// One host with settings nginx refuses keeps neither the certificate from the
// others that share it nor marks them as broken.
func TestCertificateReachesTheHostsNginxTakes(t *testing.T) {
	broken := errors.New("nginx: [emerg] unknown directive \"no_such\" in /etc/nginx/conf.d/proxy_host_b_example_com.conf:90")
	elsewhere := errors.New("nginx: [emerg] unknown directive in /etc/nginx/nginx.conf:3")
	for _, c := range []struct {
		name     string
		refuse   map[string]error
		first    bool
		taken    []string
		statuses []string // "id status"
		fails    bool
	}{
		{"all taken", nil, false, []string{"a.example.com", "b.example.com", "c.example.com"}, nil, false},
		{"one is broken", map[string]error{"b.example.com": broken}, false, []string{"a.example.com", "c.example.com"}, []string{"b error"}, true},
		{"nginx refuses something else: nobody is blamed", map[string]error{"a.example.com": elsewhere}, false, nil, nil, true},
		{"but a first certificate that nobody got is said", map[string]error{"a.example.com": elsewhere}, true, nil, []string{"a error", "b error", "c error"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, mock, _ := newInheritWAFService(t)
			fake := &refusingNginx{refuse: c.refuse}
			s.nginx = fake
			ids := map[string]string{"a": "00000000-0000-4000-8000-00000000000a", "b": "00000000-0000-4000-8000-00000000000b", "c": "00000000-0000-4000-8000-00000000000c"}
			rows := sqlmock.NewRows(positionalColumns(len(inheritingHostRow())))
			for _, k := range []string{"a", "b", "c"} {
				row := inheritingHostRow()
				row[0], row[2] = ids[k], "{"+k+".example.com}"
				row[slices.Index(row, driver.Value(int64(5)))+1] = false // waf_use_global, right after the threshold: no WAF runs
				rows.AddRow(row...)
			}
			mock.ExpectQuery(`FROM proxy_hosts`).WillReturnRows(rows)
			marked, want := statusLog{}, statusLog{}
			for range ids {
				mock.ExpectExec(`UPDATE proxy_hosts SET config_status`).WithArgs(marked, sqlmock.AnyArg(), marked).WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectQuery(`FROM global_waf LIMIT 1`).WillReturnRows(sqlmock.NewRows([]string{"id", "enabled", "mode", "paranoia_level", "anomaly_threshold", "created_at", "updated_at"}))
			}
			err := s.RegenerateConfigsForCertificate(context.Background(), "cert", c.first)
			if (err != nil) != c.fails {
				t.Errorf("error %v", err)
			}
			if !slices.Equal(fake.taken, c.taken) {
				t.Errorf("nginx has %v, want %v", fake.taken, c.taken)
			}
			for _, st := range c.statuses {
				want[st[2:]], want[ids[st[:1]]] = true, true
			}
			if !maps.Equal(marked, want) {
				t.Errorf("marked %v, want %v", marked, want)
			}
		})
	}
}
