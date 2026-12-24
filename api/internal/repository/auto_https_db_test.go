package repository

import (
	"context"
	"testing"
	"time"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

// The statements automatic HTTPS and the WAF clock rest on.
func TestAutoHTTPSQueries(t *testing.T) {
	db := openBackupTestDB(t)
	wrapped := &database.DB{DB: db}
	ctx := context.Background()
	hosts, certs, redirects := NewProxyHostRepository(wrapped), NewCertificateRepository(wrapped), NewRedirectHostRepository(wrapped)
	id := func(query string, args ...any) (id string) {
		t.Helper()
		if err := db.QueryRow(query, args...).Scan(&id); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return id
	}

	web := id(`INSERT INTO proxy_hosts (domain_names, forward_host) VALUES ('{App.example.com,both.example.com}', '192.0.2.10') RETURNING id::text`)
	id(`INSERT INTO proxy_hosts (proxy_type, domain_names, forward_host, stream_listen_port) VALUES ('stream', '{ssh.example.com}', '192.0.2.10', 2222) RETURNING id::text`)
	redirect := id(`INSERT INTO redirect_hosts (domain_names, forward_domain_name) VALUES ('{www.example.com,both.example.com}', 'app.example.com') RETURNING id::text`)
	owners, err := redirects.DomainOwners(ctx, []string{"app.EXAMPLE.com", "WWW.example.com", "both.example.com", "ssh.example.com", "free.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]model.DomainOwner{
		"app.example.com":  {Kind: model.DomainOwnerProxy, ID: web},
		"both.example.com": {Kind: model.DomainOwnerProxy, ID: web},
		"www.example.com":  {Kind: model.DomainOwnerRedirect, ID: redirect},
	}
	if len(owners) != len(want) {
		t.Errorf("owners %v", owners)
	}
	for name, o := range want {
		if owners[name] != o {
			t.Errorf("%s: %+v, want %+v", name, owners[name], o)
		}
	}

	// A site that is off answers to nothing: a redirect may take its names over.
	// Another web host may not, and a redirect that is off keeps nobody out.
	if _, err := db.Exec(`UPDATE proxy_hosts SET enabled = false WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}
	if o, err := redirects.DomainOwners(ctx, []string{"app.example.com"}); err != nil || len(o) != 0 {
		t.Errorf("names of a site that is off are kept from a redirect: %v, %v", o, err)
	}
	if o, err := hosts.DomainOwners(ctx, []string{"app.example.com", "www.example.com"}); err != nil || len(o) != 2 {
		t.Errorf("owners for a web host: %v, %v", o, err)
	}
	if _, err := db.Exec(`UPDATE redirect_hosts SET enabled = false`); err != nil {
		t.Fatal(err)
	}
	if o, err := hosts.DomainOwners(ctx, []string{"www.example.com"}); err != nil || len(o) != 0 {
		t.Errorf("a redirect that is off keeps its names: %v, %v", o, err)
	}
	if _, err := db.Exec(`UPDATE proxy_hosts SET enabled = true WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}

	// Which certificates a new host may take.
	cert := func(name, provider, pem, expires string, renew bool) string {
		return id(`INSERT INTO certificates (domain_names, status, provider, certificate_pem, expires_at, auto_renew)
			VALUES (ARRAY[$1], 'issued', $2, NULLIF($3, ''), now() + $4::interval, $5) RETURNING id::text`, name, provider, pem, expires, renew)
	}
	long := cert("a", "letsencrypt", "PEM", "80 days", true)
	own := cert("b", "custom", "PEM", "40 days", true)
	soon := cert("c", "letsencrypt", "PEM", "5 days", true)
	cert("d", "letsencrypt", "PEM", "5 days", false) // nobody renews it
	cert("e", "custom", "PEM", "5 days", true)       // nor this one, whatever it says
	cert("f", "letsencrypt", "", "80 days", true)    // never issued
	cert("g", "letsencrypt", "PEM", "-1 days", true) // over
	usable, err := certs.Usable(ctx)
	if err != nil || len(usable) != 3 || usable[0].ID != long || usable[1].ID != own || usable[2].ID != soon {
		t.Errorf("usable certificates: %+v, %v", usable, err)
	}

	// A new order says when it was tried; that is what the retries go by.
	created, err := certs.Create(ctx, &model.Certificate{DomainNames: []string{"new.example.com"}, Status: model.CertStatusPending, Provider: model.CertProviderLetsEncrypt})
	if err != nil || created.RenewalAttemptedAt == nil {
		t.Fatalf("created %+v, %v", created, err)
	}
	if self, err := certs.Create(ctx, &model.Certificate{DomainNames: []string{"new.example.com"}, Status: model.CertStatusPending, Provider: model.CertProviderSelfSigned}); err != nil || self.RenewalAttemptedAt != nil {
		t.Errorf("a self-signed certificate: %+v, %v", self, err)
	}

	// The open decision about the redirect.
	if _, err := db.Exec(`UPDATE proxy_hosts SET certificate_id = $1, ssl_enabled = true WHERE id = $2`, created.ID, web); err != nil {
		t.Fatal(err)
	}
	pending := func() bool {
		t.Helper()
		open, err := hosts.RedirectPending(ctx, []string{web})
		if err != nil {
			t.Fatal(err)
		}
		return open[web]
	}
	if pending() {
		t.Error("open before anyone left it open")
	}
	if err := hosts.SetRedirectPending(ctx, web); err != nil || !pending() {
		t.Fatalf("not open: %v", err)
	}
	for _, c := range []struct {
		set      *bool
		stillOne bool
	}{{nil, true}, {new(bool), true}, {func() *bool { b := true; return &b }(), false}} {
		if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{SSLForceHTTPS: c.set}); err != nil {
			t.Fatal(err)
		}
		if pending() != c.stillOne {
			t.Errorf("after an update with %v: open %v", c.set, pending())
		}
	}
	off := false
	if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{SSLForceHTTPS: &off}); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		if err := hosts.SetRedirectPending(ctx, web); err != nil {
			t.Fatal(err)
		}
		list, err := hosts.RedirectPendingFor(ctx, created.ID)
		if err != nil || len(list) != 1 || list[0].ID != web || len(list[0].DomainNames) != 2 {
			t.Fatalf("hosts of the certificate: %+v, %v", list, err)
		}
		if err := hosts.SettleRedirect(ctx, web, on); err != nil {
			t.Fatal(err)
		}
		if h, err := hosts.GetByID(ctx, web); err != nil || h.SSLForceHTTPS != on || pending() {
			t.Errorf("settled as %v: redirect %v, open %v, %v", on, h.SSLForceHTTPS, pending(), err)
		}
	}

	// HTTPS switched off while the certificate is on its way: nothing is left open,
	// and a certificate that arrives later does not switch a redirect on.
	if err := hosts.SetRedirectPending(ctx, web); err != nil {
		t.Fatal(err)
	}
	if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{SSLEnabled: &off, SSLForceHTTPS: &off}); err != nil || pending() {
		t.Errorf("open without HTTPS: %v", err)
	}
	if err := hosts.SetRedirectPending(ctx, web); err != nil {
		t.Fatal(err)
	}
	if list, err := hosts.RedirectPendingFor(ctx, created.ID); err != nil || len(list) != 0 {
		t.Errorf("hosts without HTTPS: %+v, %v", list, err)
	}
	if err := hosts.SettleRedirect(ctx, web, true); err != nil {
		t.Fatal(err)
	}
	if h, err := hosts.GetByID(ctx, web); err != nil || h.SSLForceHTTPS {
		t.Errorf("a redirect to HTTPS that is not there: %v", err)
	}
	if _, err := db.Exec(`UPDATE proxy_hosts SET ssl_enabled = true WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}

	// Left open with a certificate that is there: asked again until a name leads
	// somewhere. One that is still to come decides when it arrives.
	if err := hosts.SetRedirectPending(ctx, web); err != nil {
		t.Fatal(err)
	}
	if list, err := hosts.RedirectOpen(ctx); err != nil || len(list) != 0 {
		t.Errorf("open without a certificate: %+v, %v", list, err)
	}
	if _, err := db.Exec(`UPDATE certificates SET certificate_pem = 'PEM' WHERE id = $1`, created.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := hosts.RedirectOpen(ctx); err != nil || len(list) != 1 || list[0].ID != web || *list[0].CertificateID != created.ID || list[0].UpdatedAt.IsZero() {
		t.Errorf("open: %+v, %v", list, err)
	}
	if _, err := db.Exec(`UPDATE certificates SET certificate_pem = NULL WHERE id = $1`, created.ID); err != nil {
		t.Fatal(err)
	}

	// Another certificate ends the open question: "off" was stored with it, and a
	// renewal weeks later must not switch the redirect on.
	if err := hosts.SetRedirectPending(ctx, web); err != nil {
		t.Fatal(err)
	}
	if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{SSLForceHTTPS: &off, CertificateID: &long}); err != nil || pending() {
		t.Errorf("still open with another certificate: %v", err)
	}
	briefs, err := certs.Briefs(ctx, []string{long, created.ID})
	if err != nil || model.NewHostHTTPS(briefs[long]).State != model.HTTPSActive || model.NewHostHTTPS(briefs[created.ID]).State != model.HTTPSWaiting {
		t.Errorf("states %+v, %v", briefs, err)
	}

	// The clock of the WAF settings starts again only when they change.
	since := func(table, where string) (at time.Time) {
		t.Helper()
		if err := db.QueryRow(`SELECT waf_since FROM ` + table + where).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	host := " WHERE id = '" + web + "'"
	start, port, yes := since("proxy_hosts", host), 8081, true
	if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{ForwardPort: port}); err != nil {
		t.Fatal(err)
	}
	if got := since("proxy_hosts", host); !got.Equal(start) {
		t.Error("an unrelated change restarted the clock")
	}
	if _, err := hosts.Update(ctx, web, &model.UpdateProxyHostRequest{WAFEnabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if got := since("proxy_hosts", host); !got.After(start) {
		t.Error("switching the WAF on did not start the clock")
	}
	global := NewGlobalWAFRepository(db)
	if _, err := global.Upsert(ctx, &model.UpdateGlobalWAFRequest{Enabled: &yes}); err != nil {
		t.Fatal(err)
	}
	start = since("global_waf", "")
	if _, err := global.Upsert(ctx, &model.UpdateGlobalWAFRequest{Enabled: &yes, Mode: "detection"}); err != nil {
		t.Fatal(err)
	}
	if got := since("global_waf", ""); !got.Equal(start) {
		t.Error("saving the same global settings restarted the clock")
	}
	if _, err := global.Upsert(ctx, &model.UpdateGlobalWAFRequest{Mode: "blocking"}); err != nil {
		t.Fatal(err)
	}
	if got := since("global_waf", ""); !got.After(start) {
		t.Error("switching to blocking did not restart the clock")
	}
}
