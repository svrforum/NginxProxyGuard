package service

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

type fakeUsageReader struct {
	waf     []model.ProxyHost
	toggles map[string][]*repository.HostToggle
	cloud   []*repository.CloudProviderBlockingSettings
}

func (f fakeUsageReader) ListHostWAFFlags(context.Context) ([]model.ProxyHost, error) {
	return f.waf, nil
}

func (f fakeUsageReader) ListHostToggles(_ context.Context, table string) ([]*repository.HostToggle, error) {
	return f.toggles[table], nil
}

func (f fakeUsageReader) ListHostCloudProviderSettings(context.Context) ([]*repository.CloudProviderBlockingSettings, error) {
	return f.cloud, nil
}

// Each host lands in the state its resolver puts it in. Four hosts per
// feature: no row, a row that is neither enabled nor opted out, an enabled
// row (with disable_global also set: enabled wins), an opted-out row.
func TestGlobalDefaultsUsageCountsEachState(t *testing.T) {
	toggles := []*repository.HostToggle{
		nil,
		{Enabled: false, DisableGlobal: false},
		{Enabled: true, DisableGlobal: true},
		{Enabled: false, DisableGlobal: true},
	}
	r := fakeUsageReader{
		waf: []model.ProxyHost{
			{WAFUseGlobal: true, WAFEnabled: false},
			{WAFUseGlobal: true, WAFEnabled: true},
			{WAFUseGlobal: false, WAFEnabled: true},
			{WAFUseGlobal: false, WAFEnabled: false},
		},
		toggles: map[string][]*repository.HostToggle{
			"geo_restrictions": toggles, "bot_filters": toggles, "rate_limits": toggles, "security_headers": toggles,
		},
		cloud: []*repository.CloudProviderBlockingSettings{
			{BlockedProviders: []string{}},
			{BlockedProviders: []string{"aws"}, CloudDisableGlobal: true},
			{BlockedProviders: []string{}, CloudDisableGlobal: true},
			{BlockedProviders: nil},
		},
	}
	u, err := countGlobalDefaultsUsage(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	want := model.GlobalDefaultsUsage{
		TotalHosts:      4,
		WAF:             model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
		Geo:             model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
		BotFilter:       model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
		RateLimit:       model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
		CloudProviders:  model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
		SecurityHeaders: model.GlobalDefaultUsage{Inherit: 2, Override: 1, Disable: 1},
	}
	if *u != want {
		t.Errorf("got %+v\nwant %+v", *u, want)
	}
}

// wafMode is not what resolveWAF branches on (model.ResolveWAF reads
// waf_use_global itself), so check they agree: an inheriting host gets the
// global values, the others keep their own, and a disabled host's WAF is off.
func TestWAFModeAgreesWithResolveWAF(t *testing.T) {
	global := &model.GlobalWAF{Enabled: true, Mode: "blocking", ParanoiaLevel: 3, AnomalyThreshold: 9}
	for _, h := range []model.ProxyHost{
		{WAFUseGlobal: true, WAFEnabled: false, WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5},
		{WAFUseGlobal: false, WAFEnabled: true, WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5},
		{WAFUseGlobal: false, WAFEnabled: false, WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5},
	} {
		got := resolveWAF(global, &h)
		inherited := got.WAFParanoiaLevel == global.ParanoiaLevel && got.WAFEnabled == global.Enabled
		switch wafMode(&h) {
		case modeInherit:
			if !inherited {
				t.Errorf("%+v: counted as following the global WAF, resolved to its own", h)
			}
		case modeOverride:
			if inherited || !got.WAFEnabled {
				t.Errorf("%+v: counted as own settings, resolved to %+v", h, got)
			}
		case modeDisable:
			if inherited || got.WAFEnabled {
				t.Errorf("%+v: counted as off, resolved to %+v", h, got)
			}
		}
	}
}

// Against a fresh-install schema: the one-query-per-feature reads classify
// every host as the per-host reads the config generator uses do, and the
// counts come out as the hosts were set up.
func TestGlobalDefaultsUsageAgainstTheDatabase(t *testing.T) {
	db := openFreshInstallDB(t)
	ctx := context.Background()

	type state struct{ waf, geo, bot, rate, headers, cloud globalDefaultMode }
	hosts := []struct {
		id    string
		want  state
		setup []string
	}{
		// No per-host rows at all: follows every default.
		{"00000000-0000-4000-8000-0000000000a1", state{modeInherit, modeInherit, modeInherit, modeInherit, modeInherit, modeInherit}, []string{
			`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global) VALUES ($1, '{a1.example.com}', '192.0.2.10', true)`,
		}},
		// Rows that are neither enabled nor opted out still follow.
		{"00000000-0000-4000-8000-0000000000a2", state{modeInherit, modeInherit, modeInherit, modeInherit, modeInherit, modeInherit}, []string{
			`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global, waf_enabled) VALUES ($1, '{a2.example.com}', '192.0.2.10', true, true)`,
			`INSERT INTO geo_restrictions (proxy_host_id, enabled, disable_global) VALUES ($1, false, false)`,
			`INSERT INTO bot_filters (proxy_host_id, enabled, disable_global) VALUES ($1, false, false)`,
			`INSERT INTO rate_limits (proxy_host_id, enabled, disable_global) VALUES ($1, false, false)`,
			`INSERT INTO security_headers (proxy_host_id, enabled, disable_global) VALUES ($1, false, false)`,
		}},
		// Own settings everywhere; enabled wins over disable_global, and a
		// blocked provider wins over cloud_disable_global.
		{"00000000-0000-4000-8000-0000000000a3", state{modeOverride, modeOverride, modeOverride, modeOverride, modeOverride, modeOverride}, []string{
			`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global, waf_enabled) VALUES ($1, '{a3.example.com}', '192.0.2.10', false, true)`,
			`INSERT INTO geo_restrictions (proxy_host_id, enabled, disable_global, blocked_cloud_providers, cloud_disable_global) VALUES ($1, true, true, '{aws}', true)`,
			`INSERT INTO bot_filters (proxy_host_id, enabled, disable_global) VALUES ($1, true, true)`,
			`INSERT INTO rate_limits (proxy_host_id, enabled) VALUES ($1, true)`,
			`INSERT INTO security_headers (proxy_host_id, enabled) VALUES ($1, true)`,
		}},
		// Turned off for itself everywhere.
		{"00000000-0000-4000-8000-0000000000a4", state{modeDisable, modeDisable, modeDisable, modeDisable, modeDisable, modeDisable}, []string{
			`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global, waf_enabled) VALUES ($1, '{a4.example.com}', '192.0.2.10', false, false)`,
			`INSERT INTO geo_restrictions (proxy_host_id, enabled, disable_global, cloud_disable_global) VALUES ($1, false, true, true)`,
			`INSERT INTO bot_filters (proxy_host_id, enabled, disable_global) VALUES ($1, false, true)`,
			`INSERT INTO rate_limits (proxy_host_id, enabled, disable_global) VALUES ($1, false, true)`,
			`INSERT INTO security_headers (proxy_host_id, enabled, disable_global) VALUES ($1, false, true)`,
		}},
		// Mixed: own geo but follows cloud blocking (one geo_restrictions row
		// holds both). A disabled host counts.
		{"00000000-0000-4000-8000-0000000000a5", state{modeInherit, modeOverride, modeDisable, modeInherit, modeOverride, modeInherit}, []string{
			`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global, enabled) VALUES ($1, '{a5.example.com}', '192.0.2.10', true, false)`,
			`INSERT INTO geo_restrictions (proxy_host_id, enabled) VALUES ($1, true)`,
			`INSERT INTO bot_filters (proxy_host_id, enabled, disable_global) VALUES ($1, false, true)`,
			`INSERT INTO security_headers (proxy_host_id, enabled) VALUES ($1, true)`,
		}},
	}
	for _, h := range hosts {
		for _, stmt := range h.setup {
			if _, err := db.Exec(stmt, h.id); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
	}
	// A TCP/UDP host has none of these settings and is not counted.
	if _, err := db.Exec(`INSERT INTO proxy_hosts (id, domain_names, forward_host, waf_use_global, proxy_type)
		VALUES ('00000000-0000-4000-8000-0000000000a6', '{a6.example.com}', '192.0.2.10', true, 'stream')`); err != nil {
		t.Fatal(err)
	}

	dbw := &database.DB{DB: db}
	hostRepo := repository.NewProxyHostRepository(dbw)
	geoRepo := repository.NewGeoRepository(dbw)
	botRepo := repository.NewBotFilterRepository(db)
	rateRepo := repository.NewRateLimitRepository(db)
	headersRepo := repository.NewSecurityHeadersRepository(db)
	cloudRepo := repository.NewCloudProviderRepository(db)

	var want model.GlobalDefaultsUsage
	for _, h := range hosts {
		want.TotalHosts++
		countMode(&want.WAF, h.want.waf)
		countMode(&want.Geo, h.want.geo)
		countMode(&want.BotFilter, h.want.bot)
		countMode(&want.RateLimit, h.want.rate)
		countMode(&want.SecurityHeaders, h.want.headers)
		countMode(&want.CloudProviders, h.want.cloud)

		// The per-host reads the config generator resolves with.
		ph, err := hostRepo.GetByID(ctx, h.id)
		must(t, err)
		geo, err := geoRepo.GetByProxyHostID(ctx, h.id)
		must(t, err)
		bot, err := botRepo.GetByProxyHostID(ctx, h.id)
		must(t, err)
		rate, err := rateRepo.GetByProxyHostID(ctx, h.id)
		must(t, err)
		headers, err := headersRepo.GetByProxyHostID(ctx, h.id)
		must(t, err)
		cloud, err := cloudRepo.GetCloudProviderBlockingSettings(ctx, h.id)
		must(t, err)
		got := state{wafMode(ph), geoMode(geo), botFilterMode(bot), rateLimitMode(rate), securityHeadersMode(headers), cloudProvidersMode(cloud)}
		if got != h.want {
			t.Errorf("host %s: the config path reads %+v, the test set up %+v", h.id, got, h.want)
		}
	}

	u, err := countGlobalDefaultsUsage(ctx, hostRepo)
	if err != nil {
		t.Fatal(err)
	}
	if *u != want {
		t.Errorf("counts %+v\nwant   %+v", *u, want)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// openFreshInstallDB returns a database of its own on the server
// NPG_TEST_DATABASE_URL names, holding the schema a fresh install creates
// (001_init.sql in one Exec). Skipped without the variable, as in CI.
func openFreshInstallDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("NPG_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NPG_TEST_DATABASE_URL not set — skipping DB-backed usage test")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("ping test database: %v", err)
	}
	name := fmt.Sprintf("npg_test_usage_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE DATABASE ` + name); err != nil {
		admin.Close()
		t.Fatalf("create database %s: %v", name, err)
	}
	db, err := sql.Open("postgres", withDatabase(dsn, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`); err != nil {
			t.Logf("drop database %s: %v", name, err)
		}
		admin.Close()
	})
	schema, err := os.ReadFile(filepath.Join("..", "database", "migrations", "001_init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(schema)); err != nil {
		t.Fatalf("001_init.sql: %v", err)
	}
	return db
}
