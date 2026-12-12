// End-to-end regression for the block_reason ingestion pipeline.
//
// Why this file exists
// --------------------
// Issues #130, #133, #134, #137 plus the recent fixes in 38802ae/f0be478 all
// share a single failure mode: the security layer correctly *blocks* a request,
// but the resulting access-log row arrives in the DB with block_reason="none"
// (or wrong reason). Unit tests covering the nginx template (M3.5) and the
// log_collector parser (M3.6) catch their own slice — this spec is the seam
// that closes the loop:
//
//     request → nginx → access log → log_collector → DB → /api/v1/logs
//
// For each security feature we (1) provision a fresh single-purpose proxy
// host, (2) activate the feature via the dedicated APIHelper method, (3) fire
// the exact request that should trip it, and (4) poll /api/v1/logs until a row
// appears, asserting the row carries the expected block_reason plus any
// feature-specific metadata (bot_category, exploit_rule, geo_country_code).
//
// Per-test isolation
// ------------------
// Each case creates a unique host domain. State that survives host deletion
// (banned IPs scoped per-host, custom exploit rules which are global) is
// tracked on APIHelper and rolled back in afterEach. We rely on the test mmdb
// vendored at fixtures/geoip-test.mmdb — see global-setup.ts.
//
// GeoIP IPs are taken from the MaxMind GeoLite2-Country-Test database. We
// verified at fixture-build time which IPs resolve to which country code:
//   81.2.69.144   → GB
//   89.160.20.112 → SE
//   67.43.156.1   → BT
// KR is *not* present in the synthetic mmdb (that's why the original plan's
// 203.243.0.1 falls back to "--"). Tests use GB instead.

import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { pollForLog, triggerUntil } from '../../utils/log-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

// IPs that the synthetic GeoLite2-Country-Test mmdb actually resolves.
const GEO_IP_GB = '81.2.69.144';
const GEO_IP_SE = '89.160.20.112';

// Helpers below build a fresh host for each test so cases run in parallel
// without colliding on domain, geo restriction state, or exploit rule scope.
async function createIsolatedHost(api: APIHelper, prefix: string) {
  const host = await api.createProxyHost({
    domain_names: [TestDataFactory.generateDomain(`br-${prefix}`)],
    forward_scheme: 'http',
    // Forward to an unreachable port — we *want* the request to fall through to
    // 502/403/etc from the security layer, never reach an upstream that could
    // mask the block.
    forward_host: '127.0.0.1',
    forward_port: 1,
    enabled: true,
  });
  return host;
}


test.describe('block_reason regression — security layer to log pipeline', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    // Roll back banned IPs + exploit rules (host-scoped state is cleaned up by
    // deleteProxyHost in each test). Order matters: rules before hosts so the
    // host's block_exploits flag stays consistent.
    await api.cleanupBlockReasonState();
    await api.cleanupTestHosts();
    await api.cleanupTestAccessLists();
  });

  test('case 1: geo_block via blacklist mode sets block_reason=geo_block', async () => {
    const host = await createIsolatedHost(api, 'geo-bl');
    await api.setGeoRestriction(host.id, { mode: 'blacklist', countries: ['GB'] });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case1',
      xForwardedFor: GEO_IP_GB,
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'geo_block',
      uriContains: '/case1',
    });
    expect(row.geo_country_code).toBe('GB');
    expect(row.status_code).toBe(403);
  });

  test('case 2: geo_block via whitelist mode sets block_reason=geo_block', async () => {
    const host = await createIsolatedHost(api, 'geo-wl');
    // Whitelist SE only — GB request must be blocked.
    await api.setGeoRestriction(host.id, { mode: 'whitelist', countries: ['SE'] });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case2',
      xForwardedFor: GEO_IP_GB,
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'geo_block',
      uriContains: '/case2',
    });
    expect(row.geo_country_code).toBe('GB');
  });

  test('case 3: geo_challenge_mode still records block_reason=geo_block', async () => {
    const host = await createIsolatedHost(api, 'geo-ch');
    // challenge_mode=true should redirect to CAPTCHA (302) instead of 403, but
    // block_reason MUST still be geo_block — that's the regression vector.
    await api.setGeoRestriction(host.id, {
      mode: 'blacklist',
      countries: ['GB'],
      challengeMode: true,
    });
    // The challenge handler issues a 302 or 200 with a CAPTCHA page — both are
    // valid; we only care that it's NOT the upstream 502. Until the reload
    // lands, 502 is exactly what comes back — the request reaches the host but
    // not the geo rule — so that is also the condition to wait on.
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case3',
      xForwardedFor: GEO_IP_GB,
    }, r => r.status !== 502, { describe: 'the geo challenge to take effect' });
    expect(res.status).not.toBe(502);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'geo_block',
      uriContains: '/case3',
    });
    expect(row.geo_country_code).toBe('GB');
  });

  test('case 4: access_denied is set when access-list deny matches', async () => {
    const host = await createIsolatedHost(api, 'access');
    await api.setAccessList(host.id, [
      { directive: 'deny', address: '10.255.255.42' },
      { directive: 'allow', address: 'all' },
    ]);
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case4',
      xForwardedFor: '10.255.255.42',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'access_denied',
      uriContains: '/case4',
    });
    expect(row.status_code).toBe(403);
    expect(row.client_ip).toBe('10.255.255.42');
  });

  // Cases 5-8 exercise the *fallback* exploit-blocking ruleset baked into
  // _security.conf.tmpl. We can't use the custom-rule endpoint because
  // POST /api/v1/exploit-rules currently returns 500 (see
  // api/internal/repository/exploit_block_rule.go:Create — pq cannot deduce
  // the type of $1 when reused inside a COALESCE subquery). The fallback
  // path still emits block_reason="exploit_block" plus a stable
  // exploit_rule="*-FALLBACK-*" tag, which is exactly what we need to assert.

  // Cases 5-8 exercise the seeded exploit-blocking ruleset (the e2e DB ships
  // with the default rules from migrations/001_init.sql, so .Host.BlockExploits
  // alone is enough — no custom-rule creation needed). All we do is flip
  // `block_exploits=true` on the host and pick a triggering payload that
  // matches one of the seeded patterns.
  //
  // We can't use the POST /api/v1/exploit-rules endpoint because it currently
  // returns 500 (see api/internal/repository/exploit_block_rule.go:Create —
  // `pq: inconsistent types deduced for parameter $1` when $1 is reused inside
  // a COALESCE subquery). Using seeded rules keeps the spec passing without
  // masking that bug.

  test('case 5: exploit_block fires on path-traversal query string (LFI rule)', async () => {
    const host = await createIsolatedHost(api, 'exp-lfi');
    await api.enableBlockExploits(host.id);
    const res = await triggerUntil({
      host: host.domain_names[0],
      // `\.\./` in the query string trips the seeded "Directory Traversal"
      // rule (category=rfi). UNION SELECT was the obvious candidate, but the
      // seeded UNION rule requires literal quote chars (\"|'|`) wrapping the
      // statement, which curl URL-encodes to %27/%22 — the regex then never
      // matches. The traversal pattern is unencoded-friendly.
      path: '/case5?file=../../etc/passwd',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'exploit_block',
      uriContains: '/case5',
    });
    expect(row.status_code).toBe(403);
    expect(row.exploit_rule).toBeTruthy();
  });

  test('case 6: exploit_block fires on dotenv request_uri rule', async () => {
    const host = await createIsolatedHost(api, 'exp-uri');
    await api.enableBlockExploits(host.id);
    const res = await triggerUntil({
      host: host.domain_names[0],
      // Seeded "Dotenv File Access" rule matches `/\.env(\.|$|/)` against request_uri.
      path: '/case6/.env',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'exploit_block',
      uriContains: '/case6',
    });
    expect(row.exploit_rule).toBeTruthy();
  });

  test('case 7: exploit_block fires on scanner user agent (sqlmap)', async () => {
    const host = await createIsolatedHost(api, 'exp-ua');
    await api.enableBlockExploits(host.id);
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case7',
      userAgent: 'sqlmap/1.7.2#stable (http://sqlmap.org)',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'exploit_block',
      uriContains: '/case7',
    });
    expect(row.exploit_rule).toBeTruthy();
    // The template renders `set $bot_category_var "scanner"` for user_agent
    // exploit rules, so bot_category should propagate through to the log row.
    expect(row.bot_category).toBe('scanner');
  });

  test('case 8: exploit_block fires on TRACE method (seeded Dangerous Methods rule)', async () => {
    const host = await createIsolatedHost(api, 'exp-trace');
    await api.enableBlockExploits(host.id);
    // nginx answers TRACE with 405 whether or not this host's exploit rules are
    // live, so a TRACE cannot tell us the reload has landed. TRACK gets 405 only
    // from the rule: wait on that first. Its path must not contain "/case8", or
    // the log lookup below would accept the TRACK row.
    await triggerUntil({
      host: host.domain_names[0],
      path: '/rule-live-probe',
      method: 'TRACK',
    }, r => r.status === 405);
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case8',
      method: 'TRACE',
    }, r => r.status === 405);
    expect(res.status).toBe(405);

    // nginx core short-circuits TRACE with 405 BEFORE the rewrite phase, so
    // the `if ($request_method ~* ...)` block in _security.conf.tmpl never
    // fires for TRACE — meaning $exploit_rule_var is NOT attributed to a
    // specific rule. The fix routes 405 through `error_page 405 =
    // @blocked_method`, where $block_reason_var is unconditionally set to
    // "exploit_block". So we assert block_reason here but accept that the
    // rule ID is "-" (unknown) for TRACE specifically; sibling methods like
    // TRACK/DEBUG/CONNECT do fire the if-block and DO carry the rule ID.
    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'exploit_block',
      uriContains: '/case8',
    });
    expect(row.status_code).toBe(405);
  });

  test('case 9: banned_ip blocks request and records block_reason=banned_ip', async () => {
    const host = await createIsolatedHost(api, 'banned');
    const bannedIp = '10.255.255.99';
    await api.setBannedIPs(host.id, [bannedIp]);
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case9',
      xForwardedFor: bannedIp,
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'banned_ip',
      uriContains: '/case9',
    });
    expect(row.client_ip).toBe(bannedIp);
  });

  test('case 10: uri_block prefix-matches blocked path', async () => {
    const host = await createIsolatedHost(api, 'uri');
    await api.setURIBlock(host.id, '/case10-admin', 'prefix');
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case10-admin/dashboard',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'uri_block',
      uriContains: '/case10-admin',
    });
    expect(row.status_code).toBe(403);
  });

  test('case 11: bot_filter blocks bad-bot UA (AhrefsBot)', async () => {
    const host = await createIsolatedHost(api, 'bot-bad');
    await api.setBotFilter(host.id, { blockBadBots: true });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case11',
      userAgent: 'AhrefsBot/7.0',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'bot_filter',
      uriContains: '/case11',
    });
    expect(row.bot_category).toBe('bad_bot');
  });

  test('case 12: bot_filter blocks AI-bot UA (GPTBot)', async () => {
    const host = await createIsolatedHost(api, 'bot-ai');
    await api.setBotFilter(host.id, { blockAiBots: true });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case12',
      userAgent: 'Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'bot_filter',
      uriContains: '/case12',
    });
    expect(row.bot_category).toBe('ai_bot');
  });

  test('case 13: bot_filter blocks suspicious client (curl)', async () => {
    const host = await createIsolatedHost(api, 'bot-susp');
    await api.setBotFilter(host.id, { blockSuspiciousClients: true });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case13',
      userAgent: 'curl/7.88.0',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'bot_filter',
      uriContains: '/case13',
    });
    expect(row.bot_category).toBe('suspicious');
  });

  test('case 14: bot_filter blocks custom-blocked agent', async () => {
    const host = await createIsolatedHost(api, 'bot-custom');
    await api.setBotFilter(host.id, { customBlockedAgents: 'MyEvilBot' });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: '/case14',
      userAgent: 'MyEvilBot/2.0',
    }, r => r.status === 403);
    expect(res.status).toBe(403);

    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedBlockReason: 'bot_filter',
      uriContains: '/case14',
    });
    expect(row.bot_category).toBe('custom');
  });

  test('case 15: a WAF 403 to a bot-like client is not labelled bot_filter', async () => {
    // ModSecurity tags nothing in the access line, and the line shares no id
    // with the audit event. The collector used to guess bot_filter for any
    // untagged 403 whose User-Agent was on a bot list, so a SQLi probe sent
    // with curl showed up as a bot-filter block. Its reason now stays empty;
    // the WAF event is where the block is recorded.
    const host = await createIsolatedHost(api, 'waf-curl');
    await api.enableWAF(host.id, { mode: 'blocking', paranoiaLevel: 1 });
    const res = await triggerUntil({
      host: host.domain_names[0],
      path: "/case15?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--",
      userAgent: 'curl/8.5.0',
    }, r => r.status === 403, { describe: 'the SQLi probe to be blocked by ModSecurity' });
    expect(res.status).toBe(403);

    // The WAF recorded it ...
    await pollForLog(api, {
      host: host.domain_names[0],
      expectedLogType: 'modsec',
      uriContains: '/case15',
      timeoutMs: 15_000,
    });
    // ... and the access line says nothing it cannot know.
    const row = await pollForLog(api, {
      host: host.domain_names[0],
      expectedLogType: 'access',
      expectedStatus: 403,
      uriContains: '/case15',
      timeoutMs: 15_000,
    });
    expect(row.block_reason ?? 'none').toBe('none');
    expect(row.bot_category ?? '').toBe('');
  });

  // ----- Intentionally skipped -----
  // The plan calls these out as deferred. They depend on data the e2e stack
  // doesn't seed yet; activating them here would either produce false negatives
  // (no rows) or require fixture additions that are out of scope for M3.7.

  // eslint-disable-next-line playwright/no-skipped-test
  test.skip('cloud_provider_block — needs seeded cloud_providers table (CIDRs for AWS/GCP/etc.)', () => {});

  // eslint-disable-next-line playwright/no-skipped-test
  test.skip('cloud_provider_challenge — same dependency as cloud_provider_block', () => {});

  // eslint-disable-next-line playwright/no-skipped-test
  test.skip('filter_subscription_* — needs an active filter subscription seeded with UA + IP entries', () => {});

  // eslint-disable-next-line playwright/no-skipped-test
  test.skip('rate_limit — template does not emit block_reason="rate_limit" by design; status-only check is covered elsewhere', () => {});
});
