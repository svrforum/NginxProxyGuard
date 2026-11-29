import { test, expect } from '@playwright/test';
import * as net from 'net';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * A host's Fail2ban that follows the global settings bans for the global ban
 * time, while its own fail codes and action still apply. Before this a host
 * always used its own values, so a 30 day global ban time had no effect on the
 * bans hosts made (they kept the 1 hour default).
 */
const NGINX_HOST = '127.0.0.1';
const NGINX_PORT = Number(process.env.E2E_PROXY_HTTP_PORT || 18080);
const API = 'http://127.0.0.1:19080';
const GLOBAL = '/api/v1/settings/global-fail2ban';
const THIRTY_DAYS = 30 * 24 * 3600;
const CLIENT_IP = '198.51.100.211';

// The global settings are a singleton and bans are shared.
test.describe.configure({ mode: 'serial' });

function probe(host: string, path: string, forwardedFor: string): Promise<number> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: NGINX_HOST, port: NGINX_PORT });
    socket.setTimeout(6000);
    let buf = '';
    const done = (v: number) => {
      socket.destroy();
      resolve(v);
    };
    socket.on('connect', () => {
      socket.write(
        `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n` +
          `X-Forwarded-For: ${forwardedFor}\r\nConnection: close\r\n\r\n`
      );
    });
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const m = buf.match(/^HTTP\/1\.[01] (\d{3})/);
      if (m) done(Number(m[1]));
    });
    socket.on('close', () => done(0));
    socket.on('error', () => done(0));
    socket.on('timeout', () => done(0));
  });
}

test.describe('Host Fail2ban following the global settings', () => {
  let api: APIHelper;
  let auth: Record<string, string>;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    auth = { Authorization: `Bearer ${await api.getToken()}` };
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  test.afterAll(async ({ playwright }) => {
    const ctx = await playwright.request.newContext();
    try {
      const helper = new APIHelper(ctx);
      await helper.login();
      const headers = { Authorization: `Bearer ${await helper.getToken()}` };
      await ctx.put(`${API}${GLOBAL}`, {
        headers,
        data: { max_retries: 5, find_time: 600, ban_time: 3600 },
      });
      const list = await ctx.get(`${API}/api/v1/banned-ips?per_page=200`, { headers });
      if (list.ok()) {
        for (const row of (await list.json()).data ?? []) {
          if (row.ip_address === CLIENT_IP) {
            await ctx.delete(`${API}/api/v1/banned-ips/${row.id}`, { headers });
          }
        }
      }
    } finally {
      await ctx.dispose();
    }
  });

  test('a host with no Fail2ban row yet starts out following', async ({ request }) => {
    const host = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('f2b-fresh')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });
    const res = await request.get(`${API}/api/v1/proxy-hosts/${host.id}/fail2ban`, { headers: auth });
    expect(res.ok()).toBeTruthy();
    expect((await res.json()).use_global).toBe(true);
  });

  test('bans for the global ban time, counting the host’s own fail codes', async ({ request }) => {
    test.setTimeout(120000);
    // The global jail stays off: hosts follow its values regardless.
    const g = await request.put(`${API}${GLOBAL}`, {
      headers: auth,
      data: { max_retries: 3, find_time: 600, ban_time: THIRTY_DAYS },
    });
    expect(g.ok(), await g.text()).toBeTruthy();
    expect((await g.json()).enabled).toBe(false);

    const domain = TestDataFactory.generateDomain('f2b-global');
    const host = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });
    // Own values say 1 hour and 10 retries; following the global ones wins.
    const f = await request.put(`${API}/api/v1/proxy-hosts/${host.id}/fail2ban`, {
      headers: auth,
      data: { enabled: true, use_global: true, max_retries: 10, ban_time: 3600, fail_codes: '401', action: 'block' },
    });
    expect(f.ok(), await f.text()).toBeTruthy();
    const stored = await f.json();
    expect(stored.use_global).toBe(true);
    expect(stored.ban_time).toBe(3600);

    // The jail and the collector's host snapshot refresh every 30s.
    await new Promise((r) => setTimeout(r, 35000));

    // The API answers 401 to an unauthenticated list request.
    for (let i = 0; i < 4; i++) {
      expect(await probe(domain, '/api/v1/proxy-hosts', CLIENT_IP)).toBe(401);
    }

    let ban: { banned_at: string; expires_at?: string; is_permanent: boolean } | undefined;
    await expect
      .poll(async () => {
        const res = await request.get(`${API}/api/v1/banned-ips?per_page=200`, { headers: auth });
        if (!res.ok()) return false;
        ban = ((await res.json()).data ?? []).find((r: { ip_address: string }) => r.ip_address === CLIENT_IP);
        return !!ban;
      }, { timeout: 30000 })
      .toBe(true);

    expect(ban!.is_permanent).toBe(false);
    const seconds = (Date.parse(ban!.expires_at!) - Date.parse(ban!.banned_at)) / 1000;
    expect(seconds).toBeGreaterThan(THIRTY_DAYS - 120);
    expect(seconds).toBeLessThan(THIRTY_DAYS + 120);
  });
});
