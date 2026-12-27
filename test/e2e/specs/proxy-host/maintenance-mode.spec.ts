import { test, expect } from '@playwright/test';
import * as http from 'http';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTP_PORT } from '../../fixtures/test-data';

/**
 * Maintenance mode (#419): every request gets the maintenance page with 503,
 * except ACME challenges. The page is the host's own, else the shared one,
 * else the built-in one.
 */
const API = 'http://127.0.0.1:19080';
const PAGE = `${API}/api/v1/settings/maintenance-page`;

// The shared page is one for every host.
test.describe.configure({ mode: 'serial' });

function get(host: string, path: string): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: NGINX_HTTP_PORT, path, method: 'GET', headers: { Host: host }, timeout: 8000, agent: false },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end();
  });
}

test.describe('Maintenance mode (#419)', () => {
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
      await ctx.delete(PAGE, { headers: { Authorization: `Bearer ${await helper.getToken()}` } });
    } finally {
      await ctx.dispose();
    }
  });

  async function newHost(prefix: string) {
    const domain = TestDataFactory.generateDomain(prefix);
    const host = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });
    return { domain, id: host.id as string };
  }

  test('answers every path with the page and 503, keeps ACME open, and switches back', async ({ request }) => {
    const { domain, id } = await newHost('maint-on');
    const url = `${API}/api/v1/proxy-hosts/${id}/maintenance`;

    const on = await request.put(url, { headers: auth, data: { enabled: true } });
    expect(on.ok(), await on.text()).toBeTruthy();
    expect((await on.json()).enabled).toBe(true);

    // The reload is accepted before the old workers finish.
    await expect.poll(async () => (await get(domain, '/')).status, { timeout: 10000 }).toBe(503);
    const page = await get(domain, '/some/deep/path?x=1');
    expect(page.status).toBe(503);
    expect(page.headers['retry-after']).toBe('3600');
    expect(String(page.headers['content-security-policy'])).toContain('sandbox');
    expect(page.body).toContain('Under maintenance');

    // Certificate renewal still reaches the ACME directory.
    expect((await get(domain, '/.well-known/acme-challenge/none')).status).toBe(404);

    const list = await request.get(`${API}/api/v1/proxy-hosts?search=${encodeURIComponent(domain)}`, { headers: auth });
    const row = ((await list.json()).data ?? []).find((h: { id: string }) => h.id === id);
    expect(row?.maintenance_enabled).toBe(true);

    const off = await request.put(url, { headers: auth, data: { enabled: false } });
    expect(off.ok()).toBeTruthy();
    // The backend (the API) answers an unauthenticated health check itself.
    await expect.poll(async () => (await get(domain, '/api/v1/health')).status, { timeout: 10000 }).not.toBe(503);
  });

  test("shows the host's page, else the shared one, else the custom 503, else the built-in one", async ({ request }) => {
    const { domain, id } = await newHost('maint-page');
    const url = `${API}/api/v1/proxy-hosts/${id}/maintenance`;
    const body = async () => (await get(domain, '/')).body;
    const page503 = `${API}/api/v1/settings/error-pages/503`;
    const before = (await (await request.get(`${API}/api/v1/settings/error-pages`, { headers: auth })).json()).pages
      ?.find((p: { status_code: number }) => p.status_code === 503)?.html as string | undefined;

    try {
      await request.put(url, { headers: auth, data: { enabled: true, html: '<h1>own page 419</h1>' } });
      await expect.poll(body, { timeout: 10000 }).toContain('own page 419');

      const shared = await request.put(PAGE, { headers: auth, data: { html: '<h1>shared page 419</h1>' } });
      expect(shared.ok(), await shared.text()).toBeTruthy();
      const custom = await request.put(page503, { headers: auth, data: { html: '<h1>custom 503 page 424</h1>' } });
      expect(custom.ok(), await custom.text()).toBeTruthy();
      expect(await body()).toContain('own page 419');

      await request.put(url, { headers: auth, data: { html: '' } });
      await expect.poll(body, { timeout: 10000 }).toContain('shared page 419');

      // No reload for the shared page: it is read per request.
      await request.delete(PAGE, { headers: auth });
      await expect.poll(body, { timeout: 10000 }).toContain('custom 503 page 424');

      await request.delete(page503, { headers: auth });
      await expect.poll(body, { timeout: 10000 }).toContain('Under maintenance');
    } finally {
      if (before) await request.put(page503, { headers: auth, data: { html: before } });
      else await request.delete(page503, { headers: auth });
    }
  });
});
