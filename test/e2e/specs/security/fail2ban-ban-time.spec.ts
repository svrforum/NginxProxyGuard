import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * A host's permanent ban (ban_time 0) stays permanent (#425): the switch on
 * the Fail2ban page sends only itself, a card whose settings did not load
 * offers nothing to save, and a save that changes the ban time records the
 * old one in the audit log.
 */
const API = 'http://127.0.0.1:19080';

test.describe('Fail2ban ban time (#425)', () => {
  let api: APIHelper;
  let auth: Record<string, string>;

  test.beforeEach(async ({ request, page }) => {
    api = new APIHelper(request);
    await api.login();
    auth = { Authorization: `Bearer ${await api.getToken()}` };
    await page.addInitScript(() => window.localStorage.setItem('npg_language', 'en'));
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  async function permanentHost(request: import('@playwright/test').APIRequestContext) {
    const domain = TestDataFactory.generateDomain('f2b-425');
    const host = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: false,
    });
    const url = `${API}/api/v1/proxy-hosts/${host.id}/fail2ban`;
    const put = await request.put(url, { headers: auth, data: { enabled: true, ban_time: 0, use_global: false } });
    expect(put.ok(), await put.text()).toBeTruthy();
    return { domain, id: host.id as string, url };
  }

  test('the switch keeps a permanent ban, and a card that did not load has no switch', async ({ page, request }) => {
    const { domain, id, url } = await permanentHost(request);
    const banTime = async () => (await (await request.get(url, { headers: auth })).json()).ban_time;

    await page.goto('/waf/fail2ban');
    const card = page.locator('div', { hasText: domain }).filter({ has: page.locator('input[type="checkbox"]') }).last();
    const toggle = card.locator('input[type="checkbox"]');
    await expect(toggle).toBeChecked();
    await toggle.locator('..').click();
    await expect.poll(async () => (await (await request.get(url, { headers: auth })).json()).enabled).toBe(false);
    expect(await banTime()).toBe(0);

    // Its settings fail to load: the old card showed the switch off and sent
    // the defaults, 3600 seconds, when it was clicked.
    await page.route(`**/api/v1/proxy-hosts/${id}/fail2ban`, (route) =>
      route.request().method() === 'GET' ? route.fulfill({ status: 500, body: '{}' }) : route.continue());
    await page.reload();
    const failed = page.locator('div', { hasText: domain }).filter({ has: page.getByRole('button', { name: 'Retry' }) }).last();
    await expect(failed.getByRole('button', { name: 'Retry' })).toBeVisible();
    await expect(failed.locator('input[type="checkbox"]')).toHaveCount(0);
    expect(await banTime()).toBe(0);
  });

  test('a save that changes the ban time records the one before it', async ({ request }) => {
    const { domain, url } = await permanentHost(request);
    const put = await request.put(url, { headers: auth, data: { ban_time: 3600 } });
    expect(put.ok(), await put.text()).toBeTruthy();

    const entry = async () => {
      const res = await request.get(`${API}/api/v1/audit-logs?resource_type=fail2ban&search=${encodeURIComponent(domain)}`, { headers: auth });
      const logs = ((await res.json()).logs ?? []) as Array<{ details?: Record<string, unknown> }>;
      return logs.map((l) => l.details ?? {}).find((d) => d.ban_time_before !== undefined) ?? null;
    };
    await expect.poll(entry).toMatchObject({ ban_time: 3600, ban_time_before: 0, use_global: false });
  });
});
