import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

const API = 'http://127.0.0.1:19080/api/v1';

/** What needs a look comes before the numbers. The monitor's own rules are Go tests: a real outage takes minutes. */
test.describe('Dashboard attention', () => {
  test('lists a site that does not answer and opens it; one quiet line when all is well', async ({ page, request }) => {
    const api = new APIHelper(request);
    await api.login();
    const host = await api.createProxyHost(TestDataFactory.createProxyHost());
    const domain = host.domain_names[0];
    const calm = { down_hosts: [], certificates: [], monitoring: true };
    const down = { proxy_host_id: host.id, domain, backend: '192.0.2.20:2283', reason: 'backend_connect', since: new Date().toISOString() };
    let body: object = { ...calm, down_hosts: [down], blocks: { last_hour: 900, usual: 20 } };
    await page.route(/\/dashboard\/attention$/, (route) => route.fulfill({ json: body }));

    try {
      await page.goto('/dashboard');
      const card = page.getByTestId('attention');
      await expect(card.getByText(domain)).toBeVisible();
      await expect(card.getByText(/900 requests blocked/)).toBeVisible();
      await card.getByRole('link', { name: 'Open' }).first().click();
      // The settings of that host, which say what is wrong.
      await expect(page).toHaveURL(new RegExp(`/proxy-hosts/${host.id}`));
      await expect(page.getByRole('dialog').getByText(domain).first()).toBeVisible();

      body = calm;
      await page.goto('/dashboard');
      await expect(page.getByTestId('attention-clear')).toContainText('All clear. Checked: hosts, certificates, automatic backups.');
      await expect(card).toHaveCount(0);
    } finally {
      await api.deleteProxyHost(host.id!);
    }
  });

  test('a host can be left out of the checks', async ({ request }) => {
    const api = new APIHelper(request);
    await api.login();
    const headers = { Authorization: `Bearer ${await api.getToken()}` };
    const host = await api.createProxyHost(TestDataFactory.createProxyHost());
    const url = `${API}/proxy-hosts/${host.id}/monitor`;
    try {
      expect(await (await request.get(url, { headers })).json()).toMatchObject({ alerts: true, down: false });
      expect((await request.put(url, { headers, data: {} })).status()).toBe(400);
      expect(await (await request.put(url, { headers, data: { alerts: false } })).json()).toMatchObject({ alerts: false });
      expect(await (await request.get(url, { headers })).json()).toMatchObject({ alerts: false });
      const real = await request.get(`${API}/dashboard/attention`, { headers });
      expect(real.ok()).toBeTruthy();
      expect(await real.json()).toHaveProperty('down_hosts');
    } finally {
      await api.deleteProxyHost(host.id!);
    }
  });
});
