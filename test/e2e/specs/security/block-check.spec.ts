import { test, expect } from '@playwright/test';
import * as http from 'http';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTP_PORT } from '../../fixtures/test-data';

const API = 'http://127.0.0.1:19080/api/v1';
const VISITOR = '198.51.100.93';

/** nginx's own answer, for a visitor behind the trusted test proxy. */
const status = (host: string, client: string) =>
  new Promise<number>((resolve) => {
    const req = http.get(
      { host: '127.0.0.1', port: NGINX_HTTP_PORT, path: '/', agent: false, timeout: 8000, headers: { Host: host, 'User-Agent': 'Mozilla/5.0', 'X-Forwarded-For': client } },
      (res) => { res.resume(); resolve(res.statusCode ?? 0); },
    );
    req.on('error', () => resolve(0));
    req.on('timeout', () => req.destroy());
  });

test('a banned visitor is explained and let in from the same page', async ({ page, request }) => {
  const api = new APIHelper(request);
  await api.login();
  const headers = { Authorization: `Bearer ${await api.getToken()}` };
  const host = await api.createProxyHost(TestDataFactory.createProxyHost());
  const domain = host.domain_names[0];
  try {
    const ban = await request.post(`${API}/banned-ips`, {
      headers, data: { ip_address: VISITOR, reason: 'block-check spec', ban_time: 3600, proxy_host_id: host.id },
    });
    expect(ban.ok()).toBeTruthy();
    await expect.poll(() => status(domain, VISITOR), { timeout: 30000 }).toBe(403);

    // Without an address the page offers the ones blocked lately.
    await page.goto(`/waf/block-check?host=${domain}`);
    await expect(async () => {
      await page.getByRole('button', { name: 'Check', exact: true }).click();
      await expect(page.getByRole('button', { name: `See why: ${VISITOR}` })).toBeVisible({ timeout: 2000 });
    }).toPass({ timeout: 40000 });
    await page.getByRole('button', { name: `See why: ${VISITOR}` }).click();

    await expect(page.getByText('This address is blocked right now')).toBeVisible();
    await expect(page.getByText('block-check spec')).toBeVisible();
    await page.getByRole('button', { name: 'Unban' }).click();
    await page.getByRole('alertdialog').or(page.getByRole('dialog')).getByRole('button', { name: 'Unban' }).click();

    await expect(page.getByText('It gets in now')).toBeVisible();
    await expect.poll(() => status(domain, VISITOR), { timeout: 30000 }).not.toBe(403);
  } finally {
    await api.deleteProxyHost(host.id!);
  }
});
