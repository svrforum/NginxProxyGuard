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

test('the support code of the block page leads to the WAF rule, which is excepted in place', async ({ page, browser, request }) => {
  const api = new APIHelper(request);
  await api.login();
  const host = await api.createProxyHost({ ...TestDataFactory.createProxyHost(), waf_enabled: true, waf_mode: 'blocking' } as never);
  const domain = host.domain_names[0];
  const client = '203.0.113.94';
  const attack = `/board?content=${encodeURIComponent('<p><img src="/a.jpg"></p>')}`;
  const visitor = await browser.newContext({ extraHTTPHeaders: { 'X-Forwarded-For': client }, storageState: { cookies: [], origins: [] }, locale: 'en-US' });
  try {
    // The visitor's side: Chromium will not send another Host header, so nginx's page is shown to it as nginx sent it.
    const send = () => request.get(`http://127.0.0.1:${NGINX_HTTP_PORT}${attack}`, { headers: { Host: domain, 'X-Forwarded-For': client, 'User-Agent': 'Mozilla/5.0', Accept: 'text/html' } });
    // 0: the connection was cut by the reload that brings the host in.
    const status = () => send().then((r) => r.status(), () => 0);
    await expect.poll(status, { timeout: 30000 }).toBe(403);
    const blocked = await send();
    expect(blocked.headers()['cache-control']).toBe('no-store');
    const visitorPage = await visitor.newPage();
    await visitorPage.route('http://blocked.example.com/', async (r) => r.fulfill({ status: 403, contentType: 'text/html', body: await blocked.text() }));
    await visitorPage.goto('http://blocked.example.com/');
    // One line to send on: the site as the visitor sees it, and a code for the address.
    const line = await visitorPage.locator('#support-code').innerText();
    expect(line).toMatch(/^blocked\.example\.com [0-9A-Z]{4}-[0-9A-Z]{4}$/);
    const code = line.split(' ')[1];

    await page.goto('/waf/block-check');
    // The code as it may arrive over the phone.
    await page.locator('input[name="question"]').fill(`${domain} ${code.toLowerCase().replace('-', ' ')}`);
    await expect(async () => {
      await page.getByRole('button', { name: 'Check', exact: true }).click();
      await expect(page.getByRole('button', { name: 'Add exception' }).first()).toBeVisible({ timeout: 2000 });
    }).toPass({ timeout: 40000 });
    await expect(page).toHaveURL(new RegExp(`ip=${client}`));
    await expect(page.getByText('argument content').first()).toBeVisible();

    await page.getByRole('button', { name: 'Add exception' }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByTestId('disable-scope-value')).toHaveValue('content');
    await dialog.getByRole('button', { name: /^Turn off/ }).last().click();
    await expect(dialog.getByText(/is now off for content/)).toBeVisible();
    await dialog.getByRole('button', { name: /close/i }).first().click();
    await expect(page.getByText('Exception added').first()).toBeVisible();
    await expect.poll(status, { timeout: 30000 }).toBeGreaterThan(403);
  } finally {
    await visitor.close();
    await api.deleteProxyHost(host.id!);
  }
});
