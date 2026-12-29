import { createServer, get } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

const NGINX_PORT = Number(process.env.E2E_PROXY_HTTP_PORT ?? 18080);

/** A request through nginx; its status. */
const visit = (domain: string, path: string) =>
  new Promise<number>((resolve) => {
    get({ host: '127.0.0.1', port: NGINX_PORT, path, headers: { Host: domain }, agent: false }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    }).on('error', () => resolve(0));
  });

test.describe('Protection', () => {
  let api: APIHelper;
  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });
  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  test('changes several hosts at once, and takes it back', async ({ page }) => {
    const domains: string[] = [];
    for (let i = 0; i < 2; i++) {
      const host = await api.createProxyHost({ ...TestDataFactory.createProxyHost(), waf_enabled: false, waf_use_global: false, block_exploits: true });
      domains.push(host.domain_names[0]);
    }
    const stored = async () => (await api.getProxyHosts()).filter((h) => domains.includes(h.domain_names[0])).map((h) => [h.waf_enabled, h.waf_mode]);

    await page.goto('/waf/protection');
    for (const name of domains) await page.getByRole('checkbox', { name: `Select ${name}` }).check();
    await page.getByRole('button', { name: 'Change attack protection' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('radio', { name: /^Normal/ }).locator('..').click();
    // Hosts without a WAF only log at first, and the dialog says so before anything is changed.
    await expect(dialog).toContainText('Minimal → Normal · Log only');
    await dialog.getByRole('button', { name: 'Apply to 2 hosts' }).click();
    await expect(dialog).toHaveCount(0);
    expect(await stored()).toEqual([[true, 'detection'], [true, 'detection']]);

    // The list of hosts names it, and can be narrowed to it.
    await page.goto(`/proxy-hosts?protection=log_only&q=${domains[0]}`);
    await expect(page.getByTestId('proxy-host-row')).toHaveCount(1);
    await expect(page.getByTestId('proxy-host-row')).toContainText('Normal · Log only');

    await page.goto('/waf/protection');
    for (const name of domains) await page.getByRole('checkbox', { name: `Select ${name}` }).check();
    await page.getByRole('button', { name: 'Change attack protection' }).click();
    await dialog.getByRole('radio', { name: /^Off/ }).locator('..').click();
    await expect(dialog).toContainText('Exploit blocking goes off on 2 hosts');
    await dialog.getByRole('button', { name: 'Apply to 2 hosts' }).click();
    await page.getByRole('button', { name: 'Undo' }).click();
    await expect.poll(stored).toEqual([[true, 'detection'], [true, 'detection']]);
  });

  test('log, look, allow, block', async ({ page, request }) => {
    const backend = createServer((req, res) => { res.statusCode = req.url?.startsWith('/broken') ? 500 : 200; res.end('ok'); });
    await new Promise<void>((resolve) => backend.listen(0, '127.0.0.1', resolve));
    try {
      const host = await api.createProxyHost({
        ...TestDataFactory.createProxyHost({ forward_host: '127.0.0.1', forward_port: (backend.address() as AddressInfo).port }),
        block_exploits: false,
        waf_enabled: true,
        waf_mode: 'detection',
      });
      const domain = host.domain_names[0];
      // What a blog editor sends, and an attack on another argument.
      const ordinary = '/save?content=' + encodeURIComponent('<p><img src="/a.png" onerror="retry()"></p>');
      const attack = '/list?id=' + encodeURIComponent("1' OR '1'='1");
      await expect.poll(() => visit(domain, '/'), { timeout: 30_000 }).toBe(200);
      // Workers of the configuration before may take a connection for a moment.
      const answered = (path: string) => expect.poll(() => visit(domain, path), { timeout: 30_000 }).toBe(200);
      for (let i = 0; i < 3; i++) await answered(ordinary);
      await answered(attack);
      // Nothing speaks for or against this one: the page showed an error instead of the list (#455).
      await expect.poll(() => visit(domain, attack.replace('/list', '/broken')), { timeout: 30_000 }).toBe(500);

      // The counts are kept for a few minutes: wait for the rows before the first look.
      await expect
        .poll(
          async () => {
            const rows = await request.get(`/api/v1/logs?log_type=modsec&host=${domain}&per_page=10`, { headers: { Authorization: `Bearer ${await api.getToken()}` } });
            return (await rows.json()).data?.length ?? 0;
          },
          { timeout: 60_000 },
        )
        .toBeGreaterThanOrEqual(5);
      await page.goto(`/waf/recorded?host=${host.id}`);
      await expect(async () => {
        await page.reload();
        await expect(page.getByText('/save').first()).toBeVisible({ timeout: 5_000 });
      }).toPass({ timeout: 90_000 });
      await expect(page.getByText('/broken').first()).toBeVisible();
      const group = page.getByRole('listitem').filter({ hasText: '/save' }).first();
      await group.getByRole('button', { name: 'Allow', exact: true }).click();
      await expect(group.getByText('Allowed')).toBeVisible();

      await page.getByRole('button', { name: 'Start blocking' }).click();
      await page.getByRole('dialog').getByRole('button', { name: 'Start blocking' }).click();
      await expect(page.getByText(`${domain} is blocking now`)).toBeVisible();
      await expect.poll(() => visit(domain, attack), { timeout: 30_000 }).toBe(403);
      expect(await visit(domain, ordinary)).toBe(200);
    } finally {
      backend.close();
    }
  });

  test('exceptions: one address in, and out again', async ({ page }) => {
    const host = await api.createProxyHost(TestDataFactory.createProxyHost());
    const address = '198.51.100.44';
    await page.goto('/waf/exceptions');
    await page.getByRole('button', { name: 'Allow an address' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('IP address, range or domain').fill('not an address!');
    await dialog.getByRole('radio', { name: /^One host only/ }).locator('..').click();
    await dialog.getByLabel('Host', { exact: true }).selectOption({ label: host.domain_names[0] });
    await dialog.getByRole('button', { name: 'Allow', exact: true }).click();
    await expect(dialog.getByText('This is neither an IP address nor a domain.')).toBeVisible();
    await dialog.getByLabel('IP address, range or domain').fill(address);
    await expect(dialog).toContainText('Skipped: country, cloud and bot blocking, attack check (WAF).');
    await dialog.getByRole('button', { name: 'Allow', exact: true }).click();
    await expect(dialog).toHaveCount(0);

    const row = page.getByRole('listitem').filter({ hasText: address });
    await expect(row).toContainText(host.domain_names[0]);
    await row.getByRole('button', { name: 'Remove' }).click();
    await page.getByTestId('confirm-dialog').getByRole('button', { name: 'Remove' }).click();
    await expect(row).toHaveCount(0);
    await page.reload();
    await expect(page.getByRole('button', { name: 'Allow an address' })).toBeVisible();
    await expect(row).toHaveCount(0);
  });

  test('every address from before the three places still opens, and an unknown one says so', async ({ page }) => {
    const pages: [string, string | RegExp][] = [
      ['/waf/global-geo', 'Countries'],
      ['/waf/global-fail2ban', /Fail2ban/],
      ['/settings/waf-auto-ban', 'Auto-ban, trusted IPs'],
      ['/settings/filter-subscriptions', 'Blocklist subscriptions'],
      ['/waf/tester', 'Attack test'],
      ['/logs/bot-filter', 'Bot blocks'],
      ['/logs/exploit-blocks', 'Exploit blocks'],
      ['/access/lists', 'Access lists'],
      ['/settings/dns-entries', 'Allowed domains (DDNS)'],
    ];
    for (const [address, title] of pages) {
      await page.goto(address);
      await expect(page).toHaveURL(new RegExp(`${address}$`));
      await expect(page.getByRole('heading', { level: 1 })).toContainText(title);
    }
    await page.goto('/waf');
    await expect(page).toHaveURL(/\/waf\/protection$/);
    await page.goto('/waf/no-such-page');
    await expect(page.getByText('There is no page at this address')).toBeVisible();
  });
});
