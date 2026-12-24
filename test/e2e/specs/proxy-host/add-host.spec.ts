import { test, expect, type Page } from '@playwright/test';
import { AddHostPage, ProxyHostFormPage, ProxyHostListPage } from '../../pages';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * Adding a site takes a domain and an address. The dialog says what will happen
 * before, and what works after; the rest is on the host's settings.
 */
test.describe('Adding a host', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  const find = async (domain: string) => (await api.getProxyHosts()).find((h) => h.domain_names?.includes(domain));

  test('a pasted link and an address are enough', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('add-link');
    const add = new AddHostPage(page);
    await add.goto();

    // Read the way it was meant, and tried right away.
    await add.domain.fill(`https://${domain.toUpperCase()}/photos?x=1`);
    await add.backend.fill('127.0.0.1:19080');
    await expect(add.domain).toHaveValue(domain);
    await expect(add.dialog.getByText('It answers.')).toBeVisible({ timeout: 20_000 });
    await add.https.click();
    await add.submit.click();

    await expect(add.ready.getByText('The backend answers.')).toBeVisible({ timeout: 60_000 });
    await expect(add.ready.getByText('It opens over HTTP.')).toBeVisible();
    await expect(add.dialog.getByRole('link', { name: 'Open site' })).toHaveAttribute('href', `http://${domain}`);
    expect(await find(domain)).toMatchObject({ enabled: true, forward_scheme: 'http', forward_host: '127.0.0.1', forward_port: 19080, block_exploits: true, waf_use_global: true });

    // From there to the settings, and Back to the list.
    await add.openSettings();
    await expect(page).toHaveURL(/\/proxy-hosts\/[0-9a-f-]{36}$/);
  });

  test('a path, a wrong port or a silent backend', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('add-wrong');
    const add = new AddHostPage(page);
    await add.goto();
    await add.fill({ domain, backend: 'http://127.0.0.1:19080/app' });
    await add.submit.click();
    await expect(add.backend).toBeFocused();
    await expect(add.dialog.getByText(/A path .* does not belong here/)).toBeVisible();

    await add.backend.fill('127.0.0.1:99999');
    await add.submit.click();
    await expect(add.dialog.getByText('The port is between 1 and 65535.')).toBeVisible();

    // Nothing listens there: it says so and adds the host all the same.
    await add.backend.fill('http://127.0.0.1:1');
    await expect(add.dialog.getByText(/^No answer right now/)).toBeVisible({ timeout: 20_000 });
    await add.submit.click();
    await expect(add.ready.getByText('The backend does not answer yet.')).toBeVisible({ timeout: 60_000 });
    expect(await find(domain)).toBeTruthy();
  });

  // What the server says about a host's HTTPS, without a certificate authority.
  async function pretendHTTPS(page: Page, state: () => object): Promise<void> {
    await page.route(/\/api\/v1\/proxy-hosts\/[0-9a-f-]{36}$/, async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...(await response.json()), ssl_enabled: true, https: state() } });
    });
  }

  test('the result follows the certificate until it is there', async ({ page }) => {
    let https: object = { state: 'waiting', code: 'dns_missing' };
    await pretendHTTPS(page, () => https);
    await page.route('**/api/v1/proxy-hosts', async (route) => {
      if (route.request().method() !== 'POST') return route.continue();
      const response = await route.fetch({ postData: JSON.stringify({ ...route.request().postDataJSON(), auto_https: false }) });
      await route.fulfill({ response, json: { ...(await response.json()), ssl_enabled: true, https } });
    });
    let retried = 0;
    await page.route(/\/api\/v1\/proxy-hosts\/[0-9a-f-]{36}\/https$/, async (route) => {
      retried++;
      https = { state: 'active', expires_at: '2030-01-01T00:00:00Z' };
      await route.fulfill({ json: { id: 'x', domain_names: ['x'], ssl_enabled: true, https } });
    });

    const domain = TestDataFactory.generateDomain('add-https');
    const add = new AddHostPage(page);
    await add.goto();
    await add.add({ domain, backend: 'http://127.0.0.1:19080', https: true });
    await expect(add.ready.getByText('HTTPS is on its way.')).toBeVisible();
    await expect(add.ready.getByText(/^Waiting for the domain's DNS record/)).toBeVisible();
    await expect(add.dialog.getByText('Do not enter a password on this site until HTTPS is ready.')).toBeVisible();

    https = { state: 'failed', code: 'unreachable', message: 'acme: error: 400 :: Timeout during connect' };
    await expect(add.ready.getByText(/^Port 80 of this server could not be reached/)).toBeVisible({ timeout: 15_000 });
    await add.ready.locator('summary').click();
    await expect(add.ready.getByText('Timeout during connect')).toBeVisible();

    await add.ready.getByRole('button', { name: 'Try again' }).click();
    await expect(add.ready.getByText('Opens over HTTPS.')).toBeVisible({ timeout: 15_000 });
    expect(retried).toBe(1);
    await expect(add.dialog.getByText('Do not enter a password')).toHaveCount(0);
  });

  test('a host is only called secure once its certificate works', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('row-https');
    const host = await api.createProxyHost({ domain_names: [domain], forward_scheme: 'http', forward_host: '127.0.0.1', forward_port: 19080, enabled: true });
    let state = 'waiting';
    await page.route(/\/api\/v1\/proxy-hosts\?/, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      for (const h of body.data ?? []) if (h.id === host.id) Object.assign(h, { ssl_enabled: true, ssl_http2: true, https: { state } });
      await route.fulfill({ response, json: body });
    });
    await pretendHTTPS(page, () => ({ state }));

    const list = new ProxyHostListPage(page);
    await list.gotoWithFilter(`q=${domain}`);
    const row = list.getHostByDomain(domain);
    await expect(row.getByRole('link', { name: domain })).toHaveAttribute('href', `http://${domain}`);
    await row.getByRole('button', { name: 'HTTPS pending' }).click();
    const form = new ProxyHostFormPage(page);
    await expect(form.sslTab).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByTestId('https-status')).toContainText('HTTPS is on its way.');
    await form.cancel({ expectDiscardPrompt: false });

    // The list asks again by itself.
    state = 'active';
    await expect(row.getByRole('link', { name: domain })).toHaveAttribute('href', `https://${domain}`, { timeout: 20_000 });
    await expect(row.getByText('HTTPS pending')).toHaveCount(0);
  });

  test('set up first creates it switched off and opens its settings', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('add-later');
    const add = new AddHostPage(page);
    await add.goto();
    await add.fill({ domain, backend: 'http://192.0.2.10:8080' });
    await add.setUpFirst.click();
    await expect(page).toHaveURL(/\/proxy-hosts\/[0-9a-f-]{36}$/, { timeout: 60_000 });
    await new ProxyHostFormPage(page).expectForm();
    await expect(page.getByTestId('confirm-dialog')).toHaveCount(0);
    expect((await find(domain))?.enabled).toBe(false);
  });

  test('a TCP host needs a name, a port and an address', async ({ page }) => {
    const add = new AddHostPage(page);
    await add.goto();
    await add.dialog.getByRole('radio', { name: 'TCP/UDP' }).click();
    const port = 20_000 + Math.floor(Math.random() * 9_000);
    const name = `add-tcp-${port}.example.local`;
    await add.backend.fill('127.0.0.1');
    await add.submit.click();
    await expect(add.dialog.getByText('Enter a name.')).toBeVisible();
    await expect(add.dialog.getByText(/^Add the backend's port/)).toBeVisible();

    await add.dialog.getByLabel('Name', { exact: true }).fill(name);
    await add.dialog.getByLabel('Incoming port').fill(String(port));
    await add.backend.fill('127.0.0.1:19080');
    await add.submit.click();
    await expect(add.ready.getByText('The backend answers.')).toBeVisible({ timeout: 60_000 });
    expect(await find(name)).toMatchObject({ proxy_type: 'stream', stream_protocol: 'tcp', stream_listen_port: port, forward_port: 19080 });
  });

  test('a clone copies the settings and asks for a domain', async ({ page }) => {
    const source = TestDataFactory.generateDomain('clone-src');
    await api.createProxyHost({ domain_names: [source], forward_scheme: 'http', forward_host: '127.0.0.1', forward_port: 19080, enabled: true, client_max_body_size: '32m' });
    const list = new ProxyHostListPage(page);
    await list.gotoWithFilter(`q=${source}`);
    await list.openRowMenu(source);
    await page.getByRole('menuitem', { name: 'Clone' }).click();

    const add = new AddHostPage(page);
    await expect(page).toHaveURL(/\/proxy-hosts\/[0-9a-f-]{36}\/copy/);
    await expect(add.backend).toHaveValue('127.0.0.1:19080');
    const domain = TestDataFactory.generateDomain('clone-new');
    await add.add({ domain, backend: '127.0.0.1:19080' });
    expect(await find(domain)).toMatchObject({ client_max_body_size: '32m', forward_port: 19080 });
  });

  test('fits a phone', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const add = new AddHostPage(page);
    await add.goto();
    await expect(add.submit).toBeInViewport({ ratio: 1 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
});
