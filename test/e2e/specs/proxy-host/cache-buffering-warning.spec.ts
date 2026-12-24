import { test, expect } from '@playwright/test';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { GlobalSettingsPage } from '../../pages/global-settings.page';
import type { Page } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * nginx stores nothing in the proxy cache while proxy_buffering is off, so a
 * host with both set answers MISS forever. The form says so, whether the off
 * comes from the host or from the global setting it falls back to.
 */
// The global value is shared with the other specs; answer for it here instead
// of changing it.
async function pretendGlobalBuffering(page: Page, value: string): Promise<void> {
  await page.route('**/api/v1/settings', async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), proxy_buffering: value } });
  });
}

test.describe('Cache with proxy buffering off', () => {
  let api: APIHelper;
  let hostId: string;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    hostId = (await api.createProxyHost(TestDataFactory.createProxyHost())).id;
  });

  test.afterEach(async () => {
    await api.deleteProxyHost(hostId).catch(() => undefined);
  });

  test('warns in the host form until buffering is on', async ({ page }) => {
    await pretendGlobalBuffering(page, 'off');

    const formPage = new ProxyHostFormPage(page);
    await page.goto(`/proxy-hosts/${hostId}?tab=performance`);
    await formPage.expectForm();

    const warning = page.getByTestId('cache-buffering-warning');
    const buffering = page.locator('select').filter({
      has: page.locator('option', { hasText: 'Off (sent as it arrives)' }),
    });

    // Cache off: nothing to warn about.
    await expect(buffering).toHaveValue('');
    await expect(warning).toHaveCount(0);

    await page.getByRole('checkbox').first().check();
    await expect(warning).toContainText('nginx settings');

    await buffering.selectOption('on');
    await expect(warning).toHaveCount(0);

    await buffering.selectOption('off');
    await expect(warning).toContainText('needs it off for live video');
    await expect(warning).not.toContainText('nginx settings');
  });

  test('says nothing while the global setting buffers', async ({ page }) => {
    await pretendGlobalBuffering(page, '');

    const formPage = new ProxyHostFormPage(page);
    await page.goto(`/proxy-hosts/${hostId}?tab=performance`);
    await formPage.expectForm();

    const settings = page.waitForResponse((r) => r.url().endsWith('/api/v1/settings'));
    await page.getByRole('checkbox').first().check();
    await settings;
    await expect(page.getByText('How the cache works')).toBeVisible();
    await expect(page.getByTestId('cache-buffering-warning')).toHaveCount(0);
  });

  test('reads the advanced config the way the template does', async ({ page }) => {
    await pretendGlobalBuffering(page, '');

    const formPage = new ProxyHostFormPage(page);
    await page.goto(`/proxy-hosts/${hostId}?tab=performance`);
    await formPage.expectForm();
    await page.getByRole('checkbox').first().check();
    const warning = page.getByTestId('cache-buffering-warning');
    await expect(warning).toHaveCount(0);

    const setAdvanced = async (config: string) => {
      await formPage.switchTab('advanced');
      await page.locator('textarea[id$="-config"]').fill(config);
      await formPage.switchTab('performance');
    };

    // nginx reads on/off in any case.
    await setAdvanced('proxy_buffering Off;');
    await expect(warning).toContainText('Advanced tab');

    // Inside another location it does not reach "location /".
    await setAdvanced('location /stream {\n    proxy_buffering off;\n}');
    await expect(page.getByText('How the cache works')).toBeVisible();
    await expect(warning).toHaveCount(0);
  });

  test('the global setting says what turning it off costs', async ({ page }) => {
    await pretendGlobalBuffering(page, 'off');

    const settingsPage = new GlobalSettingsPage(page);
    await settingsPage.goto();
    await settingsPage.gotoPerformanceTab();
    await expect(page.getByText('hosts that have caching on store nothing')).toBeVisible();
  });
});
