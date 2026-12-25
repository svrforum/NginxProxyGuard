import { test, expect } from '@playwright/test';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { TestDataFactory } from '../../utils/test-data-factory';
import { APIHelper } from '../../utils/api-helper';

/**
 * #410: the WAF and GeoIP mode choices are labels around an sr-only radio.
 * Without a positioned label the radio sat far off, and clicking a choice
 * focused it and scrolled the dialog until its top left the screen.
 */
test.describe('Host form choices keep the dialog in place (#410)', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  test('picking the WAF mode does not scroll the dialog away', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    const domain = TestDataFactory.generateDomain('form-scroll');
    await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });

    const listPage = new ProxyHostListPage(page);
    const formPage = new ProxyHostFormPage(page);
    await listPage.goto();
    await listPage.clickHost(domain);
    await formPage.setWAF('override');

    const dialog = page.locator('[role="dialog"]').first();
    const panelTop = () => dialog.evaluate((el) => (el.firstElementChild as HTMLElement).getBoundingClientRect().top);
    const before = await panelTop();
    await formPage.wafCard.locator('label').filter({ hasText: /^Strong/ }).click();
    await expect(formPage.wafCard.getByRole('radio', { name: /^Strong/ })).toBeChecked();
    expect(await panelTop()).toBe(before);
    expect(await dialog.evaluate((el) => el.scrollTop)).toBe(0);
  });
});
