import { test, expect } from '@playwright/test';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { WAFPage } from '../../pages/waf.page';
import { TestDataFactory } from '../../utils/test-data-factory';
import { APIHelper } from '../../utils/api-helper';
import { ROUTES, TIMEOUTS, WAF_MODES, PARANOIA_LEVELS } from '../../fixtures/test-data';

test.describe.serial('WAF Settings on Proxy Host', () => {
  let listPage: ProxyHostListPage;
  let formPage: ProxyHostFormPage;
  let apiHelper: APIHelper;

  test.beforeEach(async ({ page, request }) => {
    listPage = new ProxyHostListPage(page);
    formPage = new ProxyHostFormPage(page);
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.afterEach(async () => {
    await apiHelper.cleanupTestHosts();
  });

  test('should enable WAF on proxy host', async ({ page }) => {
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    // Enable WAF
    await formPage.toggleWAF(true);

    await formPage.save();

    // Verify via API
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names.includes(testDomain));
    expect(updatedHost?.waf_enabled).toBe(true);
  });

  test('should disable WAF on proxy host', async ({ page }) => {
    const testData = TestDataFactory.createWAFProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    // Disable WAF
    await formPage.toggleWAF(false);

    await formPage.save();

    // Verify via API
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names.includes(testDomain));
    expect(updatedHost?.waf_enabled).toBe(false);
  });

  test('should set WAF mode to Detection Only', async ({ page }) => {
    const testData = TestDataFactory.createWAFProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.setWAFMode('detection');

    await formPage.save();

    // Verify via API
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names.includes(testDomain));
    expect(updatedHost?.waf_mode).toBe('detection');
  });

  test('should set WAF mode to Blocking', async ({ page }) => {
    const testData = TestDataFactory.createWAFProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.setWAFMode('blocking');

    await formPage.save();

    // Verify via API
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names.includes(testDomain));
    expect(updatedHost?.waf_mode).toBe('blocking');
  });

  test('should set up the WAF right after adding a host', async () => {
    const testDomain = TestDataFactory.generateDomain('waf-new');

    await listPage.goto();
    const add = await listPage.clickAddHost();
    await add.add({ domain: testDomain, backend: 'http://192.0.2.10:8080' });
    await add.openSettings();
    await formPage.toggleWAF(true);
    await formPage.save();

    const createdHost = (await apiHelper.getProxyHosts()).find((h) => h.domain_names.includes(testDomain));
    expect(createdHost?.waf_enabled).toBe(true);
  });
});

test.describe('WAF Global Settings Page', () => {
  test('should navigate to WAF settings page', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);
    await expect(page).toHaveURL(/\/waf\/settings/);
  });

  test('should display WAF settings interface', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // The sidebar lists the WAF sub-pages
    await expect(new WAFPage(page).subPageLink(ROUTES.wafSettings)).toBeVisible();
  });

  test('should navigate to banned IPs section', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // Through the sidebar: the sub-page may sit in another section than WAF.
    await new WAFPage(page).openSubPage(ROUTES.wafBannedIps);
    await expect(page).toHaveURL(/\/waf\/banned-ips/);
  });

  test('should navigate to URI blocks section', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // Through the sidebar: the sub-page may sit in another section than WAF.
    await new WAFPage(page).openSubPage(ROUTES.wafUriBlocks);
    await expect(page).toHaveURL(/\/waf\/uri-blocks/);
  });

  test('should navigate to exploit rules section', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // Through the sidebar: the sub-page may sit in another section than WAF.
    await new WAFPage(page).openSubPage(ROUTES.wafExploitRules);
    await expect(page).toHaveURL(/\/waf\/exploit-rules/);
  });

  test('should navigate to fail2ban section', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // Through the sidebar: the sub-page may sit in another section than WAF.
    await new WAFPage(page).openSubPage(ROUTES.wafFail2ban);
    await expect(page).toHaveURL(/\/waf\/fail2ban/);
  });

  test('should navigate to WAF tester section', async ({ page }) => {
    await page.goto(ROUTES.wafSettings);

    // Through the sidebar: the sub-page may sit in another section than WAF.
    await new WAFPage(page).openSubPage(ROUTES.wafTester);
    await expect(page).toHaveURL(/\/waf\/tester/);
  });
});
