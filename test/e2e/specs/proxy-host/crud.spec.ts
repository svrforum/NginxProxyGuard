import { test, expect } from '@playwright/test';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { TestDataFactory } from '../../utils/test-data-factory';
import { APIHelper } from '../../utils/api-helper';
import { TIMEOUTS } from '../../fixtures/test-data';
import { acceptConfirm } from '../../utils/confirm-dialog';

test.describe('Proxy Host CRUD', () => {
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
    // Cleanup test hosts
    await apiHelper.cleanupTestHosts();
  });

  test('should display proxy host list', async () => {
    await listPage.goto();
    await listPage.expectProxyHostList();
  });

  test('should show add button', async () => {
    await listPage.goto();
    await expect(listPage.addHostButton).toBeVisible();
  });

  test('should open the dialog that adds a host', async ({ page }) => {
    await listPage.goto();
    const add = await listPage.clickAddHost();
    await expect(add.submit).toBeVisible();
    await expect(page).toHaveURL(/\/proxy-hosts\/new$/);
  });

  test('should create new proxy host with basic configuration', async () => {
    const testDomain = TestDataFactory.generateDomain('crud-test');

    await listPage.goto();
    const add = await listPage.clickAddHost();
    await add.add({ domain: testDomain, backend: 'http://192.0.2.10:8080' });
    await add.close();

    // Verify host appears in list
    await listPage.searchHosts(testDomain);
    await expect(listPage.getHostByDomain(testDomain)).toBeVisible({ timeout: TIMEOUTS.medium });
    const created = (await apiHelper.getProxyHosts()).find((h) => h.domain_names?.includes(testDomain));
    expect(created).toMatchObject({ forward_scheme: 'http', forward_host: '192.0.2.10', forward_port: 8080, enabled: true });
  });

  test('should edit existing proxy host', async ({ page }) => {
    // Create a host via API first
    const testData = TestDataFactory.createProxyHost();
    const createdHost = await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.waitForHostsLoad();

    // Search for the host to ensure it's visible (may be on different page due to pagination)
    await listPage.searchHosts(testDomain);

    // Click on the host to edit
    await listPage.clickHost(testDomain);
    await formPage.expectForm();

    // Change the forward port
    await formPage.fillForwardPort(9090);

    // Save changes
    await formPage.save();

    // Verify changes via API using domain for reliable lookup
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
    expect(updatedHost).toBeDefined();
    expect(updatedHost?.forward_port).toBe(9090);
  });

  test('should delete proxy host', async ({ page }) => {
    // Create a host via API first
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();

    // Search for the host to ensure it's visible (may be on different page due to pagination)
    await listPage.searchHosts(testDomain);

    // Verify host exists
    await expect(listPage.getHostByDomain(testDomain)).toBeVisible({ timeout: TIMEOUTS.medium });

    // Delete the host
    await listPage.deleteHost(testDomain);

    // Verify host is removed
    await listPage.waitForHostsLoad();
    await expect(listPage.getHostByDomain(testDomain)).not.toBeVisible({ timeout: TIMEOUTS.medium });
  });

  test('should validate required fields', async () => {
    await listPage.goto();
    const add = await listPage.clickAddHost();
    await add.submit.click();

    await expect(add.domain).toHaveAttribute('aria-invalid', 'true');
    await expect(add.backend).toHaveAttribute('aria-invalid', 'true');
    await expect(add.domain).toBeFocused();
    await expect(add.ready).toHaveCount(0);
  });

  test('should cancel without saving', async ({ page }) => {
    await listPage.goto();
    const initialCount = await listPage.getHostCount();

    const add = await listPage.clickAddHost();
    await add.fill({ domain: 'should-not-be-saved.example.local', backend: '192.0.2.10' });
    await add.dialog.getByRole('button', { name: /^(Cancel|취소)$/ }).click();
    await acceptConfirm(page);

    await expect(add.dialog).toBeHidden();
    await expect(page).toHaveURL(/\/proxy-hosts$/);
    expect(await listPage.getHostCount()).toBe(initialCount);
  });

  test('should refuse a domain that is already in use', async ({ page }) => {
    // Create a host first
    const testData = TestDataFactory.createProxyHost();
    const existing = await apiHelper.createProxyHost(testData);
    const existingDomain = testData.domain_names[0];

    await listPage.goto();
    const add = await listPage.clickAddHost();
    await add.fill({ domain: existingDomain, backend: 'http://192.0.2.10:8080' });
    await add.submit.click();

    // At the field, with a link to the host that has it.
    await expect(add.dialog.getByText(`${existingDomain} is already in use.`)).toBeVisible({ timeout: TIMEOUTS.medium });
    await expect(add.ready).toHaveCount(0);
    await add.dialog.getByRole('link', { name: 'Open' }).click();
    await acceptConfirm(page);
    await expect(page).toHaveURL(new RegExp(`/proxy-hosts/${existing.id}`));
    await formPage.expectForm();
    const same = (await apiHelper.getProxyHosts()).filter((h) => h.domain_names?.includes(existingDomain));
    expect(same).toHaveLength(1);
  });

  test('should search hosts by domain', async ({ page }) => {
    // Create multiple hosts
    const host1 = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('search-alpha')],
    });
    const host2 = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('search-beta')],
    });
    await apiHelper.createProxyHost(host1);
    await apiHelper.createProxyHost(host2);

    await listPage.goto();

    // Search for alpha
    await listPage.searchHosts('search-alpha');

    // Should show only matching host
    await expect(listPage.getHostByDomain(host1.domain_names[0])).toBeVisible();

    // Clear search
    await listPage.clearSearch();

    // Should show all hosts again
    await listPage.waitForHostsLoad();
  });

  test('should handle host with multiple domains', async ({ page }) => {
    const domains = TestDataFactory.generateDomains(3, 'multi-domain');
    const testData = TestDataFactory.createProxyHost({
      domain_names: domains,
    });

    await apiHelper.createProxyHost(testData);

    await listPage.goto();

    // Primary domain should be visible
    await listPage.searchHosts(domains[0]);
    await expect(listPage.getHostByDomain(domains[0])).toBeVisible();
  });
});

test.describe('Proxy Host Form Tabs', () => {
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

  test('should switch between form tabs, each with its address', async ({ page }) => {
    const testData = TestDataFactory.createProxyHost();
    const host = await apiHelper.createProxyHost(testData);
    await listPage.goto();
    await listPage.clickHost(testData.domain_names[0]);

    await formPage.switchTab('ssl');
    await expect(formPage.sslTab).toHaveAttribute('aria-selected', 'true');
    await expect(page).toHaveURL(new RegExp(`/proxy-hosts/${host.id}\\?(.*&)?tab=ssl$`));

    await formPage.switchTab('security');
    await expect(formPage.securityTab).toHaveAttribute('aria-selected', 'true');

    // The address opens the same tab again.
    await page.reload();
    await expect(formPage.securityTab).toHaveAttribute('aria-selected', 'true');

    await formPage.switchTab('basic');
    await expect(formPage.basicTab).toHaveAttribute('aria-selected', 'true');

    // Closed, the list is where it was.
    await formPage.cancel({ expectDiscardPrompt: false });
    await expect(page).toHaveURL(/\/proxy-hosts(\?q=[^&]*)?$/);
  });

  test('should keep edits when switching tabs, and ask before leaving them', async ({ page }) => {
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);
    await listPage.goto();
    await listPage.clickHost(testData.domain_names[0]);

    const changed = TestDataFactory.generateDomain('tab-preserve');
    await formPage.fillDomain(changed);
    await formPage.switchTab('ssl');
    await formPage.switchTab('basic');
    await expect(formPage.domainInput).toHaveValue(changed);

    await page.goBack();
    await expect(page.getByTestId('confirm-dialog')).toBeVisible();
    await acceptConfirm(page);
    await formPage.expectClosed();
    expect((await apiHelper.getProxyHosts()).some((h) => h.domain_names?.includes(changed))).toBe(false);
  });
});

test.describe('Advanced Config', () => {
  let apiHelper: APIHelper;

  test.beforeEach(async ({ request }) => {
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.afterEach(async () => {
    await apiHelper.cleanupTestHosts();
  });

  test('should create proxy host with advanced_config', async () => {
    const advancedConfig = 'proxy_read_timeout 300s;';
    const testData = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('adv-cfg-create')],
      advanced_config: advancedConfig,
    });
    const created = await apiHelper.createProxyHost(testData);

    expect(created.advanced_config).toBe(advancedConfig);

    // Verify via list API
    const hosts = await apiHelper.getProxyHosts();
    const found = hosts.find(h => h.id === created.id);
    expect(found).toBeDefined();
    expect(found?.advanced_config).toBe(advancedConfig);
  });

  test('should update proxy host to add advanced_config', async () => {
    const testData = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('adv-cfg-add')],
    });
    const created = await apiHelper.createProxyHost(testData);
    expect(created.advanced_config).toBeFalsy();

    const advancedConfig = 'client_max_body_size 50m;';
    const updated = await apiHelper.updateProxyHost(created.id, {
      advanced_config: advancedConfig,
    });
    expect(updated.advanced_config).toBe(advancedConfig);
  });

  test('should update proxy host to remove advanced_config', async () => {
    const testData = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('adv-cfg-remove')],
      advanced_config: 'proxy_connect_timeout 60s;',
    });
    const created = await apiHelper.createProxyHost(testData);
    expect(created.advanced_config).toBeTruthy();

    const updated = await apiHelper.updateProxyHost(created.id, {
      advanced_config: '',
    });
    expect(updated.advanced_config).toBeFalsy();
  });

  test('should sync successfully with advanced_config containing proxy directives', async () => {
    const advancedConfig = [
      'proxy_set_header X-Custom-Header "test";',
      'proxy_read_timeout 120s;',
      'proxy_buffering off;',
    ].join('\n');
    const testData = TestDataFactory.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('adv-cfg-sync')],
      advanced_config: advancedConfig,
    });
    await apiHelper.createProxyHost(testData);

    const syncResult = await apiHelper.syncAllConfigs();
    expect(syncResult.test_success).toBe(true);
    expect(syncResult.reload_success).toBe(true);
  });
});
