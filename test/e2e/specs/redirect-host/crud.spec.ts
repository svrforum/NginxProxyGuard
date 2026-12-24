import { test, expect } from '@playwright/test';
import { RedirectHostListPage, RedirectHostFormPage } from '../../pages';
import { TestDataFactory } from '../../utils/test-data-factory';
import { APIHelper } from '../../utils/api-helper';
import { TIMEOUTS } from '../../fixtures/test-data';

test.describe('Redirect Host CRUD', () => {
  let listPage: RedirectHostListPage;
  let formPage: RedirectHostFormPage;
  let apiHelper: APIHelper;

  test.beforeEach(async ({ page, request }) => {
    listPage = new RedirectHostListPage(page);
    formPage = new RedirectHostFormPage(page);
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.afterEach(async () => {
    // Cleanup test redirect hosts
    await apiHelper.cleanupTestRedirectHosts();
  });

  test.describe('List Page', () => {
    test('should display redirect host list', async () => {
      await listPage.goto();
      await listPage.expectRedirectHostList();
    });

    test('should show add button', async () => {
      await listPage.goto();
      await expect(listPage.addHostButton).toBeVisible();
    });

    test('should open add host form', async () => {
      await listPage.goto();
      await listPage.clickAddHost();
      await formPage.expectForm();
    });

    // Whatever other runs left behind, two of our own make at least two pages of one.
    test('should page through the list with page and per_page in the URL', async ({ page, request }) => {
      await apiHelper.createRedirectHost(TestDataFactory.createRedirectHost());
      await apiHelper.createRedirectHost(TestDataFactory.createRedirectHost());

      await page.goto('/redirects?per_page=1');
      await expect(listPage.hostItems).toHaveCount(1);
      await expect(listPage.pager).toBeVisible();
      const firstDomain = () => listPage.hostItems.first().locator('p[title]').first();
      const first = await firstDomain().getAttribute('title');

      await listPage.pager.getByRole('button', { name: /^(next|다음)$/i }).click();
      await expect(page).toHaveURL(/[?&]page=2(&|$)/);
      await expect(listPage.hostItems).toHaveCount(1);
      await expect(firstDomain()).not.toHaveAttribute('title', first ?? '');
      await expect(listPage.pager.locator('[aria-current="page"]')).toHaveText('2');

      // A page past the end (its last row deleted, an old link) moves to the last page.
      const res = await request.get('/api/v1/redirect-hosts?per_page=1', {
        headers: { Authorization: `Bearer ${await apiHelper.getToken()}` },
      });
      const beyond = (await res.json()).total + 5;
      await page.goto(`/redirects?per_page=1&page=${beyond}`);
      await expect(page).not.toHaveURL(new RegExp(`[?&]page=${beyond}(&|$)`));
      await expect(listPage.hostItems).toHaveCount(1);
    });
  });

  test.describe('Create Redirect Host', () => {
    test('should create new redirect host with 301 code', async () => {
      const testDomain = TestDataFactory.generateDomain('redirect-e2e');

      await listPage.goto();
      await listPage.clickAddHost();

      await formPage.fillConfig({
        domain: testDomain,
        forwardDomain: 'example.com',
        redirectCode: 301,
        preservePath: true,
      });

      await formPage.save();
      await formPage.expectClosed();

      // Verify host appears in list
      await listPage.waitForHostsLoad();
      await expect(listPage.getHostByDomain(testDomain)).toBeVisible({ timeout: TIMEOUTS.medium });
    });

    test('should create new redirect host with 302 code', async () => {
      const testData = TestDataFactory.createTemporaryRedirect();
      const testDomain = testData.domain_names[0];

      await listPage.goto();
      await listPage.clickAddHost();

      await formPage.fillConfig({
        domain: testDomain,
        forwardDomain: testData.forward_domain_name,
        redirectCode: 302,
        preservePath: testData.preserve_path,
      });

      await formPage.save();
      await formPage.expectClosed();

      // Verify host appears in list
      await listPage.waitForHostsLoad();
      await expect(listPage.getHostByDomain(testDomain)).toBeVisible({ timeout: TIMEOUTS.medium });
    });

    test('should validate required fields', async ({ page }) => {
      await listPage.goto();
      await listPage.clickAddHost();

      // Try to save without filling required fields - browser validation prevents submission
      await formPage.save();

      // Form should still be open (validation prevented submission)
      await page.waitForTimeout(200);
      const formVisible = await formPage.isVisible();
      expect(formVisible).toBeTruthy();
      await formPage.expectForm();
    });

    test('should cancel form without saving', async () => {
      await listPage.goto();
      const initialCount = await listPage.getHostCount();

      await listPage.clickAddHost();
      await formPage.fillDomain('should-not-be-saved.example.local');
      await formPage.fillForwardDomain('example.com');
      await formPage.cancel();

      await formPage.expectClosed();

      const finalCount = await listPage.getHostCount();
      expect(finalCount).toBe(initialCount);
    });
  });

  test.describe('Edit Redirect Host', () => {
    test('should open edit form when clicking host', async () => {
      // Create a host via API first
      const testData = TestDataFactory.createRedirectHost();
      await apiHelper.createRedirectHost(testData);
      const testDomain = testData.domain_names[0];

      await listPage.goto();
      await listPage.clickHost(testDomain);
      await formPage.expectForm();
    });

    test('should update redirect code', async () => {
      // Create a host via API first
      const testData = TestDataFactory.createRedirectHost({ redirect_code: 301 });
      const created = await apiHelper.createRedirectHost(testData);
      const testDomain = testData.domain_names[0];

      await listPage.goto();
      await listPage.clickHost(testDomain);

      // Change redirect code to 302
      await formPage.selectRedirectCode(302);
      await formPage.save();

      // Verify change via API
      const hosts = await apiHelper.getRedirectHosts();
      const updatedHost = hosts.find(h => h.id === created.id);
      expect(updatedHost?.redirect_code).toBe(302);
    });

    test('should update forward domain', async () => {
      const testData = TestDataFactory.createRedirectHost();
      const created = await apiHelper.createRedirectHost(testData);
      const testDomain = testData.domain_names[0];

      await listPage.goto();
      await listPage.clickHost(testDomain);

      const newTarget = 'new-target.example.com';
      await formPage.fillForwardDomain(newTarget);
      await formPage.save();

      // Verify change via API
      const hosts = await apiHelper.getRedirectHosts();
      const updatedHost = hosts.find(h => h.id === created.id);
      expect(updatedHost?.forward_domain_name).toBe(newTarget);
    });
  });

  test.describe('Delete Redirect Host', () => {
    test('should delete redirect host', async () => {
      // Create a host via API first
      const testData = TestDataFactory.createRedirectHost();
      await apiHelper.createRedirectHost(testData);
      const testDomain = testData.domain_names[0];

      await listPage.goto();

      // Verify host exists
      await expect(listPage.getHostByDomain(testDomain)).toBeVisible();

      // Delete the host
      await listPage.deleteHost(testDomain);

      // Verify host is removed
      await listPage.waitForHostsLoad();
      await expect(listPage.getHostByDomain(testDomain)).not.toBeVisible({ timeout: TIMEOUTS.medium });
    });
  });

  test.describe('Search', () => {
    test('should search hosts by domain', async () => {
      // Create multiple hosts
      const host1 = TestDataFactory.createRedirectHost({
        domain_names: [TestDataFactory.generateDomain('search-alpha')],
      });
      const host2 = TestDataFactory.createRedirectHost({
        domain_names: [TestDataFactory.generateDomain('search-beta')],
      });
      await apiHelper.createRedirectHost(host1);
      await apiHelper.createRedirectHost(host2);

      await listPage.goto();

      // Search for alpha
      await listPage.searchHosts('search-alpha');

      // Should show only matching host
      await expect(listPage.getHostByDomain(host1.domain_names[0])).toBeVisible();

      // Clear search
      await listPage.clearSearch();
      await listPage.waitForHostsLoad();
    });
  });

  test.describe('Redirect Codes', () => {
    test.describe.parallel('should create redirects with different codes', () => {
      const redirectCodes: Array<301 | 302 | 307 | 308> = [301, 302, 307, 308];

      for (const code of redirectCodes) {
        test(`should create redirect with ${code} code`, async ({ page, request }) => {
          const localApiHelper = new APIHelper(request);
          await localApiHelper.login();

          const testData = TestDataFactory.createRedirectHost({ redirect_code: code });
          const created = await localApiHelper.createRedirectHost(testData);

          expect(created.redirect_code).toBe(code);

          // Cleanup
          await localApiHelper.deleteRedirectHost(created.id);
        });
      }
    });
  });

  test.describe('Preserve Path Option', () => {
    test('should create redirect with preserve path enabled', async () => {
      const testData = TestDataFactory.createRedirectHost({ preserve_path: true });
      const created = await apiHelper.createRedirectHost(testData);

      expect(created.preserve_path).toBe(true);
    });

    test('should create redirect with preserve path disabled', async () => {
      const testData = TestDataFactory.createRedirectHost({ preserve_path: false });
      const created = await apiHelper.createRedirectHost(testData);

      expect(created.preserve_path).toBe(false);
    });

    test('should toggle preserve path in form', async () => {
      await listPage.goto();
      await listPage.clickAddHost();

      const testDomain = TestDataFactory.generateDomain('preserve-path-test');
      await formPage.fillDomain(testDomain);
      await formPage.fillForwardDomain('example.com');
      await formPage.togglePreservePath(true);
      await formPage.save();

      // Verify via API
      const hosts = await apiHelper.getRedirectHosts();
      const host = hosts.find(h => h.domain_names.includes(testDomain));
      expect(host?.preserve_path).toBe(true);
    });
  });

  test.describe('API Integration', () => {
    test('should fetch redirect hosts via API', async () => {
      const hosts = await apiHelper.getRedirectHosts();
      expect(Array.isArray(hosts)).toBeTruthy();
    });

    test('should create redirect host via API', async () => {
      const testData = TestDataFactory.createRedirectHost();
      const created = await apiHelper.createRedirectHost(testData);

      expect(created).toHaveProperty('id');
      expect(created.domain_names).toEqual(testData.domain_names);
      expect(created.forward_domain_name).toBe(testData.forward_domain_name);
    });

    test('should update redirect host via API', async () => {
      const testData = TestDataFactory.createRedirectHost();
      const created = await apiHelper.createRedirectHost(testData);

      const updated = await apiHelper.updateRedirectHost(created.id, {
        redirect_code: 308,
      });

      expect(updated.redirect_code).toBe(308);
    });

    test('should delete redirect host via API', async () => {
      const testData = TestDataFactory.createRedirectHost();
      const created = await apiHelper.createRedirectHost(testData);

      await apiHelper.deleteRedirectHost(created.id);

      // Verify deletion
      const hosts = await apiHelper.getRedirectHosts();
      const found = hosts.find(h => h.id === created.id);
      expect(found).toBeUndefined();
    });
  });
});

test.describe('Redirect Host Status', () => {
  let listPage: RedirectHostListPage;
  let apiHelper: APIHelper;

  test.beforeEach(async ({ page, request }) => {
    listPage = new RedirectHostListPage(page);
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.afterEach(async () => {
    await apiHelper.cleanupTestRedirectHosts();
  });

  test('should display enabled status', async () => {
    const testData = TestDataFactory.createRedirectHost({ enabled: true });
    await apiHelper.createRedirectHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();

    const isEnabled = await listPage.isHostEnabled(testDomain);
    expect(isEnabled).toBe(true);
  });

  test('should toggle enabled status', async ({ request }) => {
    const testData = TestDataFactory.createRedirectHost({ enabled: true });
    const created = await apiHelper.createRedirectHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    const toggle = listPage.getHostByDomain(testDomain).getByRole('switch');
    await expect(toggle).toHaveAttribute('aria-checked', 'true');

    // The row's switch turns it off, and the server agrees once it is no longer busy.
    await listPage.toggleHostEnabled(testDomain);
    await expect(toggle).toHaveAttribute('aria-checked', 'false');
    await expect(toggle).not.toHaveAttribute('aria-busy', 'true');
    expect(await listPage.isHostEnabled(testDomain)).toBe(false);
    const res = await request.get(`/api/v1/redirect-hosts/${created.id}`, {
      headers: { Authorization: `Bearer ${await apiHelper.getToken()}` },
    });
    expect((await res.json()).enabled).toBe(false);
  });

  test('a refused switch goes back and says why', async ({ page }) => {
    const testData = TestDataFactory.createRedirectHost({ enabled: true });
    await apiHelper.createRedirectHost(testData);
    const testDomain = testData.domain_names[0];

    // Only this test's PUT is refused; the list itself loads normally.
    await page.route('**/api/v1/redirect-hosts/*', (route) =>
      route.request().method() === 'PUT'
        ? route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"refused for the test"}' })
        : route.fallback(),
    );
    await listPage.goto();
    const toggle = listPage.getHostByDomain(testDomain).getByRole('switch');
    await toggle.click();
    await expect(page.getByRole('alert').filter({ hasText: /could not save|저장하지 못했습니다/i })).toBeVisible();
    await expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(await listPage.isHostEnabled(testDomain)).toBe(true);
  });
});
