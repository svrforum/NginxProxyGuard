import { test, expect } from '@playwright/test';
import { DashboardPage } from '../../pages/dashboard.page';
import { ROUTES, TIMEOUTS } from '../../fixtures/test-data';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

test.describe('Dashboard', () => {
  let dashboardPage: DashboardPage;

  test.beforeEach(async ({ page }) => {
    dashboardPage = new DashboardPage(page);
  });

  test('should navigate to dashboard', async () => {
    await dashboardPage.goto();
    await dashboardPage.expectDashboard();
  });

  test('should redirect root to dashboard', async ({ page }) => {
    await page.goto('/');
    // Should redirect to dashboard
    await expect(page).toHaveURL(/\/(dashboard|proxy-hosts)/);
  });

  test('should display main navigation tabs', async ({ page }) => {
    await dashboardPage.goto();

    // Verify all main navigation tabs are visible
    await expect(dashboardPage.navDashboard).toBeVisible();
    await expect(dashboardPage.navProxyHosts).toBeVisible();
    await expect(dashboardPage.navWaf).toBeVisible();
    await expect(dashboardPage.navCertificates).toBeVisible();
    await expect(dashboardPage.navLogs).toBeVisible();
    await expect(dashboardPage.navSettings).toBeVisible();
  });

  test('should show app title in header', async ({ page }) => {
    await dashboardPage.goto();

    // Should have NPG title/logo
    await expect(page.getByTestId('app-sidebar')).toContainText(/nginx.*proxy.*guard/i, { timeout: TIMEOUTS.medium });
  });

  test('should show version number', async ({ page }) => {
    await dashboardPage.goto();

    // Version should be displayed (e.g., v1.3.24)
    const versionText = page.locator('text=/v\\d+\\.\\d+\\.\\d+/');
    await expect(versionText.first()).toBeVisible({ timeout: TIMEOUTS.medium });
  });

  test('should show logged in user', async ({ page }) => {
    await dashboardPage.goto();

    const username = await dashboardPage.getLoggedInUser();
    expect(username).toBeTruthy();
  });

  test('should display statistics section', async ({ page }) => {
    await dashboardPage.goto();

    // Stats section should be visible
    await expect(dashboardPage.statsSection).toBeVisible({ timeout: TIMEOUTS.medium });
  });

  test('should navigate from dashboard to proxy hosts', async ({ page }) => {
    await dashboardPage.goto();
    await dashboardPage.gotoProxyHosts();

    await expect(page).toHaveURL(/\/proxy-hosts/);
  });

  test('should navigate from dashboard to certificates', async ({ page }) => {
    await dashboardPage.goto();
    await dashboardPage.gotoCertificates();

    await expect(page).toHaveURL(/\/certificates/);
  });

  test('should navigate from dashboard to logs', async ({ page }) => {
    await dashboardPage.goto();
    await dashboardPage.gotoLogs();

    await expect(page).toHaveURL(/\/logs/);
  });

  test('should navigate from dashboard to settings', async ({ page }) => {
    await dashboardPage.goto();
    await dashboardPage.gotoSettings();

    await expect(page).toHaveURL(/\/settings/);
  });

  test('should navigate from dashboard to WAF', async ({ page }) => {
    await dashboardPage.goto();
    await dashboardPage.gotoWaf();

    await expect(page).toHaveURL(/\/waf/);
  });

  test('should open the 4xx and 5xx access logs of the last 24 hours from the error rate', async ({ page }) => {
    await dashboardPage.goto();
    const link = page.getByRole('link', { name: /^Error rate .*%: view logs$/ });
    await expect(link).toBeVisible({ timeout: TIMEOUTS.medium });
    const rate = parseFloat((await link.getAttribute('aria-label'))?.match(/([\d.]+)%/)?.[1] ?? '0');
    await link.click();

    await expect(page).toHaveURL(/\/logs\/access\?/);
    const params = new URL(page.url()).searchParams;
    expect(params.getAll('status_classes')).toEqual(['4xx', '5xx']);
    // The window starts about 24 hours before the figure was read.
    const start = new Date(params.get('start_time') ?? '').getTime();
    expect(Math.abs(Date.now() - 24 * 3600_000 - start)).toBeLessThan(10 * 60_000);

    // The filter is on screen, and the list holds only 4xx and 5xx responses.
    const chips = page.getByTestId('active-filters');
    await expect(chips).toContainText('4xx, 5xx');
    const table = page.locator('main table').first();
    if (rate > 0) await expect(table.locator('tbody tr').first()).toBeVisible({ timeout: TIMEOUTS.medium });
    const statuses = await table.evaluate((el) => {
      const heads = [...el.querySelectorAll('thead th')].map((th) => th.textContent?.trim() ?? '');
      const col = heads.findIndex((h) => h.startsWith('Status'));
      // Data rows only: with nothing to list the body holds one "No logs found" row.
      return [...el.querySelectorAll('tbody tr')]
        .filter((tr) => tr.children.length > col)
        .map((tr) => tr.children[col]?.textContent?.trim() ?? '');
    });
    if (rate > 0) expect(statuses.length).toBeGreaterThan(0);
    for (const status of statuses) expect(Number(status)).toBeGreaterThanOrEqual(400);

    // The operator can take the filter off.
    await chips.getByRole('button', { name: /^Remove: Status codes 4xx, 5xx$/ }).click();
    await expect(chips).not.toContainText('4xx, 5xx');
  });

  test('should open the blocked access logs of the last 24 hours from the blocked requests', async ({ page }) => {
    await dashboardPage.goto();
    const link = page.getByRole('link', { name: /^View logs of [\d,]+ blocked requests?$/ });
    await expect(link).toBeVisible({ timeout: TIMEOUTS.medium });
    await link.click();

    await expect(page).toHaveURL(/\/logs\/access\?/);
    const params = new URL(page.url()).searchParams;
    expect(params.get('block_reason')).toBe('blocked');
    expect(params.get('start_time')).toBeTruthy();
    await expect(page.getByTestId('active-filters')).toContainText('Blocked (any reason)');
  });
});

// The API serves the dashboard summary from a 90-second cache
// (dashboardSummaryTTL). On a stack with no hosts an earlier test has cached
// "0 / 0", so a host created just now shows up only after the cache turns over.
// With hosts already present the first read passes.
async function expectHostCountShown(dashboardPage: DashboardPage): Promise<void> {
  test.setTimeout(150_000);
  await expect
    .poll(
      async () => {
        await dashboardPage.goto();
        return dashboardPage.getTotalHostsCount();
      },
      { timeout: 110_000, intervals: [0, 10_000] },
    )
    .toBeGreaterThanOrEqual(1);
}

test.describe('Dashboard Statistics', () => {
  test('should show host count', async ({ page, request }) => {
    const dashboardPage = new DashboardPage(page);
    const apiHelper = new APIHelper(request);
    await apiHelper.login();

    // Create a test host
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);

    // Should show at least 1 host
    await expectHostCountShown(dashboardPage);

    // Cleanup
    await apiHelper.cleanupTestHosts();
  });

  test('should update stats after creating host', async ({ page, request }) => {
    const dashboardPage = new DashboardPage(page);
    const apiHelper = new APIHelper(request);
    await apiHelper.login();

    // Get initial host count via API
    const initialHosts = await apiHelper.getProxyHosts();
    const initialCount = initialHosts.length;

    // Create a new host
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);

    // Verify via API that the host count increased
    const newHosts = await apiHelper.getProxyHosts();
    expect(newHosts.length).toBeGreaterThan(initialCount);

    // Also verify that the dashboard page shows at least one host
    await expectHostCountShown(dashboardPage);

    // Cleanup
    await apiHelper.cleanupTestHosts();
  });
});

test.describe('Dashboard Dark Mode', () => {
  test('should toggle dark mode', async ({ page }) => {
    const dashboardPage = new DashboardPage(page);
    await dashboardPage.goto();

    // Get initial state
    const initialIsDark = await page.evaluate(() =>
      document.documentElement.classList.contains('dark')
    );

    // Toggle dark mode
    await dashboardPage.toggleDarkMode();

    // Verify mode changed
    const afterToggleIsDark = await page.evaluate(() =>
      document.documentElement.classList.contains('dark')
    );

    expect(afterToggleIsDark).not.toBe(initialIsDark);
  });

  test('should persist dark mode preference', async ({ page }) => {
    const dashboardPage = new DashboardPage(page);
    await dashboardPage.goto();

    // Enable dark mode
    const initialIsDark = await page.evaluate(() =>
      document.documentElement.classList.contains('dark')
    );

    if (!initialIsDark) {
      await dashboardPage.toggleDarkMode();
    }

    // Refresh page
    await page.reload();
    await page.waitForLoadState('networkidle');
    // Wait for React to hydrate and apply the dark class from localStorage
    await page.waitForTimeout(1000);

    // Dark mode should be preserved (check localStorage directly as source of truth)
    const themeValue = await page.evaluate(() => localStorage.getItem('theme'));
    expect(themeValue).toBe('dark');

    // Also verify the class is applied (may need a moment after React hydration)
    const afterReloadIsDark = await page.evaluate(() =>
      document.documentElement.classList.contains('dark')
    );
    expect(afterReloadIsDark).toBe(true);
  });
});

test.describe('Dashboard Footer', () => {
  test('should show footer with copyright', async ({ page }) => {
    const dashboardPage = new DashboardPage(page);
    await dashboardPage.goto();

    // Footer should have copyright
    const footer = page.locator('footer');
    await expect(footer).toContainText(/nginx.*proxy.*guard/i);
  });

  test('should have GitHub link', async ({ page }) => {
    const dashboardPage = new DashboardPage(page);
    await dashboardPage.goto();

    const githubLink = page.locator('a[href*="github"]');
    await expect(githubLink.first()).toBeVisible();
  });

  test('should have documentation link', async ({ page }) => {
    const dashboardPage = new DashboardPage(page);
    await dashboardPage.goto();

    const docsLink = page.locator('a').filter({ hasText: /doc/i });
    await expect(docsLink.first()).toBeVisible();
  });
});
