import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';

/**
 * Access, WAF and error logs share one table and are deleted by the access log
 * retention alone. The Maintenance screen shows one row for the three, and a
 * save leaves the stored (unenforced) WAF and error periods untouched.
 */
test.describe.configure({ mode: 'serial' });

test.describe('Maintenance log retention', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test('one row for access, WAF and error logs; a save keeps the stored WAF and error periods', async ({ page }) => {
    const before = await api.getSystemSettings();
    const access = before.access_log_retention_days as number;
    try {
      await page.goto('/settings/maintenance');
      const row = page.getByRole('spinbutton', { name: 'Access, WAF and error logs' });
      await expect(row).toHaveValue(String(access));
      await expect(page.getByText('The three are stored together and deleted together after this period.')).toBeVisible();
      await expect(page.getByRole('spinbutton', { name: 'WAF Events', exact: true })).toHaveCount(0);
      await expect(page.getByRole('spinbutton', { name: 'Error Logs', exact: true })).toHaveCount(0);
      await expect(page.getByRole('spinbutton', { name: 'System Logs' })).toBeVisible();
      await expect(page.getByRole('spinbutton', { name: 'Admin Audit' })).toBeVisible();

      // One day more than stored, so nothing becomes old enough to delete.
      await row.fill(String(access + 1));
      const put = page.waitForRequest((r) => r.method() === 'PUT' && r.url().includes('/api/v1/system-settings'));
      await page.getByRole('button', { name: 'Save Changes' }).click();
      const body = (await put).postDataJSON() as Record<string, unknown>;
      expect(body).toEqual({ access_log_retention_days: access + 1 });

      await expect.poll(async () => (await api.getSystemSettings()).access_log_retention_days).toBe(access + 1);
      const after = await api.getSystemSettings();
      expect(after.waf_log_retention_days).toBe(before.waf_log_retention_days);
      expect(after.error_log_retention_days).toBe(before.error_log_retention_days);
    } finally {
      await api.updateSystemSettings({ access_log_retention_days: access });
    }
  });
});
