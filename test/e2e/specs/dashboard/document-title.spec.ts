import { test, expect } from '@playwright/test';

// The browser tab names the page the sidebar marks as current, then the
// instance (or the product when the instance has no name), so several open
// tabs and the history can be told apart. It follows in-app navigation.
test.describe('Browser tab title', () => {
  test('names the current page and follows navigation', async ({ page }) => {
    await page.goto('/waf/banned-ips');
    const instanceName = await page.evaluate(async () => {
      const res = await fetch('/api/v1/instance', {
        headers: { Authorization: `Bearer ${localStorage.getItem('npg_token')}` },
      });
      const body = await res.json();
      return (body.instance_name as string | undefined) || '';
    });
    const site = instanceName || 'Nginx Proxy Guard';

    await expect(page).toHaveTitle(`Banned IPs · ${site}`);

    // Without a reload: the sidebar's Logs section opens Access Logs.
    await page.getByTestId('app-sidebar').getByRole('link', { name: 'Logs', exact: true }).click();
    await expect(page).toHaveURL(/\/logs\/access/);
    await expect(page).toHaveTitle(`Access Logs · ${site}`);
  });
});
