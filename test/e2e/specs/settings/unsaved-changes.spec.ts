import { test, expect } from '@playwright/test';

/** Leaving a settings page must not silently throw away what was typed. */
test.describe('Unsaved changes', () => {
  const page1 = '/waf/global-rate-limit';
  const leave = 'Leave without saving?';

  test('a menu link asks before edits are lost, and staying keeps them', async ({ page }) => {
    await page.goto(page1);
    const onOff = page.locator('main').getByRole('switch').first();
    await onOff.waitFor();
    const before = await onOff.getAttribute('aria-checked');

    // Nothing changed yet: no question.
    await page.locator('a[href="/dashboard"]').first().click();
    await expect(page).toHaveURL(/\/dashboard$/);
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`${page1}$`));

    await onOff.click();
    await expect(onOff).not.toHaveAttribute('aria-checked', String(before));
    await page.locator('a[href="/dashboard"]').first().click();
    await expect(page.getByText(leave)).toBeVisible();
    await page.getByRole('button', { name: 'Keep editing' }).click();
    await expect(page).toHaveURL(new RegExp(`${page1}$`));
    await expect(onOff).not.toHaveAttribute('aria-checked', String(before));

    await page.locator('a[href="/dashboard"]').first().click();
    await page.getByRole('button', { name: 'Leave without saving' }).click();
    await expect(page).toHaveURL(/\/dashboard$/);
  });

  test('a log list that fails to load says so instead of "no logs"', async ({ page }) => {
    const logs = /\/api\/v1\/logs\?/;
    await page.route(logs, (route) => route.fulfill({ status: 500, json: { error: 'unavailable' } }));
    await page.goto('/logs/access');
    await expect(page.getByText('Could not load the logs')).toBeVisible({ timeout: 15000 });
    await expect(page.getByText('No logs found')).toHaveCount(0);

    await page.unroute(logs);
    await page.getByRole('button', { name: 'Try again' }).click();
    await expect(page.getByText('Could not load the logs')).toHaveCount(0);
  });
});
