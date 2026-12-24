import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/** Ctrl+K goes to a page, a host or a blocked visitor from anywhere. */
test.describe('Quick search', () => {
  test('finds a page by a setting on it, a host by its domain, and a visitor by address', async ({ page, request }) => {
    const api = new APIHelper(request);
    await api.login();
    const host = await api.createProxyHost(TestDataFactory.createProxyHost());
    try {
      await page.goto('/dashboard');
      await expect(page.getByRole('button', { name: /^Search/ })).toBeVisible();
      const input = page.getByRole('combobox', { name: 'Quick search' });

      await page.keyboard.press('Control+k');
      await expect(input).toBeFocused();
      await input.fill('client_max_body_size');
      await page.keyboard.press('Enter');
      await expect(page).toHaveURL(/\/settings\/global$/);
      await expect(input).toHaveCount(0);

      await page.keyboard.press('Control+k');
      await input.fill('203.0.113.77');
      await page.keyboard.press('Enter');
      await expect(page).toHaveURL(/\/waf\/block-check\?ip=203\.0\.113\.77$/);
      await expect(input).toHaveCount(0); // the address changes a moment before the dialog goes

      await page.keyboard.press('Control+k');
      await input.fill(host.domain_names[0]);
      await expect(page.getByRole('option', { name: new RegExp(host.domain_names[0]) })).toBeVisible();
      await page.keyboard.press('Enter');
      await expect(input).toHaveCount(0);
      const form = page.getByRole('dialog'); // loads on first use
      await expect(form.getByText(host.domain_names[0]).first()).toBeVisible();

      // Not over an open form: leaving from there would drop what was typed.
      await page.keyboard.press('Control+k');
      await expect(input).toHaveCount(0);
    } finally {
      await api.deleteProxyHost(host.id!);
    }
  });
});
