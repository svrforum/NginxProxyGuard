import { test, expect, type Locator, type Page } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';

// A host row's More menu works from the keyboard alone: Enter opens it with
// focus on the first item, Home/End and the arrows move, Enter on Delete asks
// first, and Cancel keeps the host and puts focus back on the menu button.
// Esc and Tab close the menu.
test.describe('Proxy host row menu by keyboard', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  async function tabTo(page: Page, target: Locator): Promise<void> {
    for (let i = 0; i < 80; i++) {
      if (await target.evaluate((el) => el === document.activeElement)) return;
      await page.keyboard.press('Tab');
    }
    throw new Error('Tab never reached the target');
  }

  test('reaches Delete, asks, and cancel keeps the host', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('row-menu-kbd-e2e');
    const host = await api.createProxyHost(TestDataFactory.createProxyHost({ domain_names: [domain], forward_host: '192.0.2.10' }));

    const listPage = new ProxyHostListPage(page);
    await listPage.goto();
    await listPage.searchHosts(domain);
    const more = listPage.getHostByDomain(domain).getByRole('button', { name: /^(More actions|더보기)$/ });
    await expect(more).toBeVisible();
    await listPage.searchInput.focus();
    await tabTo(page, more);

    const menu = page.getByRole('menu');
    const items = menu.getByRole('menuitem');
    const del = menu.getByRole('menuitem', { name: /^(Delete|삭제)$/ });

    await page.keyboard.press('Enter');
    await expect(menu).toBeVisible();
    await expect(items.first()).toBeFocused();
    await page.keyboard.press('End');
    await expect(del).toBeFocused();
    await page.keyboard.press('Home');
    await expect(items.first()).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await expect(del).toBeFocused();

    await page.keyboard.press('Enter');
    const dialog = page.getByTestId('confirm-dialog');
    await expect(dialog).toBeVisible();
    await expect(page.getByTestId('confirm-dialog-cancel')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeHidden();
    await expect(more).toBeFocused();
    expect((await api.getProxyHosts()).some((h) => h.id === host.id)).toBe(true);

    // Esc closes and stays on the button; ArrowUp opens on the last item; Tab closes.
    await page.keyboard.press('ArrowDown');
    await expect(items.first()).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(menu).toBeHidden();
    await expect(more).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await expect(del).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(menu).toBeHidden();
  });
});
