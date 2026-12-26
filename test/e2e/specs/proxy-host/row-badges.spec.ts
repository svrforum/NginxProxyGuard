import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

// The texts of a page arrive in a file of their own, often after the list.
// Until then every label is the same empty one, and a list keyed by label kept
// a shield without a text next to the badges of a host with an access list.
test('a host with an access list has no badge without a text', async ({ page, request }) => {
  const api = new APIHelper(request);
  await api.login();
  const list = await api.createAccessList({ name: `test-acl-badges-${Date.now()}`, items: [{ directive: 'allow', address: '192.0.2.0/24' }] });
  const host = await api.createProxyHost({ ...TestDataFactory.createProxyHost(), access_list_id: list.id });
  try {
    let held = 0;
    await page.route(/\/assets\/(proxyHost|protection)-[^/]+\.js$/, async (route) => {
      held++;
      await new Promise((resolve) => setTimeout(resolve, 1500));
      await route.continue();
    });

    await page.goto(`/proxy-hosts?search=${host.domain_names[0]}`);
    const badges = page.locator('li[data-testid="proxy-host-row"]', { hasText: host.domain_names[0] }).locator('button[data-hue]');
    await expect(badges.filter({ hasText: /\S/ }).first()).toBeVisible();
    expect(held).toBeGreaterThan(0);
    await expect(badges.filter({ hasNotText: /\S/ })).toHaveCount(0);
  } finally {
    await api.deleteProxyHost(host.id!);
    await api.deleteAccessList(list.id!);
  }
});
