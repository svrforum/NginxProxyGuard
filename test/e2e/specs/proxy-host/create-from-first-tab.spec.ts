import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';

// Create is on every tab of the add form, not only the last. It checks the
// whole form, goes to the first field to fix (on its tab, with the message in
// view), and once that is fixed creates the host without visiting the other
// tabs. The list then says what happened and marks the new row.
test.describe('Create a proxy host from the first tab', () => {
  let api: APIHelper;
  const domains: string[] = [];

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    for (const domain of domains.splice(0)) await api.deleteProxyHostByDomain(domain).catch(() => false);
  });

  test('Create checks every tab, then creates from the first', async ({ page }) => {
    const domain = TestDataFactory.generateDomain('create-first-tab-e2e');
    domains.push(domain);
    const listPage = new ProxyHostListPage(page);
    const formPage = new ProxyHostFormPage(page);
    await listPage.goto();
    await listPage.clickAddHost();
    await formPage.expectForm();

    // Both on the first tab: Create, and Next to walk the tabs.
    await expect(formPage.basicTab).toHaveAttribute('aria-selected', 'true');
    await expect(formPage.saveButton).toBeVisible();
    await expect(formPage.nextButton).toBeVisible();

    // From another tab, a missing domain brings the form back to it.
    await formPage.sslTab.click();
    await expect(formPage.sslTab).toHaveAttribute('aria-selected', 'true');
    await formPage.saveButton.click();
    await expect(formPage.basicTab).toHaveAttribute('aria-selected', 'true');
    await expect(formPage.domainInput).toBeFocused();
    await expect(formPage.domainInput).toHaveAttribute('aria-invalid', 'true');

    // A port out of range: focus goes there and its message is in view.
    await formPage.fillDomain(domain);
    await formPage.fillForwardHost('192.0.2.10');
    await formPage.forwardPortInput.fill('99999');
    await formPage.saveButton.click();
    await expect(formPage.forwardPortInput).toBeFocused();
    await expect(formPage.forwardPortInput).toHaveAttribute('aria-invalid', 'true');
    await expect(formPage.modal.getByText(/Port must be between 1 and 65535|포트는 1-65535/)).toBeInViewport({ ratio: 1 });
    await expect(formPage.basicTab).toHaveAttribute('aria-selected', 'true');

    await formPage.forwardPortInput.fill('8080');
    await formPage.saveButton.click();
    await expect(formPage.modal).toBeHidden({ timeout: 60_000 });

    await expect(page.getByTestId('host-action-result')).toContainText(domain);
    const row = listPage.getHostByDomain(domain);
    await expect(row).toBeInViewport();
    await expect(row).toHaveAttribute('data-highlighted', 'true');
    expect((await api.getProxyHosts()).some((h) => h.domain_names?.includes(domain))).toBe(true);
  });
});
