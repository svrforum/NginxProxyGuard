import { test, expect } from '@playwright/test';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';

// Next in the create wizard checks the fields of the tab it leaves, as Create
// would: an empty required field keeps the wizard on that tab, with the error
// at the field, focus on it and a mark on the tab. Nothing is saved.
test.describe('Proxy host form validation', () => {
  test('Next with an empty required field stays and shows the error', async ({ page }) => {
    const listPage = new ProxyHostListPage(page);
    const formPage = new ProxyHostFormPage(page);
    await listPage.goto();
    await listPage.clickAddHost();
    await formPage.expectForm();

    // Domain left empty; everything else on the tab is valid.
    await expect(formPage.forwardHostInput).toBeVisible();
    await formPage.fillForwardHost('192.0.2.10');
    await formPage.nextButton.click();

    await expect(formPage.basicTab).toHaveAttribute('aria-selected', 'true');
    await expect(formPage.domainInput).toHaveAttribute('aria-invalid', 'true');
    await expect(formPage.domainInput).toBeFocused();
    await expect(formPage.modal.getByText(/at least one domain is required|적어도 하나의 도메인이 필요합니다/i)).toBeVisible();
    await expect(formPage.basicTab).toHaveAccessibleName(/has fields to fix|고칠 항목 있음/);

    // With the field filled, Next moves on and the mark goes.
    await formPage.fillDomain('form-validation.example.com');
    await formPage.nextButton.click();
    await expect(formPage.sslTab).toHaveAttribute('aria-selected', 'true');
    await expect(formPage.basicTab).not.toHaveAccessibleName(/has fields to fix|고칠 항목 있음/);
  });
});
