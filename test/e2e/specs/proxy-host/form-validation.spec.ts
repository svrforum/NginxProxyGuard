import { test, expect } from '@playwright/test';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

// Save is on every tab of a host's settings and checks them all: it goes to the
// first field to fix, on its tab, with the message in view and a mark on the
// tab. Nothing is saved until that is fixed.
test.describe('Host settings validation', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  test('Save goes to the field that would refuse the host', async ({ page }) => {
    const data = TestDataFactory.createProxyHost();
    const host = await api.createProxyHost(data);
    const form = new ProxyHostFormPage(page);
    await page.goto(`/proxy-hosts/${host.id}`);
    await form.expectForm();

    // From another tab, a missing domain brings the form back to it.
    await form.fillDomain('');
    await form.switchTab('performance');
    await form.saveButton.click();
    await expect(form.basicTab).toHaveAttribute('aria-selected', 'true');
    await expect(form.domainInput).toBeFocused();
    await expect(form.domainInput).toHaveAttribute('aria-invalid', 'true');
    await expect(form.basicTab).toHaveAccessibleName(/has fields to fix|고칠 항목 있음/);

    // A port out of range: focus goes there and its message is in view.
    await form.fillDomain(data.domain_names[0]);
    await form.forwardPortInput.fill('99999');
    await form.saveButton.click();
    await expect(form.forwardPortInput).toBeFocused();
    await expect(form.modal.getByText(/between 1 and 65535|1에서 65535/)).toBeInViewport({ ratio: 1 });

    await form.forwardPortInput.fill('8081');
    await form.save();
    await form.expectClosed();
    expect((await api.getProxyHosts()).find((h) => h.id === host.id)?.forward_port).toBe(8081);
  });

  test('a save sends only what was changed', async ({ page }) => {
    const host = await api.createProxyHost(TestDataFactory.createProxyHost());
    const form = new ProxyHostFormPage(page);
    await page.goto(`/proxy-hosts/${host.id}`);
    await form.expectForm();

    // Somebody else changes the host while this form is open.
    await api.updateProxyHost(host.id, { client_max_body_size: '64m' });

    const sent = page.waitForRequest((r) => r.method() === 'PUT' && new URL(r.url()).pathname === `/api/v1/proxy-hosts/${host.id}`);
    await form.forwardPortInput.fill('8082');
    await form.save();
    const body = (await sent).postDataJSON();
    expect(Object.keys(body).sort()).toEqual(
      ['forward_container_name', 'forward_container_network', 'forward_host', 'forward_port', 'forward_scheme'],
    );
    await form.expectClosed();
    const saved = (await api.getProxyHosts()).find((h) => h.id === host.id);
    expect(saved).toMatchObject({ forward_port: 8082, client_max_body_size: '64m' });
  });
});
