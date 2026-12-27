import { test, expect, type APIRequestContext, type Page } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { acceptConfirm, cancelConfirm } from '../../utils/confirm-dialog';

/**
 * The auth providers screen: rows, the form dialog and delete through the
 * row menu. The providers point at documentation addresses (192.0.2.x) and
 * are never attached to a host, so nothing tries to reach them.
 */

// Providers this file makes start with it; the sweep deletes only those.
const PREFIX = 'e2e-authp-';

async function authHeaders(request: APIRequestContext): Promise<Record<string, string>> {
  const api = new APIHelper(request);
  return { Authorization: `Bearer ${await api.getToken()}` };
}

async function createProvider(request: APIRequestContext, name: string, url = 'http://192.0.2.10:9091') {
  const res = await request.post('/api/v1/auth-providers', {
    headers: await authHeaders(request),
    data: { name, type: 'authelia', provider_url: url },
  });
  expect(res.status(), 'POST /api/v1/auth-providers').toBe(201);
  return (await res.json()) as { id: string; name: string };
}

async function providerNames(request: APIRequestContext): Promise<string[]> {
  const res = await request.get('/api/v1/auth-providers', { headers: await authHeaders(request) });
  expect(res.ok()).toBe(true);
  return ((await res.json()).data ?? []).map((p: { name: string }) => p.name);
}

async function sweep(request: APIRequestContext) {
  const headers = await authHeaders(request);
  const res = await request.get('/api/v1/auth-providers', { headers });
  for (const p of (await res.json()).data ?? []) {
    if (p.name.startsWith(PREFIX)) await request.delete(`/api/v1/auth-providers/${p.id}`, { headers });
  }
}

function row(page: Page, name: string) {
  return page.getByTestId('auth-provider-row').filter({ hasText: name });
}

function formDialog(page: Page) {
  return page.getByRole('dialog').filter({ has: page.locator('form') });
}

test.describe('Auth providers screen', () => {
  // The sweep after each test would take the provider of another one along.
  test.describe.configure({ mode: 'serial' });

  test.afterEach(async ({ request }) => {
    await sweep(request);
  });

  test('a row shows the type, the address and the host count; Esc asks before discarding an edit', async ({ page, request }) => {
    const name = `${PREFIX}row-${Date.now()}`;
    await createProvider(request, name);

    await page.goto('/auth-providers');
    const provider = row(page, name);
    await expect(provider).toContainText('Authelia');
    await expect(provider).toContainText('http://192.0.2.10:9091');
    await expect(provider).toContainText(/applied hosts · 0/i);

    await provider.getByRole('button', { name: /^edit$/i }).click();
    const dialog = formDialog(page);
    await expect(dialog).toBeVisible();
    await dialog.locator('input[name="name"]').fill(`${name}-changed`);
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('confirm-dialog')).toContainText(/discard/i);
    await cancelConfirm(page);
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('input[name="name"]')).toHaveValue(`${name}-changed`);
    // Cancel closes without asking and saves nothing.
    await dialog.getByRole('button', { name: /^cancel$/i }).click();
    await expect(dialog).toBeHidden();
    expect(await providerNames(request)).toContain(name);
  });

  test('the form creates a custom provider', async ({ page, request }) => {
    const name = `${PREFIX}custom-${Date.now()}`;
    await page.goto('/auth-providers');
    await page.getByRole('button', { name: /add auth provider/i }).first().click();
    const dialog = formDialog(page);
    await dialog.getByLabel(/^name$/i).fill(name);
    await dialog.getByLabel(/^type$/i).selectOption('custom');
    await dialog.locator('input[name="provider_url"]').fill('http://192.0.2.11:4180');
    await dialog.getByLabel(/verification path|verify path/i).fill('/oauth2/auth');
    await dialog.locator('button[type="submit"]').click();
    await expect(dialog).toBeHidden();
    await expect(row(page, name)).toContainText('Custom (ForwardAuth)');
    expect(await providerNames(request)).toContain(name);
  });

  test('saving the form keeps the headers and paths set through the API', async ({ page, request }) => {
    const name = `${PREFIX}kept-${Date.now()}`;
    const headers = await authHeaders(request);
    const made = await request.post('/api/v1/auth-providers', {
      headers,
      data: {
        name, type: 'custom', provider_url: 'http://192.0.2.10:4180',
        // No signin_mode: nginx uses the redirect then, and the form has to as well.
        config: {
          verify_path: '/oauth2/auth', signin_redirect: '/oauth2/start?rd=$request_uri',
          request_headers: [{ name: 'X-Verify-Key', value: 'demo' }], public_paths: ['/oauth2/'],
        },
      },
    });
    expect(made.status(), await made.text()).toBe(201);
    const { id } = await made.json();

    await page.goto('/auth-providers');
    await row(page, name).getByRole('button', { name: /edit/i }).first().click();
    const dialog = formDialog(page);
    await dialog.getByLabel(/^name$/i).fill(`${name}-b`);
    await dialog.getByRole('button', { name: /^save$/i }).click();
    await expect(dialog).toBeHidden();

    const { config } = await (await request.get(`/api/v1/auth-providers/${id}`, { headers })).json();
    expect(config.public_paths).toEqual(['/oauth2/']);
    expect(config.request_headers.map((h: { name: string }) => h.name)).toEqual(['X-Verify-Key']);
    expect(config.verify_path).toBe('/oauth2/auth');
    expect(config.signin_redirect).toBe('/oauth2/start?rd=$request_uri');
    expect(config.signin_mode).toBe('redirect_template');
  });

  test('delete goes through the row menu and the in-app confirm', async ({ page, request }) => {
    const name = `${PREFIX}delete-${Date.now()}`;
    await createProvider(request, name);

    await page.goto('/auth-providers');
    const provider = row(page, name);
    await provider.getByRole('button', { name: /more actions/i }).click();
    await page.getByRole('menuitem', { name: /^delete$/i }).click();
    await expect(page.getByTestId('confirm-dialog')).toContainText(name);
    await acceptConfirm(page);
    await expect(provider).toHaveCount(0);
    expect(await providerNames(request)).not.toContain(name);
  });
});
