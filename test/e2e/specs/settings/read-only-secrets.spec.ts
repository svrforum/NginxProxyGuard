import { test, expect, type APIRequestContext } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';

const API = process.env.API_URL || 'http://localhost:19080';
const ROLE_VIEWER = '00000000-0000-0000-0000-0000000000a3';

/**
 * Looking is not taking along: a certificate's private key and a backup, which
 * holds every stored secret, need more than a read permission.
 */
test.describe('Secrets and read-only access', () => {
  let api: APIHelper;
  let admin: { Authorization: string };
  let certificate: string;

  test.beforeEach(async ({ request }) => {
    test.setTimeout(120_000);
    api = new APIHelper(request);
    admin = { Authorization: `Bearer ${await api.login()}` };
    const made = await request.post(`${API}/api/v1/certificates`, {
      headers: admin,
      data: { domain_names: [`keys-${Date.now()}.example.com`], provider: 'selfsigned', validity_days: 30 },
    });
    expect(made.status(), await made.text()).toBe(201);
    certificate = (await made.json()).id;
    await expect.poll(async () => (await (await request.get(`${API}/api/v1/certificates/${certificate}`, { headers: admin })).json()).status, { timeout: 60_000 }).toBe('issued');
  });

  test.afterEach(async ({ request }) => {
    await request.delete(`${API}/api/v1/certificates/${certificate}`, { headers: admin });
  });

  /** A token of the signed-in administrator, cut down to the given permissions. */
  async function token(request: APIRequestContext, ...permissions: string[]) {
    const made = await request.post(`${API}/api/v1/api-tokens`, { headers: admin, data: { name: `e2e-secrets-${Date.now()}`, permissions, expires_in: '1d' } });
    expect(made.status(), await made.text()).toBe(201);
    const { token: value, id, api_token } = await made.json();
    return { headers: { Authorization: `Bearer ${value}` }, remove: () => request.delete(`${API}/api/v1/api-tokens/${id ?? api_token?.id}`, { headers: admin }) };
  }

  test('the private key needs certificate:write', async ({ request }) => {
    const reader = await token(request, 'certificate:read');
    const writer = await token(request, 'certificate:read', 'certificate:write');
    const get = (who: { headers: Record<string, string> }, query: string) => request.get(`${API}/api/v1/certificates/${certificate}/download${query}`, { headers: who.headers });
    try {
      for (const query of ['?type=key', '?type=all', '']) {
        expect((await get(reader, query)).status(), `read only${query}`).toBe(403);
        expect((await get(writer, query)).status(), `writer${query}`).toBe(200);
      }
      const chain = await get(reader, '?type=fullchain');
      expect(chain.status()).toBe(200);
      expect(await chain.text()).toMatch(/^-----BEGIN CERTIFICATE-----/);
    } finally {
      await reader.remove();
      await writer.remove();
    }
  });

  test('a backup needs backup:create', async ({ request }) => {
    const backup = await api.createBackup();
    const reader = await token(request, 'backup:read');
    const maker = await token(request, 'backup:read', 'backup:create');
    try {
      await expect.poll(async () => (await api.getBackups()).find((b) => b.id === backup.id)?.status, { timeout: 90_000 }).toBe('completed');
      expect((await request.get(`${API}/api/v1/backups`, { headers: reader.headers })).status()).toBe(200);
      expect((await request.get(`${API}/api/v1/backups/${backup.id}/download`, { headers: reader.headers })).status()).toBe(403);
      expect((await request.get(`${API}/api/v1/backups/${backup.id}/download`, { headers: maker.headers })).status()).toBe(200);
    } finally {
      await reader.remove();
      await maker.remove();
      await api.deleteBackup(backup.id);
    }
  });

  test('a viewer downloads the certificate without its key', async ({ browser, request, baseURL }) => {
    const username = `viewer-${Date.now()}`;
    const [first, next] = ['E2e-First-Pass-12!', 'E2e-Next-Pass-34!'];
    const made = await request.post(`${API}/api/v1/users`, { headers: admin, data: { username, password: first, role_id: ROLE_VIEWER } });
    expect(made.status(), await made.text()).toBe(201);
    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
    try {
      const session = (await (await request.post(`${API}/api/v1/auth/login`, { data: { username, password: first } })).json()).token as string;
      await request.post(`${API}/api/v1/auth/change-password`, {
        headers: { Authorization: `Bearer ${session}` },
        data: { current_password: first, new_password: next, new_password_confirm: next },
      });
      await context.addInitScript((t: string) => {
        localStorage.setItem('npg_token', t);
        localStorage.setItem('npg_language', 'en');
      }, session);
      const page = await context.newPage();
      await page.goto('/certificates/list');
      const file = page.waitForEvent('download');
      await page.getByRole('button', { name: 'Download', exact: true }).first().click();
      expect((await file).suggestedFilename()).toMatch(/_fullchain\.crt$/);
    } finally {
      await context.close();
      await request.delete(`${API}/api/v1/users/${(await made.json()).id}`, { headers: admin });
    }
  });
});
