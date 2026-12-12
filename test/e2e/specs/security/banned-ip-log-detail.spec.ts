import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { pollForLog, triggerUntil } from '../../utils/log-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * A visitor says they are blocked: the log detail of a request refused for a
 * banned address shows the ban (reason, expiry), lifts it with the banned-IP
 * list's question, and links to that list searched for the address. "Ban this
 * IP" is not offered while the address is banned. The add-ban dialog points
 * out an address the API would refuse at its field.
 */
const API = 'http://127.0.0.1:19080/api/v1';
const BANNED = '192.0.2.207';
const REASON = 'e2e log detail probe';

test.describe.configure({ mode: 'serial' });

test.describe('Banned IP in the log detail', () => {
  let api: APIHelper;
  let headers: Record<string, string>;
  const banIds: string[] = [];

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    headers = { Authorization: `Bearer ${await api.getToken()}` };
  });

  test.afterEach(async ({ request }) => {
    for (const id of banIds.splice(0)) {
      await request.delete(`${API}/banned-ips/${id}`, { headers }).catch(() => undefined);
    }
    await api.cleanupTestHosts();
  });

  test('shows the ban, links to the list and lifts it', async ({ page, request }) => {
    const host = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('ban-detail')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 1,
      enabled: true,
    });
    const domain = host.domain_names[0];
    const res = await request.post(`${API}/banned-ips`, {
      headers,
      data: { ip_address: BANNED, reason: REASON, ban_time: 3600 },
    });
    expect(res.status(), await res.text()).toBe(201);
    banIds.push((await res.json()).id);

    await triggerUntil({ host: domain, path: '/ban-detail', xForwardedFor: BANNED }, (r) => r.status === 403, {
      describe: 'the banned address to be refused',
    });
    await pollForLog(api, { host: domain, expectedBlockReason: 'banned_ip', uriContains: '/ban-detail' });

    const openDetail = async () => {
      await page.goto(`/logs/access?host=${encodeURIComponent(domain)}&client_ip=${BANNED}`);
      await page.getByRole('row').filter({ hasText: '/ban-detail' }).first().click();
      return page.getByRole('dialog', { name: 'Log Details' });
    };

    let dialog = await openDetail();
    await expect(dialog.getByText(REASON)).toBeVisible();
    await expect(dialog.getByText('Global ban')).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Ban this IP' })).toHaveCount(0);

    // The link opens the list on the ban's tab, searched for the address.
    await dialog.getByRole('link', { name: 'View in Banned IPs' }).click();
    await expect(page).toHaveURL(new RegExp(`/waf/banned-ips\\?tab=global&search=${BANNED.replace(/\./g, '\\.')}$`));
    await expect(page.getByRole('dialog', { name: 'Log Details' })).toHaveCount(0);
    await expect(page.getByRole('searchbox', { name: 'Search IP addresses...' })).toHaveValue(BANNED);
    await expect(page.getByRole('button', { name: BANNED })).toBeVisible();

    // Unban from the detail, with the list's question.
    dialog = await openDetail();
    await dialog.getByRole('button', { name: 'Unban' }).click();
    const question = page.getByTestId('confirm-dialog');
    await expect(question).toContainText(`Are you sure you want to unban ${BANNED}`);
    await question.getByTestId('confirm-dialog-accept').click();
    await expect(dialog.getByText(`Unbanned ${BANNED}.`)).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Ban this IP' })).toBeVisible();

    const left = await request.get(`${API}/banned-ips?search=${BANNED}&per_page=50`, { headers });
    const bans = ((await left.json()).data ?? []) as { ip_address: string }[];
    expect(bans.filter((b) => b.ip_address.replace(/\/32$/, '') === BANNED)).toHaveLength(0);
    banIds.splice(0);
  });

  test('a refusal by a range ban says so and links to the whole list', async ({ page, request }) => {
    // A per-host range on this spec's own host, so no other request is refused.
    const host = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('ban-range')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 1,
      enabled: true,
    });
    const domain = host.domain_names[0];
    const client = '203.0.113.210';
    const res = await request.post(`${API}/banned-ips`, {
      headers,
      data: { ip_address: '203.0.113.208/29', reason: 'e2e range ban', ban_time: 3600, proxy_host_id: host.id },
    });
    expect(res.status(), await res.text()).toBe(201);
    banIds.push((await res.json()).id);

    await triggerUntil({ host: domain, path: '/ban-range', xForwardedFor: client }, (r) => r.status === 403, {
      describe: 'the address in the banned range to be refused',
    });
    await pollForLog(api, { host: domain, expectedBlockReason: 'banned_ip', uriContains: '/ban-range' });

    await page.goto(`/logs/access?host=${encodeURIComponent(domain)}&client_ip=${client}`);
    await page.getByRole('row').filter({ hasText: '/ban-range' }).first().click();
    const dialog = page.getByRole('dialog', { name: 'Log Details' });
    await expect(dialog.getByText('No active ban names this address.', { exact: false })).toBeVisible();
    await expect(dialog.getByRole('link', { name: 'View in Banned IPs' })).toHaveAttribute('href', '/waf/banned-ips');
    await expect(dialog.getByRole('button', { name: 'Unban' })).toHaveCount(0);
  });

  test('the add-ban dialog refuses a bad address at its field', async ({ page }) => {
    await page.goto('/waf/banned-ips');
    await page.getByRole('button', { name: 'Add IP Ban' }).first().click();
    const dialog = page.getByRole('dialog', { name: 'Add IP Ban' });
    const ip = dialog.getByRole('textbox', { name: 'IP Address' });
    await ip.fill('300.1.1.1');
    let posted = false;
    page.on('request', (r) => {
      if (r.method() === 'POST' && r.url().includes('/api/v1/banned-ips')) posted = true;
    });
    await dialog.getByRole('button', { name: 'Ban', exact: true }).click();
    await expect(dialog.getByText(/Not an IP address or CIDR range/)).toBeVisible();
    await expect(ip).toHaveAttribute('aria-invalid', 'true');
    await expect(ip).toBeFocused();
    await expect(ip).toHaveValue('300.1.1.1');
    expect(posted).toBe(false);

    // Fixing the address clears the error.
    await ip.fill('192.0.2.0/24');
    await expect(dialog.getByText(/Not an IP address or CIDR range/)).toHaveCount(0);

    // A refusal the server still names a field for lands at that field,
    // translated, not as the raw message under the form. (Answered here, so
    // no ban is created.)
    await page.route('**/api/v1/banned-ips', (route) =>
      route.request().method() === 'POST'
        ? route.fulfill({
            status: 400,
            contentType: 'application/json',
            body: JSON.stringify({ error: 'reason must not contain line breaks or control characters', field: 'reason' }),
          })
        : route.fallback(),
    );
    const reason = dialog.getByRole('textbox', { name: 'Reason' });
    await reason.fill('e2e refused reason');
    await dialog.getByRole('button', { name: 'Ban', exact: true }).click();
    await expect(dialog.getByText('The reason cannot contain line breaks or control characters.')).toBeVisible();
    await expect(reason).toHaveAttribute('aria-invalid', 'true');
    await expect(reason).toBeFocused();
    await expect(dialog.getByText('reason must not contain')).toHaveCount(0);
  });
});
