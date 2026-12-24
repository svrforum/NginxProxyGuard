import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { pollForLog, triggerUntil } from '../../utils/log-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

const API = 'http://127.0.0.1:19080/api/v1';
const PATH = '/e2e-block-path';

/**
 * "Block path" in the log detail takes the path of the request without its
 * query. nginx compares the path alone, so a rule with a query never matches,
 * although the screen says the path is blocked.
 */
test('the log detail blocks the path of a request, whatever its query', async ({ page, request }) => {
  const api = new APIHelper(request);
  await api.login();
  const headers = { Authorization: `Bearer ${await api.getToken()}` };
  const host = await api.createProxyHost({
    domain_names: [TestDataFactory.generateDomain('block-path')],
    forward_scheme: 'http',
    forward_host: '127.0.0.1',
    forward_port: 1,
    enabled: true,
  });
  const domain = host.domain_names[0];

  try {
    await triggerUntil({ host: domain, path: `${PATH}?x=1` }, (r) => r.status === 502, {
      describe: 'the host to answer for its closed backend',
    });
    await pollForLog(api, { host: domain, uriContains: PATH });

    await page.goto(`/logs/access?host=${encodeURIComponent(domain)}`);
    await page.getByRole('row').filter({ hasText: PATH }).first().click();
    const dialog = page.getByRole('dialog', { name: 'Log details' });
    await dialog.getByRole('button', { name: 'Block path' }).click();
    await expect(dialog.getByText(PATH, { exact: true })).toBeVisible();
    await dialog.getByRole('button', { name: 'Block path' }).last().click();
    await expect(dialog.getByText('The path is blocked on this host.')).toBeVisible();

    const saved = await (await request.get(`${API}/proxy-hosts/${host.id}/uri-block`, { headers })).json();
    expect(saved.rules.map((rule: { pattern: string }) => rule.pattern)).toEqual([PATH]);
    await triggerUntil({ host: domain, path: `${PATH}?x=2` }, (r) => r.status === 403, {
      describe: 'the path to be refused with another query',
    });
  } finally {
    await api.cleanupTestHosts();
  }
});
