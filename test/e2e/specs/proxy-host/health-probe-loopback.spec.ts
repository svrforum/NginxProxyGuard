import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { API_ENDPOINTS } from '../../fixtures/test-data';

/**
 * #408: a loopback forward host is the machine nginx runs on (host network
 * mode). The list's health dot used to dial it from the API container, which
 * reached the API itself, so a live backend read as offline. And the config
 * test only tried the domain's public address, which fails without NAT
 * loopback or for a LAN-only name.
 *
 * 19080 is the E2E API's port on the host: something listens there for nginx,
 * nothing does inside the API container.
 */
test.describe('Health probe from the nginx side (#408)', () => {
  let api: APIHelper;

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });

  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  test('a loopback backend nginx can reach is online, a dead one offline', async ({ request }) => {
    const headers = { Authorization: `Bearer ${await api.getToken()}` };
    const live = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('probe-loopback')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });
    const dead = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('probe-dead')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 1,
      enabled: true,
    });

    const probe = async (id: string) => {
      const res = await request.post(`/api/v1/test/proxy-host/${id}`, { headers });
      expect(res.ok()).toBeTruthy();
      return res.json();
    };
    const liveResult = await probe(live.id);
    expect(liveResult.status, JSON.stringify(liveResult)).toBe('ok');
    expect(liveResult.status_code).toBeGreaterThan(0);
    expect((await probe(dead.id)).status).toBe('error');
  });

  test('the config test asks nginx when the public address is out of reach', async ({ request }) => {
    const headers = { Authorization: `Bearer ${await api.getToken()}` };
    // .example.local never resolves, like a LAN-only name.
    const domain = TestDataFactory.generateDomain('probe-direct');
    const host = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
    });

    const res = await request.post(`${API_ENDPOINTS.proxyHosts}/${host.id}/test`, { headers });
    expect(res.ok()).toBeTruthy();
    const result = await res.json();
    expect(result.via_nginx, JSON.stringify(result)).toBe(true);
    expect(result.success).toBe(true);
    expect(result.error ?? '').toBe('');
    // The resolver's wording varies ("no such host", "server misbehaving").
    expect(result.public_url_error).toContain(domain);
  });
});
