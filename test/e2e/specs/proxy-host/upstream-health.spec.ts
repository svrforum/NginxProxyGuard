import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTP_PORT } from '../../fixtures/test-data';

/**
 * #452: /upstreams/{id}/health read flags nothing ever wrote, so a pool of dead
 * servers was healthy. It now connects to each server.
 */
test('the health of a load-balanced pool is what its servers do', async ({ request }) => {
  const api = new APIHelper(request);
  await api.login();
  const headers = { Authorization: `Bearer ${await api.getToken()}` };
  const host = await api.createProxyHost({
    domain_names: [TestDataFactory.generateDomain('pool-health')],
    forward_scheme: 'http',
    forward_host: '127.0.0.1',
    forward_port: NGINX_HTTP_PORT,
    enabled: true,
  });
  try {
    const alive = { address: '127.0.0.1', port: NGINX_HTTP_PORT };
    const dead = { address: '127.0.0.1', port: 1 };
    const health = async (servers: object[]) => {
      const saved = await request.put(`/api/v1/proxy-hosts/${host.id}/upstream`, { headers, data: { servers } });
      expect(saved.ok(), await saved.text()).toBeTruthy();
      const res = await request.get(`/api/v1/upstreams/${(await saved.json()).id}/health`, { headers });
      expect(res.ok(), await res.text()).toBeTruthy();
      return res.json();
    };

    const mixed = await health([alive, dead]);
    expect(mixed).toMatchObject({ is_healthy: true, healthy_count: 1, unhealthy_count: 1 });
    expect(mixed.servers.map((s: { is_healthy: boolean }) => s.is_healthy)).toEqual([true, false]);
    expect(Date.now() - Date.parse(mixed.last_check_at), 'checked by this request').toBeLessThan(60_000);

    expect(await health([dead])).toMatchObject({ is_healthy: false, healthy_count: 0, unhealthy_count: 1 });
  } finally {
    await api.cleanupTestHosts();
  }
});
