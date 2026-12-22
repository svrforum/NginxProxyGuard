import { test, expect } from '@playwright/test';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTP_PORT } from '../../fixtures/test-data';

/**
 * A ban in the list has to be a ban in nginx: again after an earlier one ran
 * out, for as long as it was set for, and on stream hosts too.
 */
const API = 'http://127.0.0.1:19080/api/v1';
const STREAM_PORT = 18791;

interface Target { port?: number; from?: string; client?: string }

/** The response body, or '' when the connection was refused or cut. */
function get(host: string, path: string, { port = NGINX_HTTP_PORT, from, client }: Target = {}) {
  return new Promise<string>((resolve) => {
    const req = http.request(
      {
        host: '127.0.0.1', port, path, timeout: 8000, agent: false, localAddress: from,
        headers: { Host: host, 'User-Agent': 'Mozilla/5.0', ...(client ? { 'X-Forwarded-For': client } : {}) },
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve(body));
        res.on('error', () => resolve(''));
      },
    );
    req.on('error', () => resolve(''));
    req.on('timeout', () => req.destroy());
    req.end();
  });
}

test.describe('Bans reach nginx', () => {
  let api: APIHelper;
  let backend: http.Server;
  let port: number;
  let auth: { Authorization: string };

  test.beforeAll(async () => {
    backend = http.createServer((req, res) => {
      res.writeHead(req.url === '/fail' ? 500 : 200);
      res.end('backend');
    });
    await new Promise<void>((r) => backend.listen(0, '127.0.0.1', r));
    port = (backend.address() as AddressInfo).port;
  });
  test.afterAll(() => {
    backend.close();
  });
  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    auth = { Authorization: `Bearer ${await api.getToken()}` };
  });
  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  const host = (extra: Record<string, unknown> = {}) =>
    api.createProxyHost({
      ...TestDataFactory.createProxyHost({ forward_host: '127.0.0.1', forward_port: port }), ...extra,
    } as Parameters<APIHelper['createProxyHost']>[0]);

  test('fail2ban bans an address again after its first ban ran out', async ({ request }) => {
    test.setTimeout(300_000);
    const h = await host();
    const domain = h.domain_names[0];
    const client = `198.51.100.${1 + Math.floor(Math.random() * 250)}`;
    const saved = await request.put(`${API}/proxy-hosts/${h.id}/fail2ban`, {
      headers: auth,
      data: { enabled: true, max_retries: 3, find_time: 60, ban_time: 15, fail_codes: '500', action: 'block', use_global: false },
    });
    expect(saved.ok()).toBe(true);

    // The service reads the host's settings every 30 seconds.
    const attack = async () => {
      for (let i = 0; i < 4; i++) await get(domain, '/fail', { client });
      return get(domain, '/', { client });
    };
    await expect.poll(attack, { timeout: 90_000, intervals: [3000] }).not.toBe('backend');
    await expect.poll(() => get(domain, '/', { client }), { timeout: 120_000, intervals: [3000] }).toBe('backend');
    await expect.poll(attack, { timeout: 60_000, intervals: [3000] }).not.toBe('backend');
  });

  test('a manual ban on one host ends when its time is up', async ({ request }) => {
    test.setTimeout(240_000);
    const h = await host();
    const client = '198.51.100.251';
    const ban = await request.post(`${API}/banned-ips`, {
      headers: auth, data: { proxy_host_id: h.id, ip_address: client, reason: 'e2e', ban_time: 15 },
    });
    expect(ban.ok()).toBe(true);
    await expect.poll(() => get(h.domain_names[0], '/', { client }), { timeout: 30_000 }).not.toBe('backend');
    await expect.poll(() => get(h.domain_names[0], '/', { client }), { timeout: 150_000, intervals: [3000] }).toBe('backend');
  });

  test('a global ban holds on a stream host', async ({ request }) => {
    test.setTimeout(180_000);
    await host({ proxy_type: 'stream', stream_listen_port: STREAM_PORT, stream_protocol: 'tcp' });
    const banned = { port: STREAM_PORT, from: '127.0.0.3' };
    await expect.poll(() => get('x', '/', banned), { timeout: 30_000 }).toBe('backend');
    const ban = await request.post(`${API}/banned-ips`, {
      headers: auth, data: { ip_address: banned.from, reason: 'e2e', ban_time: 0 },
    });
    expect(ban.ok()).toBe(true);
    try {
      await expect.poll(() => get('x', '/', banned), { timeout: 60_000 }).toBe('');
      expect(await get('x', '/', { port: STREAM_PORT })).toBe('backend');
    } finally {
      await request.delete(`${API}/banned-ips/${(await ban.json()).id}`, { headers: auth });
    }
  });

  test('a host and its wildcard are served side by side', async () => {
    const h = await host();
    const domain = h.domain_names[0];
    await host({ domain_names: [`*.${domain}`] });
    await expect.poll(() => get(domain, '/'), { timeout: 30_000 }).toBe('backend');
    await expect.poll(() => get(`sub.${domain}`, '/'), { timeout: 30_000 }).toBe('backend');
  });
});
