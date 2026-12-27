import { test, expect } from '@playwright/test';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTP_PORT } from '../../fixtures/test-data';

/**
 * ModSecurity-nginx 1.0.5+ ends a request it refused again in a named location
 * and drops the client's Range. Our block page, the maintenance page and seeking
 * in a cached file have to survive that. (#441)
 */
const API = 'http://127.0.0.1:19080';
const SQLI = '/?q=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20-';
const FILE = Buffer.alloc(100_000, 'npg');

function get(host: string, path: string, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve) => {
    const req = http.request(
      {
        // A connection of its own: when another test saves a host, nginx closes the idle ones.
        host: '127.0.0.1', port: NGINX_HTTP_PORT, path, timeout: 8000, agent: false,
        headers: { Host: host, 'User-Agent': 'Mozilla/5.0', Accept: '*/*', ...headers },
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    // With "close unknown hosts" set, a host nginx has not loaded yet has its connection cut: poll on.
    req.on('error', () => resolve({ status: 0, headers: {}, body: '' }));
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end();
  });
}

test.describe('WAF refusals and our own pages (#441)', () => {
  test.describe.configure({ mode: 'serial' });
  let api: APIHelper;
  let backend: http.Server;
  let port: number;

  test.beforeAll(async () => {
    backend = http.createServer((req, res) => {
      const m = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? '');
      const part = m ? FILE.subarray(Number(m[1]), Number(m[2]) + 1) : FILE;
      res.writeHead(m ? 206 : 200, {
        'Content-Type': 'video/mp4', 'Accept-Ranges': 'bytes', 'Content-Length': part.length,
        ...(m ? { 'Content-Range': `bytes ${m[1]}-${m[2]}/${FILE.length}` } : {}),
      });
      res.end(part);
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
  });
  test.afterEach(async () => {
    await api.cleanupTestHosts();
  });

  function host(extra: Record<string, unknown>) {
    return api.createProxyHost({
      ...TestDataFactory.createProxyHost({ forward_host: '127.0.0.1', forward_port: port }),
      waf_enabled: true, waf_mode: 'blocking', ...extra,
    } as Parameters<APIHelper['createProxyHost']>[0]);
  }

  test('a request the WAF blocks gets the NPG block page; maintenance keeps its own page', async ({ request }) => {
    const h = await host({});
    const domain = h.domain_names[0];
    await expect.poll(async () => (await get(domain, SQLI)).status, { timeout: 15_000 }).toBe(403);
    expect((await get(domain, SQLI)).body).toContain('<title>403 - Nginx Proxy Guard</title>');

    const on = await request.put(`${API}/api/v1/proxy-hosts/${h.id}/maintenance`, {
      headers: { Authorization: `Bearer ${await api.getToken()}` }, data: { enabled: true },
    });
    expect(on.status()).toBe(200);
    await expect.poll(async () => (await get(domain, SQLI)).status, { timeout: 15_000 }).toBe(503);
  });

  test('part of a cached file can still be requested', async () => {
    const domain = (await host({ cache_enabled: true })).domain_names[0];
    await expect.poll(async () => (await get(domain, '/v.mp4')).status, { timeout: 15_000 }).toBe(200);
    await expect.poll(async () => (await get(domain, '/v.mp4')).headers['x-cache-status']).toBe('HIT');
    const part = await get(domain, '/v.mp4', { Range: 'bytes=10-19' });
    expect(part.status).toBe(206);
    expect(part.headers['content-range']).toBe(`bytes 10-19/${FILE.length}`);
    expect(part.body).toBe(FILE.subarray(10, 20).toString());
    // The partial answer was not stored over the whole file.
    expect((await get(domain, '/v.mp4')).body.length).toBe(FILE.length);
  });
});
