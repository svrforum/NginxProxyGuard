import { createServer, get, type Server } from 'node:http';
import { connect, createServer as createTcpServer, type AddressInfo, type Server as TcpServer } from 'node:net';
import { test, expect } from '@playwright/test';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

const NGINX_PORT = Number(process.env.E2E_PROXY_HTTP_PORT ?? 18080);

/** A request through nginx: which backend answered, and the cookie nginx set. */
const visit = (domain: string, cookie?: string) =>
  new Promise<{ server: string; cookie?: string }>((resolve) => {
    get({ host: '127.0.0.1', port: NGINX_PORT, path: '/', headers: { Host: domain, ...(cookie && { Cookie: cookie }) }, agent: false }, (res) => {
      let body = '';
      res.on('data', (part) => (body += part));
      res.on('end', () => resolve({ server: res.statusCode === 200 ? body : `status ${res.statusCode}`, cookie: res.headers['set-cookie']?.find((c) => c.startsWith('npg_server=')) }));
    }).on('error', () => resolve({ server: 'error' }));
  });

/** A TCP connection from one address: which backend answered. */
const dial = (port: number, from: string) =>
  new Promise<string>((resolve) => {
    let text = '';
    const socket = connect({ host: '127.0.0.1', port, localAddress: from });
    socket.on('data', (part) => (text += part)).on('close', () => resolve(text)).on('error', () => resolve('error'));
  });

const listen = async <T extends Server | TcpServer>(server: T) => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return (server.address() as AddressInfo).port;
};

// #457: a visitor's session lives on one of several backends.
test.describe('Same visitor, same server', () => {
  let api: APIHelper;
  const closing: (Server | TcpServer)[] = [];

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
  });
  test.afterEach(async () => {
    await api.cleanupTestHosts();
    for (const server of closing.splice(0)) server.close();
  });

  test('a cookie keeps a visitor of a web host on one server', async ({ page }) => {
    const servers = ['one', 'two'].map((name) => createServer((_, res) => res.end(name)));
    closing.push(...servers);
    const ports = [await listen(servers[0]), await listen(servers[1])];
    const host = await api.createProxyHost(TestDataFactory.createProxyHost({ forward_host: '127.0.0.1', forward_port: ports[0] }));
    const domain = host.domain_names[0];

    await page.goto(`/proxy-hosts/${host.id}?tab=upstream`);
    for (const [i, port] of ports.entries()) {
      await page.getByRole('button', { name: 'Add server' }).click();
      await page.getByPlaceholder('192.168.0.10 or a server name').nth(i).fill('127.0.0.1');
      await page.getByLabel('Port', { exact: true }).nth(i).fill(String(port));
    }
    await page.getByLabel('Method').selectOption('sticky_cookie');
    await expect(page.getByText('NPG sets a cookie called npg_server')).toBeVisible();
    // The pool has its own Save, above the one of the form.
    await page.getByRole('button', { name: 'Save', exact: true }).first().click();
    await expect(page.getByText('Saved.')).toBeVisible();

    await expect.poll(async () => (await visit(domain)).cookie ?? '', { timeout: 30_000 }).toMatch(/^npg_server=[0-9a-f]{16}; .*httponly.*samesite=lax/i);
    const seen: Record<string, string> = {};
    for (let i = 0; i < 12; i++) {
      const { server, cookie } = await visit(domain);
      seen[server] = cookie!.split(';')[0];
    }
    expect(Object.keys(seen).sort()).toEqual(['one', 'two']);
    for (const [server, cookie] of Object.entries(seen)) {
      for (let i = 0; i < 8; i++) expect((await visit(domain, cookie)).server).toBe(server);
    }
    // A server that is gone does not keep its visitors.
    servers[0].closeAllConnections();
    await new Promise((resolve) => servers[0].close(resolve));
    expect((await visit(domain, seen.one)).server).toBe('two');

    await page.reload();
    await expect(page.getByLabel('Method')).toHaveValue('sticky_cookie');
  });

  test('an address keeps a visitor of a TCP host on one server', async ({ page, request }) => {
    const servers = ['one', 'two'].map((name) => createTcpServer((socket) => { socket.on('error', () => undefined); socket.end(name); }));
    closing.push(...servers);
    const ports = [await listen(servers[0]), await listen(servers[1])];
    const port = 18900 + Math.floor(Math.random() * 90);
    const headers = { Authorization: `Bearer ${await api.getToken()}` };
    const created = await request.post('/api/v1/proxy-hosts', {
      headers,
      data: { domain_names: [`sticky-tcp-${port}`], proxy_type: 'stream', stream_protocol: 'tcp', stream_listen_port: port, forward_scheme: 'tcp', forward_host: '127.0.0.1', forward_port: ports[0], enabled: true },
    });
    expect(created.status()).toBe(201);
    const { id } = await created.json();
    try {
      const pool = { servers: ports.map((p) => ({ address: '127.0.0.1', port: p, weight: 1 })) };
      const cookies = await request.put(`/api/v1/proxy-hosts/${id}/upstream`, { headers, data: { ...pool, load_balance: 'sticky_cookie' } });
      expect(cookies.status()).toBe(400);

      await page.goto(`/proxy-hosts/${id}?tab=upstream`);
      for (const [i, p] of ports.entries()) {
        await page.getByRole('button', { name: 'Add server' }).click();
        await page.getByPlaceholder('192.168.0.10 or a server name').nth(i).fill('127.0.0.1');
        await page.getByLabel('Port', { exact: true }).nth(i).fill(String(p));
      }
      const method = page.getByLabel('Method');
      await expect(method.locator('option[value=sticky_cookie]')).toHaveCount(0);
      await expect(page.getByLabel('Protocol')).toHaveCount(0);
      await method.selectOption('ip_hash');
      await page.getByRole('button', { name: 'Save', exact: true }).first().click();
      await expect(page.getByText('Saved.')).toBeVisible();

      const visitors = Array.from({ length: 24 }, (_, i) => `127.0.1.${i + 1}`);
      // Two rounds agree once the workers of the configuration before are gone.
      await expect(async () => {
        const first = await Promise.all(visitors.map((from) => dial(port, from)));
        const again = await Promise.all(visitors.map((from) => dial(port, from)));
        expect(again).toEqual(first);
        expect([...new Set(first)].sort()).toEqual(['one', 'two']);
      }).toPass({ timeout: 30_000 });
    } finally {
      await api.deleteProxyHost(id).catch(() => undefined);
    }
  });
});
