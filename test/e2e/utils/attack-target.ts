import { createServer, get } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect } from '@playwright/test';
import type { APIHelper } from './api-helper';
import { TestDataFactory } from './test-data-factory';

/**
 * Runs `run` with the domain of a site that blocks attacks and whose backend
 * answers. The attack test needs both: it reports an attack as blocked only
 * when the site lets a harmless request through first.
 */
export async function withAttackTarget<T>(api: APIHelper, run: (domain: string) => Promise<T>): Promise<T> {
  const backend = createServer((_, res) => res.end('ok'));
  await new Promise<void>((resolve) => backend.listen(0, '127.0.0.1', resolve));
  const host = await api.createProxyHost({
    ...TestDataFactory.createProxyHost({ forward_host: '127.0.0.1', forward_port: (backend.address() as AddressInfo).port }),
    block_exploits: true,
    waf_enabled: true,
    waf_mode: 'blocking',
  });
  const domain = host.domain_names[0];
  try {
    // Workers of the configuration before may take a connection for a moment, and
    // answer 200 with the page for unknown domains: only the backend says ok.
    await expect.poll(() => bodyThroughNginx(domain), { timeout: 30_000 }).toBe('ok');
    return await run(domain);
  } finally {
    await api.deleteProxyHost(host.id).catch(() => {});
    backend.close();
  }
}

const bodyThroughNginx = (domain: string) =>
  new Promise<string>((resolve) => {
    get({ host: '127.0.0.1', port: 18080, path: '/', headers: { Host: domain }, agent: false }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve(body));
    }).on('error', () => resolve(''));
  });
