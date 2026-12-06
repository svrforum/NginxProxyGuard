import { test, expect } from '@playwright/test';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';

/**
 * A clone keeps what decides how the source is protected (#426): following
 * the global WAF, the global geo, header and bot filter defaults turned off,
 * its own Fail2ban jail and its ForwardAuth sign-in.
 */
const API = 'http://127.0.0.1:19080';

function generateSelfSignedCert(domain: string): { cert: string; key: string } {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npg-e2e-cert-'));
  try {
    const keyPath = path.join(tmp, 'key.pem');
    const certPath = path.join(tmp, 'cert.pem');
    execFileSync(
      'openssl',
      ['req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-keyout', keyPath, '-out', certPath,
        '-days', '2', '-subj', `/CN=${domain}`, '-addext', `subjectAltName=DNS:${domain}`],
      { stdio: 'pipe' },
    );
    return { cert: fs.readFileSync(certPath, 'utf8'), key: fs.readFileSync(keyPath, 'utf8') };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test.describe('Clone keeps the protection settings (#426)', () => {
  let api: APIHelper;
  let auth: Record<string, string>;
  const clones: string[] = [];
  const providers: string[] = [];
  const certificates: string[] = [];

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    auth = { Authorization: `Bearer ${await api.getToken()}` };
  });

  test.afterEach(async ({ request }) => {
    for (const id of clones.splice(0)) await api.deleteProxyHost(id).catch(() => undefined);
    await api.cleanupTestHosts();
    for (const id of providers.splice(0)) await request.delete(`${API}/api/v1/auth-providers/${id}`, { headers: auth });
    for (const id of certificates.splice(0)) await request.delete(`${API}/api/v1/certificates/${id}`, { headers: auth });
  });

  async function provider(request: import('@playwright/test').APIRequestContext, type: string) {
    const res = await request.post(`${API}/api/v1/auth-providers`, {
      headers: auth,
      data: {
        name: `clone-426-${type}-${Date.now()}`,
        type,
        provider_url: API,
        timeout_ms: 3000,
        enabled: true,
        config: type === 'custom'
          ? { verify_path: '/api/v1/auth/me', signin_mode: 'redirect_template', signin_redirect: 'https://login.example.com/' }
          : {},
      },
    });
    expect(res.status(), await res.text()).toBe(201);
    const id = (await res.json()).id as string;
    providers.push(id);
    return id;
  }

  test('inheritance flags, the Fail2ban jail and the sign-in come along', async ({ request }) => {
    const providerId = await provider(request, 'custom');
    const source = await api.createProxyHost({
      domain_names: [TestDataFactory.generateDomain('clone-426-src')],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
      waf_enabled: false,
      waf_use_global: true,
      auth_provider_id: providerId,
      auth_bypass_paths: ['/health'],
    });
    const src = `${API}/api/v1/proxy-hosts/${source.id}`;

    // Geo is created with POST, the others with PUT.
    const geo = await request.post(`${src}/geo`, {
      headers: auth,
      data: { mode: 'blacklist', countries: ['KP'], enabled: false, disable_global: true },
    });
    expect(geo.ok(), `geo: ${await geo.text()}`).toBeTruthy();
    for (const [part, data] of [
      ['security-headers', { enabled: false, disable_global: true }],
      ['bot-filter', { enabled: false, disable_global: true }],
      ['fail2ban', { enabled: true, max_retries: 7, find_time: 300, ban_time: 0, use_global: false }],
    ] as const) {
      const res = await request.put(`${src}/${part}`, { headers: auth, data });
      expect(res.ok(), `${part}: ${await res.text()}`).toBeTruthy();
    }

    const res = await request.post(`${src}/clone`, {
      headers: auth,
      data: { domain_names: [TestDataFactory.generateDomain('clone-426-copy')] },
    });
    expect(res.status(), await res.text()).toBe(201);
    const clone = await res.json();
    clones.push(clone.id);
    expect(clone.waf_use_global).toBe(true);
    expect(clone.auth_provider_id).toBe(providerId);
    expect(clone.auth_bypass_paths).toEqual(['/health']);

    const copy = `${API}/api/v1/proxy-hosts/${clone.id}`;
    for (const part of ['geo', 'security-headers', 'bot-filter']) {
      const got = await request.get(`${copy}/${part}`, { headers: auth });
      expect(got.ok(), `${part}: ${await got.text()}`).toBeTruthy();
      expect((await got.json()).disable_global, part).toBe(true);
    }
    const jail = await (await request.get(`${copy}/fail2ban`, { headers: auth })).json();
    expect(jail).toMatchObject({ enabled: true, max_retries: 7, find_time: 300, ban_time: 0, use_global: false });
  });

  test('a sign-in that needs SSL: refused without a certificate, kept with one', async ({ request }) => {
    test.setTimeout(90000);
    const providerId = await provider(request, 'authelia');
    const domain = TestDataFactory.generateDomain('clone-426-sso');
    const { cert, key } = generateSelfSignedCert(domain);
    const up = await request.post(`${API}/api/v1/certificates/upload`, {
      headers: auth,
      data: { domain_names: [domain], certificate_pem: cert, private_key_pem: key },
    });
    expect(up.ok(), await up.text()).toBeTruthy();
    const certificateId = (await up.json()).id as string;
    certificates.push(certificateId);

    const source = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
      ssl_enabled: true,
      certificate_id: certificateId,
      auth_provider_id: providerId,
    });
    const cloneURL = `${API}/api/v1/proxy-hosts/${source.id}/clone`;

    const plainDomain = TestDataFactory.generateDomain('clone-426-plain');
    const refused = await request.post(cloneURL, { headers: auth, data: { domain_names: [plainDomain] } });
    expect(refused.status()).toBe(409);
    expect(await refused.text()).toContain('authelia');
    const left = await request.get(`${API}/api/v1/proxy-hosts?search=${encodeURIComponent(plainDomain)}`, { headers: auth });
    expect((await left.json()).data ?? []).toHaveLength(0);

    const kept = await request.post(cloneURL, {
      headers: auth,
      data: { domain_names: [TestDataFactory.generateDomain('clone-426-ssl')], certificate_id: certificateId },
    });
    expect(kept.status(), await kept.text()).toBe(201);
    const clone = await kept.json();
    clones.push(clone.id);
    expect(clone.ssl_enabled).toBe(true);
    expect(clone.auth_provider_id).toBe(providerId);

    // A new certificate: the sign-in is attached once the clone has SSL.
    const fresh = await request.post(cloneURL, {
      headers: auth,
      data: { domain_names: [TestDataFactory.generateDomain('clone-426-new')], cert_provider: 'selfsigned' },
    });
    expect(fresh.status(), await fresh.text()).toBe(201);
    const issued = await fresh.json();
    clones.push(issued.id);
    if (issued.certificate_id) certificates.push(issued.certificate_id);
    expect(issued).toMatchObject({ enabled: true, ssl_enabled: true, auth_provider_id: providerId });
  });
});
