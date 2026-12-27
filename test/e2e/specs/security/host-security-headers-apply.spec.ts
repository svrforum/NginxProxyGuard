import { test, expect } from '@playwright/test';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { APIHelper } from '../../utils/api-helper';
import { TestDataFactory } from '../../utils/test-data-factory';
import { NGINX_HTTPS_PORT } from '../../fixtures/test-data';

/**
 * #416: a host's security headers are add_header lines in its HTTPS server
 * block. PUT, DELETE and the presets stored the change and answered 200, but
 * the config was not regenerated, so nothing changed on the wire until the
 * host was saved some other way.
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

/**
 * Every value of each response header, lower-cased names. The backend here (the
 * NPG API) sends its own HSTS and X-Frame-Options, and Node keeps only one of a
 * repeated header in res.headers, so read the raw lines.
 */
function headersOf(domain: string): Promise<Record<string, string>> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1', port: NGINX_HTTPS_PORT, path: '/api/v1/health', method: 'GET',
        servername: domain, headers: { Host: domain }, rejectUnauthorized: false, timeout: 8000, agent: false,
      },
      (res) => {
        res.resume();
        const all: Record<string, string> = {};
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          const name = res.rawHeaders[i].toLowerCase();
          all[name] = all[name] ? `${all[name]} | ${res.rawHeaders[i + 1]}` : res.rawHeaders[i + 1];
        }
        resolve(all);
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end();
  });
}

test.describe('Per-host security headers reach nginx (#416)', () => {
  let api: APIHelper;
  let auth: Record<string, string>;
  let certificateId = '';

  test.beforeEach(async ({ request }) => {
    api = new APIHelper(request);
    await api.login();
    auth = { Authorization: `Bearer ${await api.getToken()}` };
  });

  test.afterEach(async ({ request }) => {
    await api.cleanupTestHosts();
    if (certificateId) {
      await request.delete(`${API}/api/v1/certificates/${certificateId}`, { headers: auth });
      certificateId = '';
    }
  });

  test('PUT, preset and DELETE are served without saving the host', async ({ request }) => {
    test.setTimeout(90000);
    const domain = TestDataFactory.generateDomain('sechdr-416');
    const { cert, key } = generateSelfSignedCert(domain);
    const up = await request.post(`${API}/api/v1/certificates/upload`, {
      headers: auth,
      data: { domain_names: [domain], certificate_pem: cert, private_key_pem: key },
    });
    expect(up.ok(), await up.text()).toBeTruthy();
    certificateId = (await up.json()).id;

    const host = await api.createProxyHost({
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 19080,
      enabled: true,
      ssl_enabled: true,
      certificate_id: certificateId,
    });
    const url = `${API}/api/v1/proxy-hosts/${host.id}/security-headers`;

    // A max-age nothing else uses, so it can only come from this host's row.
    const put = await request.put(url, {
      headers: auth,
      data: { enabled: true, hsts_enabled: true, hsts_max_age: 12345, x_frame_options: 'DENY' },
    });
    expect(put.ok(), await put.text()).toBeTruthy();
    // The reload is accepted before the old workers finish, so a request sent
    // at once can still meet them.
    const served = (name: string) => async () => (await headersOf(domain))[name] ?? '';
    await expect.poll(served('strict-transport-security'), { timeout: 10000 }).toContain('max-age=12345');
    expect(await served('x-frame-options')()).toContain('DENY');

    // relaxed sets HSTS to one day.
    const preset = await request.post(`${url}/preset/relaxed`, { headers: auth });
    expect(preset.ok(), await preset.text()).toBeTruthy();
    await expect.poll(served('strict-transport-security'), { timeout: 10000 }).toContain('max-age=86400');

    // Without its row the host falls back to the global policy.
    const del = await request.delete(url, { headers: auth });
    expect(del.status()).toBe(204);
    await expect.poll(served('strict-transport-security'), { timeout: 10000 }).not.toContain('max-age=86400');
  });
});
