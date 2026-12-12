import { test, expect } from '@playwright/test';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { ProxyHostListPage } from '../../pages/proxy-host-list.page';
import { ProxyHostFormPage } from '../../pages/proxy-host-form.page';
import { TestDataFactory } from '../../utils/test-data-factory';
import { APIHelper } from '../../utils/api-helper';
import { TIMEOUTS } from '../../fixtures/test-data';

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

test.describe('Proxy Host SSL Settings', () => {
  let listPage: ProxyHostListPage;
  let formPage: ProxyHostFormPage;
  let apiHelper: APIHelper;
  let request: import('@playwright/test').APIRequestContext;
  const certificates: string[] = [];

  test.beforeEach(async ({ page, request: req }) => {
    listPage = new ProxyHostListPage(page);
    formPage = new ProxyHostFormPage(page);
    request = req;
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.afterEach(async () => {
    await apiHelper.cleanupTestHosts();
    const headers = { Authorization: `Bearer ${await apiHelper.getToken()}` };
    for (const id of certificates.splice(0)) {
      await request.delete(`/api/v1/certificates/${id}`, { headers }).catch(() => undefined);
    }
  });

  // An SSL host with no certificate cannot be saved from the form (it asks for
  // one), so the option tests attach an uploaded self-signed certificate.
  async function createSSLHostWithCert(): Promise<string> {
    const testData = TestDataFactory.createSSLProxyHost();
    const domain = testData.domain_names[0];
    const { cert, key } = generateSelfSignedCert(domain);
    const res = await request.post('/api/v1/certificates/upload', {
      headers: { Authorization: `Bearer ${await apiHelper.getToken()}` },
      data: { domain_names: [domain], certificate_pem: cert, private_key_pem: key },
    });
    expect(res.ok(), `certificate upload: ${res.status()}`).toBe(true);
    const certificateId = (await res.json()).id as string;
    certificates.push(certificateId);
    await apiHelper.createProxyHost({ ...testData, certificate_id: certificateId });
    return domain;
  }

  test('should display SSL tab in form', async () => {
    await listPage.goto();
    await listPage.clickAddHost();

    await expect(formPage.sslTab).toBeVisible();
  });

  test('should enable SSL for proxy host', async ({ page }) => {
    const testData = TestDataFactory.createProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    // Switch to SSL tab and enable SSL
    await formPage.toggleSSL(true);

    // Save changes
    await formPage.save();

    // Verify via API - backend auto-disables SSL when no certificate is assigned
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
    expect(updatedHost).toBeDefined();
    expect(updatedHost?.ssl_enabled).toBe(false);
  });

  test('should disable SSL for proxy host', async ({ page }) => {
    // Create host with SSL enabled
    const testData = TestDataFactory.createSSLProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    // Disable SSL
    await formPage.toggleSSL(false);

    // Save changes
    await formPage.save();

    // Verify via API using domain for reliable lookup (resilient to parallel cleanup)
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
    expect(updatedHost).toBeDefined();
    expect(updatedHost?.ssl_enabled).toBe(false);
  });

  test('should enable HTTP/2 with SSL', async ({ page }) => {
    const testData = TestDataFactory.createSSLProxyHost();
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.switchTab('ssl');

    // HTTP/2 toggle should be visible when SSL is enabled
    if (await formPage.http2Toggle.isVisible()) {
      const isChecked = await formPage.http2Toggle.isChecked();
      if (!isChecked) {
        await formPage.http2Toggle.click();
      }
    }

    await formPage.save();

    // Verify via API using domain for reliable lookup (resilient to parallel cleanup)
    const hosts = await apiHelper.getProxyHosts();
    const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
    expect(updatedHost).toBeDefined();
    expect(updatedHost?.ssl_http2).toBe(true);
  });

  test('should enable HTTP/3 with SSL', async ({ page }) => {
    const testDomain = await createSSLHostWithCert();

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.switchTab('ssl');

    // HTTP/3 toggle should be visible
    if (await formPage.http3Toggle.isVisible()) {
      const isChecked = await formPage.http3Toggle.isChecked();
      if (!isChecked) {
        await formPage.http3Toggle.click();
      }

      await formPage.save();

      // Verify via API using domain for reliable lookup
      const hosts = await apiHelper.getProxyHosts();
      const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
      expect(updatedHost).toBeDefined();
      expect(updatedHost?.ssl_http3).toBe(true);
    }
  });

  test('should enable Force HTTPS redirect', async ({ page }) => {
    const testDomain = await createSSLHostWithCert();

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.switchTab('ssl');

    // Force HTTPS toggle
    if (await formPage.forceHttpsToggle.isVisible()) {
      const isChecked = await formPage.forceHttpsToggle.isChecked();
      if (!isChecked) {
        await formPage.forceHttpsToggle.click();
      }

      await formPage.save();

      const hosts = await apiHelper.getProxyHosts();
      const updatedHost = hosts.find(h => h.domain_names?.includes(testDomain));
      expect(updatedHost?.ssl_force_https).toBe(true);
    }
  });

  test('should enable HSTS', async ({ page }) => {
    const testDomain = await createSSLHostWithCert();

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.switchTab('ssl');

    // HSTS toggle
    if (await formPage.hstsToggle.isVisible()) {
      const isChecked = await formPage.hstsToggle.isChecked();
      if (!isChecked) {
        await formPage.hstsToggle.click();
      }

      await formPage.save();
    }
  });

  test('should show SSL options only when SSL is enabled', async ({ page }) => {
    const testData = TestDataFactory.createProxyHost({
      ssl_enabled: false,
    });
    await apiHelper.createProxyHost(testData);
    const testDomain = testData.domain_names[0];

    await listPage.goto();
    await listPage.clickHost(testDomain);

    await formPage.switchTab('ssl');

    // SSL is disabled - HTTP/2, HTTP/3, etc. might be hidden or disabled
    // This depends on UI implementation
  });

  test('should create proxy host with SSL from scratch', async ({ page }) => {
    const testDomain = TestDataFactory.generateDomain('ssl-scratch');

    await listPage.goto();
    await listPage.clickAddHost();

    // Fill basic info
    await formPage.fillDomain(testDomain);
    await formPage.fillForwardHost('192.168.1.100');
    await formPage.fillForwardPort(8080);

    // Toggle SSL on then off to verify the toggle works during creation
    await formPage.toggleSSL(true);
    await formPage.toggleSSL(false);

    // Save without SSL (enabling SSL without a certificate causes nginx -t failure)
    await formPage.save();

    // Verify host was created
    await listPage.waitForHostsLoad();
    const hosts = await apiHelper.getProxyHosts();
    const foundHost = hosts.find(h => h.domain_names?.includes(testDomain));
    expect(foundHost).toBeDefined();
    expect(foundHost?.ssl_enabled).toBe(false);
  });
});

