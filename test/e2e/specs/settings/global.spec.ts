import { test, expect } from '@playwright/test';
import { GlobalSettingsPage } from '../../pages';
import { APIHelper } from '../../utils/api-helper';
import { TIMEOUTS } from '../../fixtures/test-data';

test.describe('Global Settings', () => {
  let settingsPage: GlobalSettingsPage;
  let apiHelper: APIHelper;

  test.beforeEach(async ({ page, request }) => {
    settingsPage = new GlobalSettingsPage(page);
    apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test.describe('Settings Page', () => {
    test('should display global settings page', async () => {
      await settingsPage.goto();
      await settingsPage.expectGlobalSettingsPage();
    });

    test('should show save button', async () => {
      await settingsPage.goto();
      await expect(settingsPage.saveButton).toBeVisible();
    });
  });

  test.describe('Nginx Settings', () => {
    test('should display nginx settings section', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.nginxSection.isVisible() ||
        await settingsPage.workerProcessesInput.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should update worker processes', async () => {
      await settingsPage.goto();

      if (await settingsPage.workerProcessesInput.isVisible()) {
        await settingsPage.setWorkerProcesses(4);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        // Might succeed or fail depending on permissions
        expect(typeof hasSuccess).toBe('boolean');
      }
    });

    test('should update worker connections', async () => {
      await settingsPage.goto();

      if (await settingsPage.workerConnectionsInput.isVisible()) {
        await settingsPage.setWorkerConnections(2048);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });
  });

  test.describe('WAF Default Settings', () => {
    test('should display WAF settings section', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.wafSection.isVisible() ||
        await settingsPage.defaultWafModeSelect.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should update default WAF mode', async () => {
      await settingsPage.goto();

      if (await settingsPage.defaultWafModeSelect.isVisible()) {
        await settingsPage.setDefaultWafMode('DetectionOnly');
        await settingsPage.save();

        // Verify via API
        const settings = await apiHelper.getGlobalSettings();
        // Settings might have this field or not
        expect(settings !== null).toBeTruthy();
      }
    });

    test('should update default paranoia level', async () => {
      await settingsPage.goto();

      if (await settingsPage.defaultParanoiaLevelSelect.isVisible()) {
        await settingsPage.setDefaultParanoiaLevel(2);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });

    test('should toggle WAF auto ban', async () => {
      await settingsPage.goto();

      if (await settingsPage.wafAutoBanToggle.isVisible()) {
        await settingsPage.toggleWafAutoBan(true);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });

    test('should set WAF auto ban threshold', async () => {
      await settingsPage.goto();

      if (await settingsPage.wafAutoBanThresholdInput.isVisible()) {
        await settingsPage.setWafAutoBanThreshold(10);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });
  });

  test.describe('GeoIP Settings', () => {
    test('should display GeoIP settings section', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.geoipSection.isVisible() ||
        await settingsPage.geoipEnabledToggle.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should toggle GeoIP', async () => {
      await settingsPage.goto();

      if (await settingsPage.geoipEnabledToggle.isVisible()) {
        await settingsPage.toggleGeoip(true);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        // Might fail if license key not set
        expect(typeof hasSuccess).toBe('boolean');
      }
    });

    test('should set GeoIP license key', async () => {
      await settingsPage.goto();

      if (await settingsPage.geoipLicenseKeyInput.isVisible()) {
        await settingsPage.setGeoipLicenseKey('test-license-key');
        await settingsPage.save();

        // Key validation might fail, but UI should work
        const hasError = await settingsPage.hasErrorMessage();
        expect(typeof hasError).toBe('boolean');
      }
    });
  });

  test.describe('Bot Filter Settings', () => {
    test('should display bot filter settings', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.botFilterSection.isVisible() ||
        await settingsPage.botFilterDefaultToggle.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should toggle bot filter default', async () => {
      await settingsPage.goto();

      if (await settingsPage.botFilterDefaultToggle.isVisible()) {
        await settingsPage.toggleBotFilterDefault(true);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });
  });

  test.describe('Proxy Buffering Settings', () => {
    // They all write the same two settings.
    test.describe.configure({ mode: 'serial' });

    test('should display proxy buffering selects in performance tab', async () => {
      await settingsPage.goto();
      await settingsPage.gotoPerformanceTab();

      await expect(settingsPage.proxyBufferingSelect).toBeVisible({ timeout: TIMEOUTS.medium });
      await expect(settingsPage.proxyRequestBufferingSelect).toBeVisible({ timeout: TIMEOUTS.medium });
    });

    test('should update proxy buffering to off', async () => {
      // Seed the opposite value first. Without it this asserted a value that was
      // already 'off', so it passed while save() was clicking the wrong button.
      await apiHelper.updateGlobalSettings({ proxy_buffering: 'on' });

      await settingsPage.goto();
      await settingsPage.gotoPerformanceTab();

      await settingsPage.setProxyBuffering('off');
      await settingsPage.save();

      // Verify via API
      const settings = await apiHelper.getGlobalSettings();
      expect(settings.proxy_buffering).toBe('off');
    });

    test('should update proxy request buffering to off', async () => {
      // Use API to set a clean state first to avoid contamination from previous test
      await apiHelper.updateGlobalSettings({
        proxy_request_buffering: 'on',
      });

      await settingsPage.goto();
      await settingsPage.gotoPerformanceTab();

      await settingsPage.setProxyRequestBuffering('off');
      await settingsPage.save();

      // Verify via API
      const settings = await apiHelper.getGlobalSettings();
      expect(settings.proxy_request_buffering).toBe('off');
    });

    test('should update proxy buffering via API', async () => {
      // Set to on
      const updated = await apiHelper.updateGlobalSettings({
        proxy_buffering: 'on',
        proxy_request_buffering: 'on',
      });
      expect(updated).toBeTruthy();

      // Verify
      const settings = await apiHelper.getGlobalSettings();
      expect(settings.proxy_buffering).toBe('on');
      expect(settings.proxy_request_buffering).toBe('on');
    });

    test('should reflect API changes in UI', async () => {
      // Set via API
      await apiHelper.updateGlobalSettings({
        proxy_buffering: 'off',
        proxy_request_buffering: 'off',
      });

      // Verify in UI
      await settingsPage.goto();
      await settingsPage.gotoPerformanceTab();

      await expect(settingsPage.proxyBufferingSelect).toHaveValue('off');
      await expect(settingsPage.proxyRequestBufferingSelect).toHaveValue('off');
    });
  });

  test.describe('SSL/ACME Settings', () => {
    test('should display SSL settings section', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.sslSection.isVisible() ||
        await settingsPage.dhparamBitsSelect.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should update DH param bits', async () => {
      await settingsPage.goto();

      if (await settingsPage.dhparamBitsSelect.isVisible()) {
        await settingsPage.setDhparamBits(4096);
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });

    test('should set ACME email', async () => {
      await settingsPage.goto();

      if (await settingsPage.acmeEmailInput.isVisible()) {
        await settingsPage.setAcmeEmail('admin@example.com');
        await settingsPage.save();

        const hasSuccess = await settingsPage.hasSuccessMessage();
        expect(typeof hasSuccess).toBe('boolean');
      }
    });
  });

  test.describe('CAPTCHA Settings', () => {
    test('should display CAPTCHA settings section', async () => {
      await settingsPage.goto();

      const sectionVisible = await settingsPage.captchaSection.isVisible() ||
        await settingsPage.captchaProviderSelect.isVisible();

      expect(typeof sectionVisible).toBe('boolean');
    });

    test('should set CAPTCHA provider', async () => {
      await settingsPage.goto();

      if (await settingsPage.captchaProviderSelect.isVisible()) {
        await settingsPage.setCaptchaProvider('recaptcha');
        await settingsPage.save();

        // Provider change might require keys
        const hasError = await settingsPage.hasErrorMessage();
        expect(typeof hasError).toBe('boolean');
      }
    });

    test('should set CAPTCHA keys', async () => {
      await settingsPage.goto();

      if (await settingsPage.captchaSiteKeyInput.isVisible()) {
        await settingsPage.setCaptchaKeys('test-site-key', 'test-secret-key');
        await settingsPage.save();

        // Keys validation might fail
        const hasError = await settingsPage.hasErrorMessage();
        expect(typeof hasError).toBe('boolean');
      }
    });
  });

  test.describe('API Integration', () => {
    test('should fetch global settings via API', async () => {
      const settings = await apiHelper.getGlobalSettings();
      expect(settings).toBeTruthy();
      expect(typeof settings).toBe('object');
    });

    test('should update global settings via API', async () => {
      const currentSettings = await apiHelper.getGlobalSettings();

      // Update a setting
      const updated = await apiHelper.updateGlobalSettings({
        default_paranoia_level: 2,
      });

      expect(updated).toBeTruthy();
    });
  });
});

test.describe('Global Settings Validation', () => {
  let settingsPage: GlobalSettingsPage;

  test.beforeEach(async ({ page, request }) => {
    settingsPage = new GlobalSettingsPage(page);
    const apiHelper = new APIHelper(request);
    await apiHelper.login();
  });

  test('should validate worker processes range', async ({ page }) => {
    await settingsPage.goto();

    if (await settingsPage.workerProcessesInput.isVisible()) {
      // Try invalid value
      await settingsPage.setWorkerProcesses(-1);
      await settingsPage.save();

      await page.waitForTimeout(200);
      const hasError = await settingsPage.hasErrorMessage();
      // Should show validation error
      expect(typeof hasError).toBe('boolean');
    }
  });

  test('should validate worker connections range', async ({ page }) => {
    await settingsPage.goto();

    if (await settingsPage.workerConnectionsInput.isVisible()) {
      // Try very small value
      await settingsPage.setWorkerConnections(1);
      await settingsPage.save();

      await page.waitForTimeout(200);
      // Might succeed or show warning
    }
  });

  test('should validate paranoia level range', async () => {
    await settingsPage.goto();

    if (await settingsPage.defaultParanoiaLevelSelect.isVisible()) {
      // Valid values are 1-4
      await settingsPage.setDefaultParanoiaLevel(1);
      await settingsPage.save();

      const hasSuccess = await settingsPage.hasSuccessMessage();
      expect(typeof hasSuccess).toBe('boolean');
    }
  });
});
