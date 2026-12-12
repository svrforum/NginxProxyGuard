import { Page, Locator, expect } from '@playwright/test';
import { BasePage } from './base.page';
import { ROUTES, TIMEOUTS } from '../fixtures/test-data';

/**
 * Certificates page object model.
 */
export class CertificatesPage extends BasePage {
  // Sub-navigation
  readonly listTab: Locator;
  readonly historyTab: Locator;
  readonly dnsProvidersTab: Locator;

  // Certificate list
  readonly certificateList: Locator;
  readonly certificateItems: Locator;
  readonly addCertificateButton: Locator;
  readonly emptyState: Locator;

  // Certificate details
  readonly certificateDomain: Locator;
  readonly certificateExpiry: Locator;
  readonly certificateStatus: Locator;

  constructor(page: Page) {
    super(page);

    // Sub-navigation tabs
    this.listTab = this.subPageLink('/certificates/list');
    this.historyTab = this.subPageLink('/certificates/history');
    this.dnsProvidersTab = this.subPageLink('/certificates/dns-providers');

    // Certificate list
    // One list, one row per certificate (CertificateRow).
    this.certificateList = page.locator('main ul').filter({ has: page.getByTestId('certificate-row') }).first();
    this.certificateItems = page.getByTestId('certificate-row');
    this.addCertificateButton = page.locator('button').filter({ hasText: /new certificate|add.*certificate/i }).first();
    this.emptyState = page.locator('text=/no.*certificate|empty|no.*data/i');

    // Certificate details
    // Line one of a row is the domain; line two the status, expiry and provider badges.
    this.certificateDomain = this.certificateItems.locator('span.font-semibold');
    this.certificateExpiry = this.certificateItems.getByText(/^Expires\b/);
    this.certificateStatus = this.certificateItems.getByText(/^(Issued|Pending|Expired|Error|Renewing)$/);
  }

  /**
   * Navigate to certificates list.
   */
  async goto(): Promise<void> {
    await super.goto(ROUTES.certificatesList);
  }

  /**
   * Navigate to certificate history.
   */
  async gotoHistory(): Promise<void> {
    await super.goto(ROUTES.certificatesHistory);
  }

  /**
   * Navigate to DNS providers.
   */
  async gotoDnsProviders(): Promise<void> {
    await super.goto(ROUTES.certificatesDnsProviders);
  }

  /**
   * Get count of certificates.
   */
  async getCertificateCount(): Promise<number> {
    return await this.certificateItems.count();
  }

  /**
   * Click add certificate button.
   */
  async clickAddCertificate(): Promise<void> {
    await this.addCertificateButton.click();
    await this.page.waitForSelector('[class*="modal"], [role="dialog"], .fixed.inset-0', {
      state: 'visible',
      timeout: TIMEOUTS.medium,
    });
  }

  /**
   * Verify page is loaded correctly.
   */
  async expectCertificatesPage(): Promise<void> {
    await expect(this.page).toHaveURL(/\/certificates/);
  }

  /**
   * Switch to list tab.
   */
  async switchToList(): Promise<void> {
    await this.openSubPage('/certificates/list');
  }

  /**
   * Switch to history tab.
   */
  async switchToHistory(): Promise<void> {
    await this.openSubPage('/certificates/history');
  }

  /**
   * Switch to DNS providers tab.
   */
  async switchToDnsProviders(): Promise<void> {
    await this.openSubPage('/certificates/dns-providers');
  }
}
