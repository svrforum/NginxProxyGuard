import { Page, Locator, expect } from '@playwright/test';
import { TIMEOUTS } from '../fixtures/test-data';
import { acceptConfirm } from '../utils/confirm-dialog';

/**
 * Proxy Host Form (modal) page object model.
 * The form is a multi-tab wizard inside a .fixed.inset-0 modal overlay
 * (ModalShell). Tabs are role="tab"; switches are role="switch"; options saved
 * with the form are labelled checkboxes; tri-states are labelled radiogroups.
 * In create mode, "Save/Create" only appears on the last tab; other tabs show "Next".
 * In edit mode, "Save" is always visible.
 */
export class ProxyHostFormPage {
  readonly page: Page;

  // Modal container
  readonly modal: Locator;
  readonly closeButton: Locator;

  // Tabs (role="tab", an icon and the label)
  readonly basicTab: Locator;
  readonly sslTab: Locator;
  readonly securityTab: Locator;
  readonly performanceTab: Locator;
  readonly advancedTab: Locator;
  readonly protectionTab: Locator;

  // Basic tab fields
  readonly domainInput: Locator;
  readonly addDomainButton: Locator;
  readonly domainChips: Locator;
  readonly forwardSchemeSelect: Locator;
  readonly forwardHostInput: Locator;
  readonly forwardPortInput: Locator;
  readonly enabledToggle: Locator;

  // SSL tab fields
  readonly sslEnabledToggle: Locator;
  readonly http2Toggle: Locator;
  readonly http3Toggle: Locator;
  readonly forceHttpsToggle: Locator;
  readonly hstsToggle: Locator;
  readonly certificateSelect: Locator;

  // Security tab fields
  // WAF, GeoIP and Bot Filter are all tri-state (#198): a shared
  // InheritOverrideControl (Inherit / Override / Disable segmented radio). Each
  // feature's radiogroup is named after the feature, so the sibling tri-states
  // (identical radio labels) are told apart by name.
  readonly wafGroup: Locator;
  readonly geoipGroup: Locator;
  readonly botFilterGroup: Locator;
  // WAF mode / paranoia / threshold live in the WAF section (a region named
  // after it), which only renders its inner fields in the Override state.
  readonly wafCard: Locator;

  // Save progress modal
  readonly saveProgressModal: Locator;
  readonly saveProgressSpinner: Locator;
  readonly saveSuccessMessage: Locator;
  readonly saveErrorMessage: Locator;

  constructor(page: Page) {
    this.page = page;

    // Modal container - the fixed overlay
    this.modal = page.locator('.fixed.inset-0').first();
    this.closeButton = this.modal.getByRole('button', { name: /^(close|닫기)$/i }).first();

    // Tabs - scoped to the form modal
    const formArea = page.locator('.fixed.inset-0');
    this.basicTab = formArea.getByRole('tab', { name: /basic/i }).first();
    this.sslTab = formArea.getByRole('tab', { name: /ssl/i }).first();
    this.securityTab = formArea.getByRole('tab', { name: /security/i }).first();
    this.performanceTab = formArea.getByRole('tab', { name: /performance/i }).first();
    this.advancedTab = formArea.getByRole('tab', { name: /advanced/i }).first();
    this.protectionTab = formArea.getByRole('tab', { name: /protection/i }).first();

    // Basic tab fields
    this.domainInput = page.locator('input[placeholder*="domain"], input[placeholder*="example.com"]').first();
    this.addDomainButton = page.locator('button').filter({ hasText: /add.*domain/i }).first();
    // Domains are one text box each (no chips); tags have their own chips.
    this.domainChips = formArea.locator('input[id*="-domain-"]');
    this.forwardSchemeSelect = page.locator('select, [role="combobox"]').filter({ has: page.locator('option:has-text("http"), [role="option"]:has-text("http")') }).first();
    this.forwardHostInput = page.locator('input[placeholder*="192.168"], input[placeholder*="container_name"]').first();
    this.forwardPortInput = page.locator('input[placeholder="80"], input[inputmode="numeric"]').first();
    // The host's on/off switch in the dialog header.
    this.enabledToggle = formArea.getByRole('switch', { name: /^(active|활성)$/i }).first();

    // SSL tab fields. The SSL switch is named, so it never matches the host's
    // on/off switch in the header.
    this.sslEnabledToggle = formArea.getByRole('switch', { name: /SSL Enabled|SSL 활성화/ }).first();
    this.http2Toggle = formArea.getByRole('checkbox', { name: /http\/?2/i }).first();
    this.http3Toggle = formArea.getByRole('checkbox', { name: /http\/?3/i }).first();
    this.forceHttpsToggle = formArea.getByRole('checkbox', { name: /force.*https|redirect/i }).first();
    this.hstsToggle = formArea.getByRole('checkbox', { name: /hsts/i }).first();
    this.certificateSelect = formArea.getByRole('combobox', { name: /certificate|인증서/i }).first();

    // Security tab fields: each tri-state radiogroup carries its feature's
    // (English, in e2e) title as its name.
    const groupFor = (title: string): Locator => formArea.getByRole('radiogroup', { name: title, exact: true });
    this.wafGroup = groupFor('WAF (Web Application Firewall)');
    this.geoipGroup = groupFor('GeoIP Restriction');
    this.botFilterGroup = groupFor('Bot Filter');
    this.wafCard = formArea.getByRole('region', { name: 'WAF (Web Application Firewall)', exact: true });

    // Save progress modal
    this.saveProgressModal = page.getByRole('dialog').filter({ has: page.locator('ol') }).first();
    this.saveProgressSpinner = this.saveProgressModal.locator('[class*="animate-spin"]');
    this.saveSuccessMessage = page.locator('text=/success|saved|created/i');
    this.saveErrorMessage = page.locator('[role="alert"]');
  }

  /**
   * Get the save/create button (scoped to modal).
   */
  get saveButton(): Locator {
    return this.page.locator('.fixed.inset-0 button[type="submit"]').first();
  }

  /**
   * Get the cancel button (scoped to modal).
   */
  get cancelButton(): Locator {
    return this.page.locator('.fixed.inset-0 button').filter({ hasText: /cancel/i }).first();
  }

  /**
   * Get the Next button (scoped to modal, for wizard navigation).
   */
  get nextButton(): Locator {
    return this.page.locator('.fixed.inset-0 button').filter({ hasText: /next/i }).first();
  }

  /**
   * Check if form modal is visible.
   */
  async isVisible(): Promise<boolean> {
    return await this.modal.isVisible();
  }

  /**
   * Wait for form to be visible.
   */
  async waitForForm(): Promise<void> {
    await this.modal.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
  }

  /**
   * Switch to a specific tab. Uses force:true to handle sticky header interception.
   */
  async switchTab(tab: 'basic' | 'ssl' | 'security' | 'performance' | 'advanced' | 'protection'): Promise<void> {
    const tabMap = {
      basic: this.basicTab,
      ssl: this.sslTab,
      security: this.securityTab,
      performance: this.performanceTab,
      advanced: this.advancedTab,
      protection: this.protectionTab,
    };

    const tabButton = tabMap[tab];
    // The form body is lazy-loaded (Suspense): the modal backdrop is visible
    // immediately after open, but the tab bar mounts a few hundred ms later.
    // A bare isVisible() guard fires before the mount and silently no-ops, leaving
    // the form stuck on the Basic tab. Auto-wait for the tab to actually appear.
    await tabButton.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
    await tabButton.click({ force: true });
    await this.page.waitForTimeout(300); // Tab transition
  }

  /**
   * Fill domain name(s).
   */
  async fillDomain(domain: string): Promise<void> {
    const domainInput = this.page.locator('input[placeholder*="example.com"], input[placeholder*="domain"]').first();
    await domainInput.fill(domain);

    // Click add domain button or press Enter
    const addBtn = this.page.locator('button').filter({ hasText: /add.*domain/i }).first();
    if (await addBtn.isVisible()) {
      await addBtn.click();
    } else {
      await domainInput.press('Enter');
    }
  }

  /**
   * Fill forward host (upstream server).
   */
  async fillForwardHost(host: string): Promise<void> {
    const hostInput = this.page.locator('input[placeholder*="192.168"], input[placeholder*="container_name"]').first();
    if (await hostInput.isVisible()) {
      await hostInput.fill(host);
    }
  }

  /**
   * Fill forward port.
   */
  async fillForwardPort(port: number): Promise<void> {
    const portInput = this.page.locator('input[placeholder="80"]').first();
    if (await portInput.isVisible()) {
      await portInput.clear();
      await portInput.fill(port.toString());
    } else {
      // Fallback: find by label
      const portLabel = this.page.locator('text=Forward Port').first();
      const container = portLabel.locator('..');
      const input = container.locator('input').first();
      if (await input.isVisible()) {
        await input.clear();
        await input.fill(port.toString());
      }
    }
  }

  /**
   * Select forward scheme (http/https).
   */
  async selectForwardScheme(scheme: 'http' | 'https'): Promise<void> {
    if (await this.forwardSchemeSelect.isVisible()) {
      await this.forwardSchemeSelect.selectOption(scheme);
    }
  }

  /**
   * Fill basic proxy host configuration.
   */
  async fillBasicConfig(config: {
    domain: string;
    forwardHost: string;
    forwardPort: number;
    forwardScheme?: 'http' | 'https';
  }): Promise<void> {
    await this.switchTab('basic');
    await this.fillDomain(config.domain);
    await this.fillForwardHost(config.forwardHost);
    await this.fillForwardPort(config.forwardPort);
    if (config.forwardScheme) {
      await this.selectForwardScheme(config.forwardScheme);
    }
  }

  /**
   * Enable/disable SSL.
   */
  async toggleSSL(enable: boolean): Promise<void> {
    await this.switchTab('ssl');
    const isEnabled = await this.isSSLEnabled();
    if (isEnabled !== enable) {
      // Use force:true to bypass overlay interception from modal content div
      await this.sslEnabledToggle.click({ force: true });
    }
  }

  /**
   * Check if SSL is enabled.
   */
  async isSSLEnabled(): Promise<boolean> {
    const toggle = this.sslEnabledToggle;
    if (await toggle.isVisible()) {
      return (await toggle.getAttribute('aria-checked')) === 'true';
    }
    return false;
  }

  /**
   * Select a tri-state (#198) mode within a feature's radiogroup by clicking the
   * matching radio of the shared InheritOverrideControl. No-op if already selected.
   */
  private async setTriState(group: Locator, state: 'inherit' | 'override' | 'disable'): Promise<void> {
    const name = state === 'inherit' ? 'Inherit' : state === 'override' ? 'Override' : 'Disable';
    const radio = group.getByRole('radio', { name, exact: true });
    if ((await radio.getAttribute('aria-checked')) !== 'true') {
      await radio.click({ force: true });
    }
  }

  /**
   * Enable/disable WAF via the tri-state control.
   *   enable=true  → "Override" (host runs its own WAF, waf_enabled=true)
   *   enable=false → "Disable"  (WAF off regardless of the global default)
   * "Inherit" is a third state not exercised by these on/off helpers.
   */
  async toggleWAF(enable: boolean): Promise<void> {
    await this.switchTab('security');
    await this.setTriState(this.wafGroup, enable ? 'override' : 'disable');
  }

  /**
   * Set the WAF tri-state directly. `inherit` makes the host follow the global
   * WAF default (#198); `override`/`disable` are the other two states.
   */
  async setWAF(state: 'inherit' | 'override' | 'disable'): Promise<void> {
    await this.switchTab('security');
    await this.setTriState(this.wafGroup, state);
  }

  /**
   * Check if WAF is enabled (i.e. the "Override" state is selected).
   */
  async isWAFEnabled(): Promise<boolean> {
    const radio = this.wafGroup.getByRole('radio', { name: 'Override', exact: true });
    if (await radio.isVisible()) {
      return (await radio.getAttribute('aria-checked')) === 'true';
    }
    return false;
  }

  /**
   * Set WAF mode. The mode cards only render in "Override" state, so switch to
   * Override first, then click the Blocking/Detection label card.
   */
  async setWAFMode(mode: 'blocking' | 'detection'): Promise<void> {
    await this.switchTab('security');
    await this.setTriState(this.wafGroup, 'override');
    const label = mode === 'blocking' ? 'Blocking' : 'Detection';
    await this.wafCard.locator('label').filter({ hasText: label }).first().click({ force: true });
  }

  /**
   * Enable/disable bot filter via the tri-state control.
   *   enable=true  → "Override" (host runs its own bot filter)
   *   enable=false → "Disable"
   */
  async toggleBotFilter(enable: boolean): Promise<void> {
    await this.switchTab('security');
    await this.setTriState(this.botFilterGroup, enable ? 'override' : 'disable');
  }

  /**
   * Enable/disable GeoIP via the tri-state control. Lenient: GeoIP renders a
   * "Not Available" placeholder (no tri-state) when no MaxMind database is
   * configured — as in the e2e environment — so there is nothing to toggle and
   * we no-op, matching the pre-tri-state behaviour.
   */
  async toggleGeoIP(enable: boolean): Promise<void> {
    await this.switchTab('security');
    const override = this.geoipGroup.getByRole('radio', { name: 'Override', exact: true });
    if ((await override.count()) === 0) return;
    await this.setTriState(this.geoipGroup, enable ? 'override' : 'disable');
  }

  /**
   * Save the proxy host configuration.
   * In create mode, navigate to the last tab first (where the Create button appears).
   * In edit mode, the Save button is always visible.
   */
  async save(): Promise<void> {
    // The form body is lazy-loaded; wait for the real footer before probing.
    await this.saveButton.or(this.nextButton).first()
      .waitFor({ state: 'visible', timeout: TIMEOUTS.medium });

    // If save/create button is not visible, we're in create mode on a non-last tab.
    // Click "Next" until we reach the last tab where "Create" appears. Next
    // checks the tab it leaves and stays there with the errors shown, which
    // is where a save of an incomplete form ends.
    let attempts = 0;
    while (!(await this.saveButton.isVisible()) && attempts < 6) {
      const nextBtn = this.nextButton;
      if (await nextBtn.isVisible()) {
        await nextBtn.click();
        await this.page.waitForTimeout(300);
        if (await this.modal.locator('[aria-invalid="true"]').count() > 0) return;
      } else {
        break;
      }
      attempts++;
    }

    // Now click the save/create button
    await this.saveButton.click();

    // Wait for the form modal to close (happens after save progress completes)
    await this.modal.waitFor({ state: 'hidden', timeout: TIMEOUTS.long }).catch(() => null);
  }

  /**
   * Cancel and close the form.
   */
  async cancel({ expectDiscardPrompt }: { expectDiscardPrompt?: boolean } = {}): Promise<void> {
    // A form with unsaved input asks before discarding it (the app's own
    // confirm dialog); an untouched form closes without one. The question is
    // accepted either way, and checked when the caller says which to expect,
    // so a question on an untouched form (or none on an edited one) fails
    // the test.
    const cancelBtn = this.cancelButton;
    if (await cancelBtn.isVisible()) {
      await cancelBtn.click();
    } else {
      await this.closeButton.click();
    }
    // Whichever comes first: the question, or the form simply closing.
    const prompted = await Promise.race([
      this.page.getByTestId('confirm-dialog').waitFor({ state: 'visible', timeout: TIMEOUTS.short }).then(() => true, () => false),
      this.modal.waitFor({ state: 'hidden', timeout: TIMEOUTS.short }).then(() => false, () => false),
    ]);
    if (prompted) await acceptConfirm(this.page);
    await this.modal.waitFor({ state: 'hidden', timeout: TIMEOUTS.short });
    if (expectDiscardPrompt !== undefined) {
      expect(prompted, 'discard prompt on cancel').toBe(expectDiscardPrompt);
    }
  }

  /**
   * Check for validation errors.
   */
  async hasValidationErrors(): Promise<boolean> {
    return await this.validationErrors().count() > 0;
  }

  /** Invalid fields, their error lines, and alerts inside the dialog. */
  private validationErrors(): Locator {
    return this.page.locator('.fixed.inset-0').locator('[aria-invalid="true"], p.text-danger, [role="alert"]');
  }

  /**
   * Get validation error messages.
   */
  async getValidationErrors(): Promise<string[]> {
    return await this.page.locator('.fixed.inset-0').locator('p.text-danger, [role="alert"]').allTextContents();
  }

  /**
   * Verify form is displayed correctly.
   * Note: Save button may not be visible on the first tab in create mode.
   */
  async expectForm(): Promise<void> {
    await expect(this.modal).toBeVisible();
    // `this.modal` (.fixed.inset-0) also matches App.tsx's Suspense *fallback*
    // spinner, which carries no buttons at all — so it goes visible ~250ms before
    // the real form mounts. Bare isVisible() probes fire inside that window and
    // are deterministically false, which is why these tests failed every run and
    // were mistaken for a port conflict. Auto-wait for the footer instead.
    await expect(this.saveButton.or(this.nextButton).first()).toBeVisible({
      timeout: TIMEOUTS.medium,
    });
  }

  /**
   * Verify form is closed.
   */
  async expectClosed(): Promise<void> {
    await expect(this.modal).not.toBeVisible();
  }
}
