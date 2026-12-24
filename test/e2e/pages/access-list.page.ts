import { Page, Locator, expect } from '@playwright/test';
import { BasePage } from './base.page';
import { ROUTES, TIMEOUTS } from '../fixtures/test-data';
import { acceptConfirm } from '../utils/confirm-dialog';

/**
 * Access List management page object model.
 */
export class AccessListPage extends BasePage {
  // Page elements
  readonly pageTitle: Locator;
  readonly addListButton: Locator;
  readonly searchInput: Locator;

  // List display
  readonly accessLists: Locator;
  readonly accessListItems: Locator;
  readonly emptyState: Locator;
  readonly loadingState: Locator;

  // Form modal elements
  readonly modal: Locator;
  readonly nameInput: Locator;
  readonly saveButton: Locator;
  readonly cancelButton: Locator;

  // IP management
  readonly allowedIpsSection: Locator;
  readonly deniedIpsSection: Locator;
  readonly addAllowedIpButton: Locator;
  readonly addDeniedIpButton: Locator;
  readonly ipInput: Locator;
  readonly ipChips: Locator;

  // Status messages
  readonly successMessage: Locator;
  readonly errorMessage: Locator;

  constructor(page: Page) {
    super(page);

    // Page elements
    this.pageTitle = page.locator('h1, h2').filter({ hasText: /access.*list/i }).first();
    this.addListButton = page.getByRole('button', { name: /add access list|접근 목록 추가/i }).first();
    this.searchInput = page.locator('input[type="search"], input[placeholder*="search"]');

    // List display: one card of rows, each an <li data-testid="access-list-row">.
    this.accessLists = page.getByRole('list', { name: /access lists|접근 목록/i });
    this.accessListItems = page.locator('[data-testid="access-list-row"]');
    this.emptyState = page.locator('text=/no access lists configured|no.*access.*list/i');
    this.loadingState = page.locator('.animate-spin, .animate-pulse');

    // Form modal
    // The form dialog (the in-app confirm dialog has no <form>).
    this.modal = page.getByRole('dialog').filter({ has: page.locator('form') });
    this.nameInput = this.modal.locator('input[name="name"]');
    this.saveButton = this.modal.locator('button[type="submit"]');
    this.cancelButton = this.modal.getByRole('button', { name: /^(cancel|취소)$/i });

    // IP management
    this.allowedIpsSection = page.locator('section, div').filter({ hasText: /allowed|whitelist/i }).first();
    this.deniedIpsSection = page.locator('section, div').filter({ hasText: /denied|blacklist|blocked/i }).first();
    this.addAllowedIpButton = page.locator('button').filter({ hasText: /add.*allow|allow.*ip/i }).first();
    this.addDeniedIpButton = page.locator('button').filter({ hasText: /add.*deny|deny.*ip|block/i }).first();
    this.ipInput = page.locator('input[placeholder*="IP"], input[name*="ip"]').first();
    this.ipChips = page.locator('[class*="chip"], [class*="tag"], .bg-slate-100, .bg-green-100, .bg-red-100');

    // Status messages
    this.successMessage = page.locator('text=/success|saved|created/i');
    this.errorMessage = this.modal.locator('[role="alert"], [aria-invalid="true"]');
  }

  /**
   * Navigate to access lists page.
   */
  async goto(): Promise<void> {
    await super.goto(ROUTES.accessLists);
    await this.waitForLoad();
  }

  /**
   * Wait for page to load.
   */
  async waitForLoad(): Promise<void> {
    await this.page.waitForLoadState('networkidle');
    await Promise.race([
      this.accessListItems.first().waitFor({ state: 'visible', timeout: TIMEOUTS.medium }).catch(() => null),
      this.emptyState.waitFor({ state: 'visible', timeout: TIMEOUTS.medium }).catch(() => null),
      this.addListButton.waitFor({ state: 'visible', timeout: TIMEOUTS.medium }),
    ]);
  }

  /**
   * Click add list button.
   */
  async clickAddList(): Promise<void> {
    await this.addListButton.click();
    await this.modal.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
  }

  /**
   * Get count of access lists.
   */
  async getListCount(): Promise<number> {
    return await this.accessListItems.count();
  }

  /**
   * Get list by name.
   */
  getListByName(name: string): Locator {
    return this.accessListItems.filter({ hasText: name }).first();
  }

  /**
   * Open a list's card: its rules and domains sit in a collapsed panel.
   */
  async expandList(name: string): Promise<void> {
    const toggle = this.getListByName(name).locator('button[aria-expanded]').first();
    await expect(toggle).toBeVisible({ timeout: TIMEOUTS.medium });
    if ((await toggle.getAttribute('aria-expanded')) !== 'true') {
      await toggle.click();
    }
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  }

  /**
   * A domain entry in a list's card (#320). Its state pill carries data-status.
   */
  dnsEntry(listName: string, hostname: string): Locator {
    return this.getListByName(listName).locator(`li[data-testid="dns-entry"][data-hostname="${hostname}"]`);
  }

  /**
   * The read-only rows of the open form that an older version saved with a name in the address.
   */
  legacyRules(): Locator {
    return this.page.locator('[role="dialog"] li[data-testid="legacy-rule"]');
  }

  /**
   * Click "Move to domain" on the legacy row of the open form that holds address.
   */
  async moveLegacyRuleToDomain(address: string): Promise<void> {
    await this.legacyRules()
      .filter({ hasText: address })
      .getByRole('button', { name: /move to domain|도메인으로 옮기기/i })
      .click();
  }

  /**
   * Fill list name (clears existing value first).
   */
  async fillName(name: string): Promise<void> {
    await this.nameInput.clear();
    await this.nameInput.fill(name);
  }

  /**
   * Add an access rule item (the form uses a list of directive+address items).
   * Each item has a select (allow/deny), an address input, and a description input.
   */
  private async addRuleItem(directive: 'allow' | 'deny', ip: string): Promise<void> {
    // Each rule row: allow/deny select, the address (first text input), a description.
    const ruleRows = this.modal.locator('[data-testid="access-rule-row"]');

    // Find the last empty row or add a new one
    let targetRow = ruleRows.last();
    const lastAddress = await targetRow.locator('input[type="text"]').first().inputValue().catch(() => '');

    if (lastAddress.trim() !== '') {
      // All rows are filled: add one.
      const count = await ruleRows.count();
      await this.modal.getByRole('button', { name: /add rule|규칙 추가/i }).click();
      await expect(ruleRows).toHaveCount(count + 1);
      targetRow = ruleRows.last();
    }

    // Set directive
    const select = targetRow.locator('select').first();
    await select.selectOption(directive);

    // Set IP address (first text input in the row)
    const addressInput = targetRow.locator('input[type="text"]').first();
    await addressInput.fill(ip);
    await this.page.waitForTimeout(100);
  }

  /**
   * Add an allowed IP address.
   */
  async addAllowedIp(ip: string): Promise<void> {
    await this.addRuleItem('allow', ip);
  }

  /**
   * Add multiple allowed IP addresses.
   */
  async addAllowedIps(ips: string[]): Promise<void> {
    for (const ip of ips) {
      await this.addAllowedIp(ip);
    }
  }

  /**
   * Add a denied IP address.
   */
  async addDeniedIp(ip: string): Promise<void> {
    await this.addRuleItem('deny', ip);
  }

  /**
   * Add multiple denied IP addresses.
   */
  async addDeniedIps(ips: string[]): Promise<void> {
    for (const ip of ips) {
      await this.addDeniedIp(ip);
    }
  }

  /**
   * Create a new access list.
   */
  async createList(config: {
    name: string;
    allowedIps?: string[];
    deniedIps?: string[];
  }): Promise<void> {
    await this.clickAddList();
    await this.fillName(config.name);

    if (config.allowedIps?.length) {
      await this.addAllowedIps(config.allowedIps);
    }

    if (config.deniedIps?.length) {
      await this.addDeniedIps(config.deniedIps);
    }

    await this.save();
  }

  /**
   * Save the form.
   */
  async save(): Promise<void> {
    await this.saveButton.click();
    await Promise.race([
      this.modal.waitFor({ state: 'hidden', timeout: TIMEOUTS.long }),
      this.errorMessage.waitFor({ state: 'visible', timeout: TIMEOUTS.long }),
    ]).catch(() => null);
    // Wait for React Query to refetch the list after modal closes
    await this.page.waitForLoadState('networkidle');
    // Extra wait for list to re-render with new data
    await this.page.waitForTimeout(500);
  }

  /**
   * Cancel and close the form.
   */
  async cancel(): Promise<void> {
    if (await this.cancelButton.isVisible()) {
      await this.cancelButton.click();
    }
    await this.modal.waitFor({ state: 'hidden', timeout: TIMEOUTS.short });
  }

  /**
   * Click on list to edit: the row's Edit button (icon and word on a wide row, the named icon on a narrow one).
   */
  async clickList(name: string): Promise<void> {
    await this.getListByName(name).getByRole('button', { name: /^(edit|수정)$/i }).click();
    await this.modal.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
  }

  /**
   * Delete an access list: the row menu's Delete, then the in-app confirm dialog.
   */
  async deleteList(name: string): Promise<void> {
    const list = this.getListByName(name);
    await list.getByRole('button', { name: /more actions|더 보기/i }).click();
    await this.page.getByRole('menuitem', { name: /^(delete|삭제)$/i }).click();
    await acceptConfirm(this.page);
    await expect(list).toHaveCount(0, { timeout: TIMEOUTS.medium });
    await this.waitForLoad();
  }

  /**
   * Check if list exists.
   */
  async listExists(name: string): Promise<boolean> {
    return await this.getListByName(name).isVisible();
  }

  /**
   * Get IP count for a list.
   */
  async getListIpCount(name: string): Promise<{ allowed: number; denied: number }> {
    const list = this.getListByName(name);
    const allowedText = await list.locator('text=/\\d+.*allow/i').textContent().catch(() => '0');
    const deniedText = await list.locator('text=/\\d+.*deny|block/i').textContent().catch(() => '0');

    return {
      allowed: parseInt(allowedText?.match(/\d+/)?.[0] || '0', 10),
      denied: parseInt(deniedText?.match(/\d+/)?.[0] || '0', 10),
    };
  }

  /**
   * Check for validation errors.
   */
  async hasValidationErrors(): Promise<boolean> {
    return await this.errorMessage.count() > 0;
  }

  /**
   * Verify page is loaded correctly.
   */
  async expectAccessListPage(): Promise<void> {
    await expect(this.page).toHaveURL(/\/access\/lists/);
    await expect(this.addListButton).toBeVisible({ timeout: TIMEOUTS.medium });
  }

  /**
   * Verify empty state is shown.
   */
  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
  }
}
