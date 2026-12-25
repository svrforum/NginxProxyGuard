import { Page, Locator, expect } from '@playwright/test';
import { BasePage } from './base.page';
import { ROUTES, TIMEOUTS } from '../fixtures/test-data';
import { acceptDelete } from '../utils/confirm-dialog';

/**
 * Redirect Host List page object model.
 */
export class RedirectHostListPage extends BasePage {
  // Page header
  readonly pageTitle: Locator;
  readonly addHostButton: Locator;
  readonly searchInput: Locator;
  readonly filterButton: Locator;

  // Host list
  readonly hostList: Locator;
  readonly hostItems: Locator;
  readonly emptyState: Locator;
  readonly loadingState: Locator;
  readonly pager: Locator;

  // Bulk actions
  readonly selectAllCheckbox: Locator;
  readonly bulkDeleteButton: Locator;
  readonly bulkSyncButton: Locator;

  constructor(page: Page) {
    super(page);

    // Page header
    this.pageTitle = page.locator('h1, h2').filter({ hasText: /redirect.*host/i }).first();
    // The header's button; an empty list repeats it further down.
    this.addHostButton = page.getByRole('button', { name: /add redirect|리다이렉트 추가/i }).first();
    this.searchInput = page.locator('input[type="search"], input[placeholder*="search"], input[placeholder*="Search"]');
    this.filterButton = page.locator('button').filter({ hasText: /filter/i });

    // One row per redirect inside a single list card.
    this.hostList = page.getByRole('list', { name: /redirect hosts|리다이렉트 호스트/i });
    this.hostItems = page.locator('[data-testid="redirect-host-row"]');
    this.emptyState = page.locator('text=/no.*redirect|empty|no.*data/i');
    this.loadingState = page.locator('.animate-spin, .animate-pulse');
    // The page numbers under the list (shared Pagination, <nav aria-label="Page">).
    this.pager = page.getByRole('navigation', { name: /^(page|페이지)$/i });

    // Bulk actions
    this.selectAllCheckbox = page.locator('input[type="checkbox"]').first();
    this.bulkDeleteButton = page.locator('button').filter({ hasText: /delete.*selected/i });
    this.bulkSyncButton = page.locator('button').filter({ hasText: /sync.*selected/i });
  }

  /**
   * Navigate to redirect hosts list.
   */
  async goto(): Promise<void> {
    await super.goto(ROUTES.redirectHosts);
    await this.waitForHostsLoad();
  }

  /**
   * Wait for hosts to load.
   */
  async waitForHostsLoad(): Promise<void> {
    await this.page.waitForLoadState('networkidle');
    await Promise.race([
      this.hostItems.first().waitFor({ state: 'visible', timeout: TIMEOUTS.medium }).catch(() => null),
      this.emptyState.waitFor({ state: 'visible', timeout: TIMEOUTS.medium }).catch(() => null),
      this.page.waitForTimeout(TIMEOUTS.short),
    ]);
  }

  /**
   * Click add new host button.
   */
  async clickAddHost(): Promise<void> {
    await this.addHostButton.click();
    await this.page.getByRole('dialog').waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
  }

  /**
   * Get count of visible redirect hosts.
   */
  async getHostCount(): Promise<number> {
    return await this.hostItems.count();
  }

  /**
   * Search for hosts by name.
   */
  async searchHosts(query: string): Promise<void> {
    if (await this.searchInput.isVisible()) {
      await this.searchInput.fill(query);
      await this.page.waitForTimeout(300);
      await this.waitForHostsLoad();
    }
  }

  /**
   * Clear search filter.
   */
  async clearSearch(): Promise<void> {
    if (await this.searchInput.isVisible()) {
      await this.searchInput.clear();
      await this.waitForHostsLoad();
    }
  }

  /**
   * Get host card by domain name.
   */
  getHostByDomain(domain: string): Locator {
    return this.hostItems.filter({ hasText: domain }).first();
  }

  /**
   * Open a host's edit form with the row's Edit button (icon + word on a wide
   * row, the named icon alone on a narrow one; only one of them is shown).
   */
  async clickHost(domain: string): Promise<void> {
    await this.getHostByDomain(domain).getByRole('button', { name: /^(edit|수정)$/i }).click();
    await this.page.getByRole('dialog').waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
  }

  /**
   * Get redirect code displayed for a host.
   */
  async getHostRedirectCode(domain: string): Promise<number | null> {
    const hostCard = this.getHostByDomain(domain);
    const codeText = await hostCard.locator('text=/301|302|303|307|308/').first().textContent();
    return codeText ? parseInt(codeText, 10) : null;
  }

  /**
   * Get target domain displayed for a host.
   */
  async getHostTargetDomain(domain: string): Promise<string | null> {
    const hostCard = this.getHostByDomain(domain);
    const targetLocator = hostCard.locator('text=/http(s|\\(s\\))?:\\/\\//').first();
    return await targetLocator.textContent();
  }

  /**
   * Delete a host by domain name: row menu → Delete → the app's confirm dialog.
   */
  async deleteHost(domain: string): Promise<void> {
    const hostCard = this.getHostByDomain(domain);
    await hostCard.getByRole('button', { name: /more actions|더 보기/i }).click();
    await this.page.getByRole('menuitem', { name: /^(delete|삭제)$/i }).click();
    await acceptDelete(this.page, '/redirect-hosts/');
    await this.waitForHostsLoad();
  }

  /**
   * Check if a host exists by domain.
   */
  async hostExists(domain: string): Promise<boolean> {
    const hostCard = this.getHostByDomain(domain);
    return await hostCard.isVisible();
  }

  /**
   * Get host enabled/disabled status: the row's state label carries data-status.
   */
  async isHostEnabled(domain: string): Promise<boolean> {
    const state = this.getHostByDomain(domain).locator('[data-status]');
    await state.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
    return (await state.getAttribute('data-status')) === 'enabled';
  }

  /**
   * Toggle host enabled state.
   */
  async toggleHostEnabled(domain: string): Promise<void> {
    const hostCard = this.getHostByDomain(domain);
    const toggle = hostCard.locator('input[type="checkbox"], button[role="switch"]').first();
    if (await toggle.isVisible()) {
      await toggle.click();
      await this.page.waitForLoadState('domcontentloaded');
    }
  }

  /**
   * Verify page is loaded correctly.
   */
  async expectRedirectHostList(): Promise<void> {
    await expect(this.page).toHaveURL(/\/redirects/);
    await expect(this.addHostButton).toBeVisible({ timeout: TIMEOUTS.medium });
  }

  /**
   * Verify empty state is shown.
   */
  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
  }

  /**
   * Verify hosts are displayed.
   */
  async expectHostsDisplayed(): Promise<void> {
    const count = await this.getHostCount();
    expect(count).toBeGreaterThan(0);
  }
}
