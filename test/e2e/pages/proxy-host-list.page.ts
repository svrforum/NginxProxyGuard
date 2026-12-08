import { Page, Locator, expect } from '@playwright/test';
import { BasePage } from './base.page';
import { ROUTES, TIMEOUTS } from '../fixtures/test-data';

/**
 * Proxy Host List page object model.
 */
export class ProxyHostListPage extends BasePage {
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

  // Bulk actions
  readonly selectAllCheckbox: Locator;
  readonly bulkDeleteButton: Locator;
  readonly bulkSyncButton: Locator;

  constructor(page: Page) {
    super(page);

    // Page header
    this.pageTitle = page.locator('h1, h2').filter({ hasText: /proxy.*host/i }).first();
    // The header's button comes first; an empty list repeats it in the empty state.
    this.addHostButton = page.locator('button').filter({ hasText: /add\s*proxy\s*host/i }).first();
    this.searchInput = page.locator('input[type="search"]').first();
    this.filterButton = page.locator('button').filter({ hasText: /filter/i });

    // Host list: one <ul> card, one <li data-testid="proxy-host-row"> per host.
    this.hostList = page.getByRole('list', { name: /proxy hosts|프록시 호스트/i });
    this.hostItems = page.getByTestId('proxy-host-row');
    this.emptyState = page.locator('text=/no.*host|empty|no.*data/i');
    this.loadingState = page.locator('[class*="animate-spin"], [class*="animate-pulse"]');

    // Bulk actions
    this.selectAllCheckbox = page.locator('input[type="checkbox"]').first();
    this.bulkDeleteButton = page.locator('button').filter({ hasText: /delete.*selected/i });
    this.bulkSyncButton = page.locator('button').filter({ hasText: /sync.*selected/i });
  }

  /**
   * Navigate to proxy hosts list.
   */
  async goto(): Promise<void> {
    await super.goto(ROUTES.proxyHosts);
    await this.waitForHostsLoad();
  }

  /**
   * Navigate to the list with filter params already in the URL
   * (e.g. 'upstream=192.0.2.33'), the way a bookmark or a reload restores one.
   */
  async gotoWithFilter(query: string): Promise<void> {
    await super.goto(`${ROUTES.proxyHosts}?${query}`);
    await this.waitForHostsLoad();
  }

  // ---- Tag / group filter panel ----

  /**
   * A tag chip in the group panel. The panel caps the chips it draws
   * (MAX_VISIBLE_GROUP_TAGS in ProxyHostGroupFilter.tsx), so a tag that sorts
   * past the cap is only rendered while it is part of the active filter.
   */
  groupTagChip(tag: string): Locator {
    return this.page.getByTestId(`group-tag-${tag}`);
  }

  /**
   * A tag chip on a host row. The chip's text is the tag itself, so the
   * accessible name matches exactly.
   */
  rowTagChip(tag: string): Locator {
    return this.page.getByTestId('row-tags').getByRole('button', { name: tag, exact: true });
  }

  /** Every row that carries at least one tag chip. */
  get rowTagGroups(): Locator {
    return this.page.getByTestId('row-tags');
  }

  /** Every host row currently in the list — what a filter narrows. */
  get tableRows(): Locator {
    return this.hostItems;
  }

  /** "Clear filters" — only rendered while some filter is active. */
  get groupClearButton(): Locator {
    return this.page.getByTestId('group-clear');
  }

  /**
   * Wait for hosts to load.
   */
  async waitForHostsLoad(): Promise<void> {
    await this.page.waitForLoadState('networkidle');
    // Wait for either hosts to appear or empty state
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
    // Wait for form modal to appear
    await this.page.waitForSelector('[class*="modal"], [role="dialog"], .fixed.inset-0', {
      state: 'visible',
      timeout: TIMEOUTS.medium,
    });
  }

  /**
   * Get count of visible proxy hosts.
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
      await this.page.waitForTimeout(800); // Wait for debounce (UI uses 300ms) + API response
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
   * Get host row by domain name.
   */
  getHostByDomain(domain: string): Locator {
    return this.hostItems.filter({ hasText: domain }).first();
  }

  /**
   * Wait for a host's row. The shared test backend often holds more than one
   * page (20) of hosts, so a host not on this page is looked up by searching.
   */
  private async revealHost(domain: string): Promise<Locator> {
    const hostRow = this.getHostByDomain(domain);
    const onPage = await hostRow
      .waitFor({ state: 'visible', timeout: TIMEOUTS.short })
      .then(() => true, () => false);
    if (!onPage) await this.searchHosts(domain);
    await hostRow.waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
    return hostRow;
  }

  /**
   * Click on a host to edit (the row's Edit button — an icon button named "Edit" / "수정").
   */
  async clickHost(domain: string): Promise<void> {
    await this.revealHost(domain);
    await this.getEditButton(domain).click();
    // Wait for form/modal
    await this.page.waitForSelector('[class*="modal"], [role="dialog"], .fixed.inset-0', {
      state: 'visible',
      timeout: TIMEOUTS.medium,
    });
  }

  /**
   * Get edit button for a specific host.
   */
  getEditButton(domain: string): Locator {
    return this.getHostByDomain(domain).getByRole('button', { name: /^(Edit|수정)$/ });
  }

  /**
   * Open the row's "More actions" menu (test configuration, clone, delete).
   */
  async openRowMenu(domain: string): Promise<void> {
    const hostRow = await this.revealHost(domain);
    await hostRow.getByRole('button', { name: /^(More actions|더보기)$/ }).click();
    await expect(this.page.getByRole('menu')).toBeVisible();
  }

  /**
   * Delete item of the row menu. Open it first with openRowMenu(domain).
   */
  getDeleteButton(_domain?: string): Locator {
    return this.page.getByRole('menuitem', { name: /^(Delete|삭제)$/ });
  }

  /**
   * Test-configuration item of the row menu. Open it first with openRowMenu(domain).
   */
  getTestButton(_domain?: string): Locator {
    return this.page.getByRole('menuitem', { name: /^(Test Configuration|설정 테스트)$/ });
  }

  /**
   * Delete a host by domain name: row menu → Delete, then accept the native confirm() dialog.
   */
  async deleteHost(domain: string): Promise<void> {
    await this.openRowMenu(domain);

    // Set up dialog handler before clicking delete (native confirm dialog)
    this.page.once('dialog', async (dialog) => {
      await dialog.accept();
    });
    await this.getDeleteButton(domain).click();

    // Wait for host to be removed
    await this.page.waitForTimeout(1000);
    await this.page.waitForLoadState('networkidle');
  }

  /**
   * Check if a host exists by domain.
   */
  async hostExists(domain: string): Promise<boolean> {
    const hostCard = this.getHostByDomain(domain);
    return await hostCard.isVisible();
  }

  /**
   * Backend health shown in the row (the dot's data-health attribute).
   */
  async getHostStatus(domain: string): Promise<'online' | 'offline' | 'unknown'> {
    const health = await this.getHostByDomain(domain).locator('[data-health]').first().getAttribute('data-health');
    return health === 'online' || health === 'offline' ? health : 'unknown';
  }

  /**
   * Verify page is loaded correctly.
   */
  async expectProxyHostList(): Promise<void> {
    await expect(this.page).toHaveURL(/\/proxy-hosts/);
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
