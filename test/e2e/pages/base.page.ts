import { Page, Locator, expect } from '@playwright/test';
import { TIMEOUTS } from '../fixtures/test-data';

/**
 * The sidebar's sections that have sub-pages, and the routes they list, in
 * the order of ui/src/navigation.ts. A section may list a page under another
 * prefix (filter subscriptions and auto-ban are Settings pages).
 */
export const SIDEBAR_SUB_PAGES: Record<string, string[]> = {
  blocked: ['/waf/block-check', '/waf/blocked', '/waf/banned-ips', '/waf/recorded'],
  protection: ['/waf/protection', '/waf/settings', '/waf/exploit-rules', '/waf/uri-blocks', '/settings/filter-subscriptions', '/waf/fail2ban'],
  exceptions: ['/waf/exceptions', '/access/lists', '/settings/dns-entries'],
  certificates: ['/certificates/list', '/certificates/history', '/certificates/dns-providers', '/certificates/ddns'],
  logs: [
    '/logs/access',
    '/logs/waf-events',
    '/logs/stream',
    '/logs/system',
    '/logs/audit',
    '/logs/raw-files',
  ],
  settings: [
    '/settings/global',
    '/settings/ssl',
    '/settings/error-pages',
    '/settings/trusted-proxies',
    '/settings/captcha',
    '/settings/geoip',
    '/settings/botfilter',
    '/settings/users',
    '/settings/roles',
    '/settings/sso',
    '/settings/maintenance',
    '/settings/backups',
    '/settings/system-logs',
    '/settings/cloudflare-tunnel',
    '/settings/notifications',
  ],
};

/**
 * Base page class with common functionality for all pages.
 */
export abstract class BasePage {
  readonly page: Page;

  // Common navigation elements
  /** The left sidebar (from 1024px up) or, below that, the open menu drawer. */
  readonly sidebar: Locator;
  readonly header: Locator;
  readonly navDashboard: Locator;
  readonly navProxyHosts: Locator;
  readonly navRedirects: Locator;
  readonly navWaf: Locator;
  readonly navAccess: Locator;
  readonly navCertificates: Locator;
  readonly navLogs: Locator;
  readonly navSettings: Locator;

  // Sidebar foot actions
  readonly syncAllButton: Locator;
  readonly darkModeToggle: Locator;
  readonly accountButton: Locator;
  readonly userMenuButton: Locator;
  readonly logoutButton: Locator;
  readonly versionText: Locator;

  constructor(page: Page) {
    this.page = page;

    this.sidebar = page.getByTestId('app-sidebar');
    // Kept for older specs; the app no longer has a header from 1024px up.
    this.header = this.sidebar;

    // Section links in the sidebar. Names are anchored so a sub-page link
    // (e.g. "Access Logs" under Logs) does not match its section.
    const navLink = (name: RegExp) => this.sidebar.getByRole('link', { name }).first();
    this.navDashboard = navLink(/^dashboard$/i);
    this.navProxyHosts = navLink(/^proxy hosts?$/i);
    this.navRedirects = navLink(/^redirects?$/i);
    this.navWaf = navLink(/^protection$/i);
    this.navAccess = navLink(/^allow and exceptions$/i);
    this.navCertificates = navLink(/^certificates?$/i);
    this.navLogs = navLink(/^logs$/i);
    this.navSettings = navLink(/^settings$/i);

    // Sidebar foot
    // On the host list.
    this.syncAllButton = page.getByRole('button', { name: /apply everything again|모든 설정 다시 적용/i });
    // Icon toggle at the end of the account row. Its tooltip says what a click
    // does and follows the UI language: "Switch to dark mode" / "다크 모드로 전환".
    this.darkModeToggle = this.sidebar.locator('button[title*="mode" i], button[title*="모드"]').first();
    this.accountButton = this.sidebar.getByTestId('account-button');
    this.userMenuButton = this.accountButton;
    this.logoutButton = this.sidebar.getByRole('button', { name: /logout|sign.*out|로그아웃/i });
    this.versionText = this.sidebar.locator('text=/v\\d+\\.\\d+\\.\\d+/');
  }

  /**
   * Navigate to a specific route.
   */
  async goto(path: string = '/'): Promise<void> {
    await this.page.goto(path);
    await this.waitForPageLoad();
  }

  /**
   * Wait for the page to fully load.
   */
  async waitForPageLoad(): Promise<void> {
    await this.page.waitForLoadState('networkidle', { timeout: TIMEOUTS.long });
  }

  /**
   * Click Sync All button and wait for completion.
   */
  async clickSyncAll(): Promise<void> {
    if (!(await this.syncAllButton.isVisible())) await this.goto('/proxy-hosts');
    await this.syncAllButton.click();
    // Wait for sync modal to appear and complete
    await this.page.locator('[role="dialog"]').first().waitFor({ state: 'visible', timeout: TIMEOUTS.medium });
    // Wait for sync to complete (spinner to stop or success message)
    await this.page.waitForFunction(
      () => {
        const spinner = document.querySelector('[class*="animate-spin"]');
        return !spinner || !spinner.closest('.fixed.inset-0');
      },
      { timeout: TIMEOUTS.veryLong }
    );
  }

  /**
   * The sidebar link of a sub-page, e.g. '/waf/banned-ips'. Pages have no tab
   * row of their own any more; the sidebar lists the sub-pages of the section
   * that holds the current route. A section link may point at the same route
   * as its first sub-page, and the sub-page link comes after it.
   */
  subPageLink(route: string): Locator {
    return this.sidebar.locator(`a[href="${route}"]`).last();
  }

  /**
   * Open a sub-page through the sidebar. A folded section is opened through
   * its own link first (it goes to the section's first sub-page and expands it).
   * A page the sidebar does not list is opened by its address.
   */
  async openSubPage(route: string): Promise<void> {
    if (!(await this.subPageLink(route).isVisible())) {
      const routes = Object.values(SIDEBAR_SUB_PAGES).find((list) => list.includes(route));
      if (!routes) {
        // Not in the menu: its own page links to it. (goto of a page object may go elsewhere.)
        await this.page.goto(route);
        return;
      }
      const sectionLink = this.sidebar.locator(routes.map((r) => `a[aria-expanded][href="${r}"]`).join(', ')).first();
      await sectionLink.click();
      await expect(this.subPageLink(route)).toBeVisible();
    }
    await this.subPageLink(route).click();
    await this.page.waitForURL((url) => url.pathname === route);
  }

  /**
   * Navigate to Dashboard.
   */
  async gotoDashboard(): Promise<void> {
    await this.navDashboard.click();
    await this.page.waitForURL(/\/dashboard/);
  }

  /**
   * Navigate to Proxy Hosts.
   */
  async gotoProxyHosts(): Promise<void> {
    await this.navProxyHosts.click();
    await this.page.waitForURL(/\/proxy-hosts/);
  }

  /**
   * Navigate to WAF settings.
   */
  async gotoWaf(): Promise<void> {
    await this.navWaf.click();
    await this.page.waitForURL(/\/waf/);
  }

  /**
   * Navigate to Certificates.
   */
  async gotoCertificates(): Promise<void> {
    await this.navCertificates.click();
    await this.page.waitForURL(/\/certificates/);
  }

  /**
   * Navigate to Logs.
   */
  async gotoLogs(): Promise<void> {
    await this.navLogs.click();
    await this.page.waitForURL(/\/logs/);
  }

  /**
   * Navigate to Settings.
   */
  async gotoSettings(): Promise<void> {
    await this.navSettings.click();
    await this.page.waitForURL(/\/settings/);
  }

  /**
   * Logout from the application.
   */
  async logout(): Promise<void> {
    await this.logoutButton.click();
    // Wait for redirect to login page
    await this.page.waitForURL(/^(\/)?$/);
  }

  /**
   * Toggle dark mode.
   */
  async toggleDarkMode(): Promise<void> {
    await this.darkModeToggle.click();
  }

  /**
   * Check if a toast notification is visible with specific text.
   */
  async expectToast(text: string | RegExp): Promise<void> {
    const toast = this.page.locator('[class*="toast"], [role="alert"], [class*="notification"]');
    await expect(toast.filter({ hasText: text })).toBeVisible({ timeout: TIMEOUTS.medium });
  }

  /**
   * Wait for and close any modal dialogs.
   */
  async closeModal(): Promise<void> {
    const closeButton = this.page.locator('[class*="modal"] button[aria-label*="close"], [role="dialog"] button:has(svg)').first();
    if (await closeButton.isVisible()) {
      await closeButton.click();
      await this.page.waitForSelector('[class*="modal"], [role="dialog"]', { state: 'hidden' });
    }
  }

  /**
   * Get current logged in username from the sidebar's account row.
   */
  async getLoggedInUser(): Promise<string> {
    return (await this.accountButton.locator('.font-semibold').first().textContent()) || '';
  }
}

