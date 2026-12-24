import { expect, type Locator, type Page } from '@playwright/test';
import { ROUTES, TIMEOUTS } from '../fixtures/test-data';

interface NewSite {
  domain: string;
  /** [http(s)://]host[:port] */
  backend: string;
  /** Default off: a test stack has no certificate authority. */
  https?: boolean;
}

/**
 * The dialog that adds a host (/proxy-hosts/new) or copies one
 * (/proxy-hosts/:id/copy): a domain, a backend address, HTTPS. After Add the
 * same dialog says what works; everything else is on the host's settings
 * (ProxyHostFormPage).
 */
export class AddHostPage {
  readonly dialog: Locator;
  readonly domain: Locator;
  readonly backend: Locator;
  readonly https: Locator;
  readonly submit: Locator;
  readonly setUpFirst: Locator;
  /** What works once the host is there. */
  readonly ready: Locator;

  constructor(readonly page: Page) {
    this.dialog = page.getByRole('dialog').first();
    this.domain = this.dialog.getByLabel(/^(Domain|도메인)$/);
    this.backend = this.dialog.getByLabel(/^(Backend address|백엔드 주소)$/);
    this.https = this.dialog.getByRole('switch', { name: 'HTTPS' });
    this.submit = this.dialog.locator('button[type="submit"]');
    this.setUpFirst = this.dialog.getByRole('button', { name: /^(Set up first|먼저 설정하기)$/ });
    this.ready = this.dialog.getByTestId('host-ready');
  }

  async goto(): Promise<void> {
    await this.page.goto(`${ROUTES.proxyHosts}/new`);
    await expect(this.domain).toBeVisible({ timeout: TIMEOUTS.medium });
  }

  async fill({ domain, backend, https = false }: NewSite): Promise<void> {
    await this.domain.fill(domain);
    await this.backend.fill(backend);
    if (((await this.https.getAttribute('aria-checked')) === 'true') !== https) await this.https.click();
  }

  /** Adds a site and waits until it is there. The dialog stays open on its result. */
  async add(site: NewSite): Promise<void> {
    await this.fill(site);
    await this.submit.click();
    await expect(this.ready).toBeVisible({ timeout: TIMEOUTS.veryLong });
  }

  /** From the result to the host's settings. */
  async openSettings(): Promise<void> {
    await this.dialog.getByRole('button', { name: /^(Open settings|설정 열기)$/ }).click();
    await expect(this.page.getByRole('tab').first()).toBeVisible({ timeout: TIMEOUTS.medium });
  }

  async close(): Promise<void> {
    await this.dialog.getByRole('button', { name: /^(close|닫기)$/i }).first().click();
    await expect(this.dialog).toBeHidden();
  }
}
