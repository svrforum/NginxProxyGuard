import { Page, Locator, expect } from '@playwright/test';
import { BasePage } from './base.page';
import { acceptConfirm } from '../utils/confirm-dialog';

/**
 * Settings > Error pages: one list with a row per page (`error-page-<status>`,
 * then `maintenance-page`), and one editor dialog that Edit opens.
 */
export class ErrorPagesPage extends BasePage {
  readonly list: Locator;
  readonly dialog: Locator;

  constructor(page: Page) {
    super(page);
    this.list = page.getByRole('list', { name: /error pages|에러 페이지/i });
    this.dialog = page.getByRole('dialog');
  }

  async goto(): Promise<void> {
    await super.goto('/settings/error-pages');
    await expect(this.row(403)).toBeVisible();
  }

  /** A status code's row, or 'maintenance' for the shared maintenance page. */
  row(status: number | 'maintenance'): Locator {
    return this.page.getByTestId(status === 'maintenance' ? 'maintenance-page' : `error-page-${status}`);
  }

  async edit(status: number | 'maintenance'): Promise<void> {
    await this.row(status).getByRole('button', { name: /^(Edit|편집):/ }).click();
    await expect(this.htmlField).toBeVisible();
  }

  get htmlField(): Locator {
    return this.dialog.getByRole('textbox');
  }

  get saveButton(): Locator {
    return this.dialog.getByRole('button', { name: /^(Save|저장)$/ });
  }

  get preview(): Locator {
    return this.dialog.locator('iframe[sandbox=""]');
  }

  async startFromTemplate(): Promise<void> {
    await this.dialog.getByRole('button', { name: /start from|기본 틀|기본 페이지로 시작/i }).click();
  }

  async save(): Promise<void> {
    await this.saveButton.click();
    await expect(this.dialog).toBeHidden();
  }

  /** Reset a custom page to the built-in one, answering the question. */
  async reset(status: number | 'maintenance'): Promise<void> {
    await this.row(status).getByRole('button', { name: /^(Go back to the built-in page|기본 페이지로 되돌리기):/ }).click();
    await acceptConfirm(this.page);
  }
}
