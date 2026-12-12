import { expect, type Page } from '@playwright/test';

/**
 * The app asks "are you sure?" with its own dialog (ConfirmProvider in the UI),
 * not window.confirm(), so there is no browser 'dialog' event to accept.
 * Call these after the click that opens the question.
 */
export async function acceptConfirm(page: Page): Promise<void> {
  await page.getByTestId('confirm-dialog-accept').click();
  await expect(page.getByTestId('confirm-dialog')).toBeHidden();
}

export async function cancelConfirm(page: Page): Promise<void> {
  await page.getByTestId('confirm-dialog-cancel').click();
  await expect(page.getByTestId('confirm-dialog')).toBeHidden();
}
