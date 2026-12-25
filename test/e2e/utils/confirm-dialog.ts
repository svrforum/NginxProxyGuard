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

/**
 * Accepts and waits for the server's answer. A deletion waits its turn behind
 * the other changes nginx is given, which takes a while on a busy machine.
 */
export async function acceptDelete(page: Page, path: string): Promise<void> {
  const answered = page.waitForResponse(
    (r) => r.request().method() === 'DELETE' && r.url().includes(path),
    { timeout: 60_000 },
  );
  await acceptConfirm(page);
  await answered;
}

export async function cancelConfirm(page: Page): Promise<void> {
  await page.getByTestId('confirm-dialog-cancel').click();
  await expect(page.getByTestId('confirm-dialog')).toBeHidden();
}
