import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an inconclusive EtM check retires the earlier rejection verdict', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await page.locator('#oracle-mode').selectOption('etm');
  await page.locator('#oracle-message').fill('Classroom record');
  const run = page.locator('#oracle-run');
  const status = page.locator('#oracle-status');
  const visual = page.locator('#oracle-visual');
  const counter = page.locator('#oracle-counter');
  await run.press('Enter');
  await expect(status).toHaveClass(/verdict-safe/);
  await expect(visual).toContainText('Decryption did not run for this modified packet.');

  await page.evaluate(() => {
    // Simulate an unexpected result without opening the modified packet.
    let checks = 0;
    const verify = crypto.subtle.verify;
    const decrypt = crypto.subtle.decrypt;
    crypto.subtle.verify = async () => {
      document.body.dataset.classroomChecks = String(++checks);
      await new Promise<void>((resolve) => {
        document.addEventListener('finish-classroom-check', () => resolve(), { once: true });
        document.body.dataset.classroomCheckPending = 'true';
      });
      crypto.subtle.verify = verify;
      return true;
    };
    crypto.subtle.decrypt = async () => {
      crypto.subtle.decrypt = decrypt;
      throw new DOMException('Synthetic unavailable result', 'OperationError');
    };
  });
  await run.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-classroom-check-pending', 'true');
  await expect(status).toHaveText('Checking the selected composition…');
  await expect(run).toBeFocused();
  await expect(run).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-classroom-checks', '1');
  await expect(status).toHaveText('Checking the selected composition…');
  await expect(visual).toBeEmpty();
  await expect(counter).toBeEmpty();
  await page.evaluate(() => document.dispatchEvent(new Event('finish-classroom-check')));
  await expect(status).toContainText('This run provides no evidence of early rejection.');
  await expect(status).not.toHaveClass(/verdict-safe/);
  await expect(visual).toContainText('did not observe a MAC rejection before decryption');
  await expect(counter).toBeEmpty();
  await expect(run).toBeFocused();
  await expect(run).toBeEnabled();
  const scan = await new AxeBuilder({ page }).include('#oracle-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
