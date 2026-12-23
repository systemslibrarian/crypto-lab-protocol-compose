import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the bound delivery preserves the exact authenticated message on screen', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#ex7');
  const panel = page.getByRole('region', { name: /The Public-Key Seam/ });
  const message = 'Library  note\nsecond line 📚 <em>literal</em>';
  const draft = panel.getByLabel("Sara's message to Ravi");
  await draft.fill(message);
  const send = panel.getByRole('button', { name: 'Send', exact: true });
  await expect(send).toBeEnabled();
  await send.press('Enter');

  await expect(panel.locator('#sc-conclusion')).toContainText('ACCEPTED — sender and recipient bound');
  const readback = panel.locator('#sc-message-value');
  expect(await readback.textContent()).toBe(message);
  expect(await readback.innerText()).toBe(message);
  await expect(readback.locator('em')).toHaveCount(0);
  const scan = await new AxeBuilder({ page })
    .include('#ex7').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await draft.fill('New draft');
  await expect(readback).toHaveCount(0);
  await expect(panel.locator('#sc-status')).toContainText('retired');
});
