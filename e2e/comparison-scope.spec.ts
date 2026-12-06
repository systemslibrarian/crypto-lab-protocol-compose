import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the timing note scopes the truncated tag and equal-length work', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const exhibit = page.locator('section[aria-labelledby="ex3-title"]');
  await expect(exhibit.locator('.tmg-legend')).toContainText('shows an eight-byte truncation');
  await expect(exhibit.locator('.tmg-legend')).toContainText('Identical counts can still accompany different verification verdicts');
  await exhibit.locator('#tmg-mode').selectOption('ct');
  await expect(exhibit.locator('#tmg-mode option:checked')).toContainText('equal-length inputs');
  await exhibit.locator('details > summary').press('Enter');
  await expect(exhibit.locator('details')).toContainText('rejects unequal lengths before comparing bytes');
  const { violations } = await new AxeBuilder({ page })
    .include('.tmg-legend').include('#tmg-mode').include('section[aria-labelledby="ex3-title"] details')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
