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
  await expect(exhibit).toHaveCSS('opacity', '1');
  const { violations } = await new AxeBuilder({ page })
    .include('.tmg-legend').include('#tmg-mode').include('section[aria-labelledby="ex3-title"] details')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('the composition map scopes verify-first protection and cross-cutting leakage', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const map = page.getByRole('region', { name: 'The three composition orders and the AEAD alternative' });
  await expect(map).toContainText('authenticate the IV, ciphertext and record context');
  await expect(map).toContainText('Compression can expose length even with AEAD.');
  await expect(page.locator('#oracle-mode option[value="etm"]')).toHaveText(
    'EtM — verify the MAC before decrypting',
  );
  await page.selectOption('#chk-aead', 'no');
  await page.selectOption('#chk-etm', 'yes');
  await page.selectOption('#chk-order', 'etm');
  await page.locator('#chk-run').press('Enter');
  await expect(page.locator('#chk-output')).toContainText('Authenticates before decrypting');
  await expect(page.locator('#chk-output')).toContainText('Handle replay separately.');
  await expect(map).toHaveCSS('opacity', '1');
  await expect(page.locator('#chk-output').locator('..')).toHaveCSS('opacity', '1');
  const scan = await new AxeBuilder({ page }).include('.spectrum').include('#chk-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the introduction scopes MAC authentication and the positive badge', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const intro = page.getByRole('region', { name: 'How to read this lab' });
  await expect(intro).toContainText('can observe transmitted bytes, alter or replay records');
  await expect(intro).toContainText('Any holder of that key can generate a valid tag.');
  await expect(intro).toContainText('Replay protection requires a separate protocol check.');
  await expect(intro.getByRole('list', { name: 'Badge legend' })).toContainText('tested check passed');
  const scan = await new AxeBuilder({ page }).include('.intro')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
