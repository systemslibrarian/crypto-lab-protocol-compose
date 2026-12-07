import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the GCM card exposes the full IV evidence behind its comparison', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#ex1-a').fill('A');
  await page.locator('#ex1-b').fill('é📚');
  await page.getByRole('button', { name: 'Seal both in every mode' }).click();
  const gcm = page.locator('#ex1-aead');
  await expect(gcm).toContainText('A = 1, B = 6');
  const ivs = gcm.locator('.gcm-iv-pair code');
  await expect(ivs).toHaveCount(2);
  const [a, b] = await ivs.allTextContents();
  expect(a).toMatch(/^[0-9a-f]{24}$/);
  expect(b).toMatch(/^[0-9a-f]{24}$/);
  await expect(gcm).toContainText(a === b ? 'the same IV was used' : 'the IVs differ in this pair');
  await expect(gcm).toContainText('GCM still uses the IV when computing its tag');
  await expect(gcm).toContainText('only sealing was run here');
  const { violations } = await new AxeBuilder({ page }).include('#ex1-aead')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await page.locator('#ex1-b').fill('');
  await expect(ivs).toHaveCount(0);
});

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

test('automatic sealing preserves lesson section links and strips legacy message links', async ({ page }) => {
  await page.goto('./#ex6-title');
  await expect(page.getByRole('heading', { name: /Exhibit 6/ })).toBeInViewport();
  await expect(page.locator('#ex1-aead .card-body')).toContainText('ciphertext');
  expect(new URL(page.url()).hash).toBe('#ex6-title');
  await page.locator('#ex1-run').click();
  await expect(page.locator('#ex1-aead .card-body')).toContainText('ciphertext');
  expect(new URL(page.url()).hash).toBe('#ex6-title');

  await page.goto('./?fixture=local#co=eam&a=classroom-message&omsg=other-classroom-message');
  await expect(page.locator('#chk-order')).toHaveValue('eam');
  expect(new URL(page.url()).hash).not.toContain('classroom-message');
  expect(new URL(page.url()).search).toBe('?fixture=local');
});
