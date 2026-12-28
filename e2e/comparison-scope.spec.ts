import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('full comparison bytes are available beyond the previews', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#ex1-a').fill('Classroom message');
  await page.getByRole('button', { name: 'Make B identical to A' }).click();
  const card = page.locator('#ex1-eam');
  const disclosure = card.locator('details');
  await expect(disclosure).toHaveCount(1);
  await expect(card.locator('.repeat code').first()).toHaveText(/^msg A: [0-9a-f]{32}…$/);
  await disclosure.locator('summary').press('Enter');
  const records = disclosure.locator('code');
  await expect(records.first()).toBeVisible();
  const [a, b] = await records.allTextContents();
  expect(a).toMatch(/^msg A \(32 bytes\): [0-9a-f]{64}$/);
  expect(b).toMatch(/^msg B \(32 bytes\): [0-9a-f]{64}$/);
  expect(a.slice(-64)).toBe(b.slice(-64));
  expect((await card.locator('.repeat code').first().innerText()).slice(7, -1))
    .toBe(a.slice(-64, -32));
  await expect(card).toContainText('Identical tags');
  await expect(card).toContainText('The classroom tag covers the plaintext bytes alone.');
  await expect(card).toContainText('SSH’s original record format also authenticates the packet sequence number and framing');
  await expect(card.getByRole('link', { name: 'RFC 4253 §6.4' })).toHaveAttribute('href',
    'https://www.rfc-editor.org/rfc/rfc4253.html#section-6.4');
  const scan = await new AxeBuilder({ page }).include('#ex1-eam')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  expect(await card.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.locator('#ex1-b').fill('A different classroom message');
  await expect(disclosure).toHaveCount(0);

  await page.selectOption('#chk-aead', 'no');
  await page.selectOption('#chk-etm', 'no');
  await page.selectOption('#chk-order', 'eam');
  await page.locator('#chk-run').press('Enter');
  await expect(page.locator('#chk-output')).toContainText('equal payloads can have different MAC inputs');
});

test('the padding-oracle introduction names the distinguishable verifier signal', async ({ page }) => {
  await page.goto('.');
  const exhibit = page.getByRole('region', { name: 'Exhibit 2 — The Padding Oracle, Live' });
  await expect(exhibit).toContainText('Decrypting first creates this risk when failures can be distinguished.');
  await expect(exhibit).toContainText('checks the IV and ciphertext with the MAC before decryption');
  await expect(exhibit.locator('#oracle-mode option[value="mte"]')).toHaveText(
    'MtE — decrypts first and exposes padding status in this model',
  );
});

test('the GCM card exposes the full IV evidence behind its comparison', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#ex1-a').fill('A');
  await page.locator('#ex1-b').fill('é📚');
  await page.getByRole('button', { name: 'Seal both in every mode' }).click();
  const etm = page.locator('#ex1-etm');
  await expect(etm).toContainText('Visible ciphertext lengths in bytes: A = 16, B = 16.');
  await expect(etm).toContainText('Its MAC input is the 16-byte IV followed by the ciphertext.');
  await expect(etm).toContainText('It includes no record type or sequence number.');
  await expect(etm.getByRole('link', { name: 'RFC 7366 §3' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc7366.html#section-3');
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
  const { violations } = await new AxeBuilder({ page }).include('#ex1-aead').include('#ex1-etm')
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

test('the compression lesson distinguishes a tied byte count from a safe design', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const exhibit = page.getByRole('region', { name: /Exhibit 4/ });
  await expect(exhibit).toContainText('can leak information through length');
  await expect(exhibit).toContainText('a tie leaves this comparison inconclusive');
  await expect(exhibit).toContainText('An inconclusive run leaves the underlying length-leak risk in place.');
  await expect(exhibit.getByRole('link', { name: 'RFC 1951 §3.2.5' })).toHaveAttribute('href',
    'https://www.rfc-editor.org/rfc/rfc1951.html#section-3.2.5');
  await expect(exhibit).not.toContainText('simply the one whose blob compresses smallest');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="ex4-title"] > .note')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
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

test('glossary definitions open with the keyboard on a narrow screen', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto('.');
  const intro = page.getByRole('region', { name: 'How to read this lab' });
  const term = intro.getByRole('button', { name: 'MAC', exact: true });
  const definition = intro.getByText(/message authentication code: a tag/);

  await term.focus();
  await expect(term).toHaveAttribute('aria-expanded', 'false');
  await expect(definition).toBeHidden();
  await page.keyboard.press('Enter');
  await expect(term).toBeFocused();
  await expect(term).toHaveAttribute('aria-expanded', 'true');
  await expect(definition).toBeVisible();
  await expect(term).toHaveAttribute('aria-controls', (await definition.getAttribute('id'))!);
  expect(await intro.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  const scan = await new AxeBuilder({ page }).include('.intro')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.keyboard.press('Space');
  await expect(term).toHaveAttribute('aria-expanded', 'false');
  await expect(definition).toBeHidden();

  const hmac = page.locator('#ex1-etm').getByRole('button', { name: 'HMAC', exact: true });
  await hmac.click();
  await expect(page.locator('#ex1-etm').getByText(/a MAC built from a hash/)).toBeVisible();
});

test('the badge legend distinguishes a design risk from an observed result', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const intro = page.getByRole('region', { name: 'How to read this lab' });
  await expect(intro).toContainText('can observe transmitted bytes, alter or replay records');
  await expect(intro).toContainText('Any holder of that key can generate a valid tag.');
  await expect(intro).toContainText('Replay protection requires a separate protocol check.');
  const legend = intro.getByRole('list', { name: 'Badge legend' });
  await expect(legend.locator('.badge-safe')).toContainText('tested check passed');
  await expect(legend.locator('.badge-warn')).toContainText('limit or condition to examine');
  await expect(legend.locator('.badge-danger')).toContainText('known weakness or unsafe setting');
  await expect(legend.locator('.badge-observed')).toContainText('result from this example');

  await page.selectOption('#chk-aead', 'no');
  await page.selectOption('#chk-etm', 'no');
  await page.locator('#chk-run').press('Enter');
  await expect(page.locator('#chk-output .badge-danger')).toContainText('Order claimed, but not enforced');
  const scan = await new AxeBuilder({ page }).include('.intro').include('#chk-output')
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

test('same-page settings links retire older verdicts and remove legacy message text', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./?fixture=classroom#ex6-title');
  const output = page.locator('#chk-output');
  const evaluate = page.getByRole('button', { name: 'Evaluate this design' });
  const order = page.locator('#chk-order');
  const verifyFirst = page.locator('#chk-etm');
  await expect(order).toBeDisabled();
  await expect(verifyFirst).toBeDisabled();
  await expect(order).toHaveAccessibleDescription(/Select No for AEAD to use them/);
  await evaluate.press('Enter');
  await expect(output).toContainText('AEAD selected');

  await page.evaluate(() => {
    location.hash = 'ca=no&ce=yes&co=etm&a=classroom-legacy-message';
  });
  await expect(page.locator('#chk-aead')).toHaveValue('no');
  await expect(order).toBeEnabled();
  await expect(verifyFirst).toBeEnabled();
  await expect(order).toHaveValue('etm');
  await expect(output).toHaveText('Selections changed. Evaluate this design to see a fresh result.');
  await expect(output.locator('.badge')).toHaveCount(0);
  await expect(page).not.toHaveURL(/classroom-legacy-message/);
  expect(new URL(page.url()).search).toBe('?fixture=classroom');
  await evaluate.press('Enter');
  await expect(output).toContainText('Authenticates before decrypting');
  await expect(output).toContainText('Handle replay separately.');

  await page.goBack();
  await expect(page).toHaveURL(/(?:#|&)ca=yes(?:&|$)/);
  await expect(page.locator('#chk-aead')).toHaveValue('yes');
  await expect(order).toBeDisabled();
  await expect(verifyFirst).toBeDisabled();
  await expect(output.locator('.badge')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page }).include('#chk-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
