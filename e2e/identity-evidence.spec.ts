import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest sends distinguish message acceptance from identity binding', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#ex7');
  const send = page.getByRole('button', { name: 'Send', exact: true });
  const panel = page.getByRole('region', { name: /The Public-Key Seam/ });
  const identity = panel.locator('#sc-identity');
  await expect(send).toBeEnabled();

  for (const mode of ['bound', 'ets', 'ste']) {
    await panel.locator(`input[value="${mode}"]`).check();
    const message = `Benign classroom message (${mode}) 📚`;
    await panel.getByLabel("Sara's message to Ravi").fill(message);
    await expect(identity).toHaveCount(0);
    await send.click();
    await expect(panel.locator('#sc-signature')).toHaveAttribute('data-state', 'pass');
    await expect(panel.locator('#sc-decryption')).toHaveAttribute('data-state', 'pass');
    await expect(panel.locator('#sc-plaintext')).toContainText(message);
    await expect(panel.locator('#sc-conclusion')).toContainText(
      mode === 'bound' ? 'ACCEPTED — sender and recipient bound' : 'HONEST MESSAGE ACCEPTED',
    );
    if (mode === 'bound') {
      await expect(identity).toHaveAttribute('data-state', 'pass');
      await expect(identity).toContainText('identity: PASS');
    } else {
      await expect(identity).toHaveAttribute('data-state', 'skipped');
      await expect(identity).toContainText('identity: NOT CHECKED');
      await expect(identity).toContainText('This mode has no signed recipient to check.');
    }
  }
  const axe = await new AxeBuilder({ page }).include('#ex7')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('matching labels without a valid signature do not establish identity', async ({ page }) => {
  await page.goto('./#ex7');
  const panel = page.getByRole('region', { name: /The Public-Key Seam/ });
  const send = panel.getByRole('button', { name: 'Send', exact: true });
  await expect(send).toBeEnabled();
  await send.click();
  await expect(panel.locator('#sc-identity')).toHaveAttribute('data-state', 'pass');

  await page.evaluate(() => {
    const savedVerify = crypto.subtle.verify.bind(crypto.subtle);
    crypto.subtle.verify = async (...args) => {
      if (args[1].algorithm.name === 'Ed25519') {
        crypto.subtle.verify = savedVerify;
        return false;
      }
      return savedVerify(...args);
    };
  });
  await panel.getByLabel("Sara's message to Ravi").fill('A second classroom message');
  await expect(panel.locator('#sc-identity')).toHaveCount(0);
  await send.click();
  await expect(panel.locator('#sc-signature')).toHaveAttribute('data-state', 'fail');
  await expect(panel.locator('#sc-decryption')).toHaveAttribute('data-state', 'pass');
  await expect(panel.locator('#sc-identity')).toHaveAttribute('data-state', 'skipped');
  await expect(panel.locator('#sc-identity')).toContainText('the signature did not verify');
  await expect(panel.locator('#sc-conclusion')).toContainText('REJECTED');
});
