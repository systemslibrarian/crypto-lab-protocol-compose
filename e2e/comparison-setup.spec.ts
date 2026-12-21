import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary sealing can retry when the initial key setup fails', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const generateKey = SubtleCrypto.prototype.generateKey;
    let failOnce = true;
    // Keep the native overloads at the call boundary. Only the AES-CBC
    // generation in the comparison setup is interrupted.
    const wrapped = function (this: SubtleCrypto, ...args: unknown[]) {
      const algorithm = args[0] as string | { name?: string };
      const name = typeof algorithm === 'string' ? algorithm : algorithm?.name;
      if (failOnce && name === 'AES-CBC') {
        failOnce = false;
        return Promise.reject(new DOMException('Temporary test interruption', 'OperationError'));
      }
      return Reflect.apply(generateKey, this, args);
    };
    SubtleCrypto.prototype.generateKey = wrapped;
  });

  await page.goto('.');
  const hint = page.locator('#ex1-hint');
  const run = page.locator('#ex1-run');
  await expect(hint).toContainText('Key setup failed. No current comparison.');
  await expect(page.locator('#ex1-aead .card-body')).toBeEmpty();
  await expect(run).not.toHaveAttribute('aria-disabled', 'true');
  // Evaluate the entrance at its midpoint so the contrast check covers the
  // first interaction even when the browser renders the page very quickly.
  const panel = run.locator('xpath=ancestor::section[1]');
  const opacity = await panel.evaluate((element) => {
    const entrance = element.getAnimations().find(
      (animation) => animation instanceof CSSAnimation && animation.animationName === 'reveal',
    );
    if (!entrance?.effect) throw new Error('Expected the panel entrance animation');
    entrance.pause();
    entrance.currentTime = Number(entrance.effect.getTiming().duration) / 2;
    return getComputedStyle(element).opacity;
  });
  expect(opacity).toBe('1');
  const scan = await new AxeBuilder({ page }).include('#ex1-hint').include('#ex1-run')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.locator('#ex1-a').fill('A🍎');
  await page.locator('#ex1-b').fill('B'.repeat(16));
  await run.press('Enter');
  await expect(page.locator('#ex1-aead')).toContainText('A = 5, B = 16');
  await expect(page.locator('#ex1-etm')).toContainText('A = 16, B = 32');
  await expect(page.locator('#ex1-mte')).toContainText('A = 48, B = 64');
  await expect(hint).not.toContainText('Key setup failed');
  await expect(run).toBeFocused();
});
