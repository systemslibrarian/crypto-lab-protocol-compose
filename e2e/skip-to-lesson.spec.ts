import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`skip to content focuses the Protocol Compose lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    await page.goto('./');
    const lesson = page.getByRole('main');
    await expect(lesson).toBeVisible();
    const skip = page.getByRole('link', { name: 'Skip to content', exact: true });
    await page.keyboard.press('Tab');
    await expect(skip).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(lesson).toBeFocused();
    await expect(page).toHaveURL(/#main-content$/);
    await expect(page.getByRole('link', { name: /^Skip to (main )?content$/i })).toHaveCount(1);
    await page.keyboard.press('Tab');
    await expect.poll(() => lesson.evaluate(element => element.contains(document.activeElement))).toBe(true);
  });
}
