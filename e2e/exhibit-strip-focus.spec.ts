import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, textSize] of [[390, 16], [800, 32]] as const) {
  test(`exhibit jumps focus and mark the checklist at ${width}px with ${textSize}px text`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('./');
    await page.addStyleTag({ content: `html { font-size: ${textSize}px; }` });
    const strip = page.getByRole('navigation', { name: 'Exhibits' });
    const link = strip.getByRole('link', { name: 'Review Record Composition' });
    const title = page.getByRole('heading', { name: 'Exhibit 6 — Review Record Composition' });
    await link.focus();
    await page.keyboard.press('Enter');

    await expect(page).toHaveURL(/#ex6-title$/);
    await expect(title).toBeInViewport();
    await expect(link).toHaveAttribute('aria-current', 'true');
    await expect(strip.locator('[aria-current="true"]')).toHaveCount(1);
    await expect(title).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByLabel(/Are you using AEAD/)).toBeFocused();

    const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}
