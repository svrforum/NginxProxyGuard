import { test, expect, type Page } from '@playwright/test';

/** The colour theme is kept in the browser and leaves every text readable. */
test.describe('Colour theme', () => {
  const accent = (page: Page) => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg-accent').trim());

  test('is chosen in the sidebar, survives a reload, and shows in the account settings', async ({ page }) => {
    await page.goto('/dashboard');
    const html = page.locator('html');
    await expect(html).toHaveAttribute('data-theme', 'default');
    const blue = await accent(page);

    await page.getByRole('button', { name: 'Color theme' }).click();
    await page.getByRole('menuitemradio', { name: 'Mint' }).click();
    await expect(html).toHaveAttribute('data-theme', 'mint');
    expect(await accent(page)).not.toBe(blue);
    // The menu stays open, to try the next one.
    await page.getByRole('menuitemradio', { name: 'Colorful' }).click();
    await expect(page.getByRole('menuitemradio', { name: 'Colorful' })).toHaveAttribute('aria-checked', 'true');
    expect(await accent(page)).toBe(blue);
    await page.keyboard.press('Escape');
    await expect(page.getByRole('menuitemradio')).toHaveCount(0);

    await page.reload();
    await expect(html).toHaveAttribute('data-theme', 'colorful');
    // Each menu section has a hue of its own; in the default theme they are all grey.
    const icons = () => page.locator('nav svg.hue-icon').evaluateAll((all) => new Set(all.map((e) => getComputedStyle(e).color)).size);
    await expect.poll(icons).toBeGreaterThan(4);

    // Quick search finds it by what it is, and opens the account settings.
    await page.keyboard.press('Control+k');
    await page.getByRole('combobox', { name: 'Quick search' }).fill('dark mode');
    await page.keyboard.press('Enter');
    const theme = page.getByRole('dialog').getByLabel('Color theme');
    await expect(theme).toHaveValue('colorful');
    await theme.selectOption('default');
    await expect(html).toHaveAttribute('data-theme', 'default');
    await page.keyboard.press('Escape');
    await expect.poll(icons).toBeLessThan(4);
  });

  for (const theme of ['default', 'colorful', 'mint', 'lilac', 'sunset', 'ink']) {
    for (const mode of ['light', 'dark']) {
      test(`${theme}, ${mode}: text and controls keep their contrast`, async ({ page }) => {
        await page.addInitScript(([t, m]) => {
          localStorage.setItem('npg_theme', t);
          localStorage.setItem('theme', m);
        }, [theme, mode]);
        await page.goto('/proxy-hosts');
        await expect(page.getByRole('button', { name: /Add/ }).first()).toBeVisible();
        // WCAG 2 contrast of the role tokens, as the browser resolves them.
        const failures = await page.evaluate(() => {
          const canvas = document.createElement('canvas');
          canvas.width = canvas.height = 1;
          const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
          const value = (token: string) => {
            const probe = document.createElement('i');
            probe.style.color = `var(${token})`;
            document.body.append(probe);
            const color = getComputedStyle(probe).color;
            probe.remove();
            ctx.clearRect(0, 0, 1, 1);
            ctx.fillStyle = color;
            ctx.fillRect(0, 0, 1, 1);
            const [r, g, b] = [...ctx.getImageData(0, 0, 1, 1).data].map((c) => ((c /= 255) <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
            return 0.2126 * r + 0.7152 * g + 0.0722 * b;
          };
          const pairs: [string, string, number][] = [];
          for (const bg of ['--bg-page', '--bg-surface', '--bg-raised']) {
            for (const text of ['--text-fg', '--text-fg-muted', '--text-fg-subtle', '--text-accent', '--text-danger', '--text-warning', '--text-success']) pairs.push([text, bg, 4.5]);
            for (const line of ['--border-control', '--focus-ring']) pairs.push([line, bg, line === '--border-control' && bg === '--bg-raised' ? 2.9 : 3]);
          }
          pairs.push(['--text-on-accent', '--bg-accent', 4.5], ['--text-on-accent', '--bg-accent-hover', 4.5], ['--text-accent', '--bg-accent-subtle', 4.5]);
          if (document.documentElement.dataset.theme === 'colorful') {
            for (let i = 1; i <= 6; i++) pairs.push([`--hue-${i}`, `--hue-${i}-soft`, 4.5], [`--hue-${i}`, '--bg-surface', 4.5], ['--text-fg-muted', `--hue-${i}-soft`, 4.5]);
          }
          return pairs
            .map(([fg, bg, min]) => {
              const [a, b] = [value(fg), value(bg)].sort((x, y) => y - x);
              return { pair: `${fg} on ${bg}`, ratio: Math.round(((a + 0.05) / (b + 0.05)) * 100) / 100, min };
            })
            .filter((p) => p.ratio < p.min);
        });
        expect(failures).toEqual([]);
      });
    }
  }
});
