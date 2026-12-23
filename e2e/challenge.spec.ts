import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Intermediate',
  kit: 'protocol-compose-python-kit.zip',
  reading: '#further-reading',
  readingItems: 3,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return "k3v9q0zt7m2xw5ra"', says: /returned text, but it must return bytes/ },
    { body: 'return [107, 51]', says: /returned a list, but it must return bytes/ },
    { body: 'return oracle.captured("please")["iv"]', says: /oracle\.captured\(\) with nothing between the parentheses/ },
    { body: 'return [oracle.captured() for _ in range(9)][0]["iv"]', says: /at most 8 calls/ },
    { body: 'return bytes(oracle.send(oracle.captured()))', says: /oracle\.send\(\) takes a list of records/ },
    { body: 'r = oracle.captured()\n    oracle.send([dict(r, ciphertext=r["ciphertext"][:17])])\n    return b""', says: /"ciphertext" must be 1 to 4 whole blocks of 16 bytes/ },
    { body: 'r = oracle.captured()\n    oracle.send([dict(r, tag=bytes(32))])\n    return b""', says: /Unexpected: tag\./ },
    { body: 'oracle.send([oracle.captured()] * 257)\n    return b""', says: /at most 256 records, but you sent 257/ },
    { body: 'r = oracle.captured()\n    for _ in range(19):\n        oracle.send([r] * 256)\n    return b""', says: /allows 4608 records in total/ },
    { body: 'r = oracle.captured()\n    for _ in range(65):\n        oracle.send([r])\n    return b""', says: /at most 64 calls to oracle\.send\(\)/ },
  ],
};

const SOLUTION = program('solutions/mac_then_encrypt.py');

/** The solution with one line changed. It fails when that line is no longer there exactly once. */
function changed(line: string, to: string): string {
  if (SOLUTION.split(line).length !== 2) throw new Error(`the solution no longer contains exactly once: ${line}`);
  return SOLUTION.replace(line, to);
}

/**
 * The control counts only a full "ok" as valid padding. A one-block record with valid padding is
 * "payload-too-short", never "ok", so the control finds no byte and returns 16 question marks,
 * which are not in the secret's alphabet: it wins no game.
 */
const EXERCISES = [
  {
    id: 'mac-then-encrypt',
    starter: program('starters/mac_then_encrypt.py'),
    solution: SOLUTION,
    control: changed('PADDING_VALID = ("payload-too-short", "bad-mac-after-decrypt", "ok")', 'PADDING_VALID = ("ok",)'),
    controlSays: 'The secret does not match',
  },
];

/**
 * The second exercise is the other order. Its worked program is the first solution, unchanged. The
 * receiver checks the tag before it decrypts, so every changed record gets the same reply and the
 * program wins no game. The shared loop below expects every listed solution to win, so this
 * exercise has its own test here.
 */
const OTHER_ORDER = {
  id: 'encrypt-then-mac',
  starter: program('starters/encrypt_then_mac.py'),
  program: program('solutions/encrypt_then_mac.py'),
};

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  test(`${OTHER_ORDER.id}: the same program wins no game, and the panel says why`, async ({ page }) => {
    expect(OTHER_ORDER.program).toBe(SOLUTION);
    expect(OTHER_ORDER.starter).toBe(EXERCISES[0]!.starter);
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(OTHER_ORDER.id);
    await expect(page.locator('#student-code')).toHaveValue(OTHER_ORDER.starter);
    expect(await wins(page, OTHER_ORDER.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('bad-mac-before-decrypt to 0 of your 1 record.');
    expect(await wins(page, OTHER_ORDER.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The secret does not match');
    await expect(page.locator('#student-trial')).toContainText('before it decrypts anything');
    await expect(page.locator('#student-trial')).toContainText('bad-mac-before-decrypt to 256 of your 256 records.');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(OTHER_ORDER.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });

  test('the record of the last game shows every list of records in one line', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(SOLUTION);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial')).toContainText('Secret recovered', RUNTIME);
    // 16 bytes x 256 IVs, one list for each byte.
    await expect(page.locator('#student-trial')).toContainText('You sent 4096 records');
    const calls = page.getByRole('region', { name: 'Calls of the last completed game' });
    await expect(calls.locator('.student-query')).toHaveCount(17);
    await expect(calls.locator('.student-query').nth(1)).toContainText('256 records. First: iv ');
    await expect(calls.locator('.student-query').nth(1)).toContainText(/decrypt-failed-before-mac × 255; payload-too-short × 1 \(item \d+\)|payload-too-short × 1 \(item \d+\); decrypt-failed-before-mac × 255/);
    await calls.focus();
    await page.keyboard.press('End');
    await expect(calls.locator('.student-query').last()).toBeInViewport();
    // A program looks as it is typed: no box around each line, and -> and == are not drawn as one sign.
    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveCSS('border-top-width', '0px');
    for (const code of ['#student-worked-code', '#student-code']) {
      await expect(page.locator(code)).toHaveCSS('font-variant-ligatures', 'none');
    }
  });

  /** Distance in pixels from the bottom of the sticky site header to the top of the panel. */
  const belowHeader = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);
  /** Exhibits 1 and 7 finish drawing after their key work; the panel is placed after that. */
  const drawn = async (page: Page): Promise<void> => {
    await expect(page.locator('#ex1-mte .badge')).toHaveCount(2);
    await expect(page.locator('#sc-status')).toContainText('Fresh ECDH and Ed25519 keys ready');
  };

  for (const width of [1280, 380]) {
    test(`a Challenge link and a shared-program link show the panel’s title below the site header at ${width} pixels`, async ({ page, context }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.goto('./#challenge');
      await drawn(page);
      await expect(page.locator('#student-code')).toBeVisible();
      await expect.poll(() => belowHeader(page)).toBeLessThan(60);
      expect(await belowHeader(page)).toBeGreaterThanOrEqual(0);

      await page.locator('#student-share').click();
      const shared = await context.newPage();
      await shared.setViewportSize({ width, height: 800 });
      await shared.goto(await page.locator('#student-share-link').inputValue());
      await drawn(shared);
      await expect(shared.locator('#student-share-status')).toContainText('Loaded a shared program');
      await expect.poll(() => belowHeader(shared)).toBeLessThan(60);
      expect(await belowHeader(shared)).toBeGreaterThanOrEqual(0);
      await shared.close();
    });
  }

  test('the callout stands right after the hero and the panel last in the column, before Further reading and the footer', async ({ page }) => {
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout')).toHaveAttribute('aria-label', 'Student challenge');
    // The shared lab layout: the exhibit strip after the callout, the panel after the exhibits and last in
    // their column, then Further reading, Related demos and the scripture footer, in that order.
    await expect(page.locator('.challenge-callout + nav.exhibit-strip + main#main-content')).toHaveCount(1);
    await expect(page.locator('main#main-content + #challenge:last-child')).toHaveCount(1);
    await expect(page.locator('#further-reading + .related-demos + footer.scripture-footer:last-child')).toHaveCount(1);
    await expect(page.locator('#challenge')).toHaveAttribute('aria-label', 'Challenge');
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
