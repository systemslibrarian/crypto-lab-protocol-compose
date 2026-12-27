import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';

/**
 * Functional regression gate for the Protocol Composition demo.
 *
 * The a11y spec proves the page is reachable and scannable; this one proves the
 * page is *right*. Every assertion is checked against something the page itself
 * rendered — the message in `#oracle-message` is the plaintext the padding
 * oracle must hand back, the number of tag cells is what the timed-guess counter
 * must be 256x, the secret in `#crime-secret` is what the length attack must
 * reproduce — so a wrong verdict cannot be papered over with a hardcoded string.
 * The claims the README makes are pinned end to end:
 *
 *   1. Exhibit 1 seals two messages in all four orders, and the equality verdict
 *      each card prints agrees with the two tag hexes printed right above it —
 *      E&M and only E&M snaps to one tag when the plaintexts match.
 *   2. Exhibit 2 recovers the typed message byte for byte from MtE with no key.
 *      The headline count, the query counter, and the "recovered message + N
 *      bytes of tag & padding" split all agree, and the split sums to the real
 *      CBC ciphertext length. Its live mechanism diagram sweeps the
 *      attacker-controlled byte and flips the matching plaintext byte, and the
 *      EtM / empty-message paths reach their own states naming their own cause.
 *   3. Exhibit 3's bars are the leak: each position's comparison count is >= the
 *      previous one, at least one byte longer than a wrong guess would run, and
 *      drives the bar height. Constant-time mode recovers nothing and says so.
 *   4. Exhibit 4 recovers the session secret from compressed length alone, with
 *      queries == secret length x alphabet size, and the recovered string,
 *      the reflected-request panel and the verdict all agreeing on the outcome.
 *   5. Exhibits 5 and 6 (TLS walkthrough, checklist) are self-consistent: the
 *      active dot's safety class matches the badge on the card it points at, and
 *      every branch of the checklist is reachable and names its cause.
 *   7. Exhibit 7: independent Node checks, strip/forward attacks, identity repair,
 *      noncanonical signatures, negative claim, and async retirement.
 *   6. Stale state is retracted: editing either Exhibit 1 message or the oracle's
 *      configuration takes the previous verdict down instead of leaving it
 *      standing over inputs it was never computed from (both were live bugs).
 */

const CRIME_ALPHABET_SIZE = 36; // src/crime.ts: [a-z0-9]
const TAG_BYTE_VALUES = 256; // one timed guess per possible byte value

/** "8,885" -> 8885. Fails loudly rather than yielding NaN. */
function count(raw: string | null): number {
  const digits = (raw ?? '').replace(/[,\s]/g, '');
  expect(digits).toMatch(/^\d+$/);
  return Number(digits);
}

async function text(scope: Page | Locator, selector: string): Promise<string> {
  return ((await scope.locator(selector).textContent()) ?? '').trim();
}

/** AES-CBC ciphertext length for `plaintextBytes` + a 32-byte HMAC tag. */
function cbcLength(plaintextBytes: number): number {
  return 16 * Math.ceil((plaintextBytes + 32 + 1) / 16);
}

interface RepeatRow {
  a: string;
  b: string;
  flaggedEqual: boolean;
  label: string;
  verdict: string;
  verdictClass: string;
}

/**
 * Read one Exhibit 1 card: the two hex strings it printed for messages A and B,
 * whether it flagged them as identical, and the equality badge it drew. The page
 * shortens anything over 16 bytes to `32 hex chars + …`, so both halves are
 * compared on the same displayed prefix.
 */
async function repeatRow(page: Page, cardId: string): Promise<RepeatRow> {
  const row = page.locator(`${cardId} .repeat`);
  const codes = await row.locator('code').allTextContents();
  expect(codes).toHaveLength(2);
  const strip = (value: string): string => value.replace(/^msg [AB]:\s*/, '').replace(/…$/, '');
  const [a, b] = codes.map(strip);
  expect(a).toMatch(/^[0-9a-f]{32}$/);
  expect(b).toMatch(/^[0-9a-f]{32}$/);
  const badge = page.locator(`${cardId} .card-body .badge`).first();
  return {
    a,
    b,
    flaggedEqual: ((await row.getAttribute('class')) ?? '').includes('repeat-match'),
    label: await text(page, `${cardId} .repeat-label`),
    verdict: ((await badge.textContent()) ?? '').trim(),
    verdictClass: (await badge.getAttribute('class')) ?? '',
  };
}

interface TimingCell {
  hex: string;
  ran: number;
  outOf: number;
  heightPct: number;
}

async function timingCells(page: Page): Promise<TimingCell[]> {
  return page.locator('#tmg-visual .tmg-cell').evaluateAll((cells) =>
    cells.map((cell) => {
      const readout = cell.querySelector('.tmg-readout')?.textContent ?? '';
      const match = /ran (\d+)\/(\d+)/.exec(readout);
      const height = /height:\s*(\d+)%/.exec(
        cell.querySelector<HTMLElement>('.tmg-bar-fill')?.getAttribute('style') ?? '',
      );
      return {
        hex: (cell.querySelector('code')?.textContent ?? '').trim(),
        ran: match ? Number(match[1]) : -1,
        outOf: match ? Number(match[2]) : -1,
        heightPct: height ? Number(height[1]) : -1,
      };
    }),
  );
}

async function runOracle(page: Page): Promise<void> {
  await page.locator('#oracle-run').click();
  await expect(page.locator('#oracle-status')).not.toBeEmpty({ timeout: 120_000 });
  await expect(page.locator('#oracle-run')).toBeEnabled({ timeout: 120_000 });
}

// Uncaught page exceptions fail the test that provoked them. Reset per test; a
// worker only ever runs one test at a time, so this stays test-scoped.
let pageErrors: string[] = [];

test.beforeEach(async ({ page }) => {
  pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(String(error)));
  await page.goto('.');
  // Exhibit 1 auto-runs at load; its badges are the signal that WebCrypto came
  // up and the page finished its first seal.
  await expect(page.locator('#ex1-mte .card-body .badge').first()).toBeVisible();
});

test.afterEach(() => {
  expect(pageErrors).toEqual([]);
});

// ---------------------------------------------------------------------------
// Exhibit 1 — the four orders side by side.
// ---------------------------------------------------------------------------

test('every card equality verdict follows the two hexes printed above it', async ({ page }) => {
  await expect(page.locator('#ex1-hint')).toContainText('A and B differ');

  for (const cardId of ['#ex1-mte', '#ex1-etm', '#ex1-eam', '#ex1-aead']) {
    const row = await repeatRow(page, cardId);
    // Distinct messages under distinct random IVs: nothing may repeat, and the
    // "identical across A and B" flag must agree with the hexes on screen.
    expect(row.a).not.toBe(row.b);
    expect(row.flaggedEqual).toBe(false);
    expect(row.label).not.toContain('identical');
    expect(row.verdictClass).toContain('badge-observed');
  }
  const exhibit = page.locator('section[aria-labelledby="ex1-title"]');
  await expect(exhibit).toContainText('Collisions between different messages are possible');
  await expect(page.locator('#ex1-eam .badge-observed')).toContainText('The tags differ in this pair');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="ex1-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  // Only MtE hides its tag inside the ciphertext; the other three publish one.
  expect(await text(page, '#ex1-mte .repeat-label')).toBe('ciphertext');
  for (const cardId of ['#ex1-etm', '#ex1-eam', '#ex1-aead']) {
    expect(await text(page, `${cardId} .repeat-label`)).toBe('tag');
  }
});

test('identical messages leak through E&M alone, and the badge names the leak', async ({ page }) => {
  await page.locator('#ex1-match').click();
  await expect(page.locator('#ex1-hint')).toContainText('A and B are identical');
  expect(await page.locator('#ex1-b').inputValue()).toBe(await page.locator('#ex1-a').inputValue());

  // E&M MACs the plaintext, so equal plaintexts collapse to one tag — the whole
  // point of the exhibit. The page must both print equal hexes and say so.
  const eam = await repeatRow(page, '#ex1-eam');
  expect(eam.a).toBe(eam.b);
  expect(eam.flaggedEqual).toBe(true);
  expect(eam.label).toContain('identical across A and B');
  expect(eam.verdictClass).toContain('badge-danger');
  expect(eam.verdict).toContain('equal message bytes repeat this tag');

  // Everything else stays different, because a fresh random IV/nonce feeds it.
  for (const cardId of ['#ex1-mte', '#ex1-etm', '#ex1-aead']) {
    const row = await repeatRow(page, cardId);
    expect(row.a).not.toBe(row.b);
    expect(row.flaggedEqual).toBe(false);
    expect(row.verdictClass).toContain('badge-observed');
  }
});

test('editing a message retracts the seal instead of leaving a stale verdict', async ({ page }) => {
  // Regression: the cards and the hint are verdicts about the text that was
  // sealed. Before the fix, "A and B are identical" and E&M's "identical tag"
  // risk badge stayed up over two textareas the reader could see differed.
  await page.locator('#ex1-match').click();
  await expect(page.locator('#ex1-hint')).toContainText('A and B are identical');

  await page.locator('#ex1-b').fill('transfer=2500&to=mallory');
  await expect(page.locator('#ex1-hint')).toContainText('Messages changed');
  for (const cardId of ['#ex1-mte', '#ex1-etm', '#ex1-eam', '#ex1-aead']) {
    await expect(page.locator(`${cardId} .card-body`)).toBeEmpty();
  }

  // And re-sealing recomputes rather than restoring the retracted verdict.
  await page.locator('#ex1-run').click();
  await expect(page.locator('#ex1-hint')).toContainText('A and B differ');
  const eam = await repeatRow(page, '#ex1-eam');
  expect(eam.a).not.toBe(eam.b);
  expect(eam.flaggedEqual).toBe(false);
});

test('editing while Exhibit 1 WebCrypto is in flight cannot resurrect retired cards', async ({ page }) => {
  await page.evaluate(() => {
    const original = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      await new Promise((resolve) => setTimeout(resolve, 250));
      return original(...args);
    };
  });

  await page.locator('#ex1-run').click();
  await expect(page.locator('#ex1-run')).toBeDisabled();
  await page.locator('#ex1-b').fill('edited while sealing');
  await expect(page.locator('#ex1-run')).toBeEnabled();
  await expect(page.locator('#ex1-hint')).toContainText('Messages changed');
  for (const cardId of ['#ex1-mte', '#ex1-etm', '#ex1-eam', '#ex1-aead']) {
    await expect(page.locator(`${cardId} .card-body`)).toBeEmpty();
  }
});

test('a failed Exhibit 1 replacement leaves no current cards and can be retried', async ({ page }) => {
  await page.evaluate(() => {
    const original = crypto.subtle.encrypt.bind(crypto.subtle);
    const release = new Promise<void>(resolve => {
      window.addEventListener('fail-classroom-seal', () => {
        crypto.subtle.encrypt = original;
        resolve();
      }, { once: true });
    });
    crypto.subtle.encrypt = async () => {
      const state = document.documentElement.dataset;
      state.classroomSealCalls = String(Number(state.classroomSealCalls ?? 0) + 1);
      await release;
      throw new Error('Synthetic sealing failure');
    };
  });
  const run = page.locator('#ex1-run');
  const hint = page.locator('#ex1-hint');
  const cards = page.locator('#ex1-mte .card-body');
  await run.press('Enter');
  await expect(hint).toContainText('Sealing both messages');
  await expect(run).toBeDisabled();
  await expect(run).toBeFocused();
  await expect(page.locator('html')).toHaveAttribute('data-classroom-seal-calls', '8');
  await page.keyboard.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-classroom-seal-calls', '8');
  await expect(cards).toBeEmpty();
  const scan = await new AxeBuilder({ page }).include('#ex1-run').include('#ex1-hint')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.evaluate(() => window.dispatchEvent(new Event('fail-classroom-seal')));
  await expect(run).toBeEnabled();
  await expect(run).toBeFocused();
  await expect(hint).toContainText('Sealing failed. No current comparison.');
  await expect(cards).toBeEmpty();
  await run.press('Enter');
  await expect(hint).toContainText('A and B differ after UTF-8 encoding');
  await expect(cards.locator('.badge').first()).toBeVisible();
});

test('the Match edit retires an in-flight Exhibit 1 comparison', async ({ page }) => {
  await page.evaluate(() => {
    const original = crypto.subtle.encrypt.bind(crypto.subtle);
    const release = new Promise<void>(resolve => window.addEventListener('resume-classroom-seal', () => {
      crypto.subtle.encrypt = original;
      resolve();
    }, { once: true }));
    crypto.subtle.encrypt = async (...args) => {
      await release;
      return original(...args);
    };
  });
  const run = page.locator('#ex1-run');
  await run.click();
  await page.locator('#ex1-match').click();
  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-seal')));
  await expect(run).toBeEnabled();
  await expect(page.locator('#ex1-hint')).toContainText('Messages changed');
  await expect(page.locator('#ex1-eam .card-body')).toBeEmpty();
});

test('the Exhibit 1 equality verdict compares UTF-8 bytes', async ({ page }) => {
  await page.evaluate(() => {
    document.querySelector<HTMLTextAreaElement>('#ex1-a')!.value = String.fromCharCode(0xd800);
    document.querySelector<HTMLTextAreaElement>('#ex1-b')!.value = '\uFFFD';
  });
  await page.locator('#ex1-run').click();
  await expect(page.locator('#ex1-hint')).toContainText('A and B are identical after UTF-8 encoding');
  await expect(page.locator('#ex1-eam .badge-danger')).toContainText('equal message bytes repeat this tag');
});

// ---------------------------------------------------------------------------
// Exhibit 2 — the padding oracle. Runs with motion reduced so the demo takes its
// no-animation path: the recovery itself is identical, and the assertions are
// about the recovered bytes, not the frame rate. One animated test below covers
// the mechanism diagram the README promises.
// ---------------------------------------------------------------------------

test.describe('padding oracle (reduced motion)', () => {
  // MUST be emulateMedia: on Playwright 1.61.1 test.use({ reducedMotion }) never
  // reaches the page (matchMedia still reports false), so the animations these
  // assertions are meant to skip kept running at full speed.
  test.beforeEach(async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    expect(
      await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
      'reduced-motion emulation did not reach the page',
    ).toBe(true);
  });

  test('MtE hands back exactly the message that was typed, and the counts add up', async ({ page }) => {
    await page.locator('#oracle-message').fill('pay=mallory;amt=99');
    const secret = await page.locator('#oracle-message').inputValue();
    const secretBytes = new TextEncoder().encode(secret).length;

    await runOracle(page);

    // The headline verdict, checked against the page's own input: the attacker
    // reconstructed the plaintext with no key.
    await expect(page.locator('#oracle-status')).toHaveClass(/verdict-danger/);
    await expect(page.locator('#oracle-status')).toContainText('MtE broken');
    expect(await text(page, '#oracle-visual .recovery-text')).toBe(secret);

    // The two numbers on screen are the same number, and it is a plausible
    // number of oracle queries for this ciphertext: at least one per byte, at
    // most a full 0x00..0xFF sweep plus the disambiguation probe per byte.
    const total = cbcLength(secretBytes);
    const queries = count(await text(page, '#oracle-status .stat'));
    expect(count(await text(page, '#oracle-counter .counter-num'))).toBe(queries);
    expect(queries).toBeGreaterThanOrEqual(total);
    expect(queries).toBeLessThanOrEqual(total * (TAG_BYTE_VALUES + 2));

    // Parts sum to the whole: the readable message plus the "+ N bytes of HMAC
    // tag & CBC padding" tail is the entire CBC ciphertext, so nothing was left
    // unrecovered behind the claim of a full break.
    const extra = count(/\+\s*([\d,]+)\s*bytes/.exec(await text(page, '#oracle-visual .recovery-extra'))?.[1] ?? '');
    expect(secretBytes + extra).toBe(total);
    expect(extra).toBeGreaterThanOrEqual(32); // the sealed HMAC-SHA-256 tag
    await expect(page.locator('#oracle-visual .pending')).toHaveCount(0);

    // The mechanism diagram settles on block 0 with all 16 bytes locked in, and
    // the plaintext track spells the start of the stolen message.
    await expect(page.locator('#oracle-mech')).not.toHaveClass(/mech-idle/);
    await expect(page.locator('#mech-cprev .mech-locked')).toHaveCount(16);
    await expect(page.locator('#mech-plain .mech-hit')).toHaveCount(16);
    await expect(page.locator('#mech-plain .mech-pending')).toHaveCount(0);
    const glyphs = (await page.locator('#mech-plain .mech-byte').allTextContents()).join('');
    expect(glyphs.slice(0, 16)).toBe(secret.slice(0, 16));
  });

  test('EtM rejects the modified packet before decryption', async ({ page }) => {
    await page.selectOption('#oracle-mode', 'etm');
    await runOracle(page);

    await expect(page.locator('#oracle-status')).toHaveClass(/verdict-safe/);
    await expect(page.locator('#oracle-status')).toContainText('rejects the modified packet before decryption');
    // The cause is named: the MAC covers the ciphertext and is checked first.
    await expect(page.locator('#oracle-status')).toContainText('The MAC covers the IV and ciphertext.');
    await expect(page.locator('#oracle-visual')).toContainText('rejected at the MAC');
    await expect(page.locator('#oracle-visual')).toContainText('Decryption did not run for this modified packet.');
    expect(count(await text(page, '#oracle-counter .counter-num'))).toBe(0);
    await expect(page.locator('#oracle-counter')).toContainText('padding-oracle recovery queries');

    // Nothing was recovered, so the mechanism diagram must not imply a leak.
    await expect(page.locator('#oracle-mech')).toHaveClass(/mech-idle/);
    await expect(page.locator('#mech-plain .mech-hit')).toHaveCount(0);
    await expect(page.locator('#mech-plain .mech-pending')).toHaveCount(16);
  });

  test('an empty message is refused without claiming a break', async ({ page }) => {
    await page.locator('#oracle-message').fill('   ');
    await runOracle(page);

    await expect(page.locator('#oracle-status')).toHaveText('Enter a message before running the attack.');
    await expect(page.locator('#oracle-status')).not.toHaveClass(/verdict-/);
    await expect(page.locator('#oracle-visual')).toBeEmpty();
    await expect(page.locator('#oracle-counter')).toBeEmpty();
  });

  test('changing the configuration retracts the previous oracle verdict', async ({ page }) => {
    // Regression: "✗ MtE broken: full plaintext recovered … pay=bob;amt=1337"
    // used to stay on screen — with its query count and the mechanism diagram
    // frozen on the stolen bytes — after the composition select flipped to the
    // one labelled "safe", or after the message it named was edited.
    await runOracle(page);
    await expect(page.locator('#oracle-status')).toHaveClass(/verdict-danger/);

    await page.selectOption('#oracle-mode', 'etm');
    await expect(page.locator('#oracle-status')).toBeEmpty();
    await expect(page.locator('#oracle-status')).not.toHaveClass(/verdict-/);
    await expect(page.locator('#oracle-counter')).toBeEmpty();
    await expect(page.locator('#oracle-visual')).toHaveText('Press “Run the attack” to begin.');
    await expect(page.locator('#oracle-mech')).toHaveClass(/mech-idle/);
    await expect(page.locator('#mech-plain .mech-hit')).toHaveCount(0);

    // Same for the secret message: run again, then retype it.
    await page.selectOption('#oracle-mode', 'mte');
    await runOracle(page);
    await expect(page.locator('#oracle-status')).toHaveClass(/verdict-danger/);
    await page.locator('#oracle-message').fill('pay=carol;amt=1');
    await expect(page.locator('#oracle-status')).toBeEmpty();
    await expect(page.locator('#oracle-visual')).not.toContainText('recovered message');
    await expect(page.locator('#oracle-mech')).toHaveClass(/mech-idle/);

    // The control is still live afterwards — the retraction does not dead-end it.
    await runOracle(page);
    expect(await text(page, '#oracle-visual .recovery-text')).toBe('pay=carol;amt=1');
  });
});

test('the mechanism diagram sweeps the attacked byte while the attack runs', async ({ page }) => {
  // README: the live CBC diagram "lights up the attacker-controlled byte and
  // flips the matching plaintext byte green in step with the recovery". Run at
  // full motion so the sweep actually happens; a short message keeps it brief.
  await page.locator('#oracle-message').fill('hi');
  await page.locator('#oracle-run').click();

  // Exactly one byte is lit at a time, and the plaintext track is still filling
  // in while it is — i.e. the diagram is driven in step with the recovery rather
  // than painted once at the end. Both facts are read in the same tick so the
  // pair cannot be satisfied by two different moments of the run.
  await page.waitForFunction(
    () =>
      document.querySelectorAll('#mech-cprev .mech-sweeping').length === 1 &&
      document.querySelectorAll('#mech-plain .mech-hit').length < 16,
    null,
    { timeout: 30_000 },
  );

  await expect(page.locator('#oracle-status')).toContainText('MtE broken', { timeout: 120_000 });
  await expect(page.locator('#mech-cprev .mech-sweeping')).toHaveCount(0);
  await expect(page.locator('#mech-plain .mech-hit')).toHaveCount(16);
  const glyphs = (await page.locator('#mech-plain .mech-byte').allTextContents()).join('');
  expect(glyphs.startsWith('hi')).toBe(true);
});

test('editing while the padding-oracle seal is in flight retires the pending result', async ({ page }) => {
  await page.evaluate(() => {
    const original = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = async (...args) => {
      (window as typeof window & { delayedHmacStarted?: boolean }).delayedHmacStarted = true;
      await new Promise((resolve) => setTimeout(resolve, 250));
      return original(...args);
    };
  });

  await page.locator('#oracle-message').fill('old oracle input');
  await page.locator('#oracle-run').click();
  await page.waitForFunction(() => (window as typeof window & { delayedHmacStarted?: boolean }).delayedHmacStarted);
  await page.locator('#oracle-message').fill('edited while sealing');
  await expect(page.locator('#oracle-run')).toBeEnabled({ timeout: 30_000 });
  await expect(page.locator('#oracle-status')).toBeEmpty();
  await expect(page.locator('#oracle-visual')).toHaveText('Press “Run the attack” to begin.');
  await expect(page.locator('#oracle-counter')).toBeEmpty();
  await expect(page.locator('#oracle-mech')).toHaveClass(/mech-idle/);
});

// ---------------------------------------------------------------------------
// Exhibit 3 — timing side-channel on the tag comparison.
// ---------------------------------------------------------------------------

test.describe('timing side-channel (reduced motion)', () => {
  // MUST be emulateMedia: on Playwright 1.61.1 test.use({ reducedMotion }) never
  // reaches the page (matchMedia still reports false), so the animations these
  // assertions are meant to skip kept running at full speed.
  test.beforeEach(async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    expect(
      await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
      'reduced-motion emulation did not reach the page',
    ).toBe(true);
  });

  test('the naive compare gives up the whole tag, and the bars are the leak', async ({ page }) => {
    expect(await text(page, '#tmg-secret')).toMatch(/^(?:·· ){7}··$/); // 8 masked bytes
    await page.locator('#tmg-run').click();
    await expect(page.locator('#tmg-status')).toContainText('Naive compare broken', { timeout: 60_000 });
    await expect(page.locator('#tmg-status')).toHaveClass(/verdict-danger/);

    const cells = await timingCells(page);
    expect(cells).toHaveLength(8);
    const total = cells.length;

    cells.forEach((cell, i) => {
      expect(cell.hex).toMatch(/^[0-9a-f]{2}$/);
      expect(cell.outOf).toBe(total);
      // A wrong guess stops at byte i+1; the winner runs at least one further.
      expect(cell.ran).toBeGreaterThanOrEqual(Math.min(i + 2, total));
      expect(cell.ran).toBeLessThanOrEqual(total);
      // Bar height IS the comparison count, to the same rounding the page uses.
      expect(cell.heightPct).toBe(Math.round((cell.ran / total) * 100));
      // Rows chain: each recovered byte lets the compare run at least as far as
      // the one before it did.
      if (i > 0) expect(cell.ran).toBeGreaterThanOrEqual(cells[i - 1].ran);
    });
    // The last byte lets the compare run to completion — that is the match.
    expect(cells[total - 1].ran).toBe(total);

    // Headline count == counter == one timed guess per byte value per position.
    const queries = count(await text(page, '#tmg-status .stat'));
    expect(queries).toBe(total * TAG_BYTE_VALUES);
    expect(count(await text(page, '#tmg-counter .counter-num'))).toBe(queries);
  });

  test('the constant-time compare recovers nothing and proves it by revealing the tag', async ({ page }) => {
    await page.selectOption('#tmg-mode', 'ct');
    await page.locator('#tmg-run').click();
    await expect(page.locator('#tmg-status')).toContainText('Fixed-work model holds', { timeout: 60_000 });
    await expect(page.locator('#tmg-status')).toHaveClass(/verdict-safe/);
    await expect(page.locator('#tmg-status')).toContainText('recovers nothing');

    const revealed = await text(page, '#tmg-status code');
    expect(revealed).toMatch(/^[0-9a-f]{16}$/);

    const cells = await timingCells(page);
    expect(cells).toHaveLength(8);
    // Flat bars: every guess costs the same work, so there is no signal at all.
    for (const cell of cells) {
      expect(cell.ran).toBe(cells.length);
      expect(cell.heightPct).toBe(100);
    }
    // The cells show the tag the status revealed, not something "recovered".
    expect(cells.map((c) => c.hex).join('')).toBe(revealed);
    // Same work spent as the naive run — the cost is identical, the leak is not.
    expect(count(await text(page, '#tmg-counter .counter-num'))).toBe(cells.length * TAG_BYTE_VALUES);
  });

  test('switching comparison mode retracts the verdict and draws a fresh tag', async ({ page }) => {
    await page.locator('#tmg-run').click();
    await expect(page.locator('#tmg-status')).toContainText('Naive compare broken', { timeout: 60_000 });

    await page.selectOption('#tmg-mode', 'ct');
    await expect(page.locator('#tmg-status')).toBeEmpty();
    await expect(page.locator('#tmg-status')).not.toHaveClass(/verdict-/);
    await expect(page.locator('#tmg-counter')).toBeEmpty();
    await expect(page.locator('#tmg-visual')).toBeEmpty();

    // The next run must attack a newly drawn tag, not replay the recovered one.
    await page.locator('#tmg-run').click();
    await expect(page.locator('#tmg-status')).toContainText('Fixed-work model holds', { timeout: 60_000 });
  });
});

test('switching mode during the timing animation cannot repaint a retired verdict', async ({ page }) => {
  await page.locator('#tmg-run').click();
  await expect(page.locator('#tmg-status')).toContainText('comparison-work oracle');
  await page.selectOption('#tmg-mode', 'ct');
  await expect(page.locator('#tmg-run')).toBeEnabled({ timeout: 30_000 });
  await expect(page.locator('#tmg-status')).toBeEmpty();
  await expect(page.locator('#tmg-visual')).toBeEmpty();
  await expect(page.locator('#tmg-counter')).toBeEmpty();
});

// ---------------------------------------------------------------------------
// Exhibit 4 — CRIME: recovery from compressed length alone.
// ---------------------------------------------------------------------------

test.describe('CRIME length leak (reduced motion)', () => {
  // MUST be emulateMedia: on Playwright 1.61.1 test.use({ reducedMotion }) never
  // reaches the page (matchMedia still reports false), so the animations these
  // assertions are meant to skip kept running at full speed.
  test.beforeEach(async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    expect(
      await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
      'reduced-motion emulation did not reach the page',
    ).toBe(true);
  });

  test('the session secret falls out of the compressed length alone', async ({ page }) => {
    const secret = (await text(page, '#crime-secret')).replace(/^session=/, '');
    expect(secret).toMatch(/^[a-z0-9]{8}$/);

    await page.locator('#crime-run').click();
    await expect(page.locator('#crime-status')).toContainText(/recovered|stalled/, { timeout: 120_000 });

    const guessed = await text(page, '#crime-visual .recovery-text');
    expect(guessed).toHaveLength(secret.length);
    // The reflected-request panel shows the true secret above the attacker's
    // reconstruction, so the two runs must be exactly those two strings.
    expect(await text(page, '#crime-secret-run')).toBe(secret);
    expect(await text(page, '#crime-guess-run')).toBe(guessed);

    // One length measurement per alphabet character per position, every run.
    const queries = count(await text(page, '#crime-counter .counter-num'));
    expect(queries).toBe(secret.length * CRIME_ALPHABET_SIZE);

    if (guessed === secret) {
      await expect(page.locator('#crime-status')).toHaveClass(/verdict-danger/);
      await expect(page.locator('#crime-status')).toContainText('Full secret recovered');
      expect(count(await text(page, '#crime-status .stat'))).toBe(queries);
      // The winning blob's size is reported, and it is a real byte count.
      const size = await text(page, '#crime-sizebar .crime-size-val');
      expect(size).toMatch(/^\d+ bytes$/);
      expect(count(/(\d+)/.exec(size)![1])).toBeGreaterThan(0);
      await expect(page.locator('#crime-visual .pending')).toHaveCount(0);
    } else {
      // Compression noise tied two characters: the page must own the stall
      // rather than claim a recovery it did not make.
      await expect(page.locator('#crime-status')).not.toHaveClass(/verdict-danger/);
      await expect(page.locator('#crime-status')).toContainText('stalled on compression noise');
    }
  });

  test('New secret draws a different secret and clears the previous recovery', async ({ page }) => {
    const first = await text(page, '#crime-secret');
    await page.locator('#crime-run').click();
    await expect(page.locator('#crime-status')).toContainText(/recovered|stalled/, { timeout: 120_000 });
    await expect(page.locator('#crime-reset')).toBeEnabled();

    await page.locator('#crime-reset').click();
    expect(await text(page, '#crime-secret')).not.toBe(first);
    await expect(page.locator('#crime-status')).toBeEmpty();
    await expect(page.locator('#crime-visual')).toBeEmpty();
    await expect(page.locator('#crime-counter')).toBeEmpty();
    await expect(page.locator('#crime-sizebar')).toBeEmpty();
    // The reflected panel is re-masked: nothing of the new secret is on screen.
    await expect(page.locator('#crime-secret-run .crime-run-match')).toHaveCount(0);
  });
});

// ---------------------------------------------------------------------------
// Exhibit 5 — TLS walkthrough.
// ---------------------------------------------------------------------------

test('the TLS walkthrough steps danger -> warn -> safe, dot matching badge', async ({ page }) => {
  const dots = page.locator('#tls-dots .tls-dot');
  await expect(dots).toHaveCount(3);
  await expect(page.locator('#tls-dots .tls-dot-danger')).toHaveCount(1);
  await expect(page.locator('#tls-dots .tls-dot-warn')).toHaveCount(1);
  await expect(page.locator('#tls-dots .tls-dot-safe')).toHaveCount(1);

  const seen: string[] = [];
  for (let step = 0; step < 3; step += 1) {
    const classes = await dots.evaluateAll((els) => els.map((el) => el.className));
    const activeIndex = classes.findIndex((c) => c.includes('tls-dot-active'));
    expect(activeIndex).toBe(step);
    // The safety the dot advertises is the safety the card badges.
    const safety = /tls-dot-(danger|warn|safe)/.exec(classes[activeIndex])![1];
    await expect(page.locator('#tls-card .badge')).toHaveClass(new RegExp(`badge-${safety}`));
    seen.push(safety);
    const version = await text(page, '#tls-card h3');
    expect(version).toMatch(/^TLS /);
    for (const field of ['Composition:', 'Record-layer consequence:', 'Lesson:']) {
      await expect(page.locator('#tls-card')).toContainText(field);
    }
    if (step === 1) {
      const card = page.locator('#tls-card');
      await expect(card.locator('.badge')).toHaveText('Legacy CBC risk');
      await expect(card).toContainText('TLS 1.2 also supports AEAD suites.');
      await expect(card).toContainText('Eligible CBC suites can negotiate Encrypt-then-MAC (RFC 7366).');
      await expect(page.getByRole('link', { name: 'RFC 5246 §6.2.3.3' })).toHaveAttribute(
        'href', 'https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3.3'
      );
    }
    if (step === 2) {
      await expect(page.locator('#tls-card .badge')).toHaveText('AEAD-only records');
      await expect(page.locator('#tls-card')).toContainText('All protected records use AEAD');
      await expect(page.locator('#tls-card')).toContainText('Early data (0-RTT) still requires separate replay safeguards.');
      const axe = await new AxeBuilder({ page }).include('section[aria-labelledby="ex5-title"]')
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(axe.violations).toEqual([]);
    }
    await page.locator('#tls-next').click();
  }
  expect(seen).toEqual(['danger', 'warn', 'safe']);
  // Next wrapped back to the start; Previous wraps the other way.
  await expect(page.locator('#tls-dots .tls-dot').first()).toHaveClass(/tls-dot-active/);
  await page.locator('#tls-prev').click();
  await expect(page.locator('#tls-dots .tls-dot').nth(2)).toHaveClass(/tls-dot-active/);
});

test('play advances the walkthrough and pause actually stops it', async ({ page }) => {
  const playback = page.locator('#tls-play');
  const version = () => text(page, '#tls-card h3');
  await expect(playback).toHaveAccessibleName('Play walkthrough');
  const before = await version();

  await playback.press('Enter');
  await expect(playback).not.toHaveAttribute('aria-pressed');
  await expect(playback).toHaveAccessibleName('Pause walkthrough');
  // Auto-advance must not spam the live region; manual stepping still announces.
  await expect(page.locator('#tls-card')).toHaveAttribute('aria-live', 'off');
  await expect.poll(version, { timeout: 15_000 }).not.toBe(before);

  await playback.press('Space');
  await expect(playback).not.toHaveAttribute('aria-pressed');
  await expect(playback).toHaveAccessibleName('Play walkthrough');
  await expect(page.locator('#tls-card')).toHaveAttribute('aria-live', 'polite');
  await expect(playback).toBeFocused();
  const { violations } = await new AxeBuilder({ page })
    .include('section[aria-labelledby="ex5-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  const paused = await version();
  await page.waitForTimeout(2500); // longer than the 1800ms auto-advance interval
  expect(await version()).toBe(paused);
});

test('manual TLS navigation stops autoplay and announces the selected card', async ({ page }) => {
  await page.clock.install();
  const card = page.locator('#tls-card');
  const play = page.getByRole('button', { name: 'Play walkthrough' });
  const next = page.getByRole('button', { name: 'Next TLS version' });
  await expect(card.getByRole('heading')).toHaveText('TLS 1.0');
  await play.press('Enter');
  await page.clock.runFor(1801);
  await expect(card.getByRole('heading')).toHaveText('TLS 1.1 / 1.2');

  await next.press('Enter');
  await expect(next).toBeFocused();
  await expect(play).not.toHaveAttribute('aria-pressed');
  await expect(card).toHaveAttribute('aria-live', 'polite');
  await page.clock.runFor(3600);
  await expect(card.getByRole('heading')).toHaveText('TLS 1.3');
  await expect(card).toContainText('Early data (0-RTT) still requires separate replay safeguards.');
});

// ---------------------------------------------------------------------------
// Exhibit 6 — the protocol safety checklist.
// ---------------------------------------------------------------------------

test('the checklist reaches every verdict it can give, naming the cause', async ({ page }) => {
  const cases: Array<{
    aead: string;
    etm: string;
    order: string;
    kind: 'observed' | 'warn' | 'danger';
    verdict: string;
    cause: RegExp;
  }> = [
    { aead: 'yes', etm: 'yes', order: 'etm', kind: 'observed', verdict: 'AEAD selected', cause: /separate-MAC selections apply to the non-AEAD designs/ },
    { aead: 'no', etm: 'yes', order: 'etm', kind: 'warn', verdict: 'Authenticates before decrypting', cause: /constant-time tag comparison/ },
    { aead: 'no', etm: 'no', order: 'etm', kind: 'danger', verdict: 'Order claimed, but not enforced', cause: /Distinguishable failures or timing/ },
    { aead: 'no', etm: 'no', order: 'eam', kind: 'danger', verdict: 'Vulnerable — Encrypt-and-MAC', cause: /reveals repeated messages/ },
    { aead: 'no', etm: 'no', order: 'mte', kind: 'warn', verdict: 'Decrypts before authenticating', cause: /can distinguish padding failures/ },
    { aead: 'no', etm: 'yes', order: 'eam', kind: 'warn', verdict: 'Selections conflict', cause: /must decrypt first/ },
    { aead: 'no', etm: 'yes', order: 'mte', kind: 'warn', verdict: 'Selections conflict', cause: /must decrypt first/ },
  ];

  for (const scenario of cases) {
    await page.selectOption('#chk-aead', scenario.aead);
    if (scenario.aead === 'no') {
      await page.selectOption('#chk-etm', scenario.etm);
      await page.selectOption('#chk-order', scenario.order);
    }
    await page.locator('#chk-run').click();

    const badge = page.locator('#chk-output .badge');
    await expect(badge).toHaveClass(new RegExp(`badge-${scenario.kind}`));
    await expect(badge).toContainText(scenario.verdict);
    await expect(page.locator('#chk-output .note')).toHaveText(scenario.cause);
  }

  // The AEAD card reports the selected construction, with separate requirements.
  await page.selectOption('#chk-etm', 'no');
  await page.selectOption('#chk-order', 'mte');
  await page.selectOption('#chk-aead', 'yes');
  await page.locator('#chk-run').click();
  await expect(page.locator('#chk-output .badge')).toHaveClass(/badge-observed/);
  await expect(page.locator('#chk-output .note')).toContainText('separate-MAC selections apply to the non-AEAD designs');
  const result = await new AxeBuilder({ page }).include('section[aria-labelledby="ex6-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('CBC cards report visible lengths across the padding boundary', async ({ page }) => {
  await page.locator('#ex1-a').fill('a'.repeat(15));
  await page.locator('#ex1-b').fill('a'.repeat(16));
  await page.locator('#ex1-run').click();
  await expect(page.locator('#ex1-mte')).toContainText('A = 48, B = 64');
  for (const card of ['#ex1-etm', '#ex1-eam']) {
    await expect(page.locator(card)).toContainText('A = 16, B = 32');
  }
  await expect(page.locator('#ex1-mte')).not.toContainText('no equality leak');
});

test('the checklist waits for evaluation and discards invalid shared options', async ({ page }) => {
  await expect(page.locator('#chk-output .badge')).toHaveCount(0);
  await page.goto('./?shared=1#ca=unknown&co=unknown&ce=no');
  await expect(page.locator('#chk-aead')).toHaveValue('yes');
  await expect(page.locator('#chk-order')).toHaveValue('etm');
  await expect(page.locator('#chk-etm')).toHaveValue('no');
  await expect(page.locator('#chk-output .badge')).toHaveCount(0);
  await expect(page.locator('#chk-output')).toContainText('Evaluate this design');
  await page.locator('#chk-run').click();
  await expect(page.locator('#chk-output .badge')).toContainText('AEAD selected');
  const { violations } = await new AxeBuilder({ page })
    .include('section[aria-labelledby="ex6-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('conflicting checklist links retire evidence and require explicit confirmation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#ca=yes');
  const button = page.locator('#chk-run');
  const output = page.locator('#chk-output');
  await button.press('Enter');
  await expect(output).toContainText('AEAD selected');

  await page.evaluate(() => { location.hash = 'ca=yes&ca=no&co=mte&ce=no&a=classroom-draft'; });
  await expect(output).toContainText('Its checklist settings were ignored');
  await expect(output.locator('.badge')).toHaveCount(0);
  await expect(page.locator('#chk-aead')).toHaveValue('yes');
  await expect(page.locator('#chk-order')).toHaveValue('etm');
  expect(new URL(page.url()).hash).not.toMatch(/(?:ca=|co=|ce=|classroom-draft)/);
  await expect(button).toHaveText('Use displayed settings');
  const { violations } = await new AxeBuilder({ page }).include('section[aria-labelledby="ex6-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);

  await page.locator('#chk-aead').selectOption('no');
  await button.press('Enter');
  await expect(button).toBeFocused();
  await expect(button).toHaveText('Evaluate this design');
  await expect(output.locator('.badge')).toHaveCount(0);
  await button.press('Enter');
  await expect(output).toContainText('Authenticates before decrypting');

  await page.goto('./#co=etm&co=eam&ca=no');
  await expect(button).toHaveText('Use displayed settings');
  await expect(output.locator('.badge')).toHaveCount(0);
});

test('the classroom cards distinguish CBC unpredictability from GCM uniqueness', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  await expect(page.locator('#ex1-etm')).toContainText('MAC the IV and ciphertext');
  await expect(page.getByText(/Each CBC example samples/)).toContainText('unpredictable 128-bit IV');
  const gcm = page.locator('#ex1-aead');
  await expect(gcm).toContainText('requires per-key IV uniqueness');
  await expect(gcm).toContainText('Distinct examples do not prove uniqueness');
  await expect(gcm.getByRole('link', { name: /NIST SP 800-38D/ })).toHaveAttribute('href', 'https://csrc.nist.gov/pubs/sp/800/38/d/final');
  await expect(gcm.locator('xpath=ancestor::section[1]')).toHaveCSS('opacity', '1');
  const { violations } = await new AxeBuilder({ page }).include('#ex1-etm').include('#ex1-aead')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('GCM reports the observed lengths and separates sealing from opening', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  const gcm = page.locator('#ex1-aead');
  await page.locator('#ex1-a').fill('A');
  await page.locator('#ex1-b').fill('é📚');
  await page.locator('#ex1-run').click();
  await expect(gcm).toContainText('A = 1, B = 6');
  await expect(gcm).toContainText('only sealing was run here');
  await expect(gcm).toContainText('These seals use empty associated data');
  await expect(gcm.locator('.badge-safe')).toHaveCount(0);

  await page.locator('#ex1-match').click();
  await expect(gcm).toContainText('A = 1, B = 1');
  await expect(gcm).toContainText('Tag comparison alone does not establish IV uniqueness');
  const { violations } = await new AxeBuilder({ page }).include('#ex1-aead')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);

  await page.locator('#ex1-b').fill('');
  await expect(gcm.locator('.card-body')).toBeEmpty();
  await page.locator('#ex1-run').click();
  await expect(gcm).toContainText('A = 1, B = 0');
});

// ---------------------------------------------------------------------------
// Shareable configuration (README: "the current configuration is encoded in the
// URL so a specific setup can be shared as a link").
// ---------------------------------------------------------------------------

test('protocol checklist retires stale evidence when a selection changes', async ({ page }) => {
  await page.locator('#chk-run').click();
  await page.selectOption('#chk-aead', 'no');
  await expect(page.locator('#chk-output .badge')).toHaveCount(0);
  await expect(page.locator('#chk-output')).toHaveText(/Selections changed/);
});

test('shareable settings round-trip without message contents', async ({ page, context }) => {
  await page.locator('#ex1-a').fill('transfer=1&to=dana');
  await page.selectOption('#oracle-mode', 'etm');
  await page.locator('#oracle-message').fill('shared=link');
  await page.selectOption('#tmg-mode', 'ct');
  await page.selectOption('#chk-aead', 'no');
  await page.selectOption('#chk-order', 'eam');
  await page.selectOption('#chk-etm', 'no');

  const hash = await page.evaluate(() => location.hash);
  const params = new URLSearchParams(hash.slice(1));
  expect(params.has('a')).toBe(false);
  expect(params.get('om')).toBe('etm');
  expect(params.has('omsg')).toBe(false);
  expect(params.get('tm')).toBe('ct');
  expect(params.get('co')).toBe('eam');
  expect(params.get('ca')).toBe('no');

  // A fresh load of that link reproduces the same configuration, and re-runs the
  // sealing demonstration against it.
  const shared = await context.newPage();
  shared.on('pageerror', (error) => pageErrors.push(String(error)));
  await shared.goto(`.${hash}&a=legacy-a&b=legacy-b&omsg=legacy-oracle`);
  await expect(shared.locator('#ex1-mte .card-body .badge').first()).toBeVisible();
  expect(await shared.locator('#ex1-a').inputValue()).toBe('transfer=2500&to=alice');
  expect(new URL(shared.url()).hash).not.toContain('legacy-');
  expect(await shared.locator('#oracle-mode').inputValue()).toBe('etm');
  expect(await shared.locator('#oracle-message').inputValue()).toBe('pay=bob;amt=1337');
  expect(await shared.locator('#tmg-mode').inputValue()).toBe('ct');
  expect(await shared.locator('#chk-order').inputValue()).toBe('eam');
  await expect(shared.locator('#chk-output .badge')).toHaveCount(0);
  await shared.locator('#chk-run').click();
  await expect(shared.locator('#chk-output .badge')).toHaveClass(/badge-danger/);
  await expect(shared.locator('#chk-output .badge')).toContainText('Encrypt-and-MAC');
  await shared.close();
});

// Exhibit 7 — public-key composition and its first explicit negative claim.
import { scReady, scMode, scAction, independentReceipt } from './signcrypt-checks';
import { createHash } from 'node:crypto';

test.afterEach(async ({ page }) => {
  if (process.env.MUTATION_ASSETS) for (const [name, expected] of Object.entries(JSON.parse(process.env.MUTATION_ASSETS))) {
    const response = await page.request.get('assets/' + name);
    expect(response.ok(), 'MUTATION_ASSET_MISMATCH: ' + name).toBe(true);
    expect(createHash('sha256').update(await response.body()).digest('hex'), 'MUTATION_ASSET_MISMATCH: ' + name).toBe(expected);
  }
});

test('Exhibit 7: strip is misattributed even though Node verifies every primitive', async ({ page }) => {
  await scMode(page,'ets'); await scAction(page,'send'); const honest = await independentReceipt(page);
  await scAction(page,'strip'); const r = await independentReceipt(page);
  expect([r.signature,r.decrypted,r.identity]).toEqual([true,true,null]); await expect(page.locator('#sc-identity')).toContainText('identity: NOT CHECKED'); expect(r.trace.packet.envelope).toEqual(honest.trace.packet.envelope);
  expect(r.signer).toBe('Ada'); expect(r.message).toBe(honest.message);
  await expect(page.locator('#sc-conclusion .badge')).toHaveClass(/badge-danger/);
  await expect(page.locator('#sc-conclusion')).toContainText('SIGNATURE VALID, DECRYPTED — AND MISATTRIBUTED');
  await expect(page.locator('#sc-belief')).toContainText(`Ravi believes: ${r.signer} wrote this`);
  await expect(page.locator('#sc-reply')).toContainText(r.message); await expect(page.locator('#sc-reply')).toContainText('Modelled auto-reply precondition');
});

test('Exhibit 7: forwarded negative fixture passes every primitive but establishes no recipient', async ({ page }) => {
  await scMode(page,'ste'); await scAction(page,'send'); const honest = await independentReceipt(page);
  await scAction(page,'forward'); const r = await independentReceipt(page);
  expect([r.signature,r.decrypted,r.identity]).toEqual([true,true,null]); await expect(page.locator('#sc-identity')).toContainText('identity: NOT CHECKED'); expect(r.plaintext).toEqual(honest.plaintext);
  expect(r.trace.receiver).toBe('Rita'); expect(r.signer).toBe('Sara'); expect(r.recipient).toBe('');
  await expect(page.locator('#sc-conclusion .badge')).toHaveClass(/badge-danger/);
  await expect(page.locator('#sc-conclusion')).toContainText('SIGNATURE VALID, DECRYPTED — AND FORWARDED');
  await expect(page.locator('#sc-belief')).toContainText(`${r.trace.receiver} believes: ${r.signer} wrote this to ${r.trace.receiver}`);
  await expect(page.locator('#sc-negative')).toHaveText('A valid signature inside a correctly decrypted message does not establish who the sender meant it for.');
  await expect(page.locator('#sc-negative')).toBeVisible();
});

test('Exhibit 7: bound identities reject strip and forward for independently decrypted causes', async ({ page }) => {
  await scReady(page); await scAction(page,'send'); await independentReceipt(page);
  await scAction(page,'strip'); let r = await independentReceipt(page);
  expect([r.signature,r.decrypted,r.identity]).toEqual([true,true,false]);
  await expect(page.locator('#sc-identity')).toContainText(`inner sender ${r.innerSender}, outer sender ${r.trace.packet.sender}`);
  await expect(page.locator('#sc-conclusion .badge')).toHaveClass(/badge-safe/);
  await scAction(page,'forward'); r = await independentReceipt(page);
  expect([r.signature,r.decrypted,r.identity]).toEqual([true,true,false]);
  await expect(page.locator('#sc-identity')).toContainText(`signed for ${r.recipient}, received by ${r.trace.receiver}`);
  await expect(page.locator('#sc-conclusion')).toContainText('REJECTED');
});

test('Exhibit 7: GCM byte flips and noncanonical S plus L fail real independent checks', async ({ page }) => {
  // Platform prerequisite: no app wrapper or alternative implementation may hide it.
  const accepted = await page.evaluate(async () => {
    const keys = await crypto.subtle.generateKey('Ed25519',true,['sign','verify']); const msg = new Uint8Array([1,2,3]);
    const sig = new Uint8Array(await crypto.subtle.sign('Ed25519',keys.privateKey,msg));
    let s=0n; for(let i=63;i>=32;i--)s=(s<<8n)+BigInt(sig[i]); s+=(1n<<252n)+27742317777372353535851937790883648493n;
    for(let i=32;i<64;i++){sig[i]=Number(s&255n);s>>=8n;}
    return crypto.subtle.verify('Ed25519',keys.publicKey,sig,msg);
  });
  expect(accepted,'PLATFORM FINDING: WebCrypto accepts S + L; stop without fallback').toBe(false);
  for (const mode of ['bound','ets','ste']) {
    await scMode(page,mode); await scAction(page,'send'); await scAction(page,'flip');
    expect((await independentReceipt(page)).decrypted).toBe(false); await expect(page.locator('#sc-conclusion')).toContainText('REJECTED');
    await scAction(page,'send'); await scAction(page,'malleate'); const r = await independentReceipt(page);
    expect(r.signature).toBe(false); expect(r.decrypted).toBe(true); await expect(page.locator('#sc-conclusion')).toContainText('REJECTED');
  }
});

test('Exhibit 7: edits retire results; identical selection and input preserve them; empty refuses', async ({ page }) => {
  await scReady(page); await scAction(page,'send'); const before = await page.locator('#sc-trace').innerText();
  await page.locator('input[value="bound"]').dispatchEvent('change'); await page.locator('#sc-message').dispatchEvent('input');
  await expect(page.locator('#sc-trace')).toHaveText(before);
  await page.locator('#sc-message').fill('changed'); await expect(page.locator('#sc-results')).toBeEmpty(); await expect(page.locator('#sc-trace')).toBeEmpty(); await expect(page.locator('#sc-status')).toContainText('retired');
  await expect(page.locator('#sc-strip')).toBeDisabled(); await scAction(page,'send'); await scMode(page,'ste'); await expect(page.locator('#sc-results')).toBeEmpty();
  await page.locator('#sc-message').fill(''); await page.locator('#sc-send').click(); await expect(page.locator('#sc-status')).toContainText('Empty message'); await expect(page.locator('#sc-trace')).toBeEmpty();
});

test('Exhibit 7: delayed signatures cannot resurrect an edited verdict', async ({ page }) => {
  await scReady(page); await page.evaluate(() => { const original = crypto.subtle.sign.bind(crypto.subtle); crypto.subtle.sign = async (...args) => { await new Promise(r => setTimeout(r,250)); return original(...args); }; });
  await page.locator('#sc-send').click(); await page.locator('#sc-message').fill('edited while signing'); await page.waitForTimeout(600);
  await expect(page.locator('#sc-results')).toBeEmpty(); await expect(page.locator('#sc-trace')).toBeEmpty(); await expect(page.locator('#sc-status')).toContainText('retired');
});

test('Exhibit 7: unsupported Ed25519 refuses without fallback', async ({ page }) => {
  await page.addInitScript(() => { const original = crypto.subtle.generateKey.bind(crypto.subtle); crypto.subtle.generateKey = ((algorithm: any,...args: any[]) => { if (algorithm === 'Ed25519' || algorithm.name === 'Ed25519') return Promise.reject(new DOMException('Unsupported','NotSupportedError')); return (original as any)(algorithm,...args); }) as any; });
  await page.reload();
  const status = page.locator('#sc-status');
  await expect(status).toContainText('no fallback');
  await expect(page.locator('#sc-parties')).toHaveText('Session keys unavailable.');
  await page.locator('#sc-message').fill('A different classroom message');
  await page.locator('input[name="sc-protocol"][value="ets"]').check();
  await expect(status).toContainText('no fallback');
  await expect(page.locator('#sc-send')).toBeDisabled();
  await expect(page.locator('#sc-results')).toBeEmpty();
});
