import { signcryptMarkup, wireSigncrypt } from './signcrypt-panel';
import './style.css';
import { openProtocolComposeChallenge } from './student-challenge';
import {
  type CryptoSuite,
  createSuite,
  hmacTag,
  sealAead,
  sealEAndM,
  sealEtM,
  sealMtE,
  toHex,
  utf8,
} from './compose';
import {
  type OracleStep,
  createMtEPaddingOracle,
  etmRejectsTampering,
  recoverMtEPlaintext,
  tlsEvolutionNotes,
} from './attacks';
import { CRIME_ALPHABET, crimeRecover, randomSecret } from './crime';
import { escapeHtml } from './escape';
import {
  type CompareFn,
  constantTimeEqual,
  naiveEqual,
  recoverViaTiming,
} from './timing';

let attackRunning = false;

const prefersReducedMotion =
  typeof window.matchMedia === 'function' &&
  window.matchMedia('(prefers-reduced-motion: reduce)').matches;


/** Show a printable rendering of a byte: ASCII char, or a dot for control/non-ASCII. */
function printableChar(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? escapeHtml(String.fromCharCode(byte)) : '·';
}

function shortHex(data: Uint8Array, max = 16): string {
  const hex = toHex(data);
  return data.length > max ? `${hex.slice(0, max * 2)}…` : hex;
}

const badgeLabels = {
  safe: ['✓', 'Safe'],
  warn: ['⚠', 'Caution'],
  danger: ['✗', 'Risk'],
  observed: ['·', 'Observation'],
} as const;

function badge(kind: keyof typeof badgeLabels, label: string): string {
  const [symbol, word] = badgeLabels[kind];
  return `<span class="badge badge-${kind}"><span aria-hidden="true">${symbol}</span> <span class="sr-only">${word}: </span>${escapeHtml(label)}</span>`;
}

let nextGlossId = 0;

function gloss(term: string, definition: string): string {
  const id = `gloss-definition-${++nextGlossId}`;
  return `<button class="gloss" type="button" aria-expanded="false" aria-controls="${id}">${escapeHtml(term)}</button><span id="${id}" hidden> (${escapeHtml(definition)})</span>`;
}

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) {
  throw new Error('Missing #app root element');
}

app.innerHTML = `
  <div class="page">
    <header class="cl-hero" role="banner">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">Protocol Composition</h1>
        <p class="cl-hero-sub">MtE · EtM · E&amp;M · AEAD</p>
        <p class="cl-hero-desc">
          Compare three ways to combine AES-CBC with HMAC-SHA-256, then try AES-GCM.
          Explore how authentication order and compression affect what a protocol reveals.
        </p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">
          CBC padding oracles and Lucky Thirteen showed the risks of decrypting before
          checking authenticity. CRIME exposed a different interaction: compression before encryption
          leaked information through record lengths.
        </p>
      </aside>
    </header>
    <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>
    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#ex1-title"><span class="exhibit-strip-num" aria-hidden="true">01</span> Three CBC/HMAC Orders and AES-GCM</a></li>
        <li><a class="exhibit-strip-item" href="#ex2-title"><span class="exhibit-strip-num" aria-hidden="true">02</span> The Padding Oracle, Live</a></li>
        <li><a class="exhibit-strip-item" href="#ex3-title"><span class="exhibit-strip-num" aria-hidden="true">03</span> Tag Comparison Work and Timing</a></li>
        <li><a class="exhibit-strip-item" href="#ex4-title"><span class="exhibit-strip-num" aria-hidden="true">04</span> A Different Seam: Compress-then-Encrypt (CRIME)</a></li>
        <li><a class="exhibit-strip-item" href="#ex5-title"><span class="exhibit-strip-num" aria-hidden="true">05</span> How TLS Learned This Lesson</a></li>
        <li><a class="exhibit-strip-item" href="#ex6-title"><span class="exhibit-strip-num" aria-hidden="true">06</span> Review Record Composition</a></li>
        <li><a class="exhibit-strip-item" href="#ex7-title"><span class="exhibit-strip-num" aria-hidden="true">07</span> The Public-Key Seam: Sign and Encrypt</a></li>
        <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">08</span> Challenge</a></li>
      </ol>
    </nav>

    <main class="stack" id="main-content" tabindex="-1">
    <section class="panel intro" aria-labelledby="intro-title">
      <h2 id="intro-title">How to read this lab</h2>
      <p class="note">
        <strong>Threat model:</strong> the attacker can observe transmitted bytes, alter or replay
        records, and observe receiver responses. The secret keys stay private. Each example tests
        a particular kind of leakage or protocol failure.
      </p>
      <p class="note new-here">
        <strong>New to this?</strong> Select a dotted term to show or hide its definition. A ${gloss('MAC', 'message authentication code: a tag that lets parties sharing a secret key check the authenticated bytes')}
        lets parties sharing a secret key check the integrity of the bytes it covers.
        Any holder of that key can generate a valid tag. Replay protection requires a separate protocol check. An
        ${gloss('IV', 'initialization vector: a mode input with construction-specific requirements')} or
        ${gloss('nonce', 'number used once: a value the construction may require to be unique per key')} is an input with a rule set by the algorithm. CBC encryption needs an unpredictable IV.
        RFC 8439 requires unique per-key nonces for ChaCha20-Poly1305. ${gloss('AEAD', 'authenticated encryption with associated data: one primitive that encrypts and authenticates together')}
        is one primitive that encrypts and authenticates together.
      </p>
      <ul class="legend" aria-label="Badge legend">
        <li>${badge('safe', 'tested check passed')}</li>
        <li>${badge('warn', 'limit or condition to examine')}</li>
        <li>${badge('danger', 'known weakness or unsafe setting')}</li>
        <li>${badge('observed', 'result from this example')}</li>
      </ul>
    </section>

    <section class="panel" aria-labelledby="ex1-title">
      <h2 id="ex1-title">Exhibit 1 — Three CBC/HMAC Orders and AES-GCM</h2>
      <p class="note">
        Seal <strong>two</strong> messages under each composition and compare their outputs. Try it
        with <strong>different</strong> messages, then make them <strong>identical</strong>. The E&amp;M
        card repeats a visible tag for identical message bytes under the same MAC key. A matching
        tag is evidence of repetition. Collisions between different messages are possible.
        The verdict compares every byte. If a preview ends in an ellipsis, open its full
        comparison to inspect the remaining bytes.
      </p>
      <p class="note">Shared URLs include technique and checklist selections. Message text stays in this tab.</p>
      <div class="msg-pair">
        <div>
          <label for="ex1-a">Message A</label>
          <textarea id="ex1-a">transfer=2500&amp;to=alice</textarea>
        </div>
        <div>
          <label for="ex1-b">Message B</label>
          <textarea id="ex1-b">transfer=2500&amp;to=bob</textarea>
        </div>
      </div>
      <div class="btn-row">
        <button id="ex1-run" type="button">Seal both in every mode</button>
        <button id="ex1-match" type="button">Make B identical to A</button>
      </div>
      <p id="ex1-hint" class="note" role="status" aria-live="polite"></p>
      <div class="three-grid">
        <article class="card" id="ex1-mte">
          <h3>MAC-then-Encrypt (MtE)</h3>
          <p class="note">${gloss('MAC', 'message authentication code: a tag that lets parties sharing a secret key check the authenticated bytes')} the plaintext, append the tag, then encrypt both together.</p>
          <div class="card-body"></div>
        </article>
        <article class="card" id="ex1-etm">
          <h3>Encrypt-then-MAC (EtM)</h3>
        <p class="note">Encrypt first, MAC the IV and ciphertext in a defined encoding, then verify the tag before decrypting. A protocol also binds relevant record context.</p>
          <div class="card-body"></div>
        </article>
        <article class="card" id="ex1-eam">
          <h3>Encrypt-and-MAC (E&amp;M)</h3>
          <p class="note">Encrypt the plaintext and MAC the plaintext separately.</p>
          <div class="card-body"></div>
        </article>
      </div>
      <article class="card" id="ex1-aead">
        <h3>${gloss('AEAD', 'authenticated encryption with associated data: one primitive that encrypts and authenticates together')} (AES-256-GCM)</h3>
        <p class="note">Confidentiality and integrity from a single, purpose-built primitive.</p>
        <div class="card-body"></div>
        <p class="note aead-caveat">
          <strong>AES-GCM requires per-key IV uniqueness.</strong> This demo draws a random 96-bit IV.
          Distinct examples do not prove uniqueness. Follow an approved IV construction and its usage
          limits in <a href="https://csrc.nist.gov/pubs/sp/800/38/d/final">NIST SP 800-38D §8</a>.
          Reusing an IV with the same key undermines confidentiality and integrity. See
          <a href="https://systemslibrarian.github.io/crypto-lab-nonce-guard/" target="_blank" rel="noreferrer">crypto-lab-nonce-guard<span class="sr-only"> (opens in new tab)</span></a>.
        </p>
      </article>
      <p class="takeaway">
        The first three cards combine AES-CBC and HMAC-SHA-256 in different orders. The fourth uses
        AES-GCM, a separate authenticated-encryption construction. With the same MAC key, identical
        plaintexts in E&amp;M produce the <strong>same tag</strong>. Each CBC example samples an
        unpredictable 128-bit IV, as required by <a href="https://csrc.nist.gov/pubs/sp/800/38/a/final">NIST SP 800-38A Appendix C</a>.
        MtE forces the receiver to decrypt before it can authenticate, which creates the timing and error-handling risks discussed below.
      </p>
    </section>

    <section class="panel spectrum" aria-labelledby="spectrum-title">
      <h2 id="spectrum-title">The three composition orders and the AEAD alternative</h2>
      <ol class="spectrum-list">
        <li><span class="spectrum-tag spectrum-danger">MtE</span> decrypts before verifying. Distinguishable padding failures can expose an oracle (Exhibit 2).</li>
        <li><span class="spectrum-tag spectrum-warn">E&amp;M</span> exposes repeated <strong>MAC inputs</strong> in the classroom’s plaintext-only example (Exhibit 1).</li>
        <li><span class="spectrum-tag spectrum-safe">EtM</span> verifies before decrypting. A protocol must authenticate the IV, ciphertext and record context and use a constant-time tag check.</li>
        <li><span class="spectrum-tag spectrum-safe">AEAD</span> <strong>handles composition order</strong> — nonce allocation, context and replay policy still belong to the protocol.</li>
      </ol>
      <p class="note">
        Tag comparison can leak timing (Exhibit 3). Compression can expose length even with AEAD.
        Keep secrets separate from untrusted input during compression (Exhibit 4).
      </p>
    </section>

    <section class="panel" aria-labelledby="ex2-title">
      <h2 id="ex2-title">Exhibit 2 — The Padding Oracle, Live</h2>
      <p class="note">
        In this CBC exercise the decrypt-first verifier lets repeated queries distinguish valid
        padding from invalid padding. That signal is the
        ${gloss('padding oracle', 'a signal that reveals whether decrypted padding was valid')}.
        Decrypting first creates this risk when failures can be distinguished. The EtM verifier
        shown checks the IV and ciphertext with the MAC before decryption, so modified packets
        never reach its padding check. Switch modes to compare the two verifiers.
      </p>
      <label for="oracle-mode">Composition under attack</label>
      <select id="oracle-mode">
        <option value="mte">MtE — decrypts first and exposes padding status in this model</option>
        <option value="etm">EtM — verify the MAC before decrypting</option>
      </select>
      <label for="oracle-message">Classroom message (kept out of the URL)</label>
      <input id="oracle-message" value="pay=bob;amt=1337" maxlength="64" />
      <button id="oracle-run" type="button" aria-describedby="oracle-status">Run the attack</button>

      <figure class="oracle-mech" id="oracle-mech" aria-hidden="true">
        <figcaption class="oracle-mech-cap">
          Live mechanism — <strong>one CBC block (16 bytes)</strong>. The attacker sweeps
          <code>0x00…0xFF</code> in the highlighted byte of the block they control; the instant
          padding checks out, the matching plaintext byte is known and flips green.
        </figcaption>
        <div class="mech-row">
          <span class="mech-label">Cᵢ₋₁ — attacker-controlled block</span>
          <div class="mech-track" id="mech-cprev"></div>
        </div>
        <div class="mech-xor" aria-hidden="true">↓ AES-decrypt(Cᵢ) ⊕ this block ↓</div>
        <div class="mech-row">
          <span class="mech-label">Pᵢ — recovered plaintext block</span>
          <div class="mech-track" id="mech-plain"></div>
        </div>
      </figure>

      <p class="note">
        Deep dive into this attack on its own:
        <a href="https://systemslibrarian.github.io/crypto-lab-padding-oracle/" target="_blank" rel="noreferrer">crypto-lab-padding-oracle<span class="sr-only"> (opens in new tab)</span></a>
      </p>
      <div class="oracle-output">
        <div id="oracle-visual" class="hex" aria-hidden="true">Press “Run the attack” to begin.</div>
        <p id="oracle-counter" class="query-counter" aria-hidden="true"></p>
        <p id="oracle-status" class="status-line" role="status" aria-live="polite"></p>
      </div>
      <details class="explainer">
        <summary>Go deeper: the CBC algebra behind that animation</summary>
        <p class="note">
          CBC decryption computes each plaintext block as
          <code>Pᵢ = D<sub>K</sub>(Cᵢ) ⊕ C<sub>ᵢ₋₁</sub></code>. The attacker can't touch
          <code>D<sub>K</sub>(Cᵢ)</code>, but they fully control the previous ciphertext block
          <code>C<sub>ᵢ₋₁</sub></code> — so flipping its bytes flips the matching bytes of
          <code>Pᵢ</code>. They tune the last byte until the decrypted block ends in valid padding
          (<code>0x01</code>). “Padding OK / bad” is the oracle, and from it
          <code>D<sub>K</sub>(Cᵢ)</code> — and thus the real plaintext — falls out byte by byte.
        </p>
        <svg class="cbc-diagram" viewBox="0 0 520 150" role="img"
             aria-label="CBC decryption: ciphertext block C sub i goes through AES decrypt, then is XORed with the previous ciphertext block C sub i minus 1, which the attacker controls, producing plaintext block P sub i.">
          <defs>
            <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="currentColor" />
            </marker>
          </defs>
          <g font-size="13" text-anchor="middle">
            <rect class="d-box" x="20" y="20" width="120" height="36" rx="6" />
            <text x="80" y="43">Cᵢ (ciphertext)</text>
            <rect class="d-box" x="20" y="90" width="120" height="36" rx="6" />
            <text x="80" y="113">AES decrypt (key)</text>
            <line x1="80" y1="56" x2="80" y2="88" stroke="currentColor" marker-end="url(#arrow)" />

            <circle class="d-xor" cx="290" cy="108" r="20" />
            <text x="290" y="113" font-size="18">⊕</text>
            <line x1="140" y1="108" x2="268" y2="108" stroke="currentColor" marker-end="url(#arrow)" />

            <rect class="d-attacker" x="200" y="18" width="180" height="40" rx="6" />
            <text x="290" y="34">Cᵢ₋₁ (prev block)</text>
            <text x="290" y="50" class="d-attacker-text">↑ attacker flips these bytes</text>
            <line x1="290" y1="58" x2="290" y2="86" stroke="currentColor" marker-end="url(#arrow)" />

            <rect class="d-out" x="410" y="90" width="90" height="36" rx="6" />
            <text x="455" y="113">Pᵢ</text>
            <line x1="310" y1="108" x2="408" y2="108" stroke="currentColor" marker-end="url(#arrow)" />
          </g>
        </svg>
      </details>
    </section>

    <section class="panel" aria-labelledby="ex3-title">
      <h2 id="ex3-title">Exhibit 3 — Tag Comparison Work and Timing</h2>
      <p class="note">
        Encrypt-then-MAC still needs a tag verifier that avoids side-channel leakage. A comparison that
        <strong>returns at the first mismatch</strong> may do different amounts of work on equal-length tags.
        This example models comparison work. Lucky Thirteen concerns timing during CBC
        record processing, including the MAC computation.
      </p>
      <label for="tmg-mode">Tag comparison under attack</label>
      <select id="tmg-mode">
        <option value="naive">Naive compare — bails at the first wrong byte (vulnerable)</option>
        <option value="ct">Fixed-work compare model — scans every byte of equal-length inputs</option>
      </select>
      <div class="crime-secret">
        <span class="repeat-label">Eight-byte truncated HMAC tag</span>
        <code id="tmg-secret"></code>
      </div>
      <button id="tmg-run" type="button" aria-describedby="tmg-status">Recover the tag from comparison work</button>
      <p class="note tmg-legend">
        <strong>Bar height = bytes inspected in the model.</strong>
        Early exit can make the count depend on where the first mismatch occurs. Identical counts can
        still accompany different verification verdicts. The page computes HMAC-SHA-256 over
        a fresh local challenge and shows an eight-byte truncation. The chart does not measure elapsed time.
      </p>
      <div class="oracle-output">
        <div id="tmg-visual" class="hex" aria-hidden="true"></div>
        <p id="tmg-counter" class="query-counter" aria-hidden="true"></p>
        <p id="tmg-status" class="status-line" role="status" aria-live="polite"></p>
      </div>
      <p class="note">
        Timing leaks in depth:
        <a href="https://systemslibrarian.github.io/crypto-lab-timing-oracle/" target="_blank" rel="noreferrer">crypto-lab-timing-oracle<span class="sr-only"> (opens in new tab)</span></a>
      </p>
      <details class="explainer">
        <summary>Why does early-exit leak — and how does fixed work model the defense?</summary>
        <p class="note">
          With equal-length inputs, a comparison that returns at the first difference can inspect
          fewer bytes than a complete comparison. The fixed-work model combines the differences
          across all bytes of equal-length inputs. It rejects unequal lengths before comparing
          bytes.
          This JavaScript exhibit models fixed work; production code should use a platform verifier or
          a reviewed constant-time primitive rather than infer wall-clock guarantees from this loop.
        </p>
        <pre
          class="code-block"
          role="region"
          tabindex="0"
          aria-label="Leaking and fixed-work tag comparison models, side by side"
        ><code>// equal-length inputs: early exit can vary the modeled work
for (let i = 0; i &lt; tag.length; i++)
  if (a[i] !== tag[i]) return false;   // ← the timing tell
return true;

// fixed-work model: no source-level secret-dependent branch
let diff = 0;
for (let i = 0; i &lt; tag.length; i++) diff |= a[i] ^ tag[i];
return diff === 0;</code></pre>
      </details>
    </section>

    <section class="panel" aria-labelledby="ex4-title">
      <h2 id="ex4-title">Exhibit 4 — A Different Seam: Compress-then-Encrypt (CRIME)</h2>
      <p class="note">
        Compression before encryption can leak information through <strong>length</strong> when
        secret and untrusted data share a compression context and an observer can measure the result.
        This classroom example displays compressed byte counts as a model of visible length.
      </p>
      <p class="note">
        <strong>How the length leaks:</strong> DEFLATE can encode repeated bytes as a length and
        a backward distance. It can also encode bytes as literals. Different inputs can produce
        the same compressed byte count. A shorter result is an observation about this input and
        compressor, and a tie leaves this comparison inconclusive.
        See <a href="https://www.rfc-editor.org/rfc/rfc1951.html#section-3.2.5">RFC 1951 §3.2.5</a>.
      </p>
      <div class="crime-reflect" aria-hidden="true">
        <span class="repeat-label">what the attacker's one request reflects (guess sits next to the secret)</span>
        <div class="crime-line"><span class="crime-fixed">Cookie: session=</span><span class="crime-secret-run" id="crime-secret-run">········</span></div>
        <div class="crime-line"><span class="crime-fixed">X-Probe: session=</span><span class="crime-guess-run" id="crime-guess-run">········</span></div>
        <div class="crime-sizebar" id="crime-sizebar"></div>
      </div>
      <div class="crime-secret">
        <span class="repeat-label">secret (the attacker cannot read this directly)</span>
        <code id="crime-secret">session=…</code>
      </div>
      <div class="btn-row">
        <button id="crime-run" type="button" aria-describedby="crime-status">Recover it using only length</button>
        <button id="crime-reset" type="button">New secret</button>
      </div>
      <div class="oracle-output">
        <div id="crime-visual" class="hex" aria-hidden="true"></div>
        <p id="crime-counter" class="query-counter" aria-hidden="true"></p>
        <p id="crime-status" class="status-line" role="status" aria-live="polite"></p>
      </div>
      <p class="note">
        <strong>If a run ends "incomplete":</strong> the classroom model did not identify the full
        sample. An inconclusive run leaves the underlying length-leak risk in place. Keep secrets
        separate from untrusted input during compression. For TLS 1.2, see the guidance on
        <a href="https://www.rfc-editor.org/rfc/rfc9325.html#section-3.3">TLS-level compression in RFC 9325 §3.3</a>.
      </p>
      <p class="note">
        The same "each piece is fine, the seam is not" pattern also breaks
        <strong>secret-prefix MACs</strong>, <code>H(key ‖ message)</code> (length extension, for Merkle–Damgård hashes such as SHA-256; SHA-3 and KMAC are not susceptible), and the <strong>public-key seam in Exhibit 7</strong>.
      </p>
    </section>

    <section class="panel" aria-labelledby="ex5-title">
      <h2 id="ex5-title">Exhibit 5 — How TLS Learned This Lesson</h2>
      <p class="note">Compare historical changes in TLS record protection. The labels describe the record composition shown. See <a href="https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3.3">RFC 5246 §6.2.3.3</a> for the original TLS 1.2 AEAD specification, <a href="https://www.rfc-editor.org/rfc/rfc9846.html#section-5">RFC 9846 §5</a> for TLS 1.3 record protection, and <a href="https://www.rfc-editor.org/rfc/rfc9846.html#section-8">§8</a> for early-data replay.</p>
      <div class="tls-dots" id="tls-dots" aria-hidden="true"></div>
      <div class="btn-row">
        <button id="tls-prev" type="button" aria-label="Previous TLS version">Previous</button>
        <button id="tls-play" type="button">Play walkthrough</button>
        <button id="tls-next" type="button" aria-label="Next TLS version">Next</button>
      </div>
      <article id="tls-card" class="card" role="region" aria-live="polite" aria-label="Current TLS version detail"></article>
    </section>

    <section class="panel" aria-labelledby="ex6-title">
      <h2 id="ex6-title">Exhibit 6 — Review Record Composition</h2>
      <p class="note">Check the record composition and verification order. Evaluate key and nonce allocation, authenticated context, and replay handling separately.</p>
      <label for="chk-aead">Are you using AEAD (e.g. AES-GCM, ChaCha20-Poly1305)?</label>
      <select id="chk-aead">
        <option value="yes">Yes</option>
        <option value="no">No</option>
      </select>
      <p id="chk-mac-scope" class="note">The next two settings apply only to designs with a separate MAC. Select No for AEAD to use them.</p>
      <label for="chk-etm">Is the MAC verified before decryption?</label>
      <select id="chk-etm" aria-describedby="chk-mac-scope" disabled>
        <option value="yes">Yes</option>
        <option value="no">No</option>
      </select>
      <label for="chk-order">What composition order?</label>
      <select id="chk-order" aria-describedby="chk-mac-scope" disabled>
        <option value="etm">Encrypt-then-MAC</option>
        <option value="mte">MAC-then-Encrypt</option>
        <option value="eam">Encrypt-and-MAC</option>
      </select>
      <button id="chk-run" type="button">Evaluate this design</button>
      <div id="chk-output" class="oracle-output" role="status" aria-live="polite">Choose the settings, then select Evaluate this design.</div>
    </section>
    ${signcryptMarkup()}
    </main>

    <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>

  </div>
`;

app.addEventListener('click', (event) => {
  const control = (event.target as Element).closest<HTMLButtonElement>('button.gloss');
  if (!control) return;
  const definition = document.getElementById(control.getAttribute('aria-controls')!);
  if (!definition) return;
  const expanded = definition.hidden;
  definition.hidden = !expanded;
  control.setAttribute('aria-expanded', String(expanded));
});

// The exhibit strip marks the part being read: a part is current from the moment its heading
// reaches the line just under the sticky Crypto Lab bar. Above the first exhibit the mark stays put.
const stripLinks = Array.from(document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item'));
const stripTargets = stripLinks.map((link) => document.getElementById(link.hash.slice(1)));
// Let native fragment navigation focus each heading without adding a Tab stop.
stripTargets.forEach((target) => target?.setAttribute('tabindex', '-1'));
function markCurrentExhibit(): void {
  let current = -1;
  stripTargets.forEach((target, i) => {
    if (!target) return;
    const landingOffset = parseFloat(getComputedStyle(target).scrollMarginTop);
    if (target.getBoundingClientRect().top <= landingOffset + 1) current = i;
  });
  if (current < 0) return;
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
}
markCurrentExhibit();
window.addEventListener('scroll', markCurrentExhibit, { passive: true });
window.addEventListener('resize', markCurrentExhibit);

// ---------------------------------------------------------------------------
// Shareable deep-link state. Every persisted control maps to one short query
// key in the URL hash, so an instructor can link to a specific configuration.
// ---------------------------------------------------------------------------

const STATE_FIELDS: ReadonlyArray<readonly [key: string, selector: string]> = [
  ['om', '#oracle-mode'],
  ['tm', '#tmg-mode'],
  ['ca', '#chk-aead'],
  ['ce', '#chk-etm'],
  ['co', '#chk-order'],
];

let applyingState = false;
let checklistLinkConflict = false;

function isChecklistField(key: string): boolean {
  return key === 'ca' || key === 'ce' || key === 'co';
}

function writeState(): void {
  if (applyingState) {
    return;
  }
  const params = new URLSearchParams();
  for (const [key, selector] of STATE_FIELDS) {
    if (checklistLinkConflict && isChecklistField(key)) continue;
    const el = document.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(selector);
    if (el && el.value !== '') {
      params.set(key, el.value);
    }
  }
  const query = params.toString();
  history.replaceState(null, '', query ? `#${query}` : location.pathname + location.search);
}

function applyStateFromUrl(): void {
  const params = new URLSearchParams(location.hash.slice(1));
  const hasSettings = STATE_FIELDS.some(([key]) => params.has(key));
  const hasLegacyMessage = ['a', 'b', 'omsg'].some(key => params.has(key));
  if (!hasSettings && !hasLegacyMessage) return;
  const checklistFields = STATE_FIELDS.filter(([key]) => isChecklistField(key));
  const containsChecklist = checklistFields.some(([key]) => params.has(key));
  const hadConflict = checklistLinkConflict;
  if (containsChecklist) {
    checklistLinkConflict = checklistFields.some(([key]) => new Set(params.getAll(key)).size > 1);
  }
  applyingState = true;
  for (const [key, selector] of STATE_FIELDS) {
    if (checklistLinkConflict && isChecklistField(key)) continue;
    const value = params.get(key);
    const select = document.querySelector<HTMLSelectElement>(selector);
    if (select && value !== null && value !== select.value &&
        Array.from(select.options).some((option) => option.value === value)) {
      select.value = value;
      // Use the same result-retirement path as a learner changing a control.
      select.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }
  applyingState = false;
  writeState();
  if (checklistLinkConflict || hadConflict) {
    showChecklistLinkStatus();
  }
}

// Keep the URL fresh as controls change, so the address bar is always shareable.
for (const [, selector] of STATE_FIELDS) {
  const el = document.querySelector<HTMLElement>(selector);
  el?.addEventListener(el instanceof HTMLSelectElement ? 'change' : 'input', writeState);
}

const suitePromise = createSuite();
let classroomSuite: Promise<CryptoSuite> | undefined = suitePromise;

async function getClassroomSuite(): Promise<CryptoSuite> {
  const pending = classroomSuite ??= createSuite();
  try {
    return await pending;
  } catch (error) {
    if (classroomSuite === pending) classroomSuite = undefined;
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Exhibit 1 — seal the same message twice per mode, expose what repeats.
// ---------------------------------------------------------------------------

function repeatRow(label: string, a: Uint8Array, b: Uint8Array): string {
  const maxPreviewBytes = 16;
  const hexA = toHex(a);
  const hexB = toHex(b);
  const match = hexA === hexB;
  const fullComparison = a.length > maxPreviewBytes || b.length > maxPreviewBytes
    ? `<details class="repeat-full">
        <summary>Full ${escapeHtml(label)} comparison</summary>
        <div class="repeat-full-bytes">
          <code>msg A (${a.length} bytes): ${hexA}</code>
          <code>msg B (${b.length} bytes): ${hexB}</code>
        </div>
      </details>`
    : '';
  return `<div class="repeat${match ? ' repeat-match' : ''}">
    <span class="repeat-label">${escapeHtml(label)}${match ? ' — identical across A and B' : ''}</span>
    <code>msg A: ${shortHex(a, maxPreviewBytes)}</code>
    <code>msg B: ${shortHex(b, maxPreviewBytes)}</code>
  </div>${fullComparison}`;
}

function renderCardBody(card: HTMLElement | null, html: string): void {
  const body = card?.querySelector<HTMLElement>('.card-body');
  if (body) {
    body.innerHTML = html;
  }
}

async function runExhibit1(
  suite: CryptoSuite,
  messageA: string,
  messageB: string,
  isCurrent: () => boolean = () => true,
): Promise<void> {
  const [mteA, mteB, etmA, etmB, eamA, eamB, aeadA, aeadB] = await Promise.all([
    sealMtE(suite, messageA), sealMtE(suite, messageB),
    sealEtM(suite, messageA), sealEtM(suite, messageB),
    sealEAndM(suite, messageA), sealEAndM(suite, messageB),
    sealAead(suite, messageA), sealAead(suite, messageB),
  ]);

  // WebCrypto completes asynchronously. If either input changed while it was
  // running, these packets describe retired inputs and must never repaint them.
  if (!isCurrent()) return;

  const sameMessage = toHex(utf8(messageA)) === toHex(utf8(messageB));
  const equalHint = sameMessage
    ? 'A and B are identical after UTF-8 encoding. Compare how the modes report it.'
    : 'A and B differ after UTF-8 encoding. Try “Make B identical to A”.';

  const mteCiphertextRepeats = toHex(mteA.ciphertext) === toHex(mteB.ciphertext);
  renderCardBody(document.querySelector('#ex1-mte'), `
    <p class="attacker-view">Attacker sees: <code>iv + ciphertext</code> (the tag is sealed inside).</p>
    ${repeatRow('ciphertext', mteA.ciphertext, mteB.ciphertext)}
    ${badge('observed', mteCiphertextRepeats ? 'The ciphertexts match in this pair' : 'The ciphertexts differ in this pair')}
    <p class="note">Visible ciphertext lengths in bytes: A = ${mteA.ciphertext.length}, B = ${mteB.ciphertext.length}. CBC padding leaves the padded length visible. This ciphertext also contains the MAC tag.</p>
    ${badge('warn', 'Authentication comes after decryption. Distinguishable failures can leak information.')}
  `);

  const etmTagRepeats = toHex(etmA.tag) === toHex(etmB.tag);
  renderCardBody(document.querySelector('#ex1-etm'), `
    <p class="attacker-view">Attacker sees: <code>iv + ciphertext + tag</code>. Tag = ${gloss('HMAC', 'a MAC built from a hash (here SHA-256): a keyed fingerprint over its input')}(iv‖ciphertext). It covers both the IV and the ciphertext.</p>
    ${repeatRow('tag', etmA.tag, etmB.tag)}
    ${etmTagRepeats
      ? badge('observed', 'The tags match in this pair')
      : badge('observed', 'The tags differ in this pair')}
    <p class="note">Visible ciphertext lengths in bytes: A = ${etmA.ciphertext.length}, B = ${etmB.ciphertext.length}. This excludes the IV and tag. This comparison only seals. Its MAC input is the 16-byte IV followed by the ciphertext. It includes no record type or sequence number. For an example of a protocol authenticating those fields, see <a href="https://www.rfc-editor.org/rfc/rfc7366.html#section-3">RFC 7366 §3</a>.</p>
  `);

  const eamTagRepeats = toHex(eamA.tag) === toHex(eamB.tag);
  renderCardBody(document.querySelector('#ex1-eam'), `
    <p class="attacker-view">Attacker sees: <code>iv + ciphertext + tag</code>. Tag = ${gloss('HMAC', 'a MAC built from a hash (here SHA-256): a keyed fingerprint over its input')}(plaintext) — equal plaintexts under the same MAC key give the <em>same</em> tag.</p>
    ${repeatRow('tag', eamA.tag, eamB.tag)}
    ${eamTagRepeats
      ? badge('danger', sameMessage ? 'Identical tags: equal message bytes repeat this tag under the same key' : 'The tags match for different message bytes')
      : badge('observed', 'The tags differ in this pair')}
    <p class="note">Visible ciphertext lengths in bytes: A = ${eamA.ciphertext.length}, B = ${eamB.ciphertext.length}. This excludes the IV and tag. The verifier needs the plaintext to check its tag. The classroom tag covers the plaintext bytes alone. SSH’s original record format also authenticates the packet sequence number and framing, so equal SSH payloads can have different MAC inputs. See <a href="https://www.rfc-editor.org/rfc/rfc4253.html#section-6.4">RFC 4253 §6.4</a>.</p>
  `);

  const aeadIvRepeats = toHex(aeadA.iv) === toHex(aeadB.iv);
  const aeadTagRepeats = toHex(aeadA.tag) === toHex(aeadB.tag);
  renderCardBody(document.querySelector('#ex1-aead'), `
    <p class="attacker-view">Attacker sees: <code>IV + ciphertext + tag</code>. The example chooses the IV and supplies it to GCM, which produces the ciphertext and tag.</p>
    <p class="note gcm-iv-pair">IVs in full (12 bytes each)<br>Message A: <code>${toHex(aeadA.iv)}</code><br>Message B: <code>${toHex(aeadB.iv)}</code></p>
    ${repeatRow('tag', aeadA.tag, aeadB.tag)}
    ${aeadIvRepeats
      ? badge('warn', 'the same IV was used for both seals under this key')
      : badge('observed', 'the IVs differ in this pair')}
    ${badge('observed', 'only sealing was run here')}
    <p class="note">${aeadTagRepeats ? 'The tags match.' : 'The tags differ.'} Tag comparison alone does not establish IV uniqueness or rule out information leakage.</p>
    <p class="note">Visible ciphertext lengths in bytes: A = ${aeadA.ciphertext.length}, B = ${aeadB.ciphertext.length}. This excludes the IV and tag. These seals use empty associated data, so they bind no extra fields such as a record type or sequence number. GCM still uses the IV when computing its tag. Authenticated opening returns plaintext only when verification succeeds.</p>
  `);

  const hint = document.querySelector<HTMLElement>('#ex1-hint');
  if (hint) {
    hint.textContent = equalHint;
  }
}

const ex1Run = document.querySelector<HTMLButtonElement>('#ex1-run');
const ex1Match = document.querySelector<HTMLButtonElement>('#ex1-match');
const ex1MessageA = document.querySelector<HTMLTextAreaElement>('#ex1-a');
const ex1MessageB = document.querySelector<HTMLTextAreaElement>('#ex1-b');
let ex1Revision = 0;
/** The latest seal of Exhibit 1. The Challenge waits for the first one, which changes the page's height. */
let ex1Sealed: Promise<void> = Promise.resolve();
if (ex1Run && ex1MessageA && ex1MessageB) {
  let sealing = false;
  const clearSeal = (message: string): void => {
    for (const id of ['#ex1-mte', '#ex1-etm', '#ex1-eam', '#ex1-aead']) {
      renderCardBody(document.querySelector<HTMLElement>(id), '');
    }
    const hint = document.querySelector<HTMLElement>('#ex1-hint');
    if (hint) hint.textContent = message;
  };
  const retractSeal = (): void => {
    ex1Revision += 1;
    clearSeal('Messages changed — press “Seal both in every mode” to re-seal.');
  };

  const sealBothMessages = async (): Promise<void> => {
    if (sealing) return;
    sealing = true;
    const revision = ++ex1Revision;
    ex1Run.setAttribute('aria-disabled', 'true');
    clearSeal('Sealing both messages…');
    try {
      let suite: CryptoSuite;
      try {
        suite = await getClassroomSuite();
      } catch {
        if (revision === ex1Revision) {
          clearSeal(globalThis.crypto?.subtle
            ? 'Key setup failed. No current comparison. Press Seal both in every mode to retry.'
            : 'WebCrypto is unavailable. Open this lesson over HTTPS or localhost in a browser that supports WebCrypto.');
        }
        return;
      }
      if (revision !== ex1Revision) return;
      const messageA = ex1MessageA.value;
      const messageB = ex1MessageB.value;
      await runExhibit1(suite, messageA, messageB, () => revision === ex1Revision);
    } catch (e) {
      console.error('Exhibit 1 error:', e);
      if (revision === ex1Revision) clearSeal('Sealing failed. No current comparison. Press Seal both in every mode to retry.');
    } finally {
      sealing = false;
      ex1Run.removeAttribute('aria-disabled');
    }
  };
  ex1Run.addEventListener('click', () => { ex1Sealed = sealBothMessages(); });
  if (ex1Match) {
    ex1Match.addEventListener('click', () => {
      ex1MessageB.value = ex1MessageA.value;
      if (sealing) retractSeal();
      else ex1Run.click();
    });
  }

  // Edits invalidate the comparison even while the older seal is still running.
  ex1MessageA.addEventListener('input', retractSeal);
  ex1MessageB.addEventListener('input', retractSeal);
}

// ---------------------------------------------------------------------------
// Exhibit 2 — run the padding oracle and make the byte-by-byte leak visible.
// ---------------------------------------------------------------------------

const oracleRun = document.querySelector<HTMLButtonElement>('#oracle-run');
const oracleMode = document.querySelector<HTMLSelectElement>('#oracle-mode');
const oracleMessage = document.querySelector<HTMLInputElement>('#oracle-message');
const oracleVisual = document.querySelector<HTMLElement>('#oracle-visual');
const oracleCounter = document.querySelector<HTMLElement>('#oracle-counter');
const oracleStatus = document.querySelector<HTMLElement>('#oracle-status');
const oracleMech = document.querySelector<HTMLElement>('#oracle-mech');
const mechCprev = document.querySelector<HTMLElement>('#mech-cprev');
const mechPlain = document.querySelector<HTMLElement>('#mech-plain');

/** Render the 16-byte C(i-1) and P(i) tracks of the live mechanism diagram. */
function initMechBlock(): void {
  if (mechCprev) {
    mechCprev.innerHTML = Array.from({ length: 16 }, () =>
      `<span class="mech-byte" role="presentation">··</span>`,
    ).join('');
  }
  if (mechPlain) {
    mechPlain.innerHTML = Array.from({ length: 16 }, () =>
      `<span class="mech-byte mech-pending">·</span>`,
    ).join('');
  }
}

/**
 * Animate one recovered byte: sweep the attacker's controlled byte of C(i-1)
 * (0x00..0xFF, sampled) while it is highlighted, then settle on the value that
 * fired "padding OK" and flip the matching plaintext byte green. This binds the
 * running attack to the diagram so the mechanism plays alongside the recovery.
 */
async function animateMechByte(
  byteIndex: number,
  guess: number,
  plainByte: number,
  animate: boolean,
  isCurrent: () => boolean = () => true,
): Promise<boolean> {
  if (!isCurrent()) return false;
  const cprevCells = mechCprev?.children;
  const plainCells = mechPlain?.children;
  const cprevCell = cprevCells?.[byteIndex] as HTMLElement | undefined;
  const plainCell = plainCells?.[byteIndex] as HTMLElement | undefined;
  if (!cprevCell || !plainCell) return false;

  // Clear any prior sweep highlight.
  for (const c of Array.from(cprevCells ?? [])) (c as HTMLElement).classList.remove('mech-sweeping');

  const hex = (n: number) => n.toString(16).padStart(2, '0');
  const glyph = plainByte >= 0x20 && plainByte <= 0x7e ? String.fromCharCode(plainByte) : '·';

  if (animate) {
    cprevCell.classList.add('mech-sweeping');
    // Sample the 0x00..0xFF sweep so it reads as "trying every value".
    for (let v = 0; v <= 0xff; v += 0x22) {
      if (!isCurrent()) return false;
      cprevCell.textContent = hex(v);
      await new Promise((resolve) => setTimeout(resolve, 8));
    }
    if (!isCurrent()) return false;
    cprevCell.classList.remove('mech-sweeping');
  }
  cprevCell.textContent = hex(guess);
  cprevCell.classList.add('mech-locked');
  plainCell.textContent = glyph;
  plainCell.classList.remove('mech-pending');
  plainCell.classList.add('mech-hit');
  return true;
}

/**
 * Freeze the mechanism diagram on one specific CBC block's recovered bytes.
 * Called at the end of the run to settle on block 0 — the readable message
 * block — rather than the trailing tag/padding block full of non-printables.
 */
function freezeMechBlock(steps: OracleStep[], blockIndex: number): void {
  initMechBlock();
  for (const step of steps) {
    if (step.blockIndex === blockIndex) {
      void animateMechByte(step.byteIndex, step.guess, step.recoveredByte, false);
    }
  }
}

function renderCounter(el: HTMLElement | null, count: number, unit: string): void {
  if (el) {
    el.innerHTML = `<span class="counter-num">${count.toLocaleString()}</span> ${escapeHtml(unit)}`;
  }
}

function renderRecovery(buf: (number | null)[], secretLen: number): string {
  let secret = '';
  for (let i = 0; i < secretLen; i += 1) {
    const b = buf[i];
    secret += b === null ? '<span class="pending">·</span>' : `<span class="recovered">${printableChar(b)}</span>`;
  }
  let extra = 0;
  for (let i = secretLen; i < buf.length; i += 1) {
    if (buf[i] !== null) extra += 1;
  }
  return `<div class="recovery">recovered message: <span class="recovery-text">${secret}</span></div>
    <div class="recovery-extra">+ ${extra} bytes of HMAC tag &amp; CBC padding (also peeled off)</div>`;
}

let oracleRevision = 0;

if (oracleRun && oracleMode && oracleMessage && oracleVisual && oracleStatus) {
  oracleRun.addEventListener('click', async () => {
    if (attackRunning) return;
    const revision = ++oracleRevision;
    const isCurrent = (): boolean => revision === oracleRevision;
    attackRunning = true;
    const defensiveCheck = oracleMode.value === 'etm';
    if (defensiveCheck) {
      oracleRun.setAttribute('aria-disabled', 'true');
    } else {
      oracleRun.disabled = true;
    }
    oracleStatus.className = 'status-line';
    oracleStatus.textContent = 'Checking the selected composition…';
    oracleVisual.textContent = '';
    if (oracleCounter) oracleCounter.textContent = '';
    writeState();
    try {
      const suite = await (defensiveCheck ? getClassroomSuite() : suitePromise);
      if (!isCurrent()) return;
      const mode = oracleMode.value;
      const msg = oracleMessage.value;

      if (!msg.trim()) {
        oracleVisual.textContent = '';
        oracleStatus.textContent = defensiveCheck
          ? 'Enter a message before checking the receiver.'
          : 'Enter a message before running the attack.';
        return;
      }

      if (oracleMech) oracleMech.classList.remove('mech-idle');

      if (mode === 'mte') {
        const secretLen = utf8(msg).length;
        const packet = await sealMtE(suite, msg);
        if (!isCurrent()) return;
        const oracle = createMtEPaddingOracle(suite);
        oracleStatus.textContent = 'Running padding-oracle attack against MtE…';
        oracleVisual.innerHTML = '';
        initMechBlock();

        const result = await recoverMtEPlaintext(packet, oracle);
        if (!isCurrent()) return;
        const buf: (number | null)[] = new Array(result.recovered.length).fill(null);
        let shownBlock = -1;

        if (prefersReducedMotion) {
          for (const step of result.steps) {
            buf[step.blockIndex * 16 + step.byteIndex] = step.recoveredByte;
          }
          oracleVisual.innerHTML = renderRecovery(buf, secretLen);
          renderCounter(oracleCounter, result.queries, 'oracle queries');
        } else {
          for (const step of result.steps) {
            if (!isCurrent()) return;
            // A new CBC block is now under attack: reset the single-block diagram.
            if (step.blockIndex !== shownBlock) {
              shownBlock = step.blockIndex;
              initMechBlock();
            }
            buf[step.blockIndex * 16 + step.byteIndex] = step.recoveredByte;
            if (!await animateMechByte(step.byteIndex, step.guess, step.recoveredByte, true, isCurrent)) return;
            oracleVisual.innerHTML = renderRecovery(buf, secretLen);
            renderCounter(oracleCounter, step.queriesSoFar, 'oracle queries');
          }
          renderCounter(oracleCounter, result.queries, 'oracle queries');
        }

        // Settle the diagram on block 0 — the readable message block — so the
        // final frozen frame shows recovered plaintext, not tag/padding bytes.
        freezeMechBlock(result.steps, 0);

        oracleStatus.className = 'status-line verdict-danger';
        oracleStatus.innerHTML =
          `✗ MtE broken: full plaintext recovered in <span class="stat">${result.queries.toLocaleString()}</span> ` +
          `oracle queries — no key, just pass/fail padding signals. Decrypting before authenticating is the bug.`;
        return;
      }

      // EtM: tamper, then watch the MAC reject it before any decryption.
      // No recovery happens, so blank the mechanism block rather than leaving a
      // stale MtE animation implying a leak.
      initMechBlock();
      if (oracleMech) oracleMech.classList.add('mech-idle');
      const packet = await sealEtM(suite, msg);
      if (!isCurrent()) return;
      const blocked = await etmRejectsTampering(suite, packet);
      if (!isCurrent()) return;
      if (!blocked) {
        oracleVisual.textContent = 'The check did not observe a MAC rejection before decryption.';
        oracleStatus.className = 'status-line verdict-danger';
        oracleStatus.textContent = 'Unexpected result. This run provides no evidence of early rejection.';
        return;
      }
      oracleVisual.innerHTML =
        `<div class="recovery">tampered packet → <span class="recovered">rejected at the MAC</span></div>
         <div class="recovery-extra">Decryption did not run for this modified packet.</div>`;
      renderCounter(oracleCounter, 0, 'padding-oracle recovery queries');
      oracleStatus.className = 'status-line verdict-safe';
      oracleStatus.textContent = '✓ This EtM receiver rejects the modified packet before decryption. The MAC covers the IV and ciphertext. This check addresses the displayed padding oracle.';
    } catch (e) {
      if (isCurrent()) {
        oracleStatus.className = 'status-line';
        oracleStatus.textContent = defensiveCheck
          ? 'The defensive check could not complete. No current rejection result. Run the check again to retry.'
          : 'Error: could not run attack. See console for details.';
      }
      console.error('Oracle attack error:', e);
    } finally {
      attackRunning = false;
      if (defensiveCheck) {
        oracleRun.removeAttribute('aria-disabled');
      } else {
        oracleRun.disabled = false;
      }
    }
  });
}

/**
 * Retract a finished oracle run when the configuration it ran against changes.
 * Without this, "✗ MtE broken: full plaintext recovered …" — plus the recovered
 * plaintext, the query count, and the mechanism diagram frozen on the stolen
 * bytes — stayed on screen after the reader switched the composition select to
 * EtM (labelled "safe") or edited the secret message, asserting a result for a
 * configuration the page was no longer showing. Exhibit 3 clears on mode change
 * and Exhibit 4 clears on "New secret"; this brings Exhibit 2 in line.
 */
function resetOracleOutput(): void {
  oracleRevision += 1;
  if (oracleVisual) oracleVisual.textContent = 'Press “Run the attack” to begin.';
  if (oracleCounter) oracleCounter.innerHTML = '';
  if (oracleStatus) {
    oracleStatus.className = 'status-line';
    oracleStatus.textContent = '';
  }
  initMechBlock();
  if (oracleMech) oracleMech.classList.add('mech-idle');
}

oracleMode?.addEventListener('change', resetOracleOutput);
oracleMessage?.addEventListener('input', resetOracleOutput);

// Show the mechanism diagram in an idle (all-pending) state before the first run.
initMechBlock();
if (oracleMech) oracleMech.classList.add('mech-idle');

// ---------------------------------------------------------------------------
// Exhibit 4 — CRIME: recover a secret from compressed length alone.
// ---------------------------------------------------------------------------

const crimeRun = document.querySelector<HTMLButtonElement>('#crime-run');
const crimeReset = document.querySelector<HTMLButtonElement>('#crime-reset');
const crimeSecretEl = document.querySelector<HTMLElement>('#crime-secret');
const crimeVisual = document.querySelector<HTMLElement>('#crime-visual');
const crimeCounter = document.querySelector<HTMLElement>('#crime-counter');
const crimeStatus = document.querySelector<HTMLElement>('#crime-status');
const crimeSecretRun = document.querySelector<HTMLElement>('#crime-secret-run');
const crimeGuessRun = document.querySelector<HTMLElement>('#crime-guess-run');
const crimeSizebar = document.querySelector<HTMLElement>('#crime-sizebar');

let crimeRunning = false;
let crimeSecret = `session=${randomSecret(8)}`;

function renderCrimeSecret(): void {
  if (crimeSecretEl) {
    crimeSecretEl.textContent = crimeSecret;
  }
}
renderCrimeSecret();

function renderCrimeProgress(recovered: string): void {
  if (!crimeVisual) return;
  const target = crimeSecret.replace(/^session=/, '');
  let out = '';
  for (let i = 0; i < target.length; i += 1) {
    out += i < recovered.length
      ? `<span class="recovered">${escapeHtml(recovered[i])}</span>`
      : '<span class="pending">·</span>';
  }
  crimeVisual.innerHTML = `<div class="recovery">session=<span class="recovery-text">${out}</span></div>`;
}

/**
 * Update the "reflected request" panel: the secret run (masked, revealing the
 * recovered prefix) above the guess run, with the matching prefix highlighted so
 * the shared run DEFLATE back-references is visible. `bestLength` drives a small
 * bar showing that the winning guess's blob is the shortest — the length leak.
 */
function renderCrimeReflect(recovered: string, target: string, bestLength: number | null): void {
  const mask = (s: string, matched: number) => {
    let html = '';
    for (let i = 0; i < s.length; i += 1) {
      const cls = i < matched ? 'crime-run-match' : 'crime-run-dot';
      const ch = i < matched ? escapeHtml(s[i]) : '·';
      html += `<span class="${cls}">${ch}</span>`;
    }
    return html;
  };
  const matched = recovered.length;
  if (crimeSecretRun) crimeSecretRun.innerHTML = mask(target, matched);
  if (crimeGuessRun) crimeGuessRun.innerHTML = mask(recovered.padEnd(target.length, '·'), matched);
  if (crimeSizebar && bestLength !== null) {
    // Shorter blob == stronger match. Show the compressed size as a labelled bar.
    crimeSizebar.innerHTML =
      `<span class="crime-size-label">winning guess compressed to</span>` +
      `<span class="crime-size-val">${bestLength} bytes</span>` +
      `<span class="crime-size-note">(a match shares a longer run → shorter output)</span>`;
  }
}

if (crimeRun && crimeVisual && crimeStatus) {
  crimeRun.addEventListener('click', async () => {
    if (crimeRunning) return;
    crimeRunning = true;
    crimeRun.disabled = true;
    if (crimeReset) crimeReset.disabled = true;
    crimeStatus.className = 'status-line';
    try {
      if (typeof CompressionStream === 'undefined') {
        crimeStatus.textContent = 'This browser lacks CompressionStream, so this exhibit cannot run.';
        return;
      }
      const target = crimeSecret.replace(/^session=/, '');
      crimeStatus.textContent = 'Recovering the secret from compressed length only…';
      renderCrimeProgress('');
      renderCrimeReflect('', target, null);
      if (crimeCounter) crimeCounter.innerHTML = '';
      const result = await crimeRecover(target, CRIME_ALPHABET, async (step) => {
        renderCrimeProgress(step.recovered);
        renderCrimeReflect(step.recovered, target, step.bestLength);
        renderCounter(crimeCounter, step.queriesSoFar, 'length measurements');
        if (!prefersReducedMotion) {
          await new Promise((resolve) => setTimeout(resolve, 90));
        }
      });
      renderCrimeProgress(result.recovered);
      renderCounter(crimeCounter, result.queries, 'length measurements');
      const success = result.recovered === target;
      crimeStatus.className = success ? 'status-line verdict-danger' : 'status-line';
      crimeStatus.innerHTML = success
        ? `✗ Full secret recovered in <span class="stat">${result.queries.toLocaleString()}</span> length measurements — no decryption, just compressed size. Each correct character made its blob compress <strong>shorter</strong>.`
        : 'Recovery stalled on compression noise — two characters tied on size this pass (an expected CRIME texture, not a demo bug). Real CRIME repeats and pads the guess to break the tie; press “New secret” to draw a cleaner one.';
    } catch (e) {
      crimeStatus.className = 'status-line';
      crimeStatus.textContent = 'Error: could not run the CRIME demo. See console for details.';
      console.error('CRIME demo error:', e);
    } finally {
      crimeRunning = false;
      crimeRun.disabled = false;
      if (crimeReset) crimeReset.disabled = false;
    }
  });
}

if (crimeReset) {
  crimeReset.addEventListener('click', () => {
    if (crimeRunning) return;
    crimeSecret = `session=${randomSecret(8)}`;
    renderCrimeSecret();
    if (crimeVisual) crimeVisual.innerHTML = '';
    renderCrimeReflect('', crimeSecret.replace(/^session=/, ''), null);
    if (crimeSizebar) crimeSizebar.innerHTML = '';
    if (crimeCounter) crimeCounter.innerHTML = '';
    if (crimeStatus) {
      crimeStatus.className = 'status-line';
      crimeStatus.textContent = '';
    }
  });
}

// Seed the reflected-request panel so its structure is visible before the run.
renderCrimeReflect('', crimeSecret.replace(/^session=/, ''), null);

// ---------------------------------------------------------------------------
// Exhibit 3 — timing side-channel: recover a tag from modeled comparison work.
// ---------------------------------------------------------------------------

const tmgRun = document.querySelector<HTMLButtonElement>('#tmg-run');
const tmgMode = document.querySelector<HTMLSelectElement>('#tmg-mode');
const tmgSecretEl = document.querySelector<HTMLElement>('#tmg-secret');
const tmgVisual = document.querySelector<HTMLElement>('#tmg-visual');
const tmgCounter = document.querySelector<HTMLElement>('#tmg-counter');
const tmgStatus = document.querySelector<HTMLElement>('#tmg-status');

let tmgRunning = false;
let tmgRevision = 0;
let tmgSecret: Uint8Array = new Uint8Array(8);

function renderTmgSecret(): void {
  if (tmgSecretEl) {
    // Shown masked: the point is the attacker recovers it without reading it.
    tmgSecretEl.textContent = Array.from(tmgSecret, () => '··').join(' ');
  }
}
renderTmgSecret();

interface TmgRacing {
  position: number;
  /** 'losing' shows the wrong guesses' short bar; 'winning' the taller bar. */
  phase: 'losing' | 'winning';
}

function renderTmgProgress(
  recovered: (number | null)[],
  comparisons: (number | null)[],
  racing?: TmgRacing,
): string {
  const total = tmgSecret.length;
  const cells = recovered.map((b, i) => {
    const hex = b === null
      ? '<span class="pending">··</span>'
      : `<span class="recovered">${b.toString(16).padStart(2, '0')}</span>`;
    // Bar height ∝ comparisons performed, our deterministic proxy for the
    // timing tell. During the race we first draw the wrong guesses' short bar,
    // then let the winner edge taller.
    let c = comparisons[i];
    let fillClass = 'tmg-bar-fill';
    if (racing && racing.position === i) {
      const winning = comparisons[i] ?? 1;
      c = racing.phase === 'losing' ? Math.max(winning - 1, 0) : winning;
      fillClass += racing.phase === 'losing' ? ' tmg-bar-losing' : ' tmg-bar-winning';
    }
    const pct = c === null ? 0 : Math.round((c / total) * 100);
    // Numeric readout: comparisons ran -> "how many leading bytes are right".
    let readout = '<span class="tmg-readout-empty">·</span>';
    if (racing && racing.position === i && racing.phase === 'losing') {
      readout = `<span class="tmg-readout-lose">wrong: stops at ${Math.max((comparisons[i] ?? 1) - 1, 0)}/${total}</span>`;
    } else if (c !== null && b !== null) {
      readout = `<span class="tmg-readout-win">ran ${c}/${total} → longest → right</span>`;
    }
    return `<div class="tmg-cell">
      <div class="tmg-bar"><div class="${fillClass}" style="height:${pct}%"></div></div>
      <code>${hex}</code>
      <span class="tmg-readout">${readout}</span>
    </div>`;
  }).join('');
  return `<div class="tmg-track">${cells}</div>`;
}

if (tmgRun && tmgMode && tmgVisual && tmgStatus) {
  tmgRun.addEventListener('click', async () => {
    if (tmgRunning) return;
    const revision = ++tmgRevision;
    const isCurrent = (): boolean => revision === tmgRevision;
    tmgRunning = true;
    tmgRun.disabled = true;
    tmgStatus.className = 'status-line';
    writeState();
    try {
      const suite = await suitePromise;
      if (!isCurrent()) return;
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      tmgSecret = await hmacTag(suite, challenge, 8);
      if (!isCurrent()) return;
      renderTmgSecret();

      const naive = tmgMode.value !== 'ct';
      const compare: CompareFn = naive ? naiveEqual : constantTimeEqual;
      const recovered: (number | null)[] = new Array(tmgSecret.length).fill(null);
      const comparisons: (number | null)[] = new Array(tmgSecret.length).fill(null);
      tmgVisual.innerHTML = renderTmgProgress(recovered, comparisons);
      if (tmgCounter) tmgCounter.innerHTML = '';
      tmgStatus.textContent = naive
        ? 'Running the naive comparison-work oracle, one byte at a time…'
        : 'Running the fixed-work comparison model, one byte at a time…';

      const result = await recoverViaTiming(tmgSecret, compare, async (step) => {
        if (!isCurrent()) return;
        recovered[step.position] = step.byte;
        comparisons[step.position] = step.comparisons;
        if (prefersReducedMotion) {
          tmgVisual.innerHTML = renderTmgProgress(recovered, comparisons);
        } else {
          // Race: draw the losing guesses' short bar first, then let the winner rise.
          tmgVisual.innerHTML = renderTmgProgress(recovered, comparisons, {
            position: step.position,
            phase: 'losing',
          });
          await new Promise((resolve) => setTimeout(resolve, 130));
          if (!isCurrent()) return;
          tmgVisual.innerHTML = renderTmgProgress(recovered, comparisons, {
            position: step.position,
            phase: 'winning',
          });
          await new Promise((resolve) => setTimeout(resolve, 90));
          if (!isCurrent()) return;
        }
        renderCounter(tmgCounter, step.queriesSoFar, 'modeled guesses');
      });
      if (!isCurrent()) return;
      renderCounter(tmgCounter, result.queries, 'modeled guesses');

      if (result.success) {
        tmgStatus.className = 'status-line verdict-danger';
        tmgStatus.innerHTML =
          `✗ Naive compare broken: the whole tag recovered in <span class="stat">${result.queries.toLocaleString()}</span> ` +
          `modeled guesses — the rising bars expose the early exit. Comparison work reveals how many prefix bytes are right.`;
      } else {
        // Reveal the real tag so the flat bars are unmistakably not a recovery.
        tmgStatus.className = 'status-line verdict-safe';
        tmgStatus.innerHTML =
          '✓ Fixed-work model holds: every guess costs the same modeled work, so the bars are flat and ' +
          'no byte stands out. This deterministic attack recovers nothing — the real HMAC tag was ' +
          `<code>${toHex(tmgSecret)}</code>.`;
        const revealed = Array.from(tmgSecret, (b) => b as number | null);
        const flat = new Array(tmgSecret.length).fill(tmgSecret.length) as (number | null)[];
        tmgVisual.innerHTML = renderTmgProgress(revealed, flat);
      }
    } catch (e) {
      if (isCurrent()) {
        tmgStatus.className = 'status-line';
        tmgStatus.textContent = 'Error: could not run the timing demo. See console for details.';
      }
      console.error('Timing demo error:', e);
    } finally {
      tmgRunning = false;
      tmgRun.disabled = false;
    }
  });
}

if (tmgMode) {
  tmgMode.addEventListener('change', () => {
    // Retire an in-flight result. The next run derives a fresh truncated HMAC
    // tag from a new random challenge rather than replaying this recovery.
    tmgRevision += 1;
    renderTmgSecret();
    if (tmgVisual) tmgVisual.innerHTML = '';
    if (tmgCounter) tmgCounter.innerHTML = '';
    if (tmgStatus) {
      tmgStatus.className = 'status-line';
      tmgStatus.textContent = '';
    }
    writeState();
  });
}

// ---------------------------------------------------------------------------
// Exhibit 5 — TLS evolution walkthrough.
// ---------------------------------------------------------------------------

const tlsData = tlsEvolutionNotes();
let tlsIndex = 0;
const tlsCard = document.querySelector<HTMLElement>('#tls-card');
const tlsDots = document.querySelector<HTMLElement>('#tls-dots');
const tlsPrev = document.querySelector<HTMLButtonElement>('#tls-prev');
const tlsPlay = document.querySelector<HTMLButtonElement>('#tls-play');
const tlsNext = document.querySelector<HTMLButtonElement>('#tls-next');
let tlsTimer: number | null = null;

const safetyLabel: Record<'danger' | 'warn' | 'safe', string> = {
  danger: 'Vulnerable composition',
  warn: 'Legacy CBC risk',
  safe: 'AEAD-only records',
};

const renderTls = (): void => {
  if (tlsCard) {
    const point = tlsData[tlsIndex];
    tlsCard.innerHTML = `
      <div class="tls-head">
        <h3>${escapeHtml(point.version)}</h3>
        <span class="badge badge-${point.safety}">${safetyLabel[point.safety]}</span>
      </div>
      <p><strong>Composition:</strong> ${escapeHtml(point.composition)}</p>
      <p><strong>Record-layer consequence:</strong> ${escapeHtml(point.failureOrWin)}</p>
      <p><strong>Lesson:</strong> ${escapeHtml(point.lesson)}</p>
    `;
  }
  if (tlsDots) {
    tlsDots.innerHTML = tlsData
      .map((p, i) => `<span class="tls-dot tls-dot-${p.safety}${i === tlsIndex ? ' tls-dot-active' : ''}"></span>`)
      .join('');
  }
};
renderTls();

function pauseTls(): void {
  if (tlsTimer === null) return;
  window.clearInterval(tlsTimer);
  tlsTimer = null;
  if (tlsPlay) tlsPlay.textContent = 'Play walkthrough';
  tlsCard?.setAttribute('aria-live', 'polite');
}

if (tlsPrev) {
  tlsPrev.addEventListener('click', () => {
    pauseTls();
    tlsIndex = (tlsIndex - 1 + tlsData.length) % tlsData.length;
    renderTls();
  });
}

if (tlsNext) {
  tlsNext.addEventListener('click', () => {
    pauseTls();
    tlsIndex = (tlsIndex + 1) % tlsData.length;
    renderTls();
  });
}

if (tlsPlay) {
  tlsPlay.addEventListener('click', () => {
    if (tlsTimer !== null) {
      pauseTls();
      return;
    }
    tlsPlay.textContent = 'Pause walkthrough';
    // Avoid announcing every auto-advance; manual prev/next still announce.
    tlsCard?.setAttribute('aria-live', 'off');
    tlsTimer = window.setInterval(() => {
      tlsIndex = (tlsIndex + 1) % tlsData.length;
      renderTls();
    }, 1800);
  });
}

window.addEventListener('beforeunload', () => {
  if (tlsTimer !== null) {
    window.clearInterval(tlsTimer);
  }
});

// ---------------------------------------------------------------------------
// Exhibit 6 — protocol safety checklist.
// ---------------------------------------------------------------------------

const chkRun = document.querySelector<HTMLButtonElement>('#chk-run');
const chkAead = document.querySelector<HTMLSelectElement>('#chk-aead');
const chkEtm = document.querySelector<HTMLSelectElement>('#chk-etm');
const chkOrder = document.querySelector<HTMLSelectElement>('#chk-order');
const chkOutput = document.querySelector<HTMLElement>('#chk-output');

function showChecklistLinkStatus(): void {
  if (!chkRun || !chkOutput) return;
  chkRun.textContent = checklistLinkConflict ? 'Use displayed settings' : 'Evaluate this design';
  chkOutput.textContent = checklistLinkConflict
    ? 'The link supplied conflicting values for a checklist setting. Its checklist settings were ignored. Review the displayed choices, then select Use displayed settings before evaluating.'
    : 'Evaluate the displayed design to see a fresh result.';
}

if (chkRun && chkAead && chkEtm && chkOrder && chkOutput) {
  for (const sel of [chkAead, chkEtm, chkOrder]) {
    sel.addEventListener('change', () => {
      const usesAead = chkAead.value === 'yes';
      chkEtm.disabled = usesAead;
      chkOrder.disabled = usesAead;
      if (checklistLinkConflict) return;
      if (usesAead && sel !== chkAead) return;
      chkOutput.textContent = 'Selections changed. Evaluate this design to see a fresh result.';
    });
  }
  chkRun.addEventListener('click', () => {
    if (checklistLinkConflict) {
      checklistLinkConflict = false;
      writeState();
      showChecklistLinkStatus();
      return;
    }
    writeState();
    const usesAead = chkAead.value === 'yes';
    const usesEtm = chkEtm.value === 'yes';
    const order = chkOrder.value;

    let kind: 'observed' | 'warn' | 'danger';
    let verdict: string;
    let reason: string;

    if (usesAead) {
      kind = 'observed';
      verdict = 'AEAD selected';
      reason = 'AEAD handles encryption and authentication in one primitive. The separate-MAC selections apply to the non-AEAD designs. Define key and nonce allocation, authenticated context and replay handling separately. RFC 8439 uses a unique per-key nonce assigned by the protocol, such as with a counter. AES-GCM has distinct IV rules, including an approved bounded random construction.';
    } else if (order === 'etm' && usesEtm) {
      kind = 'warn';
      verdict = 'Authenticates before decrypting';
      reason = 'Encrypt-then-MAC checks the tag before decryption. Use a separate MAC key and constant-time tag comparison (Exhibit 3). Authenticate the IV, ciphertext and relevant framing in a defined encoding. Handle replay separately.';
    } else if (order === 'etm' && !usesEtm) {
      kind = 'danger';
      verdict = 'Order claimed, but not enforced';
      reason = 'You selected Encrypt-then-MAC with decryption before verification. Distinguishable failures or timing can expose decryption behavior before authentication. Verify the tag before passing the ciphertext to the decryptor.';
    } else if (usesEtm) {
      kind = 'warn';
      verdict = 'Selections conflict';
      reason = 'The selected classroom composition verifies a MAC of the plaintext. The receiver must decrypt first to obtain that plaintext. Check which composition and verification order the design actually uses.';
    } else if (order === 'eam') {
      kind = 'danger';
      verdict = 'Vulnerable — Encrypt-and-MAC';
      reason = 'This plaintext-only MAC reveals repeated messages under the same MAC key (Exhibit 1). When a protocol also authenticates record context, equal payloads can have different MAC inputs. Checking a plaintext MAC still requires the decrypted plaintext.';
    } else {
      kind = 'warn';
      verdict = 'Decrypts before authenticating';
      reason = 'This CBC design checks a MAC over the plaintext after decryption. It can expose a padding-oracle surface if an observer can distinguish padding failures (Exhibit 2). The checklist identifies the order and the condition to check.';
    }

    chkOutput.innerHTML = `
      <div class="verdict-head">${badge(kind, verdict)}</div>
      <p class="note">${reason}</p>
    `;
  });
}

// ---------------------------------------------------------------------------
// Restore shareable settings before running the initial two-message seal.
// The checklist waits for the learner to evaluate the restored selections.
// ---------------------------------------------------------------------------

applyStateFromUrl();
window.addEventListener('hashchange', applyStateFromUrl);
ex1Run?.click();

const signcryptReady = wireSigncrypt(badge);

// The Python Challenge stands after every exhibit. Exhibits 1 and 7 finish drawing after their
// key work, so the panel is mounted then: a link to #challenge or #share= lands on it.
const challenge = document.getElementById('challenge');
if (challenge) {
  void Promise.allSettled([ex1Sealed, signcryptReady]).then(() => openProtocolComposeChallenge(challenge));
}
