# crypto-lab-protocol-compose

## What It Is

crypto-lab-protocol-compose is a browser demo of protocol composition safety using AES-CBC, HMAC with SHA-256, and AES-256-GCM through the WebCrypto API. It compares MAC-then-Encrypt, Encrypt-then-MAC, Encrypt-and-MAC, and AEAD under one interactive interface. The project shows that composition order changes what an attacker can observe and exploit, even when each primitive is secure in isolation. The security model is symmetric-key authenticated messaging where attackers can tamper with transmitted ciphertexts and observe verifier behavior.

Exhibit 7 extends the composition question to signatures and public-key encryption (ECDH P-256 ECIES + Ed25519, WebCrypto).

After the exhibits, a Python Challenge lets students write the padding oracle attack themselves: the program reads a secret from the error replies of the lab's MAC-then-Encrypt receiver, and the same program then runs against the Encrypt-then-MAC receiver, where it wins no game.

## When to Use It

- Use it when reviewing legacy AES-CBC + HMAC designs, because the demo shows exactly how MtE requires decryption before MAC validation.
- Use it for architecture decisions between EtM and AEAD, because the exhibits compare pre-decryption authentication versus decrypt-first workflows.
- Use it in secure coding training, because the padding oracle runner demonstrates real bytewise recovery against MtE ciphertext.
- Use it to evaluate protocol migration plans, because the TLS walkthrough maps CBC-era composition risk to TLS 1.3 AEAD-only design.
- Use the checklist to review the classroom record-composition choices and flag claims that conflict with their verification order.
- Do NOT use it as a production messaging or transport security library — it is a teaching demo, not a hardened protocol stack.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-protocol-compose](https://systemslibrarian.github.io/crypto-lab-protocol-compose/)**

The demo lets you encrypt a live message across composition modes and inspect resulting ciphertext/tag outputs. The four cards report the observed ciphertext lengths. The comparison uses the complete byte strings. Expand any abbreviated ciphertext or tag preview to inspect both full values. Web Crypto AES-CBC uses PKCS#7 padding, so the three CBC cards expose padded lengths. The AES-GCM card compares the two seals directly. It uses empty associated data and does not perform authenticated opening. You can seal two messages side by side to surface the Encrypt-and-MAC equality leak, execute the padding oracle runner — whose live CBC mechanism diagram lights up the attacker-controlled byte and flips the matching plaintext byte green in step with the recovery — recover a real truncated HMAC tag through a deterministic comparison-work oracle that models a naive comparison's timing leak, examine a classroom model of the CRIME length leak whose measurements can be inconclusive, step through the TLS evolution walkthrough, and compute risk with the protocol safety checklist. Newcomer on-ramp: jargon terms (MAC, IV/nonce, AEAD, padding oracle) offer inline definitions opened by keyboard, click, or touch, a "four orders as a spectrum" map frames each attack before you run it, and the AEAD exhibit separates composition order from nonce allocation, authenticated context and replay handling. The cryptographic exhibits use real WebCrypto operations; the timing chart deliberately counts comparisons instead of claiming noisy JavaScript wall-clock measurements, while the timeline and checklist are explanatory controls. Technique and checklist selections can be shared in the URL. Opening a shared configuration, including in an already open lesson, applies its selections and clears a verdict if its inputs change. Choose Evaluate this design to see a result for those selections. Messages stay in the tab. The lesson removes legacy message fields from the address and ignores their contents.

If a shared link gives conflicting values for a checklist setting, the lesson ignores that link’s checklist settings. Review the displayed choices and confirm them before running a new evaluation.

## Challenge: Read a Secret from Error Replies, Then Swap the Order

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-protocol-compose/#challenge)
comes after Exhibit 7. Students write and run Python in the page. It has two exercises at
intermediate level, and one program serves both.

| Exercise | What the program receives | What it must return |
| --- | --- | --- |
| MAC-then-Encrypt | a captured record `{iv, ciphertext}` made by `sealMtE`, and the replies of `openMtE` to changed copies | the 16-byte secret |
| Encrypt-then-MAC | a captured record `{iv, ciphertext, tag}` made by `sealEtM`, and the replies of `openEtM` to changed copies | the 16-byte secret |

Every game makes new AES and HMAC keys with `createSuite()`, a new secret of 16 characters from a to z
and 0 to 9 with `randomSecret()`, and a new random IV. `oracle.captured()` returns the record
(free, 8 calls). `oracle.send(records)` takes a list of up to 256 changed records and returns
each record's `reason` text from the lab's own receiver: `decrypt-failed-before-mac`,
`payload-too-short`, `bad-mac-after-decrypt` or `ok` for MAC-then-Encrypt, and
`bad-mac-before-decrypt`, `decrypt-failed-after-mac` or `ok` for Encrypt-then-MAC. A record
has the same keys as the captured one, a 16-byte IV, 1 to 4 whole ciphertext blocks and, for
Encrypt-then-MAC, a 32-byte tag. One game allows 64 calls and 4,608 records. A plaintext is
never returned.

A game is won only when the program returns exactly 16 bytes and every byte equals the secret.
Predicted and measured: the worked program sends the first ciphertext block with 256 IVs for
each byte (4,096 records) and wins every MAC-then-Encrypt game, because a one-block record with
valid padding is answered `payload-too-short` and one with bad padding
`decrypt-failed-before-mac`. Unchanged, it wins no Encrypt-then-MAC game: every changed record
is answered `bad-mac-before-decrypt` before decryption, so it stops after 256 records and
returns 16 question marks. The starter and a control that counts only `ok` as valid padding
win no game either. A guess is right with probability 36^-16. An exception, a wrong return type,
a broken limit or a timeout stops the run as an error and is never counted as a win. The
result is about this lab's two classroom receivers, not about a real TLS library.

The rules of the game are in `src/challenge/order-recovery.ts`. They call the lab's own
`sealMtE`, `openMtE`, `sealEtM` and `openEtM` in `src/compose.ts`, which are unchanged.
Python runs in the browser with Pyodide, which is served from this site and is loaded only after
the first run.

**Python kit.** Run only your own or trusted Python files. The native kit runs them with your local account’s permissions. The panel links to `protocol-compose-python-kit.zip`, which plays the same games
on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md), a small AES-256 checked against
NIST CAVP vectors, and records made with the OpenSSL command line
(`scripts/order-recovery-fixture.py`).

## What Can Go Wrong

- Signature stripping in the naïve encrypt-then-sign protocol shown: bind and check the encrypted sender against the claimed sender.
- Surreptitious forwarding in the naïve sign-then-encrypt protocol shown: sign the intended recipient and check it after decryption.

The public-key exhibit assumes trusted bindings between identities and public keys. Signature verification checks bytes against a key; it does not establish human authorship by itself. Both naïve modes can accept an honest message without checking a signed recipient. A separate identity result records whether the binding was checked. Neither composition order is inherently broken: the complete protocol and identity bindings matter.

- MtE padding oracle exposure: decryption precedes MAC verification. Padding validity can become an oracle when the implementation exposes a distinguishable signal. The EtM verifier here authenticates the 16-byte IV followed by ciphertext before decryption. The EtM check reports early rejection only when the verifier observes it for the modified classroom packet. Its MAC input has no record type or sequence number. [RFC 7366 §3](https://www.rfc-editor.org/rfc/rfc7366.html#section-3) gives an example of a protocol authenticating those fields.
- E&M plaintext-correlation leak: MACing plaintext separately repeats the visible tag whenever identical plaintext bytes use the same MAC key, including across sessions that share it. A matching tag is evidence of repetition. Different inputs can collide in the 256-bit tag space. [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) defines HMAC.
- TLS CBC timing side-channel (Lucky Thirteen): small processing differences during CBC record handling leak information about plaintext and padding validity.
- TLS 1.0 BEAST-era CBC composition weakness: CBC record chaining and composition details enabled practical chosen-plaintext attacks.
- Implementation pitfall in verification order: checking authenticity after decryption recreates oracle surfaces even if AES and HMAC are individually correct.
- AEAD nonce reuse: switching to AES-GCM removes the composition seam but adds one of its own — repeating a nonce under the same key collapses both confidentiality and integrity (see the linked nonce-guard demo).
- IV requirements depend on the construction. The CBC cards draw unpredictable 128-bit IVs ([SP 800-38A Appendix C](https://csrc.nist.gov/pubs/sp/800/38/a/final)). The GCM card draws random 96-bit IVs, shows both in full, and compares the current pair. GCM uses the IV in tag computation. Empty associated data means the exercise supplies no extra authenticated fields. A real protocol needs per-key uniqueness under an approved construction and its usage limits ([SP 800-38D §§7–8](https://csrc.nist.gov/pubs/sp/800/38/d/final)).

## Real-World Usage

- TLS 1.0: chained each CBC record's IV from the previous record, creating the predictable-IV condition exploited by BEAST.
- TLS 1.1/1.2 CBC suites: use explicit IVs, which remove that TLS 1.0 condition, but legacy decrypt-first MtE retains timing risk such as Lucky Thirteen. Eligible CBC suites can negotiate Encrypt-then-MAC under [RFC 7366](https://www.rfc-editor.org/rfc/rfc7366.html). TLS 1.2 also supports AEAD suites, as specified in [RFC 5246 §6.2.3.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3.3).
- TLS 1.3: removed CBC record protection and requires AEAD for all protected records ([RFC 9846 §5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5)). Early data (0-RTT) still requires replay safeguards ([§8](https://www.rfc-editor.org/rfc/rfc9846.html#section-8)).
- SSH: its original binary packet format MACs the sequence number plus the unencrypted packet before encryption. Exhibit 1's equality leak is a deliberately simplified E&M model, not a wire-faithful SSH transcript.
- BEAST and Lucky Thirteen case studies: concrete attacks that showed protocol composition, not primitive choice alone, determines security outcomes.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-protocol-compose
cd crypto-lab-protocol-compose
npm install
npm run dev
```

## Development

Exhibit 7 verification and catalog handoff: [extension-handoff.md](extension-handoff.md).
Its visible negative fixture shows why a correctly decrypted, valid signature
does not establish its intended recipient.


- `npm run dev` — local dev server.
- `npm run build` — type-check and produce the production bundle.
- `npm test` — the Python kit tests, then the Vitest suite covering the live crypto: composition round-trips, tamper rejection, byte-for-byte padding-oracle recovery, the E&M equality leak, CRIME compression recovery, comparison-work modeling of a timing leak and its fixed-work defense, and measured WCAG AA contrast for every color token in both themes.
- `npm run test:mutations` — six concrete Exhibit 7 source mutations with build/served-byte/restoration checks.
- `npm run test:a11y` — real-browser accessibility audit (Playwright + axe-core, WCAG 2.0/2.1 A + AA) run against the production build on the dark-only page. Run `npm run build` first.

## Build & Verify

```bash
npm test                          # Python kit tests, then the unit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **85 unit tests**, 10 of them for the Challenge. They reproduce records made with the OpenSSL
  command line and the HMAC-SHA-256 example of RFC 4231, test case 2.
- **23 tests for the Python kit**, which has its own Python version of both receivers.
- **70 browser tests**, 16 of them for the Challenge. They run real Python in the page, and the
  accessibility gate scans the panel after a finished run and after an error.
- **59 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Generic composition of encryption and a MAC.** Mihir Bellare, Chanathip Namprempre. Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm. Advances in Cryptology – ASIACRYPT 2000, LNCS 1976, Springer, 2000, pp. 531-545. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Relates notions of authenticated encryption and analyses the generic composition paradigm, which builds it from a symmetric encryption scheme and a message authentication code: the design question behind the three CBC/HMAC orders that Exhibit 1 seals side by side and the two that the Challenge's games compare.
- **Padding-oracle attack on CBC.** Serge Vaudenay. Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS... Advances in Cryptology – EUROCRYPT 2002, LNCS 2332, Springer, 2002, pp. 534-545. [doi:10.1007/3-540-46035-7_35](https://doi.org/10.1007/3-540-46035-7_35). Shows that a receiver whose acknowledgment or error message reveals whether a chosen CBC ciphertext decrypts to a valid format allows an efficient side-channel attack, with applications to SSL/TLS, IPsec and WTLS: the padding oracle that Exhibit 2 runs against MAC-then-Encrypt and that the Challenge's first game asks you to write.
- **Lucky Thirteen timing attack on TLS.** Nadhem J. AlFardan, Kenneth G. Paterson. Lucky Thirteen: Breaking the TLS and DTLS Record Protocols. 2013 IEEE Symposium on Security and Privacy, 2013, pp. 526-540. [doi:10.1109/sp.2013.42](https://doi.org/10.1109/sp.2013.42). Recovers plaintext from TLS and DTLS records through a timing analysis of decryption processing, with experiments against implementations including OpenSSL: the record-processing timing attack that the page's opening names and that Exhibit 3 sets apart from its comparison-work model.
- **Compression leaks plaintext through length.** John Kelsey. Compression and Information Leakage of Plaintext. Fast Software Encryption (FSE 2002), LNCS 2365, Springer, 2002, pp. 263-276. [doi:10.1007/3-540-45661-9_21](https://doi.org/10.1007/3-540-45661-9_21). Studies how compressing data before encrypting it lets the length of the ciphertext leak information about the plaintext: the compress-then-encrypt seam that Exhibit 4 uses to recover a session secret from lengths alone.
- **Composing signatures with public-key encryption.** Jee Hea An, Yevgeniy Dodis, Tal Rabin. On the Security of Joint Signature and Encryption. Advances in Cryptology – EUROCRYPT 2002, LNCS 2332, Springer, 2002, pp. 83-107. [doi:10.1007/3-540-46035-7_6](https://doi.org/10.1007/3-540-46035-7_6). Defines the security of joint signature and encryption against outsiders and against legal users of the system, and shows that encrypt-then-sign and sign-then-encrypt are both secure composition methods in the public-key setting: the paper Exhibit 7 cites when it says its attacks concern the naive protocols shown, not every construction using either order.
- **Encrypt-then-MAC protocol profile.** P. Gutmann. Encrypt-then-MAC for Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS). RFC 7366, 2014. [doi:10.17487/RFC7366](https://doi.org/10.17487/RFC7366). The published TLS and DTLS composition profile already referenced by the lesson.
- **HMAC construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The keyed-hash authentication specification.
- **GCM specification.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption specification for the GCM component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)
- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
