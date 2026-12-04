import { describe, expect, it } from 'vitest';
import {
  createSuite,
  hmacTag,
  openAead,
  openEAndM,
  openEtM,
  openMtE,
  sealAead,
  sealEAndM,
  sealEtM,
  sealMtE,
  utf8,
} from '../src/compose';

const MESSAGE = 'transfer=2500&to=alice';

describe('composition round-trips', () => {
  it('MtE seals and opens', async () => {
    const suite = await createSuite();
    const result = await openMtE(suite, await sealMtE(suite, MESSAGE));
    expect(result.ok).toBe(true);
    expect(result.plaintext).toBe(MESSAGE);
  });

  it('EtM seals and opens', async () => {
    const suite = await createSuite();
    const result = await openEtM(suite, await sealEtM(suite, MESSAGE));
    expect(result.ok).toBe(true);
    expect(result.plaintext).toBe(MESSAGE);
  });

  it('E&M seals and opens', async () => {
    const suite = await createSuite();
    const result = await openEAndM(suite, await sealEAndM(suite, MESSAGE));
    expect(result.ok).toBe(true);
    expect(result.plaintext).toBe(MESSAGE);
  });

  it('AEAD seals and opens', async () => {
    const suite = await createSuite();
    const result = await openAead(suite, await sealAead(suite, MESSAGE));
    expect(result.ok).toBe(true);
    expect(result.plaintext).toBe(MESSAGE);
  });
});

describe('tamper detection', () => {
  it('EtM rejects tampering before decrypting', async () => {
    const suite = await createSuite();
    const packet = await sealEtM(suite, MESSAGE);
    packet.ciphertext[0] ^= 0x01;
    const result = await openEtM(suite, packet);
    expect(result.ok).toBe(false);
    expect(result.reason).toBe('bad-mac-before-decrypt');
  });

  it('AEAD rejects tampering', async () => {
    const suite = await createSuite();
    const packet = await sealAead(suite, MESSAGE);
    packet.ciphertext[0] ^= 0x01;
    const result = await openAead(suite, packet);
    expect(result.ok).toBe(false);
  });

  it('E&M tag is deterministic over plaintext (the equality leak)', async () => {
    const suite = await createSuite();
    const a = await sealEAndM(suite, MESSAGE);
    const b = await sealEAndM(suite, MESSAGE);
    expect([...a.tag]).toEqual([...b.tag]);
    const otherKey = await createSuite();
    const c = await sealEAndM(otherKey, MESSAGE);
    expect([...c.tag]).not.toEqual([...a.tag]);
  });

  it('EtM tag differs across sends (random IV, no equality leak)', async () => {
    const suite = await createSuite();
    const a = await sealEtM(suite, MESSAGE);
    const b = await sealEtM(suite, MESSAGE);
    expect([...a.tag]).not.toEqual([...b.tag]);
  });
});

it('repeats the published HMAC-SHA-256 tag for identical bytes in E&M', async () => {
  const suite = await createSuite();
  suite.hmacKey = await crypto.subtle.importKey(
    'raw', new Uint8Array(20).fill(0x0b), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const expected = 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7';
  const a = await sealEAndM(suite, 'Hi There');
  const b = await sealEAndM(suite, 'Hi There');
  expect(Buffer.from(a.tag).toString('hex')).toBe(expected);
  expect(b.tag).toEqual(a.tag);
});

describe('timing-demo tag fixture', () => {
  it('uses a real deterministic HMAC-SHA-256 output with explicit truncation', async () => {
    const suite = await createSuite();
    const message = new TextEncoder().encode('comparison-work challenge');
    const first = await hmacTag(suite, message, 8);
    const second = await hmacTag(suite, message, 8);
    const full = new Uint8Array(await crypto.subtle.sign('HMAC', suite.hmacKey, message));

    expect(first).toHaveLength(8);
    expect([...first]).toEqual([...second]);
    expect([...first]).toEqual([...full.slice(0, 8)]);
    await expect(hmacTag(suite, message, 0)).rejects.toThrow(RangeError);
    await expect(hmacTag(suite, message, 33)).rejects.toThrow(RangeError);
  });
});

/**
 * Every mode decoded through a bare `new TextDecoder()`, which consumes a
 * leading U+FEFF. All four reported ok/'ok' and handed back 14 of the 17 bytes
 * sent, so the page announced a clean round trip while the first character of
 * the student's own text was gone. The bytes were always correct — only the
 * decode dropped it — which is exactly the kind of silent edit this lesson
 * asks readers to look for.
 */
describe('a leading U+FEFF survives every composition order', () => {
  const SPECIMEN = '\uFEFF  Caf\u00e9 \u{1F512}  ';

  it('returns the exact bytes sent, BOM included', async () => {
    const suite = await createSuite();
    const sent = utf8(SPECIMEN);
    expect(sent.length).toBe(17);

    const results = [
      ['MtE', await openMtE(suite, await sealMtE(suite, SPECIMEN))],
      ['EtM', await openEtM(suite, await sealEtM(suite, SPECIMEN))],
      ['E&M', await openEAndM(suite, await sealEAndM(suite, SPECIMEN))],
      ['AEAD', await openAead(suite, await sealAead(suite, SPECIMEN))],
    ] as const;

    for (const [name, r] of results) {
      expect(r.ok, `${name} should open`).toBe(true);
      expect(r.plaintext, `${name} must return the exact text`).toBe(SPECIMEN);
      expect(utf8(r.plaintext).length, `${name} byte count`).toBe(17);
      expect(r.plaintext.codePointAt(0), `${name} must keep the BOM`).toBe(0xfeff);
    }
  });
});
