import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  BLOCK,
  FIELDS,
  INFO_LIMIT,
  MAX_BATCH,
  MAX_CALLS,
  MAX_CIPHERTEXT,
  ORDERS,
  RECORD_BUDGET,
  SECRET_ALPHABET,
  SECRET_LENGTH,
  TAG_BYTES,
  createOrderRecoveryChallenge,
  createSession,
  evaluateRecovery,
  explainRecovery,
  type Order,
  type Session,
} from '../src/challenge/order-recovery';
import { type CryptoSuite, hmacTag, openEtM, openMtE, utf8 } from '../src/compose';

/** Records sealed with the OpenSSL command line by scripts/order-recovery-fixture.py. */
const fixture = JSON.parse(readFileSync(new URL('../python/fixtures/order-recovery.json', import.meta.url), 'utf8')) as {
  aes_key: string; mac_key: string; secret: string;
  mte: { iv: string; ciphertext: string; inner_tag: string };
  etm: { iv: string; ciphertext: string; tag: string };
  mte_records: { name: string; iv: string; ciphertext: string; reply: string }[];
  etm_records: { name: string; iv: string; ciphertext: string; tag: string; reply: string }[];
  hmac_sha256_rfc4231_case2: { key: string; data: string; hmac_sha256: string };
};

const bytes = (hex: string): Uint8Array<ArrayBuffer> => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const hex = (data: Uint8Array): string => Array.from(data, (byte) => byte.toString(16).padStart(2, '0')).join('');
const SECRET = utf8(fixture.secret);
const KEY: Record<Order, 'mte' | 'etm'> = { 'mac-then-encrypt': 'mte', 'encrypt-then-mac': 'etm' };

async function suiteFrom(aesKey: string, macKey: string): Promise<CryptoSuite> {
  const [cbcKey, hmacKey, gcmKey] = await Promise.all([
    crypto.subtle.importKey('raw', bytes(aesKey), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']),
    crypto.subtle.importKey('raw', bytes(macKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
    crypto.subtle.importKey('raw', bytes(aesKey), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']),
  ]);
  return { cbcKey, hmacKey, gcmKey };
}

/** The fixture's captured record, or one of its changed records. */
function recordOf(order: Order, row: Record<string, string> = fixture[KEY[order]]): Record<string, Uint8Array> {
  return Object.fromEntries(FIELDS[order].map((field) => [field, bytes(row[field]!)]));
}

async function fixed(order: Order): Promise<Partial<Omit<Session, 'order'>>> {
  return { suite: await suiteFrom(fixture.aes_key, fixture.mac_key), secret: fixture.secret, record: recordOf(order) as never };
}

const fixtureGame = async (order: Order): Promise<StudentGame<Uint8Array>> =>
  createOrderRecoveryChallenge(order, { fixed: await fixed(order) });

type Captured = Record<string, Uint8Array>;
const captured = async (game: StudentGame<Uint8Array>): Promise<Captured> => await game.oracles.captured!([]) as unknown as Captured;
const send = async (game: StudentGame<Uint8Array>, records: unknown): Promise<string[]> => await game.oracles.send!(records) as unknown as string[];

/** Replies that come after a successful decryption: the worked solution's key idea. */
const PADDING_VALID = new Set(['payload-too-short', 'bad-mac-after-decrypt', 'ok']);

/** The worked solution in TypeScript: a padding oracle on the first block, 256 IVs per call. */
async function attack(game: StudentGame<Uint8Array>, valid: ReadonlySet<string> = PADDING_VALID): Promise<Uint8Array> {
  const record = await captured(game);
  const iv = record.iv!;
  const first = record.ciphertext!.slice(0, BLOCK);
  const intermediate = new Uint8Array(BLOCK);
  const secret = new Uint8Array(BLOCK).fill(0x3f);
  for (let position = BLOCK - 1; position >= 0; position -= 1) {
    const padding = BLOCK - position;
    const ivs = Array.from({ length: 256 }, (_, value) => {
      const candidate = iv.slice();
      candidate[position] = value;
      for (let later = position + 1; later < BLOCK; later += 1) candidate[later] = intermediate[later]! ^ padding;
      return candidate;
    });
    const replies = await send(game, ivs.map((candidate) => ({ ...record, iv: candidate, ciphertext: first })));
    const good = ivs.filter((_, index) => valid.has(replies[index]!));
    if (good.length === 0) break;
    intermediate[position] = good[0]![position]! ^ padding;
    secret[position] = intermediate[position]! ^ iv[position]!;
  }
  return secret;
}

describe('Protocol Compose Challenge', () => {
  it('pins the limits, the alphabet and what captured() discloses', async () => {
    expect([INFO_LIMIT, SECRET_LENGTH, BLOCK, MAX_CIPHERTEXT, TAG_BYTES, MAX_BATCH, RECORD_BUDGET, MAX_CALLS])
      .toEqual([8, 16, 16, 64, 32, 256, 4608, 64]);
    expect(SECRET_ALPHABET).toBe('abcdefghijklmnopqrstuvwxyz0123456789');
    expect(ORDERS).toEqual(['mac-then-encrypt', 'encrypt-then-mac']);
    for (const [order, sizes] of [
      ['mac-then-encrypt', { iv: 16, ciphertext: 64 }],
      ['encrypt-then-mac', { iv: 16, ciphertext: 32, tag: 32 }],
    ] as const) {
      const game = await fixtureGame(order);
      const first = await captured(game);
      expect(first).toEqual(recordOf(order));
      first.iv![0] ^= 1; // a copy: changing it changes nothing in the game
      expect(await captured(game)).toEqual(recordOf(order));
      const fresh = await captured(await createOrderRecoveryChallenge(order));
      expect(Object.fromEntries(Object.entries(fresh).map(([name, value]) => [name, value.length]))).toEqual(sizes);
    }
  });

  it('reproduces the OpenSSL records and the published HMAC vector with the lab\'s own code', async () => {
    const suite = await suiteFrom(fixture.aes_key, fixture.mac_key);
    const mte = await openMtE(suite, recordOf('mac-then-encrypt') as never);
    const etm = await openEtM(suite, recordOf('encrypt-then-mac') as never);
    expect([mte, etm]).toEqual([
      { ok: true, plaintext: fixture.secret, reason: 'ok' },
      { ok: true, plaintext: fixture.secret, reason: 'ok' },
    ]);
    expect(hex(await hmacTag(suite, SECRET))).toBe(fixture.mte.inner_tag);
    for (const row of fixture.mte_records) expect((await openMtE(suite, recordOf('mac-then-encrypt', row) as never)).reason, row.name).toBe(row.reply);
    for (const row of fixture.etm_records) expect((await openEtM(suite, recordOf('encrypt-then-mac', row) as never)).reason, row.name).toBe(row.reply);
    const rfc = fixture.hmac_sha256_rfc4231_case2;
    expect(hex(await hmacTag(await suiteFrom(fixture.aes_key, rfc.key), bytes(rfc.data)))).toBe(rfc.hmac_sha256);
  });

  it('answers every record with the reply of the lab\'s receiver, and nothing else', async () => {
    for (const [order, rows] of [['mac-then-encrypt', fixture.mte_records], ['encrypt-then-mac', fixture.etm_records]] as const) {
      const game = await fixtureGame(order);
      expect(await send(game, rows.map((row) => recordOf(order, row)))).toEqual(rows.map((row) => row.reply));
    }
    // The same change to the IV: MtE says whether the padding became valid, EtM refuses both before decrypting.
    for (const [order, replies] of [
      ['mac-then-encrypt', ['decrypt-failed-before-mac', 'payload-too-short']],
      ['encrypt-then-mac', ['bad-mac-before-decrypt', 'bad-mac-before-decrypt']],
    ] as const) {
      const game = await fixtureGame(order);
      const record = await captured(game);
      const iv = record.iv!.slice();
      iv[15] ^= SECRET[15]! ^ 1;
      const first = record.ciphertext!.slice(0, BLOCK);
      expect(await send(game, [{ ...record, ciphertext: first }, { ...record, iv, ciphertext: first }])).toEqual(replies);
    }
  });

  it('is won against MAC-then-encrypt, and the same program never wins against encrypt-then-MAC', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const mte = await createOrderRecoveryChallenge('mac-then-encrypt');
      expect(await mte.finish(await attack(mte))).toMatchObject({ won: true, title: 'Secret recovered' });
      const etm = await createOrderRecoveryChallenge('encrypt-then-mac');
      const lost = await etm.finish(await attack(etm));
      expect(lost).toMatchObject({ won: false, title: 'The secret does not match' });
      expect(lost.detail).toContain('bad-mac-before-decrypt to 256 of your 256 records');
      // The control: only a full "ok" counts as valid padding. No one-block record is ever "ok".
      const control = await createOrderRecoveryChallenge('mac-then-encrypt');
      const guess = await attack(control, new Set(['ok']));
      expect(new TextDecoder().decode(guess)).toBe('?'.repeat(16));
      expect(await control.finish(guess)).toMatchObject({ won: false, detail: '0 of your 16 bytes match the secret at the same position.' });
    }
  });

  it('draws a new key, a new IV and a new secret for every game', async () => {
    const sessions = await Promise.all(Array.from({ length: 10 }, (_, index) => createSession(ORDERS[index % 2]!)));
    const secrets = sessions.map((session) => session.secret);
    expect(new Set(secrets).size).toBe(10);
    for (const secret of secrets) expect(secret).toMatch(/^[a-z0-9]{16}$/);
    // 160 characters from the whole alphabet: fewer than 20 different ones would happen by luck less than once in 10^9.
    expect(new Set(secrets.join('')).size).toBeGreaterThanOrEqual(20);
    expect(new Set(sessions.map((session) => hex(session.record.iv))).size).toBe(10);
    const [a, b] = sessions;
    // The second game's receiver refuses the first game's record: a new key.
    expect((await openMtE(b!.suite, a!.record)).reason).not.toBe('ok');
    expect((await openMtE(a!.suite, a!.record)).plaintext).toBe(a!.secret);
  });

  it('needs exactly 16 bytes, every one of them right', () => {
    const conditions = (answer: Uint8Array): unknown => {
      const { rightLength, everyByteRight, won } = evaluateRecovery(answer, SECRET);
      return { rightLength, everyByteRight, won };
    };
    const all = { rightLength: true, everyByteRight: true, won: true };
    expect(conditions(SECRET)).toEqual(all);
    const lastWrong = SECRET.slice();
    lastWrong[15] ^= 1;
    const firstWrong = SECRET.slice();
    firstWrong[0] ^= 1;
    expect(conditions(lastWrong)).toEqual({ ...all, everyByteRight: false, won: false });
    expect(conditions(firstWrong)).toEqual({ ...all, everyByteRight: false, won: false });
    expect(conditions(new Uint8Array([...SECRET, 0x10]))).toEqual({ ...all, rightLength: false, won: false });
    expect(conditions(SECRET.slice(0, 15))).toEqual({ rightLength: false, everyByteRight: false, won: false });
    expect(evaluateRecovery(lastWrong, SECRET).bytesRight).toBe(15);
  });

  it('names the first thing that went wrong in plain words', () => {
    const traffic = { sent: 4096, replies: { 'decrypt-failed-before-mac': 4080, 'payload-too-short': 16 } };
    const say = (answer: Uint8Array, order: Order = 'mac-then-encrypt', sent = traffic): string => {
      const { title, detail } = explainRecovery(answer, evaluateRecovery(answer, SECRET), order, sent);
      return `${title}: ${detail}`;
    };
    expect(say(SECRET)).toBe('Secret recovered: Your 16 bytes are exactly the secret. You sent 4096 records, and the receiver never showed you a plaintext: it only named the check that failed.');
    expect(say(new Uint8Array(0))).toBe('No secret: You returned no bytes. The secret is 16 bytes: the first block of the plaintext.');
    expect(say(new Uint8Array([...SECRET, ...new Uint8Array(48)]))).toBe('Only the first 16 bytes are the secret: Your answer begins with the secret, but it has 64 bytes. After the secret, the plaintext holds the 32-byte MAC tag and the padding. Return only the first 16 bytes.');
    expect(say(SECRET.slice(1))).toBe('Not 16 bytes: You returned 15 bytes. The secret is exactly 16 bytes: the first block of the plaintext.');
    expect(say(utf8('?'.repeat(15) + fixture.secret[15]))).toBe('The secret does not match: 1 of your 16 bytes matches the secret at the same position.');
    expect(say(utf8(fixture.secret.slice(0, 15) + '?'))).toBe('The secret does not match: 15 of your 16 bytes match the secret at the same position.');
    const refused = { sent: 256, replies: { 'bad-mac-before-decrypt': 256 } };
    expect(say(utf8('?'.repeat(16)), 'encrypt-then-mac', refused)).toBe('The secret does not match: This receiver checks the tag over the IV and the ciphertext before it decrypts anything, so it refuses every record that it did not seal itself. Its reply was bad-mac-before-decrypt to 256 of your 256 records. No reply depends on the secret.');
    expect(say(new Uint8Array(0), 'encrypt-then-mac', { sent: 1, replies: { ok: 1 } })).toContain('to 0 of your 1 record. No reply');
  });

  it('stops the game on a wrong answer type, a bad record or too many records or calls', async () => {
    const game = await fixtureGame('mac-then-encrypt');
    expect(game.parseResult(SECRET)).toEqual(SECRET);
    expect(() => game.parseResult(fixture.secret)).toThrow('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").');
    expect(() => game.parseResult(7)).toThrow('returned a number');
    expect(() => game.parseResult([1, 2])).toThrow('returned a list');
    for (const wrong of [null, true, { secret: SECRET }]) expect(() => game.parseResult(wrong)).toThrow('must return the secret as 16 bytes');

    const mte = recordOf('mac-then-encrypt');
    const etm = recordOf('encrypt-then-mac');
    const refusals: [Order, unknown, string][] = [
      ['mac-then-encrypt', mte, 'oracle.send() takes a list of records. For one record, write oracle.send([record]).'],
      ['mac-then-encrypt', [], 'oracle.send() needs at least one record in its list.'],
      ['mac-then-encrypt', Array(257).fill(mte), 'at most 256 records, but you sent 257'],
      ['mac-then-encrypt', [mte, utf8('bytes')], 'item 1 of your list is 5 bytes (the first item is item 0)'],
      ['mac-then-encrypt', [[mte]], 'item 0 of your list is a list (the first item is item 0)'],
      ['mac-then-encrypt', [{ iv: mte.iv }], 'Item 0 of your list must have exactly the keys iv, ciphertext, as oracle.captured() gives them. Missing: ciphertext.'],
      ['mac-then-encrypt', [{ ...mte, tag: new Uint8Array(32), b: 1, a: 2 }], 'Unexpected: a, b, tag.'],
      ['encrypt-then-mac', [{ iv: etm.iv, ciphertext: etm.ciphertext }], 'Missing: tag.'],
      ['mac-then-encrypt', [{ ...mte, iv: new Uint8Array(17) }], 'Item 0 of your list: "iv" must be exactly 16 bytes, but it is 17 bytes.'],
      ['mac-then-encrypt', [{ ...mte, iv: 'iv' }], '"iv" must be exactly 16 bytes, but it is text.'],
      ['mac-then-encrypt', [{ ...mte, ciphertext: new Uint8Array(17) }], '"ciphertext" must be 1 to 4 whole blocks of 16 bytes (16 to 64 bytes), but it is 17 bytes.'],
      ['mac-then-encrypt', [{ ...mte, ciphertext: new Uint8Array(80) }], 'but it is 80 bytes.'],
      ['mac-then-encrypt', [{ ...mte, ciphertext: new Uint8Array(0) }], 'but it is 0 bytes.'],
      ['encrypt-then-mac', [{ ...etm, tag: new Uint8Array(31) }], '"tag" must be exactly 32 bytes, but it is 31 bytes.'],
      ['encrypt-then-mac', [{ ...etm, tag: new Uint8Array(33) }], '"tag" must be exactly 32 bytes, but it is 33 bytes.'],
      ['encrypt-then-mac', [{ ...etm, tag: Array(32).fill(0) }], 'but it is a list.'],
    ];
    for (const [order, records, words] of refusals) {
      const fresh = await fixtureGame(order);
      await expect(send(fresh, records)).rejects.toThrow(words);
      await expect(captured(fresh)).rejects.toThrow(/ended/);
    }
    expect(await send(await fixtureGame('mac-then-encrypt'), Array(256).fill(mte))).toHaveLength(256);

    const asked = await fixtureGame('encrypt-then-mac');
    for (const nothing of [null, undefined, []]) expect(await asked.oracles.captured!(nothing as never)).toEqual(etm);
    await expect(asked.oracles.captured!('please')).rejects.toThrow('Call oracle.captured() with nothing between the parentheses.');
    for (const something of [[0], 0, false]) {
      await expect((await fixtureGame('encrypt-then-mac')).oracles.captured!(something as never)).rejects.toThrow('nothing between the parentheses');
    }
    const often = await fixtureGame('mac-then-encrypt');
    for (let call = 0; call < INFO_LIMIT; call += 1) await captured(often);
    await expect(captured(often)).rejects.toThrow('at most 8 calls');

    const budget = await fixtureGame('mac-then-encrypt');
    for (let call = 0; call < 18; call += 1) await send(budget, Array(256).fill(mte));
    await expect(send(budget, [mte])).rejects.toThrow('Over budget: this game allows 4608 records in total, and this call brings your total to 4609.');
    const calls = await fixtureGame('mac-then-encrypt');
    for (let call = 0; call < MAX_CALLS; call += 1) await send(calls, [mte]);
    await expect(send(calls, [mte])).rejects.toThrow('This game allows at most 64 calls to oracle.send(). Put many records into one list: one call takes up to 256.');
  });

  it('records the replies and the secret with the result', async () => {
    const game = await fixtureGame('mac-then-encrypt');
    const record = await captured(game);
    const replies = await send(game, [record, { ...record, ciphertext: record.ciphertext!.slice(0, 16) }]);
    expect(replies).toEqual(['ok', 'decrypt-failed-before-mac']);
    await send(game, [record]);
    const outcome = await game.finish(SECRET);
    expect(outcome.detail).toContain('You sent 3 records');
    expect(outcome.record).toEqual({
      exercise: 'mac-then-encrypt',
      iv: fixture.mte.iv,
      ciphertext: fixture.mte.ciphertext,
      secret: fixture.secret,
      returned: hex(SECRET),
      bytes_right: 16,
      records_sent: 3,
      send_calls: 2,
      replies: { ok: 2, 'decrypt-failed-before-mac': 1 },
    });
    expect(outcome.queries.map((query) => query.method)).toEqual(['captured (public)', 'send', 'send']);
    expect(outcome.queries[1]!.input).toBe(`2 records. First: iv ${fixture.mte.iv} + ciphertext ${fixture.mte.ciphertext}. Last: iv ${fixture.mte.iv} + ciphertext ${fixture.mte.ciphertext.slice(0, 32)}.`);
    expect(outcome.queries[1]!.output).toBe('ok × 1 (item 0); decrypt-failed-before-mac × 1 (item 1)');
    expect(outcome.queries[2]!.output).toBe('ok');

    const etm = await fixtureGame('encrypt-then-mac');
    const lost = await etm.finish(new Uint8Array(16));
    expect(lost.record).toMatchObject({ exercise: 'encrypt-then-mac', tag: fixture.etm.tag, records_sent: 0, replies: {} });
  });

  it('wins ten fresh MAC-then-encrypt games in a row and no encrypt-then-MAC game', async () => {
    let won = 0;
    for (let trial = 0; trial < 10; trial += 1) {
      const order = ORDERS[trial % 2]!;
      const game = await createOrderRecoveryChallenge(order);
      const outcome = await game.finish(await attack(game));
      if (outcome.won) won += 1;
      expect(outcome.won).toBe(order === 'mac-then-encrypt');
    }
    expect(won).toBe(5);
  });
});
