/**
 * Challenge game: read a secret from a receiver's error replies, then send the same program
 * to a receiver that uses the other order.
 *
 * Every game makes new AES and HMAC keys with the lab's `createSuite()` and a new 16-character secret
 * with the lab's `randomSecret()`, and seals the secret with the lab's own code: `sealMtE` for
 * MAC-then-encrypt, `sealEtM` for encrypt-then-MAC. The student's program receives the captured
 * record. It may send changed copies of the record, many in one list, and it gets the reply of
 * the lab's real receiver (`openMtE` or `openEtM`) for each one: the `reason` text and nothing
 * else. The program returns the secret.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  type CryptoSuite,
  type EtMPacket,
  type MtEPacket,
  createSuite,
  openEtM,
  openMtE,
  sealEtM,
  sealMtE,
  utf8,
} from '../compose';
import { CRIME_ALPHABET, randomSecret } from '../crime';

/** Which order of encryption and authentication the receiver uses. */
export type Order = 'mac-then-encrypt' | 'encrypt-then-mac';
export const ORDERS: readonly Order[] = ['mac-then-encrypt', 'encrypt-then-mac'];

/** `oracle.captured()` is free and always returns the same record within one game. */
export const INFO_LIMIT = 8;
/** The secret: 16 characters from a to z and 0 to 9, exactly one AES block. */
export const SECRET_LENGTH = 16;
export const SECRET_ALPHABET = CRIME_ALPHABET;
export const BLOCK = 16;
/** A record's ciphertext may have 1 to 4 whole blocks: the captured MtE record has 4. */
export const MAX_CIPHERTEXT = 4 * BLOCK;
/** HMAC-SHA-256 tags are 32 bytes. */
export const TAG_BYTES = 32;
/** One call may carry one record for every value that a byte can have. */
export const MAX_BATCH = 256;
/** Records per game: 256 for each of the 16 bytes of the secret, and 512 to spare. */
export const RECORD_BUDGET = 4_608;
/** The page passes on at most 1,024 calls in one game, so this limit is reached first. */
export const MAX_CALLS = 64;

/** The keys of a record, in the order that `oracle.captured()` shows them. */
export const FIELDS: Readonly<Record<Order, readonly string[]>> = {
  'mac-then-encrypt': ['iv', 'ciphertext'],
  'encrypt-then-mac': ['iv', 'ciphertext', 'tag'],
};

/** Where to find each record's reply. Only the `reason` field of the lab's receivers leaves the game. */
type Packet = MtEPacket | EtMPacket;

/** One game's receiver, its secret and its captured record. */
export interface Session {
  readonly order: Order;
  readonly suite: CryptoSuite;
  readonly secret: string;
  readonly record: Packet;
}

/** New keys, a new secret and the record that the lab's own code seals it into. */
export async function createSession(order: Order, fixed: Partial<Omit<Session, 'order'>> = {}): Promise<Session> {
  const suite = fixed.suite ?? await createSuite();
  const secret = fixed.secret ?? randomSecret(SECRET_LENGTH, SECRET_ALPHABET);
  const record = fixed.record ?? (order === 'mac-then-encrypt' ? await sealMtE(suite, secret) : await sealEtM(suite, secret));
  return { order, suite, secret, record };
}

/** The lab's real receiver for this order. It answers with its `reason` text only. */
export async function receive(session: Session, record: Packet): Promise<string> {
  const result = session.order === 'mac-then-encrypt'
    ? await openMtE(session.suite, { iv: record.iv, ciphertext: record.ciphertext })
    : await openEtM(session.suite, record as EtMPacket);
  return result.reason;
}

/** What `oracle.captured()` returns: copies of the record's fields, and nothing else. */
export function capturedRecord(session: Session): Record<string, Uint8Array> {
  const out: Record<string, Uint8Array> = {};
  for (const field of FIELDS[session.order]) out[field] = (session.record as unknown as Record<string, Uint8Array>)[field]!.slice();
  return out;
}

const describe = (value: unknown): string => {
  if (value instanceof Uint8Array) return `${value.length} bytes`;
  if (typeof value === 'string') return 'text';
  if (Array.isArray(value)) return 'a list';
  if (value === null || value === undefined) return 'nothing';
  return typeof value === 'object' ? 'a dictionary' : `a ${typeof value === 'number' ? 'number' : typeof value}`;
};

/** Check one item of a list sent to oracle.send(), with a message that names the item. */
export function readRecord(raw: unknown, index: number, order: Order): Packet {
  const item = `Item ${index} of your list`;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) {
    throw new Error(`Each record must be a dictionary like the one from oracle.captured(), but item ${index} of your list is ${describe(raw)} (the first item is item 0).`);
  }
  const fields = FIELDS[order];
  const keys = Object.keys(raw);
  const missing = fields.filter((field) => !keys.includes(field));
  const extra = keys.filter((key) => !fields.includes(key)).sort();
  if (missing.length > 0 || extra.length > 0) {
    throw new Error(`${item} must have exactly the keys ${fields.join(', ')}, as oracle.captured() gives them.${missing.length ? ` Missing: ${missing.join(', ')}.` : ''}${extra.length ? ` Unexpected: ${extra.join(', ')}.` : ''}`);
  }
  const value = raw as Record<string, unknown>;
  const iv = value.iv;
  if (!(iv instanceof Uint8Array) || iv.length !== BLOCK) {
    throw new Error(`${item}: "iv" must be exactly ${BLOCK} bytes, but it is ${describe(iv)}.`);
  }
  const ciphertext = value.ciphertext;
  if (!(ciphertext instanceof Uint8Array) || ciphertext.length < BLOCK || ciphertext.length > MAX_CIPHERTEXT || ciphertext.length % BLOCK !== 0) {
    throw new Error(`${item}: "ciphertext" must be 1 to 4 whole blocks of ${BLOCK} bytes (${BLOCK} to ${MAX_CIPHERTEXT} bytes), but it is ${describe(ciphertext)}.`);
  }
  if (order === 'mac-then-encrypt') return { iv, ciphertext };
  const tag = value.tag;
  if (!(tag instanceof Uint8Array) || tag.length !== TAG_BYTES) {
    throw new Error(`${item}: "tag" must be exactly ${TAG_BYTES} bytes, but it is ${describe(tag)}.`);
  }
  return { iv, ciphertext, tag };
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, index) => byte === b[index]);

export interface RecoveryEvaluation {
  /** Condition 1: the answer has exactly 16 bytes. */
  readonly rightLength: boolean;
  /** Condition 2: every byte of the secret stands at its place in the answer. */
  readonly everyByteRight: boolean;
  readonly won: boolean;
  /** How many of the 16 bytes of the secret stand at the right place. */
  readonly bytesRight: number;
  /** The answer is longer than the secret and begins with it, as the whole plaintext would. */
  readonly secretFirst: boolean;
}

/** Compare one answer with the secret. Only the exact 16 bytes win. */
export function evaluateRecovery(answer: Uint8Array, secret: Uint8Array): RecoveryEvaluation {
  const bytesRight = secret.filter((byte, index) => byte === answer[index]).length;
  const rightLength = answer.length === SECRET_LENGTH;
  const everyByteRight = bytesRight === secret.length;
  return {
    rightLength,
    everyByteRight,
    won: rightLength && everyByteRight,
    bytesRight,
    secretFirst: answer.length > SECRET_LENGTH && sameBytes(answer.subarray(0, SECRET_LENGTH), secret),
  };
}

/** What the receiver answered during one game. */
export interface Traffic {
  readonly sent: number;
  readonly replies: Readonly<Record<string, number>>;
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainRecovery(
  answer: Uint8Array,
  result: RecoveryEvaluation,
  order: Order,
  traffic: Traffic,
): { readonly title: string; readonly detail: string } {
  const refused = traffic.replies['bad-mac-before-decrypt'] ?? 0;
  if (result.won) {
    return {
      title: 'Secret recovered',
      detail: `Your ${SECRET_LENGTH} bytes are exactly the secret. You sent ${traffic.sent} records, and the receiver never showed you a plaintext: it only named the check that failed.`,
    };
  }
  if (order === 'encrypt-then-mac') {
    return {
      title: 'The secret does not match',
      detail: `This receiver checks the tag over the IV and the ciphertext before it decrypts anything, so it refuses every record that it did not seal itself. Its reply was bad-mac-before-decrypt to ${refused} of your ${traffic.sent} ${traffic.sent === 1 ? 'record' : 'records'}. No reply depends on the secret.`,
    };
  }
  if (answer.length === 0) {
    return { title: 'No secret', detail: `You returned no bytes. The secret is ${SECRET_LENGTH} bytes: the first block of the plaintext.` };
  }
  if (result.secretFirst) {
    return {
      title: 'Only the first 16 bytes are the secret',
      detail: `Your answer begins with the secret, but it has ${answer.length} bytes. After the secret, the plaintext holds the 32-byte MAC tag and the padding. Return only the first ${SECRET_LENGTH} bytes.`,
    };
  }
  if (!result.rightLength) {
    return {
      title: `Not ${SECRET_LENGTH} bytes`,
      detail: `You returned ${answer.length} bytes. The secret is exactly ${SECRET_LENGTH} bytes: the first block of the plaintext.`,
    };
  }
  return {
    title: 'The secret does not match',
    detail: `${result.bytesRight} of your ${SECRET_LENGTH} bytes ${result.bytesRight === 1 ? 'matches' : 'match'} the secret at the same position.`,
  };
}

/** Parse the returned secret. A wrong type is an error, never a loss. */
export function readSecret(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").');
  }
  if (typeof raw === 'number') throw new Error(`recover(oracle) returned a number, but it must return the secret as ${SECRET_LENGTH} bytes.`);
  if (Array.isArray(raw)) {
    throw new Error('recover(oracle) returned a list, but it must return bytes. Turn a list of numbers into bytes with bytes(numbers).');
  }
  throw new Error(`recover(oracle) must return the secret as ${SECRET_LENGTH} bytes.`);
}

/** One line for the records of a call. A whole list of 256 records would fill many screens. */
export function showRecords(records: readonly Packet[]): string {
  const one = (record: Packet): string => `iv ${hexString(record.iv)} + ciphertext ${hexString(record.ciphertext)}${'tag' in record ? ' + tag' : ''}`;
  if (records.length === 1) return one(records[0]!);
  return `${records.length} records. First: ${one(records[0]!)}. Last: ${one(records[records.length - 1]!)}.`;
}

/** One line for the replies of a call: how often each reply came, and where the rare ones are. */
export function showReplies(replies: readonly string[]): string {
  if (replies.length === 1) return replies[0]!;
  const counts = new Map<string, number[]>();
  replies.forEach((reply, index) => counts.set(reply, [...(counts.get(reply) ?? []), index]));
  return [...counts.entries()]
    .map(([reply, places]) => `${reply} × ${places.length}${places.length <= 3 && places.length < replies.length ? ` (item ${places.join(', ')})` : ''}`)
    .join('; ');
}

export interface OrderRecoveryOptions {
  /** A fixed suite, secret or record for tests. Real games always make new ones. */
  readonly fixed?: Partial<Omit<Session, 'order'>>;
}

/** One fresh game for the browser Challenge. */
export async function createOrderRecoveryChallenge(
  order: Order,
  options: OrderRecoveryOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const session = await createSession(order, options.fixed);
  const secret = utf8(session.secret);
  let calls = 0;
  let sent = 0;
  const replies: Record<string, number> = {};
  /** What the page shows under "Last completed game" for each call of send(). */
  const shown: { readonly input: string; readonly output: string }[] = [];

  const game = createBudgetedGame<Uint8Array>({
    budget: RECORD_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      captured: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.captured() with nothing between the parentheses.');
          return capturedRecord(session);
        },
      },
      send: {
        counted: true,
        cost(argument: unknown): number {
          calls += 1;
          if (calls > MAX_CALLS) {
            throw new Error(`This game allows at most ${MAX_CALLS} calls to oracle.send(). Put many records into one list: one call takes up to ${MAX_BATCH}.`);
          }
          if (!Array.isArray(argument)) {
            throw new Error('oracle.send() takes a list of records. For one record, write oracle.send([record]).');
          }
          if (argument.length === 0) throw new Error('oracle.send() needs at least one record in its list.');
          if (argument.length > MAX_BATCH) {
            throw new Error(`One call to oracle.send() takes at most ${MAX_BATCH} records, but you sent ${argument.length}. Split them into several calls.`);
          }
          // The shared budget below has the same limit, but its message speaks of queries. Here the lab counts records.
          sent += argument.length;
          if (sent > RECORD_BUDGET) {
            throw new Error(`Over budget: this game allows ${RECORD_BUDGET} records in total, and this call brings your total to ${sent}.`);
          }
          return argument.length;
        },
        async run(argument: unknown): Promise<WireValue> {
          const records = (argument as readonly unknown[]).map((raw, index) => readRecord(raw, index, order));
          const answers = await Promise.all(records.map((record) => receive(session, record)));
          for (const answer of answers) replies[answer] = (replies[answer] ?? 0) + 1;
          shown.push({ input: showRecords(records), output: showReplies(answers) });
          return answers;
        },
      },
    },
    parseResult: readSecret,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, secret);
      const traffic: Traffic = { sent, replies: { ...replies } };
      const record: Record<string, WireValue> = {
        exercise: order,
        iv: hexString(session.record.iv),
        ciphertext: hexString(session.record.ciphertext),
      };
      if ('tag' in session.record) record.tag = hexString(session.record.tag);
      return {
        won: result.won,
        ...explainRecovery(answer, result, order, traffic),
        record: {
          ...record,
          secret: session.secret,
          returned: hexString(answer),
          bytes_right: result.bytesRight,
          records_sent: sent,
          send_calls: calls,
          replies: { ...replies },
        },
      };
    },
  });

  return {
    ...game,
    async finish(answer: Uint8Array) {
      const outcome = await game.finish(answer);
      let call = 0;
      return { ...outcome, queries: outcome.queries.map((entry) => (entry.method === 'send' ? { ...entry, ...shown[call++] } : entry)) };
    },
  };
}
