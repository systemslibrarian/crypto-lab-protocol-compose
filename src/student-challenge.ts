import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import encryptThenMacSolution from '../python/solutions/encrypt_then_mac.py?raw';
import macThenEncryptSolution from '../python/solutions/mac_then_encrypt.py?raw';
import encryptThenMacStarter from '../python/starters/encrypt_then_mac.py?raw';
import macThenEncryptStarter from '../python/starters/mac_then_encrypt.py?raw';
import {
  INFO_LIMIT,
  MAX_BATCH,
  MAX_CALLS,
  RECORD_BUDGET,
  SECRET_LENGTH,
  createOrderRecoveryChallenge,
} from './challenge/order-recovery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(16); }';

const RECOVERY_SUCCESS = `Success is the share of fresh games you won. A game counts as won only when your answer is exactly the ${SECRET_LENGTH} bytes of that game's secret. The result is about this lab's two classroom receivers. It says nothing about a real TLS library.`;

const READING = [
  { href: 'https://doi.org/10.17487/RFC7366', label: 'RFC 7366, section 3: check the MAC before you decrypt (doi:10.17487/RFC7366)' },
];

const API_HINT =
  `def recover(oracle) -> bytes. oracle.captured() returns the captured record as a dictionary: "iv" (16 bytes) and "ciphertext", and "tag" (32 bytes) for Encrypt-then-MAC. oracle.send(records) takes a list of up to ${MAX_BATCH} records, each a dictionary with the same keys, and returns a list with one reply text for each record. Return the secret as ${SECRET_LENGTH} bytes.`;

const BUDGET = `Reading the captured record is free, up to ${INFO_LIMIT} times. oracle.send() may be called ${MAX_CALLS} times and may carry ${RECORD_BUDGET.toLocaleString('en-US')} records in total, at most ${MAX_BATCH} in one call. You get one answer per game.`;

const REPLIES =
  'Replies of this receiver: "ok" (everything was right), "decrypt-failed-before-mac" (the padding was not valid, so decryption failed and the tag was never checked), "payload-too-short" (decryption worked, but fewer than 32 bytes were left for the tag) and "bad-mac-after-decrypt" (decryption worked, but the tag did not match).';

export const macThenEncrypt: StudentExercise<Uint8Array> = {
  id: 'mac-then-encrypt',
  label: 'MAC-then-Encrypt: read the secret from error replies',
  description:
    'The receiver must decrypt a record before it can check the tag, and its reply names the check that failed.',
  inputHint:
    `Return the ${SECRET_LENGTH} bytes of the secret, for example b"abcdefgh12345678". The secret has only letters a to z and digits 0 to 9.`,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'MAC-then-Encrypt, as in Exhibit 1: tag = HMAC-SHA-256(secret), then AES-256-CBC encrypts secret + tag + padding with a random IV. The record is the IV and 4 blocks of ciphertext. The receiver decrypts, removes the padding, and only then checks the tag.',
    game:
      `You captured one record that carries a ${SECRET_LENGTH}-character secret: the first block of the plaintext. You may send changed copies of the record to the receiver, and you get its reply for each copy. You never see a plaintext. A record may have 1 to 4 blocks of ciphertext.`,
    budget: BUDGET,
    predict:
      'Before you run anything, predict how often your attack will win. Think about what the receiver must do before it can tell you that a tag is wrong.',
    notes: [REPLIES],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: macThenEncryptStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: macThenEncryptSolution,
    title: 'Use the receiver as a padding oracle',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program sends only the first ciphertext block, with an IV that it chooses. CBC decryption XORs that IV into the decrypted block, so the IV decides how the block ends. If the block ends in valid padding, the receiver gets past decryption and says payload-too-short. If not, it says decrypt-failed-before-mac. The program tries all 256 values of one IV byte, finds the one with valid padding and learns one byte of the secret. Sixteen rounds give the whole secret, in 4,096 records. The tag never helps the receiver here, because it is checked after the decryption that leaks. The Encrypt-then-MAC receiver in the second exercise checks the tag over the IV and the ciphertext first, so a changed record never reaches its padding check.',
  },
  createGame: () => createOrderRecoveryChallenge('mac-then-encrypt'),
};

export const encryptThenMac: StudentExercise<Uint8Array> = {
  id: 'encrypt-then-mac',
  label: 'Encrypt-then-MAC: the same program, the other order',
  description:
    'The same AES and HMAC code and the same kind of secret, but this receiver checks the tag over the IV and the ciphertext first.',
  inputHint:
    `Return the ${SECRET_LENGTH} bytes of the secret. Run your program from the first exercise without changing it.`,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'Encrypt-then-MAC, as in Exhibit 1: AES-256-CBC encrypts secret + padding with a random IV, then tag = HMAC-SHA-256(IV + ciphertext). The receiver checks that tag first and decrypts only when it matches.',
    game:
      `The same game as in the first exercise: one captured record with a ${SECRET_LENGTH}-character secret, and changed copies that you may send. This record also has a "tag" of 32 bytes. Every copy that you send must have a "tag" too.`,
    budget: BUDGET,
    predict:
      'Before you run anything, predict how often your program from the first exercise wins here, and which reply you will see most.',
    notes: [
      'Replies of this receiver: "ok" (the tag matched and decryption worked), "bad-mac-before-decrypt" (the tag did not match, so nothing was decrypted) and "decrypt-failed-after-mac" (the tag matched, but decryption failed).',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: encryptThenMacStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: encryptThenMacSolution,
    title: 'The same program loses every game',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Every record that it changes fails the tag check, because the tag covers the IV and the ciphertext, and you do not have the MAC key to make a new tag. So every reply is bad-mac-before-decrypt, whatever the padding would have been. The program finds no valid padding, stops after 256 records and returns 16 question marks. RFC 7366 asks for exactly this order: check the MAC before any further processing such as decryption.',
  },
  createGame: () => createOrderRecoveryChallenge('encrypt-then-mac'),
};

export function mountProtocolComposeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [macThenEncrypt, encryptThenMac],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a secret from a MAC-then-Encrypt receiver, then run the same program against Encrypt-then-MAC.',
    intro:
      'Exhibit 2 ran the padding oracle attack for you. Now you write it yourself in Python and measure how often it works. Both receivers use the same AES and HMAC code from this lab. The only difference is the order of the two checks, and you will see that this order decides whether the attack works.',
    rules:
      `Every game makes a new AES key, a new HMAC key and a new ${SECRET_LENGTH}-character secret, and seals the secret with the lab's own code. You win a game when you return exactly the ${SECRET_LENGTH} bytes of the secret. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys and a new secret. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the record that your program received, a short form of every list of records that it sent, and how often each reply came back. The keys and the plaintext are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a padding oracle attack wins against each receiver.',
        'Run the starter. It sends the captured record unchanged. Which reply comes back, and why does that reply tell you nothing?',
        'Change the last byte of the IV and send the record again. Which reply comes back, and which block\'s padding does the receiver check?',
        'Write the attack, measure it against MAC-then-Encrypt, then run the same program against Encrypt-then-MAC.',
        'Explain in one sentence why the order of the two checks, and not the cipher or the MAC, decides the result.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and your sentence from the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'protocol-compose-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'protocol-compose-challenge.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit');
      if (!download) return;
      const notice = document.createElement('p');
      notice.id = 'student-native-kit-notice';
      notice.className = 'field-hint';
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
      download.before(notice);
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
      });
      // A game of the worked attack has 17 calls. The list scrolls in its own box, which the
      // keyboard can reach, so that the parts after it stay near.
      const transcript = mounted.querySelector<HTMLElement>('#student-trace');
      if (!transcript) return;
      transcript.tabIndex = 0;
      transcript.setAttribute('role', 'region');
      transcript.setAttribute('aria-label', 'Calls of the last completed game');
    },
  });
}

/** Earlier Challenge links in the Crypto Lab catalog used these names. */
const OLD_LINKS = ['#student-adversary', '#attack-challenge'];

/**
 * Mount the panel once and open it for #challenge and the two old link names. The page draws
 * Exhibits 1 and 7 after asynchronous key work, so the caller mounts this when that work is done:
 * a link then lands on the panel and not where it stood before the page grew.
 */
export function openProtocolComposeChallenge(panel: HTMLElement): void {
  mountProtocolComposeChallenge(panel);
  const open = (): void => {
    if (OLD_LINKS.includes(location.hash)) history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    else if (location.hash !== '#challenge') return;
    panel.scrollIntoView({ block: 'start' });
  };
  open();
  window.addEventListener('hashchange', open);
}
