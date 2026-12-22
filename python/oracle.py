"""The Protocol Compose game: one secret, one receiver, and the order of its two checks.

Every game makes a new AES-256 key, a new HMAC-SHA-256 key and a new 16-character secret,
and seals the secret into one record in one of the lab's two orders:

- mac-then-encrypt: tag = HMAC(secret), record = IV + AES-CBC(secret + tag + padding)
- encrypt-then-mac: record = IV + AES-CBC(secret + padding), tag = HMAC(IV + ciphertext)

Your program receives the captured record and may send changed copies of it to the receiver.
For each copy it gets the receiver's reply: "ok", or the name of the check that failed. It never
gets a plaintext. This file is a separate Python version of the receivers on the page
(sealMtE, openMtE, sealEtM and openEtM in src/compose.ts). It uses the standard library and
the small AES in labkit/aes.py.
"""

import functools
import hashlib
import hmac
import secrets
from collections import namedtuple

from labkit import aes

EXERCISES = ("mac-then-encrypt", "encrypt-then-mac")
INFO_LIMIT = 8
SECRET_LENGTH = 16
SECRET_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
BLOCK = 16
MAX_CIPHERTEXT = 4 * BLOCK
TAG_BYTES = 32
MAX_BATCH = 256
RECORD_BUDGET = 4608
MAX_CALLS = 64
FIELDS = {"mac-then-encrypt": ("iv", "ciphertext"), "encrypt-then-mac": ("iv", "ciphertext", "tag")}
MAX_ANSWER = 16_384  # the page takes at most this many bytes in one value

Session = namedtuple("Session", "order aes_key mac_key secret record")
Result = namedtuple("Result", "won title detail")
_round_keys = functools.lru_cache(maxsize=16)(aes.expand_key)


def _tag(mac_key, data):
    return hmac.new(mac_key, data, hashlib.sha256).digest()


def seal(order, aes_key, mac_key, secret, iv=None):
    """Seal the secret as the lab does. The IV is new and random unless a test gives one."""
    keys = _round_keys(aes_key)
    data = secret.encode("ascii")
    iv = secrets.token_bytes(BLOCK) if iv is None else iv
    if order == "mac-then-encrypt":
        return {"iv": iv, "ciphertext": aes.cbc_encrypt(keys, iv, data + _tag(mac_key, data))}
    ciphertext = aes.cbc_encrypt(keys, iv, data)
    return {"iv": iv, "ciphertext": ciphertext, "tag": _tag(mac_key, iv + ciphertext)}


def receive(session, record):
    """The receiver's reply to one record: the same texts as the `reason` of openMtE and openEtM."""
    keys = _round_keys(session.aes_key)
    if session.order == "mac-then-encrypt":
        # Decrypt first. Only a record with valid padding gets as far as the tag.
        try:
            payload = aes.cbc_decrypt(keys, record["iv"], record["ciphertext"])
        except ValueError:
            return "decrypt-failed-before-mac"
        if len(payload) < TAG_BYTES:
            return "payload-too-short"
        body, tag = payload[:-TAG_BYTES], payload[-TAG_BYTES:]
        return "ok" if hmac.compare_digest(_tag(session.mac_key, body), tag) else "bad-mac-after-decrypt"
    # Check the tag over the IV and the ciphertext first. Only a genuine record is decrypted.
    if not hmac.compare_digest(_tag(session.mac_key, record["iv"] + record["ciphertext"]), record["tag"]):
        return "bad-mac-before-decrypt"
    try:
        aes.cbc_decrypt(keys, record["iv"], record["ciphertext"])
    except ValueError:
        return "decrypt-failed-after-mac"
    return "ok"


def new_session(order, aes_key=None, mac_key=None, secret=None, record=None):
    """New keys, a new secret and its record, unless a test fixes some of them."""
    aes_key = secrets.token_bytes(32) if aes_key is None else aes_key
    mac_key = secrets.token_bytes(32) if mac_key is None else mac_key
    secret = "".join(secrets.choice(SECRET_ALPHABET) for _ in range(SECRET_LENGTH)) if secret is None else secret
    record = seal(order, aes_key, mac_key, secret) if record is None else record
    return Session(order, aes_key, mac_key, secret, record)


def describe(value):
    """The same short words that the page uses for a value of the wrong kind."""
    if isinstance(value, bytes):
        return f"{len(value)} bytes"
    if isinstance(value, str):
        return "text"
    if isinstance(value, (list, tuple)):
        return "a list"
    if value is None:
        return "nothing"
    if isinstance(value, dict):
        return "a dictionary"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, (int, float)):
        return "a number"
    return f"a {type(value).__name__}"


def read_record(raw, index, order):
    """Check one item of a list sent to send(). The checks and their order are those of the page."""
    item = f"Item {index} of your list"
    if not isinstance(raw, dict):
        raise TypeError(
            f"Each record must be a dictionary like the one from oracle.captured(), but item {index} of your list is "
            f"{describe(raw)} (the first item is item 0)."
        )
    fields = FIELDS[order]
    missing = [field for field in fields if field not in raw]
    extra = sorted(key for key in raw if key not in fields)
    if missing or extra:
        raise ValueError(
            f"{item} must have exactly the keys {', '.join(fields)}, as oracle.captured() gives them."
            + (f" Missing: {', '.join(missing)}." if missing else "")
            + (f" Unexpected: {', '.join(extra)}." if extra else "")
        )
    iv = raw["iv"]
    if not isinstance(iv, bytes) or len(iv) != BLOCK:
        raise ValueError(f'{item}: "iv" must be exactly {BLOCK} bytes, but it is {describe(iv)}.')
    ciphertext = raw["ciphertext"]
    if not isinstance(ciphertext, bytes) or not BLOCK <= len(ciphertext) <= MAX_CIPHERTEXT or len(ciphertext) % BLOCK:
        raise ValueError(
            f'{item}: "ciphertext" must be 1 to 4 whole blocks of {BLOCK} bytes ({BLOCK} to {MAX_CIPHERTEXT} bytes), '
            f"but it is {describe(ciphertext)}."
        )
    if order == "mac-then-encrypt":
        return {"iv": iv, "ciphertext": ciphertext}
    tag = raw["tag"]
    if not isinstance(tag, bytes) or len(tag) != TAG_BYTES:
        raise ValueError(f'{item}: "tag" must be exactly {TAG_BYTES} bytes, but it is {describe(tag)}.')
    return {"iv": iv, "ciphertext": ciphertext, "tag": tag}


def judge(answer, session, sent=0, replies=None):
    """Compare the answer with the secret and name the first thing that went wrong."""
    replies = replies or {}
    secret = session.secret.encode("ascii")
    right = sum(1 for index, byte in enumerate(secret) if index < len(answer) and answer[index] == byte)
    if len(answer) == SECRET_LENGTH and right == SECRET_LENGTH:
        return Result(
            True,
            "Secret recovered",
            f"Your {SECRET_LENGTH} bytes are exactly the secret. You sent {sent} records, and the receiver never showed "
            "you a plaintext: it only named the check that failed.",
        )
    if session.order == "encrypt-then-mac":
        return Result(
            False,
            "The secret does not match",
            "This receiver checks the tag over the IV and the ciphertext before it decrypts anything, so it refuses every "
            f"record that it did not seal itself. Its reply was bad-mac-before-decrypt to {replies.get('bad-mac-before-decrypt', 0)} "
            f"of your {sent} {'record' if sent == 1 else 'records'}. No reply depends on the secret.",
        )
    if not answer:
        return Result(False, "No secret", f"You returned no bytes. The secret is {SECRET_LENGTH} bytes: the first block of the plaintext.")
    if len(answer) > SECRET_LENGTH and answer[:SECRET_LENGTH] == secret:
        return Result(
            False,
            "Only the first 16 bytes are the secret",
            f"Your answer begins with the secret, but it has {len(answer)} bytes. After the secret, the plaintext holds the "
            f"32-byte MAC tag and the padding. Return only the first {SECRET_LENGTH} bytes.",
        )
    if len(answer) != SECRET_LENGTH:
        return Result(
            False,
            f"Not {SECRET_LENGTH} bytes",
            f"You returned {len(answer)} bytes. The secret is exactly {SECRET_LENGTH} bytes: the first block of the plaintext.",
        )
    return Result(False, "The secret does not match", f"{right} of your {SECRET_LENGTH} bytes {'matches' if right == 1 else 'match'} the secret at the same position.")


def read_secret(answer):
    """A wrong type is an error, never a loss. The messages are those of the page."""
    if isinstance(answer, bytes):
        if len(answer) > MAX_ANSWER:
            raise ValueError(
                f"recover(oracle) returned {len(answer)} bytes, but an answer may have at most {MAX_ANSWER:,} bytes. "
                f"The secret is {SECRET_LENGTH} bytes."
            )
        return answer
    if isinstance(answer, str):
        raise TypeError('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").')
    if isinstance(answer, (int, float)) and not isinstance(answer, bool):
        raise TypeError(f"recover(oracle) returned a number, but it must return the secret as {SECRET_LENGTH} bytes.")
    if isinstance(answer, (list, tuple)):
        raise TypeError("recover(oracle) returned a list, but it must return bytes. Turn a list of numbers into bytes with bytes(numbers).")
    raise TypeError(f"recover(oracle) must return the secret as {SECRET_LENGTH} bytes.")


def _nothing(arguments):
    """The page cannot tell f() from f(None) or f([]), so neither does the kit."""
    return not arguments or (len(arguments) == 1 and (arguments[0] is None or arguments[0] in ([], ())))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, session=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._session = session or new_session(exercise)
        self._info_calls = 0
        self._calls = 0
        self._sent = 0
        self._replies = {}

    def captured(self, *arguments):
        """The captured record: a dictionary with "iv" and "ciphertext", and "tag" for encrypt-then-mac."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if not _nothing(arguments):
            raise ValueError("Call oracle.captured() with nothing between the parentheses.")
        return {field: self._session.record[field] for field in FIELDS[self._session.order]}

    def send(self, *arguments):
        """Send a list of records to the receiver. You get one reply text for each record, in order."""
        self._calls += 1
        if self._calls > MAX_CALLS:
            raise RuntimeError(
                f"This game allows at most {MAX_CALLS} calls to oracle.send(). Put many records into one list: one call takes up to {MAX_BATCH}."
            )
        records = arguments[0] if len(arguments) == 1 else list(arguments)
        if not isinstance(records, (list, tuple)):
            raise TypeError("oracle.send() takes a list of records. For one record, write oracle.send([record]).")
        if not records:
            raise ValueError("oracle.send() needs at least one record in its list.")
        if len(records) > MAX_BATCH:
            raise ValueError(
                f"One call to oracle.send() takes at most {MAX_BATCH} records, but you sent {len(records)}. Split them into several calls."
            )
        self._sent += len(records)
        if self._sent > RECORD_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {RECORD_BUDGET} records in total, and this call brings your total to {self._sent}.")
        checked = [read_record(raw, index, self._session.order) for index, raw in enumerate(records)]
        replies = [receive(self._session, record) for record in checked]
        for reply in replies:
            self._replies[reply] = self._replies.get(reply, 0) + 1
        return replies

    def finish(self, answer):
        return judge(read_secret(answer), self._session, self._sent, self._replies)


def create_game(exercise):
    return Game(exercise)
