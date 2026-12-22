"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import aes  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "order-recovery.json").read_text(encoding="utf-8"))
FILES = {"mac-then-encrypt": "mac_then_encrypt.py", "encrypt-then-mac": "encrypt_then_mac.py"}
KEY = {"mac-then-encrypt": "mte", "encrypt-then-mac": "etm"}
SECRET = FIXTURE["secret"].encode("ascii")


def record(order, row=None):
    """The fixture's captured record, or one of its changed records, as bytes."""
    row = row or FIXTURE[KEY[order]]
    return {field: bytes.fromhex(row[field]) for field in oracle.FIELDS[order]}


def fixture_session(order):
    return oracle.Session(
        order, bytes.fromhex(FIXTURE["aes_key"]), bytes.fromhex(FIXTURE["mac_key"]), FIXTURE["secret"], record(order)
    )


def fixture_game(order):
    return oracle.Game(order, fixture_session(order))


def control_source():
    """The worked solution, but it counts only a full "ok" as valid padding."""
    source = (ROOT / "solutions" / "mac_then_encrypt.py").read_text(encoding="utf-8")
    line = 'PADDING_VALID = ("payload-too-short", "bad-mac-after-decrypt", "ok")'
    assert source.count(line) == 1
    return source.replace(line, 'PADDING_VALID = ("ok",)')


def start(source):
    path = ROOT / "solutions" / "mac_then_encrypt.py"
    code = compile(source, str(path), "exec")

    def fresh():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["recover"]

    return fresh


class AesTests(unittest.TestCase):
    def test_nist_cavp_vectors_are_reproduced(self):
        def xor(a, b):
            return bytes(x ^ y for x, y in zip(a, b))

        for vector in FIXTURE["aes256_cbc_cavp"]:
            keys = aes.expand_key(bytes.fromhex(vector["key"]))
            iv, plaintext = bytes.fromhex(vector["iv"]), bytes.fromhex(vector["plaintext"])
            ciphertext = bytes.fromhex(vector["ciphertext"])
            chain = [iv]  # CBC without padding, one block at a time
            for at in range(0, len(plaintext), 16):
                chain.append(aes.encrypt_block(keys, xor(plaintext[at:at + 16], chain[-1])))
            self.assertEqual(b"".join(chain[1:]), ciphertext)
            blocks = [iv] + [ciphertext[at:at + 16] for at in range(0, len(ciphertext), 16)]
            back = b"".join(xor(aes.decrypt_block(keys, blocks[i]), blocks[i - 1]) for i in range(1, len(blocks)))
            self.assertEqual(back, plaintext)

    def test_openssl_records_are_reproduced(self):
        aes_key, mac_key = bytes.fromhex(FIXTURE["aes_key"]), bytes.fromhex(FIXTURE["mac_key"])
        for order in oracle.EXERCISES:
            made = oracle.seal(order, aes_key, mac_key, FIXTURE["secret"], iv=bytes.fromhex(FIXTURE[KEY[order]]["iv"]))
            self.assertEqual(made, record(order), order)
        keys = aes.expand_key(aes_key)
        self.assertEqual(aes.cbc_decrypt(keys, record("encrypt-then-mac")["iv"], record("encrypt-then-mac")["ciphertext"]), SECRET)
        rfc = FIXTURE["hmac_sha256_rfc4231_case2"]
        self.assertEqual(oracle._tag(bytes.fromhex(rfc["key"]), bytes.fromhex(rfc["data"])).hex(), rfc["hmac_sha256"])

    def test_bad_padding_is_refused(self):
        keys = aes.expand_key(bytes(32))
        sealed = aes.cbc_encrypt(keys, bytes(16), b"x" * 15)
        self.assertEqual(aes.cbc_decrypt(keys, bytes(16), sealed), b"x" * 15)
        for iv in (bytes(15) + b"\x02", bytes(15) + b"\x01"):  # the last byte becomes 03 or 00
            with self.assertRaises(ValueError):
                aes.cbc_decrypt(keys, iv, sealed)


class ReceiverTests(unittest.TestCase):
    def test_the_openssl_records_get_the_expected_replies(self):
        for order, rows in (("mac-then-encrypt", "mte_records"), ("encrypt-then-mac", "etm_records")):
            session = fixture_session(order)
            for row in FIXTURE[rows]:
                self.assertEqual(oracle.receive(session, record(order, row)), row["reply"], row["name"])

    def test_the_order_decides_what_a_changed_iv_reveals(self):
        for order, before, after in (
            ("mac-then-encrypt", "decrypt-failed-before-mac", "payload-too-short"),
            ("encrypt-then-mac", "bad-mac-before-decrypt", "bad-mac-before-decrypt"),
        ):
            game = fixture_game(order)
            captured = game.captured()
            iv = bytearray(captured["iv"])
            iv[15] ^= SECRET[15] ^ 1  # now the first block decrypts to a last byte of 01
            replies = game.send([{**captured, "ciphertext": captured["ciphertext"][:16]}, {**captured, "iv": bytes(iv), "ciphertext": captured["ciphertext"][:16]}])
            self.assertEqual(replies, [before, after], order)


class GameTests(unittest.TestCase):
    def test_limits_and_what_captured_discloses(self):
        self.assertEqual((oracle.INFO_LIMIT, oracle.SECRET_LENGTH, oracle.MAX_BATCH, oracle.RECORD_BUDGET, oracle.MAX_CALLS), (8, 16, 256, 4608, 64))
        self.assertEqual(oracle.SECRET_ALPHABET, "abcdefghijklmnopqrstuvwxyz0123456789")
        for order, sizes in (("mac-then-encrypt", {"iv": 16, "ciphertext": 64}), ("encrypt-then-mac", {"iv": 16, "ciphertext": 32, "tag": 32})):
            captured = fixture_game(order).captured()
            self.assertEqual(captured, record(order))
            fresh = oracle.create_game(order).captured()
            self.assertEqual({name: len(value) for name, value in fresh.items()}, sizes)
            self.assertNotIn(SECRET, b"".join(captured.values()))

    def test_every_game_is_new(self):
        for order in oracle.EXERCISES:
            first, second = oracle.new_session(order), oracle.new_session(order)
            self.assertNotEqual(first.secret, second.secret)
            self.assertNotEqual(first.aes_key, second.aes_key)
            self.assertNotEqual(first.mac_key, second.mac_key)
            self.assertNotEqual(first.record["iv"], second.record["iv"])
            self.assertEqual(len(first.secret), 16)
            self.assertTrue(set(first.secret) <= set(oracle.SECRET_ALPHABET))
            self.assertEqual(oracle.receive(first, first.record), "ok")
        # 160 characters from the whole alphabet: fewer than 20 different ones would happen by luck less than once in 10^9.
        drawn = [oracle.new_session(oracle.EXERCISES[n % 2]).secret for n in range(10)]
        self.assertEqual(len(set(drawn)), 10)
        self.assertGreaterEqual(len(set("".join(drawn))), 20)

    def test_each_win_condition_matters_on_its_own(self):
        session = fixture_session("mac-then-encrypt")

        def title(answer, order_session=session):
            return oracle.judge(answer, order_session).title

        self.assertEqual(title(SECRET), "Secret recovered")
        self.assertEqual(title(SECRET[:15] + b"?"), "The secret does not match")
        self.assertEqual(oracle.judge(SECRET[:15] + b"?", session).detail, "15 of your 16 bytes match the secret at the same position.")
        self.assertEqual(oracle.judge(b"?" + SECRET[1:], session).detail, "15 of your 16 bytes match the secret at the same position.")
        self.assertEqual(oracle.judge(b"?" * 15 + SECRET[15:], session).detail, "1 of your 16 bytes matches the secret at the same position.")
        self.assertEqual(title(SECRET[:15]), "Not 16 bytes")
        self.assertEqual(title(SECRET + b"x"), "Only the first 16 bytes are the secret")
        self.assertEqual(title(b"x" + SECRET), "Not 16 bytes")
        self.assertEqual(title(b""), "No secret")
        self.assertEqual(title(SECRET.upper()), "The secret does not match")
        etm = fixture_session("encrypt-then-mac")
        self.assertEqual(title(SECRET, etm), "Secret recovered")
        lost = oracle.judge(b"?" * 16, etm, 256, {"bad-mac-before-decrypt": 256})
        self.assertEqual(lost.title, "The secret does not match")
        self.assertIn("bad-mac-before-decrypt to 256 of your 256 records", lost.detail)
        self.assertIn("before it decrypts anything", lost.detail)

    def test_wrong_answers_are_errors(self):
        for wrong, words in ((FIXTURE["secret"], "returned text"), (7, "returned a number"), (1.5, "returned a number"),
                             ([1, 2], "returned a list"), ((1, 2), "returned a list"), (None, "as 16 bytes"), (True, "as 16 bytes"), ({}, "as 16 bytes"),
                             (bytes(16_385), "returned 16385 bytes, but an answer may have at most 16,384 bytes")):
            with self.assertRaisesRegex((TypeError, ValueError), words):
                fixture_game("mac-then-encrypt").finish(wrong)
        # The page takes up to 16,384 bytes in one value; that long an answer is a loss, not an error.
        self.assertEqual(fixture_game("mac-then-encrypt").finish(bytes(16_384)).title, "Not 16 bytes")

    def test_captured_takes_nothing_and_has_a_limit(self):
        game = fixture_game("encrypt-then-mac")
        for nothing in ((), (None,), ([],), ((),)):
            self.assertEqual(game.captured(*nothing), record("encrypt-then-mac"))
        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            game.captured("please")
        busy = fixture_game("mac-then-encrypt")
        for _ in range(oracle.INFO_LIMIT):
            busy.captured()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.captured()

    def test_send_checks_the_list_and_its_limits_in_order(self):
        captured = record("mac-then-encrypt")
        cases = (
            ((captured,), TypeError, r"takes a list of records"),
            ((), ValueError, r"needs at least one record"),
            (([],), ValueError, r"needs at least one record"),
            (([captured] * 257,), ValueError, r"at most 256 records, but you sent 257"),
        )
        for arguments, error, words in cases:
            with self.assertRaisesRegex(error, words):
                fixture_game("mac-then-encrypt").send(*arguments)
        self.assertEqual(fixture_game("mac-then-encrypt").send(captured, captured), ["ok", "ok"])
        self.assertEqual(fixture_game("mac-then-encrypt").send((captured,)), ["ok"])

        budget = fixture_game("mac-then-encrypt")
        for _ in range(18):
            budget.send([captured] * 256)
        with self.assertRaisesRegex(RuntimeError, r"allows 4608 records in total, and this call brings your total to 4609"):
            budget.send([captured])
        calls = fixture_game("mac-then-encrypt")
        for _ in range(oracle.MAX_CALLS):
            calls.send([captured])
        with self.assertRaisesRegex(RuntimeError, r"at most 64 calls to oracle.send\(\)"):
            calls.send([captured])

    def test_each_record_must_look_like_the_captured_one(self):
        mte, etm = record("mac-then-encrypt"), record("encrypt-then-mac")
        cases = (
            ("mac-then-encrypt", [mte, b"bytes"], r"item 1 of your list is 5 bytes \(the first item is item 0\)"),
            ("mac-then-encrypt", [[mte]], r"item 0 of your list is a list"),
            ("mac-then-encrypt", [{"iv": mte["iv"]}], r"exactly the keys iv, ciphertext, as oracle.captured\(\) gives them. Missing: ciphertext\."),
            ("mac-then-encrypt", [{**mte, "tag": bytes(32), "b": 1, "a": 2}], r"Unexpected: a, b, tag\.$"),
            ("encrypt-then-mac", [{"iv": etm["iv"], "ciphertext": etm["ciphertext"]}], r"Missing: tag\."),
            ("mac-then-encrypt", [{**mte, "iv": mte["iv"][:15]}], r'Item 0 of your list: "iv" must be exactly 16 bytes, but it is 15 bytes'),
            ("mac-then-encrypt", [{**mte, "iv": mte["iv"].hex()}], r'"iv" must be exactly 16 bytes, but it is text'),
            ("mac-then-encrypt", [{**mte, "ciphertext": mte["ciphertext"][:17]}], r'"ciphertext" must be 1 to 4 whole blocks of 16 bytes \(16 to 64 bytes\), but it is 17 bytes'),
            ("mac-then-encrypt", [{**mte, "ciphertext": mte["ciphertext"] + bytes(16)}], r"but it is 80 bytes"),
            ("mac-then-encrypt", [{**mte, "ciphertext": b""}], r"but it is 0 bytes"),
            ("mac-then-encrypt", [{**mte, "ciphertext": None}], r"but it is nothing"),
            ("encrypt-then-mac", [{**etm, "tag": etm["tag"][:31]}], r'"tag" must be exactly 32 bytes, but it is 31 bytes'),
            ("encrypt-then-mac", [{**etm, "tag": 7}], r'"tag" must be exactly 32 bytes, but it is a number'),
        )
        for order, records, words in cases:
            with self.assertRaisesRegex((TypeError, ValueError), words):
                fixture_game(order).send(records)

    def test_a_broken_rule_ends_the_game_even_when_the_program_catches_it(self):
        game = fixture_game("mac-then-encrypt")
        handle, errors = run_game.open_oracle(game)
        with self.assertRaises(TypeError):
            handle.send(record("mac-then-encrypt"))
        with self.assertRaises(TypeError):
            handle.send([record("mac-then-encrypt")])
        self.assertEqual(len(errors), 1)
        self.assertEqual(sorted(name for name in dir(type(handle)) if not name.startswith("_")), ["captured", "send"])


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_mac_then_encrypt_and_loses_encrypt_then_mac(self):
        start_solution = run_game.load_program(ROOT / "solutions" / "mac_then_encrypt.py")
        self.assertTrue(run_game.play(start_solution(), "mac-then-encrypt").won)
        self.assertTrue(oracle.judge(start_solution()(fixture_game("mac-then-encrypt")), fixture_session("mac-then-encrypt")).won)
        lost = run_game.play(start_solution(), "encrypt-then-mac")
        self.assertFalse(lost.won)
        self.assertIn("bad-mac-before-decrypt to 256 of your 256 records", lost.detail)

    def test_the_control_and_the_starters_win_nothing(self):
        control = run_game.play(start(control_source())(), "mac-then-encrypt")
        self.assertEqual((control.won, control.title), (False, "The secret does not match"))
        for exercise, name in FILES.items():
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertFalse(run_game.play(run_game.load_program(ROOT / "starters" / name)(), exercise).won)
            self.assertIn("reply to the unchanged record: ok", printed.getvalue())
        # One program for both orders: the two files of each folder are the same.
        for folder in ("starters", "solutions"):
            texts = {(ROOT / folder / name).read_text(encoding="utf-8") for name in FILES.values()}
            self.assertEqual(len(texts), 1, folder)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "mac_then_encrypt.py", "mac-then-encrypt: 1/1 wins"),
            ("solutions", "encrypt_then_mac.py", "encrypt-then-mac: 0/1 wins"),
            ("starters", "mac_then_encrypt.py", "mac-then-encrypt: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
