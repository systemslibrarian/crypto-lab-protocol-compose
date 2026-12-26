# Protocol Compose Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-protocol-compose/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/mac_then_encrypt.py` and read it. It prints the captured record and the
   receiver's reply to that record.
2. Run it. It returns 16 zero bytes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/mac_then_encrypt.py
   ```

3. Change the program until it wins. Then run the same file against the other order:

   ```sh
   python3 run_game.py starters/mac_then_encrypt.py --exercise encrypt-then-mac
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

Both exercises use the same kind of secret: 16 characters, each a letter from a to z or a
digit from 0 to 9. Every game makes a new AES-256 key, a new HMAC-SHA-256 key, a new
secret and a new random IV.

| File | How the secret is sealed | The receiver |
| --- | --- | --- |
| `mac_then_encrypt.py` | tag = HMAC(secret), then AES-256-CBC encrypts secret + tag + padding | decrypts, removes the padding, then checks the tag |
| `encrypt_then_mac.py` | AES-256-CBC encrypts secret + padding, then tag = HMAC(IV + ciphertext) | checks the tag first, and decrypts only when it matches |

The secret is the first block of the plaintext. Your program must return it as exactly 16
bytes, for example `b"abcdefgh12345678"`. You win a game when every one of the 16 bytes is
right.

The two starters are the same program, and so are the two solutions: one program runs against
both orders. In the first exercise the worked solution wins every game. In the second it wins
none, and that is the point of the exercise.

## What your program can do

- `oracle.captured()` returns the captured record as a dictionary: `"iv"` (16 bytes) and
  `"ciphertext"` (64 bytes for mac-then-encrypt, 32 bytes for encrypt-then-mac), and `"tag"`
  (32 bytes) for encrypt-then-mac. Call it with nothing between the parentheses, up to 8 times.
- `oracle.send(records)` sends a list of records to the receiver and returns a list with one
  reply for each record, in the same order. Each record is a dictionary with exactly the keys
  of the captured record: `"iv"` exactly 16 bytes, `"ciphertext"` 1 to 4 whole blocks of 16
  bytes (16 to 64 bytes), and `"tag"` exactly 32 bytes for encrypt-then-mac.
- Limits in one game: up to 256 records in one call, up to 64 calls to `send()`, and up to
  4,608 records in total. A program that breaks a limit, returns something other than bytes
  or uses a key that the record does not have stops with an error. That is never a win.

The replies are the reason texts of the lab's own receivers:

| Reply | MAC-then-Encrypt | Encrypt-then-MAC |
| --- | --- | --- |
| `ok` | decryption worked and the tag matched | the tag matched and decryption worked |
| `decrypt-failed-before-mac` | the padding was not valid, so decryption failed; the tag was never checked | |
| `payload-too-short` | decryption worked, but fewer than 32 bytes were left for the tag | |
| `bad-mac-after-decrypt` | decryption worked, but the tag did not match | |
| `bad-mac-before-decrypt` | | the tag did not match, so nothing was decrypted |
| `decrypt-failed-after-mac` | | the tag matched, but decryption failed |

The receiver never shows you a plaintext.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish (the same file twice, once for each exercise).
- `solutions/`: the worked answer. Try it yourself first.
- `oracle.py`: the two receivers and the rules of the game. It follows the lab's `sealMtE`,
  `openMtE`, `sealEtM` and `openEtM`.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: a small AES-256 in plain Python and helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. The fixture holds records that the
  OpenSSL command line made, and published AES and HMAC test vectors. Run the checks with
  `python3 -m unittest discover -s tests`.

These receivers are small teaching programs. The AES in `labkit/` is slow and its running
time depends on the key, so never use it to protect anything. Real protocols should use an
AEAD such as AES-GCM, or check the MAC before they decrypt, as RFC 7366 asks.
