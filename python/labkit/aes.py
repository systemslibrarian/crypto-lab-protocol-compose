"""AES-256 for one 16-byte block at a time, and CBC mode with PKCS#7 padding, in plain Python.

For this classroom game only. It is slow, and its running time depends on the key and on the
data, so never use it to protect anything. tests/test_kit.py checks it against NIST CAVP
vectors and against records that the OpenSSL command line made.
"""

import struct

BLOCK = 16


def _double(value):
    """Multiply a byte by 2 in the number system that AES uses for bytes."""
    value <<= 1
    return value ^ 0x11B if value & 0x100 else value


def _tables():
    """Build the AES tables from their definition instead of listing 256 numbers."""
    powers = [1]  # The powers of 3 reach every byte value except 0.
    while len(powers) < 255:
        powers.append(powers[-1] ^ _double(powers[-1]))
    logs = {value: index for index, value in enumerate(powers)}

    def times(a, b):
        return powers[(logs[a] + logs[b]) % 255] if a and b else 0

    box, back = [0] * 256, [0] * 256
    for value in range(256):
        inverse = powers[(255 - logs[value]) % 255] if value else 0
        result = 0x63
        for turn in range(5):
            result ^= (inverse << turn | inverse >> (8 - turn)) & 0xFF
        box[value], back[result] = result, value

    def rows(source, factors):
        """Four tables: replace a byte, multiply it into one column, and turn the column."""
        words = [int.from_bytes(bytes(times(byte, factor) for factor in factors), "big") for byte in source]
        return [[(word >> 8 * row | word << (32 - 8 * row)) & 0xFFFFFFFF for word in words] for row in range(4)]

    return box, back, rows(box, (2, 1, 1, 3)), rows(back, (14, 9, 13, 11))


_BOX, _BACK, _FORWARD, _BACKWARD = _tables()


def _sub_word(word):
    return _BOX[word >> 24] << 24 | _BOX[word >> 16 & 255] << 16 | _BOX[word >> 8 & 255] << 8 | _BOX[word & 255]


def expand_key(key):
    """The 15 round keys of AES-256, as lists of four 32-bit words, for encryption and decryption."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("an AES-256 key is exactly 32 bytes")
    words = list(struct.unpack(">8I", key))
    constant = 1
    for index in range(8, 60):
        word = words[-1]
        if index % 8 == 0:
            word = _sub_word((word << 8 | word >> 24) & 0xFFFFFFFF) ^ constant << 24
            constant = _double(constant)
        elif index % 8 == 4:
            word = _sub_word(word)
        words.append(words[index - 8] ^ word)
    forward = [words[4 * r:4 * r + 4] for r in range(15)]
    t0, t1, t2, t3 = _BACKWARD

    def unmix(word):
        # The backward tables also undo the S-box, so give them S-box outputs.
        return t0[_BOX[word >> 24]] ^ t1[_BOX[word >> 16 & 255]] ^ t2[_BOX[word >> 8 & 255]] ^ t3[_BOX[word & 255]]

    backward = [forward[14]] + [[unmix(word) for word in forward[r]] for r in range(13, 0, -1)] + [forward[0]]
    return forward, backward


def _run(block, round_keys, tables, box, step):
    """All 14 rounds. `step` is the direction in which the rows are shifted."""
    a = [word ^ key for word, key in zip(struct.unpack(">4I", block), round_keys[0])]
    t0, t1, t2, t3 = tables
    for keys in round_keys[1:-1]:
        a = [
            t0[a[i] >> 24] ^ t1[a[(i + step) % 4] >> 16 & 255] ^ t2[a[(i + 2) % 4] >> 8 & 255] ^ t3[a[(i - step) % 4] & 255] ^ keys[i]
            for i in range(4)
        ]
    last = round_keys[-1]
    return struct.pack(">4I", *(
        (box[a[i] >> 24] << 24 | box[a[(i + step) % 4] >> 16 & 255] << 16 | box[a[(i + 2) % 4] >> 8 & 255] << 8 | box[a[(i - step) % 4] & 255]) ^ last[i]
        for i in range(4)
    ))


def encrypt_block(keys, block):
    return _run(block, keys[0], _FORWARD, _BOX, 1)


def decrypt_block(keys, block):
    return _run(block, keys[1], _BACKWARD, _BACK, -1)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(keys, iv, plaintext):
    """CBC with PKCS#7 padding: always 1 to 16 bytes of padding, as WebCrypto and OpenSSL add."""
    count = BLOCK - len(plaintext) % BLOCK
    data = plaintext + bytes([count]) * count
    out, previous = [], iv
    for start in range(0, len(data), BLOCK):
        previous = encrypt_block(keys, _xor(data[start:start + BLOCK], previous))
        out.append(previous)
    return b"".join(out)


def cbc_decrypt(keys, iv, ciphertext):
    """Decrypt and remove the PKCS#7 padding. Raise ValueError when the padding is not valid."""
    if not ciphertext or len(ciphertext) % BLOCK:
        raise ValueError("the ciphertext must be whole 16-byte blocks")
    out, previous = [], iv
    for start in range(0, len(ciphertext), BLOCK):
        block = ciphertext[start:start + BLOCK]
        out.append(_xor(decrypt_block(keys, block), previous))
        previous = block
    data = b"".join(out)
    count = data[-1]
    if not 1 <= count <= BLOCK or data[-count:] != bytes([count]) * count:
        raise ValueError("the padding is not valid")
    return data[:-count]
