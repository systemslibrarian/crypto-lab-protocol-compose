"""Worked solution: turn the receiver's error replies into a padding oracle.

CBC decrypts a ciphertext block to an intermediate value and XORs it with the block before it.
For the first block, the block before it is the IV, and we choose the IV that we send. A
MAC-then-Encrypt receiver must decrypt before it can check the tag, and its reply says which
check failed. So for every IV we learn whether the first block now ends in valid padding, and
that tells us the intermediate value one byte at a time. The same program runs unchanged
against Encrypt-then-MAC, which checks the tag first.
"""

BLOCK = 16
# Each of these replies comes after a successful decryption, so the padding was valid.
PADDING_VALID = ("payload-too-short", "bad-mac-after-decrypt", "ok")


def recover(oracle) -> bytes:
    captured = oracle.captured()
    iv = captured["iv"]
    # Send only the first block. Then the padding check looks at the secret's block.
    first = captured["ciphertext"][:BLOCK]
    intermediate = bytearray(BLOCK)
    secret = bytearray(b"?" * BLOCK)  # a byte that we cannot learn stays "?"
    for position in range(BLOCK - 1, -1, -1):  # from the last byte to the first
        padding = BLOCK - position  # 1 for the last byte, then 2, 3, ... 16
        # The bytes after this one are known: make each of them decrypt to `padding`.
        tail = bytes(known ^ padding for known in intermediate[position + 1:])
        # Try every value for this byte of the IV, all in one call.
        ivs = [iv[:position] + bytes([value]) + tail for value in range(256)]
        good = valid_ivs(oracle, captured, ivs, first)
        # Here exactly one IV can be valid: the byte before the last one is a letter or digit,
        # never a padding value. In general, check the last byte once more before you trust it.
        if not good:
            break  # no reply depended on the padding, so this receiver tells us nothing
        intermediate[position] = good[0][position] ^ padding
        secret[position] = intermediate[position] ^ iv[position]
    return bytes(secret)


def valid_ivs(oracle, captured, ivs, block):
    """Send one record for each IV, in one call, and keep the IVs whose padding was valid."""
    records = [{**captured, "iv": iv, "ciphertext": block} for iv in ivs]
    replies = oracle.send(records)
    return [iv for iv, reply in zip(ivs, replies) if reply in PADDING_VALID]
