"""Recover the 16-character secret from a captured record.

The same program runs against both receivers: MAC-then-Encrypt and Encrypt-then-MAC.
"""

BLOCK = 16


def recover(oracle) -> bytes:
    captured = oracle.captured()
    for name, value in captured.items():
        print(f"{name}: {len(value)} bytes")

    # A record is a dictionary with the same keys as the captured one.
    # Send records as a list. You get one reply for each record, in the same order.
    replies = oracle.send([captured])
    print("reply to the unchanged record:", replies[0])

    # TODO: send changed copies of the record and learn the secret from the replies.
    # The secret is the first 16 bytes of the plaintext: letters a-z and digits 0-9.
    # Return it as bytes, for example b"abcdefgh12345678".
    return bytes(BLOCK)
