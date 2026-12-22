"""Make python/fixtures/order-recovery.json with the OpenSSL command line.

    python3 scripts/order-recovery-fixture.py python/fixtures/order-recovery.json CBCMMT256.rsp

CBCMMT256.rsp is the NIST CAVP file for AES-256-CBC, for example from
https://raw.githubusercontent.com/pyca/cryptography/main/vectors/cryptography_vectors/ciphers/AES/CBC/CBCMMT256.rsp

AES-256-CBC and HMAC-SHA-256 come from `openssl enc` and `openssl dgst`. Python only joins
bytes and applies each receiver's order of checks (MtE: padding, length, tag; EtM: tag, padding)
to the raw plaintext that `openssl enc -d -nopad` prints. Neither the lab nor its kit is used.
"""
import hashlib
import hmac
import json
import subprocess
import sys

OUT = sys.argv[1]
CAVP = sys.argv[2]


def openssl(args, data=b""):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def enc(key, iv, data):
    return openssl(["enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()], data)


def raw_dec(key, iv, data):
    return openssl(["enc", "-d", "-aes-256-cbc", "-nopad", "-K", key.hex(), "-iv", iv.hex()], data)


def mac(key, data):
    out = openssl(["dgst", "-sha256", "-mac", "HMAC", "-macopt", "hexkey:" + key.hex(), "-binary"], data)
    assert out == hmac.new(key, data, hashlib.sha256).digest()
    return out


def unpad(data):
    n = data[-1]
    if not 1 <= n <= 16 or data[-n:] != bytes([n]) * n:
        return None
    return data[:-n]


def mte_reply(key, mac_key, iv, ct):
    body = unpad(raw_dec(key, iv, ct))
    if body is None:
        return "decrypt-failed-before-mac"
    if len(body) < 32:
        return "payload-too-short"
    return "ok" if hmac.compare_digest(mac(mac_key, body[:-32]), body[-32:]) else "bad-mac-after-decrypt"


def etm_reply(key, mac_key, iv, ct, tag):
    if not hmac.compare_digest(mac(mac_key, iv + ct), tag):
        return "bad-mac-before-decrypt"
    return "ok" if unpad(raw_dec(key, iv, ct)) is not None else "decrypt-failed-after-mac"


aes_key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
mac_key = bytes(range(32))
secret = b"k3v9q0zt7m2xw5ra"
mte_iv = bytes(range(16))
etm_iv = bytes(range(0xF0, 0x100))

inner_tag = mac(mac_key, secret)
mte_ct = enc(aes_key, mte_iv, secret + inner_tag)
etm_ct = enc(aes_key, etm_iv, secret)
etm_tag = mac(mac_key, etm_iv + etm_ct)
assert len(mte_ct) == 64 and len(etm_ct) == 32
assert raw_dec(aes_key, mte_iv, mte_ct)[48:] == bytes([16]) * 16


def flip(data, index, mask=1):
    out = bytearray(data)
    out[index] ^= mask
    return bytes(out)


valid_iv = flip(mte_iv, 15, secret[15] ^ 0x01)  # the first block's last byte becomes 01
mte_cases = [
    ("the captured record, unchanged", mte_iv, mte_ct),
    ("only the first block, with the real IV", mte_iv, mte_ct[:16]),
    ("only the first block, last IV byte set so that it decrypts to 01", valid_iv, mte_ct[:16]),
    ("all four blocks, one bit of the first block flipped", mte_iv, flip(mte_ct, 0)),
    ("all four blocks, one bit of the last byte flipped", mte_iv, flip(mte_ct, 63)),
    ("the first three blocks", mte_iv, mte_ct[:48]),
]
mte_records = [
    {"name": name, "iv": iv.hex(), "ciphertext": ct.hex(), "reply": mte_reply(aes_key, mac_key, iv, ct)}
    for name, iv, ct in mte_cases
]
etm_cases = [
    ("the captured record, unchanged", etm_iv, etm_ct, etm_tag),
    ("one bit of the IV flipped, old tag", flip(etm_iv, 15), etm_ct, etm_tag),
    ("only the first block, with a tag made with the MAC key", etm_iv, etm_ct[:16], mac(mac_key, etm_iv + etm_ct[:16])),
    ("only the first block, last IV byte set to 01, with a tag made with the MAC key",
     flip(etm_iv, 15, secret[15] ^ 0x01), etm_ct[:16], mac(mac_key, flip(etm_iv, 15, secret[15] ^ 0x01) + etm_ct[:16])),
]
etm_records = [
    {"name": name, "iv": iv.hex(), "ciphertext": ct.hex(), "tag": tag.hex(), "reply": etm_reply(aes_key, mac_key, iv, ct, tag)}
    for name, iv, ct, tag in etm_cases
]

# Published vectors, reproduced here by OpenSSL before they are written down.
def cavp(path, section, count):
    text = open(path, encoding="ascii").read()
    block = text.split(f"[{section}]")[1].split(f"COUNT = {count}\n")[1].split("\n\n")[0]
    return {line.split(" = ")[0].lower(): line.split(" = ")[1] for line in block.strip().splitlines()}

vectors = [cavp(CAVP, "ENCRYPT", 0), cavp(CAVP, "ENCRYPT", 2), cavp(CAVP, "DECRYPT", 1)]
for v in vectors:
    got = openssl(["enc", "-aes-256-cbc", "-nopad", "-K", v["key"], "-iv", v["iv"]], bytes.fromhex(v["plaintext"]))
    assert got.hex() == v["ciphertext"], v
rfc4231 = {"key": b"Jefe".hex(), "data": b"what do ya want for nothing?".hex(),
           "hmac_sha256": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"}
assert mac(bytes.fromhex(rfc4231["key"]), bytes.fromhex(rfc4231["data"])).hex() == rfc4231["hmac_sha256"]

fixture = {
    "source": "Keys, IVs and the secret were chosen for this fixture. "
              "AES-256-CBC vectors: NIST CAVP CBCMMT256.rsp (CAVS 11.1), ENCRYPT COUNT 0 and 2, DECRYPT COUNT 1, read from "
              "https://raw.githubusercontent.com/pyca/cryptography/main/vectors/cryptography_vectors/ciphers/AES/CBC/CBCMMT256.rsp. "
              "HMAC-SHA-256: RFC 4231 section 4.3, test case 2.",
    "computed_with": "OpenSSL 3.0.13 command line: 'openssl enc -aes-256-cbc -K -iv' to seal (PKCS#7 padding), 'openssl enc -d -nopad' "
                     "to decrypt the changed records, 'openssl dgst -sha256 -mac HMAC -macopt hexkey:' for every tag. A short Python "
                     "script (scripts/order-recovery-fixture.py) applied each receiver's order of checks to that raw output: "
                     "MtE checks the padding, then the length, then the tag; EtM checks the tag, then the padding. The same OpenSSL commands reproduce the CAVP and RFC 4231 values listed here. "
                     "Neither the lab nor the kit produced these values.",
    "aes_key": aes_key.hex(),
    "mac_key": mac_key.hex(),
    "secret": secret.decode("ascii"),
    "mte": {"iv": mte_iv.hex(), "ciphertext": mte_ct.hex(), "inner_tag": inner_tag.hex()},
    "etm": {"iv": etm_iv.hex(), "ciphertext": etm_ct.hex(), "tag": etm_tag.hex()},
    "mte_records": mte_records,
    "etm_records": etm_records,
    "aes256_cbc_cavp": vectors,
    "hmac_sha256_rfc4231_case2": rfc4231,
}
with open(OUT, "w", encoding="utf-8") as handle:
    json.dump(fixture, handle, indent=2)
    handle.write("\n")
for row in mte_records + etm_records:
    print(row["reply"], "|", row["name"])
