#!/usr/bin/env python3
"""Computes the test vectors of hopak-trust a second time, without any of the crate's code.

The constructions are those of DESIGN.md section 13.1. tests/vectors.rs pins the values this script prints,
so each vector there was computed twice, by code paths that share nothing:

  * here: Python's hashlib and hmac for SHA-256, SHA-512 and HKDF; the OpenSSL command line for Ed25519,
    X25519 and Argon2id; and XChaCha20-Poly1305 written out below from RFC 8439 and
    draft-irtf-cfrg-xchacha-03, checked against the vectors those two documents publish;
  * in the crate: sha2, hkdf, ed25519-dalek, x25519-dalek, argon2 and chacha20poly1305.

    python3 generate.py            # prints every vector; needs `openssl` 3.2 or later on PATH
    python3 generate.py --first    # also the sealed file under RFC 9106's first option, which takes 2 GiB

Every key, seed and passphrase below is test data made up for these vectors. Nothing here ever configured a
device. The script reads no file and writes none outside a temporary directory.
"""
import base64
import hashlib
import hmac
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------------------------------------
# Inputs, all made up. Runs of rising bytes make a swapped or reversed field show.


def run(first: int, count: int) -> bytes:
    return bytes((first + i) % 256 for i in range(count))


MESH = run(0x00, 32)
SIG_SEED = run(0x20, 32)       # an Ed25519 private key (RFC 8032 calls it the seed)
WG_SECRET = run(0x40, 32)      # an X25519 private key
PSK = run(0x60, 32)
INVITE_SEED = run(0x80, 32)
NONCE_S = run(0xA0, 32)
NONCE_C = run(0xC0, 32)
SALT = run(0xE0, 16)
NONCE = run(0x10, 24)
PASSPHRASE = b"correct horse battery staple"
NODE = 0x0102                  # 258: both bytes differ, so the byte order shows
COORDINATOR = 1
CLIENT = 0x0304                # 772

# ---------------------------------------------------------------------------------------------------------
# OpenSSL: Ed25519, X25519, Argon2id


def openssl(*args: str, stdin: bytes = b"") -> bytes:
    return subprocess.run(["openssl", *args], input=stdin, check=True, capture_output=True).stdout


PKCS8 = {"ed25519": "302e020100300506032b657004220420", "x25519": "302e020100300506032b656e04220420"}


def private_der(alg: str, secret: bytes) -> bytes:
    return bytes.fromhex(PKCS8[alg]) + secret


def public_key(alg: str, secret: bytes) -> bytes:
    der = openssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", stdin=private_der(alg, secret))
    return der[-32:]


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        key, msg = Path(tmp, "key.der"), Path(tmp, "msg.bin")
        key.write_bytes(private_der("ed25519", seed))
        msg.write_bytes(message)
        return openssl("pkeyutl", "-sign", "-keyform", "DER", "-inkey", str(key), "-rawin", "-in", str(msg))


def argon2id(passphrase: bytes, salt: bytes, memory_kib: int, passes: int, lanes: int) -> bytes:
    out = openssl(
        "kdf", "-keylen", "32", "-binary",
        "-kdfopt", f"hexpass:{passphrase.hex()}", "-kdfopt", f"hexsalt:{salt.hex()}",
        "-kdfopt", f"memcost:{memory_kib}", "-kdfopt", f"iter:{passes}", "-kdfopt", f"lanes:{lanes}",
        "ARGON2ID",
    )
    assert len(out) == 32, out
    return out


# ---------------------------------------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869), from hmac


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


# ---------------------------------------------------------------------------------------------------------
# XChaCha20-Poly1305: RFC 8439 sections 2.3, 2.5 and 2.8, and draft-irtf-cfrg-xchacha-03 section 2

MASK = 0xFFFFFFFF


def rotl(v: int, n: int) -> int:
    return ((v << n) & MASK) | (v >> (32 - n))


def quarter(s: list, a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl(s[b] ^ s[c], 7)


def rounds(state: list) -> list:
    s = list(state)
    for _ in range(10):
        quarter(s, 0, 4, 8, 12); quarter(s, 1, 5, 9, 13); quarter(s, 2, 6, 10, 14); quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15); quarter(s, 1, 6, 11, 12); quarter(s, 2, 7, 8, 13); quarter(s, 3, 4, 9, 14)
    return s


SIGMA = struct.unpack("<4I", b"expand 32-byte k")


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(SIGMA) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    return struct.pack("<16I", *((a + b) & MASK for a, b in zip(rounds(state), state)))


def chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], block))
    return bytes(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    state = list(SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    s = rounds(state)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def poly1305(key: bytes, message: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, (1 << 130) - 5
    for i in range(0, len(message), 16):
        acc = (acc + int.from_bytes(message[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(data: bytes) -> bytes:
    return b"\x00" * (-len(data) % 16)


def chacha20_poly1305(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple:
    otk = chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20(key, 1, nonce, plaintext)
    mac_data = aad + pad16(aad) + ciphertext + pad16(ciphertext)
    mac_data += struct.pack("<QQ", len(aad), len(ciphertext))
    return ciphertext, poly1305(otk, mac_data)


def xchacha20_poly1305(key: bytes, nonce24: bytes, aad: bytes, plaintext: bytes) -> tuple:
    subkey = hchacha20(key, nonce24[:16])
    return chacha20_poly1305(subkey, b"\x00" * 4 + nonce24[16:], aad, plaintext)


def check_aead() -> None:
    """The published vectors: RFC 8439 section 2.8.2 and draft-irtf-cfrg-xchacha-03 appendix A.3.1."""
    plaintext = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                 b"future, sunscreen would be it.")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    key = run(0x80, 32)
    _, tag = chacha20_poly1305(key, bytes.fromhex("070000004041424344454647"), aad, plaintext)
    assert tag.hex() == "1ae10b594f09e26a7e902ecbd0600691", tag.hex()
    ciphertext, tag = xchacha20_poly1305(key, run(0x40, 24), aad, plaintext)
    assert ciphertext.hex().startswith("bd6d179d3e83d43b9576579493c0e939"), ciphertext.hex()
    assert tag.hex() == "c0875924c1c7987947deafd8780acf49", tag.hex()


# ---------------------------------------------------------------------------------------------------------
# Edwards25519 arithmetic (RFC 8032 section 5.1), for the vectors about small-order points

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1)


def point_add(a: tuple, b: tuple) -> tuple:
    (x1, y1), (x2, y2) = a, b
    k = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + k, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - k, P - 2, P) % P
    return (x3, y3)


def point_mul(n: int, point: tuple) -> tuple:
    result = IDENTITY
    while n:
        if n & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        n >>= 1
    return result


def decompress(encoded: bytes):
    y = int.from_bytes(encoded, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y)


# The eight points of small order, in their canonical encodings, with the order of each.
SMALL_ORDER = [
    ("0100000000000000000000000000000000000000000000000000000000000000", 1),
    ("ec" + "ff" * 30 + "7f", 2),
    ("0000000000000000000000000000000000000000000000000000000000000000", 4),
    ("0000000000000000000000000000000000000000000000000000000000000080", 4),
    ("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 8),
    ("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 8),
    ("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 8),
    ("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 8),
]


def check_small_order() -> None:
    for encoded, order in SMALL_ORDER:
        point = decompress(bytes.fromhex(encoded))
        assert point is not None, encoded
        assert point_mul(order, point) == IDENTITY, encoded
        assert all(point_mul(n, point) != IDENTITY for n in range(1, order)), encoded


def decode_lax(encoded: bytes):
    """Decodes as ZIP-215 does, and as ed25519-dalek does for a public key: a y coordinate that is not below
    the prime is reduced, and the sign bit is taken as it stands. RFC 8032 section 5.1.3, which `decompress`
    follows, refuses both."""
    y = int.from_bytes(encoded, "little")
    sign, y = y >> 255, (y & ((1 << 255) - 1)) % P
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if x & 1 != sign:
        x = (P - x) % P
    return (x, y)


# The y coordinates from 0 to 18, by what they belong to. Each of them plus the prime still fits in 255
# bits, so these 19 values with either sign bit are all the encodings whose y coordinate is not below the
# prime. tests/vectors.rs pins that every one of them is refused as a key.
SMALL_ORDER_BELOW_19 = [0, 1]
LARGE_ORDER_BELOW_19 = [3, 4, 5, 6, 9, 10, 14, 15, 16, 18]


def check_non_canonical() -> None:
    for y in range(19):
        for sign in (0, 1):
            encoded = (P + y | sign << 255).to_bytes(32, "little")
            assert encoded[0] == 0xED + y and encoded[1:31] == b"\xff" * 30, encoded.hex()
            assert decompress(encoded) is None, encoded.hex()
            point = decode_lax(encoded)
            if y in SMALL_ORDER_BELOW_19:
                assert point is not None and point_mul(8, point) == IDENTITY, encoded.hex()
            elif y in LARGE_ORDER_BELOW_19:
                assert point is not None and point_mul(8, point) != IDENTITY, encoded.hex()
                # The same point has a canonical encoding, which is a key like any other.
                assert decompress(y.to_bytes(32, "little")) is not None, y
            else:
                assert point is None, encoded.hex()
    # The sign bit on x = 0: the neutral element and the point of order 2, in a form of their own.
    for encoded in ("01" + "00" * 30 + "80", "ec" + "ff" * 31):
        assert decompress(bytes.fromhex(encoded)) is None, encoded
        assert point_mul(2, decode_lax(bytes.fromhex(encoded))) == IDENTITY, encoded


def secret_scalar(seed: bytes) -> int:
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h, "little")


def small_order_r_signature(seed: bytes, public: bytes, message: bytes) -> bytes:
    """A signature whose R is the neutral element: [s]B = R + [k]A holds for s = k * a, so plain Ed25519
    verification accepts it, and strict verification refuses it for the small order of R."""
    r = bytes.fromhex(SMALL_ORDER[0][0])
    k = int.from_bytes(hashlib.sha512(r + public + message).digest(), "little") % L
    return r + (k * secret_scalar(seed) % L).to_bytes(32, "little")


# ---------------------------------------------------------------------------------------------------------
# Protobuf, as far as the payloads below need it


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def pb_bytes(field: int, value: bytes) -> bytes:
    return varint(field << 3 | 2) + varint(len(value)) + value


def pb_uint(field: int, value: int) -> bytes:
    return varint(field << 3) + varint(value)


# ---------------------------------------------------------------------------------------------------------
# The constructions of DESIGN.md section 13.1


def key_id(sig_public: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + sig_public).digest()[:8]


def signing_input(kind: int, sig_public: bytes, mesh: bytes, payload: bytes) -> bytes:
    return b"hopak/v1/sig" + bytes([kind, 1]) + key_id(sig_public) + mesh + payload


def fingerprint(material: bytes) -> bytes:
    return hashlib.sha256(b"hopak/v1/fp" + material).digest()[:4]


def enrol_fingerprint(mesh: bytes, node: int, sig_public: bytes) -> str:
    """The enrolment fingerprint: 16 bytes of SHA-256, shown in RFC 4648 base32 in groups of four."""
    digest = hashlib.sha256(b"hopak/v1/enrol-fp" + mesh + struct.pack(">H", node) + b"\x01" + sig_public)
    text = base64.b32encode(digest.digest()[:16]).decode().rstrip("=")
    return " ".join(text[i:i + 4] for i in range(0, len(text), 4))


def node_bytes(node: int) -> bytes:
    return struct.pack(">H", node)


def sealed_file(passphrase: bytes, memory_kib: int, passes: int, lanes: int, plaintext: bytes) -> bytes:
    header = b"hpkseal" + bytes([1]) + struct.pack(">III", memory_kib, passes, lanes) + SALT + NONCE
    header += struct.pack(">I", len(plaintext))
    header += hashlib.sha256(b"hopak/v1/seal" + header).digest()[:8]
    assert len(header) == 72
    key = argon2id(passphrase, SALT, memory_kib, passes, lanes)
    ciphertext, tag = xchacha20_poly1305(key, NONCE, header, plaintext)
    return header + ciphertext + tag


def show(name: str, value: bytes) -> None:
    print(f"{name} ({len(value)} bytes)")
    for i in range(0, len(value), 32):
        print(f"    {value[i:i + 32].hex()}")


def main() -> None:
    check_aead()
    check_small_order()
    check_non_canonical()

    sig_public = public_key("ed25519", SIG_SEED)
    show("sig_public", sig_public)
    show("key_id", key_id(sig_public))
    wg_public = public_key("x25519", WG_SECRET)
    show("wg_public", wg_public)

    show("fingerprint of the signing key", fingerprint(b"\x01" + sig_public))
    show("fingerprint of the WireGuard key", fingerprint(wg_public))
    show("fingerprint of the PSK", fingerprint(PSK))
    show("fingerprint of the invite seed", fingerprint(INVITE_SEED))
    print(f"enrolment fingerprint of the signing key for node {NODE}")
    print(f"    {enrol_fingerprint(MESH, NODE, sig_public)}")

    # A freshness statement, a redemption and a node record, encoded by hand.
    roster_hash = hashlib.sha256(b"a roster payload").digest()
    freshness = pb_bytes(1, MESH) + pb_uint(2, 12) + pb_bytes(3, roster_hash) + pb_uint(4, 1_800_003_600)
    redemption = pb_bytes(1, MESH) + pb_uint(2, NODE) + pb_bytes(3, b"\x01" + sig_public)
    redemption += pb_uint(4, 1_800_000_300)
    record = pb_bytes(1, MESH) + pb_uint(2, NODE) + pb_uint(3, 1_800_000_000) + pb_bytes(4, wg_public)
    record += pb_uint(6, 51_821) + pb_uint(8, 1) + pb_uint(11, 1_800_000_000) + pb_uint(12, 1_807_776_000)
    # The smallest roster: its format, mesh id, serial, time of issue, one authority and its parameters.
    params = pb_bytes(1, b"100.80.7.0/24") + pb_uint(2, 1280) + pb_bytes(3, b"mesh.internal") + pb_uint(4, 1)
    params += pb_uint(5, 1) + pb_uint(6, 1_209_600) + pb_uint(7, 1) + pb_uint(9, 8765) + pb_uint(10, 8767)
    roster = pb_uint(1, 1) + pb_bytes(2, MESH) + pb_uint(3, 12) + pb_uint(4, 1_800_000_000)
    roster += pb_bytes(5, b"\x01" + sig_public) + pb_bytes(6, params)
    for name, kind, payload in [
        ("roster", 1, roster), ("node record", 2, record), ("redemption", 3, redemption),
        ("freshness statement", 4, freshness),
    ]:
        show(f"{name}: payload", payload)
        message = signing_input(kind, sig_public, MESH, payload)
        show(f"{name}: signing input", message)
        show(f"{name}: signature", ed25519_sign(SIG_SEED, message))
    show("roster hash", hashlib.sha256(roster).digest())

    # What strict verification refuses, over the freshness statement's signing input.
    message = signing_input(4, sig_public, MESH, freshness)
    show("signature with R of small order", small_order_r_signature(SIG_SEED, sig_public, message))
    honest = ed25519_sign(SIG_SEED, message)
    s_plus_l = (int.from_bytes(honest[32:], "little") + L).to_bytes(32, "little")
    show("signature with s + L", honest[:32] + s_plus_l)

    # The hello: the channel binding, the signed bytes of kind 5, the signature.
    binding = hashlib.sha256(wg_public + public_key("x25519", PSK)).digest()
    show("hello: client WireGuard key", public_key("x25519", PSK))
    show("hello: binding", binding)
    hello = node_bytes(COORDINATOR) + node_bytes(CLIENT) + NONCE_S + NONCE_C + binding
    show("hello: signed bytes", hello)
    show("hello: signature", ed25519_sign(SIG_SEED, signing_input(5, sig_public, MESH, hello)))

    show("psk_commit", hashlib.sha256(b"hopak/v1/psk" + MESH + node_bytes(NODE) + PSK).digest())
    # The form of a device prepared on its gateway, bound to the device's public key (decision-log row 160).
    show("psk_commit to the key", hashlib.sha256(b"hopak/v1/psk-key" + MESH + wg_public + PSK).digest())

    cred = hkdf_sha256(INVITE_SEED, MESH, b"hopak/v1/invite-cred" + node_bytes(NODE))
    wg = hkdf_sha256(INVITE_SEED, MESH, b"hopak/v1/invite-wg" + node_bytes(NODE))
    show("invite credential key: private", cred)
    show("invite credential key: public", public_key("ed25519", cred))
    show("invite WireGuard key: private", wg)
    show("invite WireGuard key: public", public_key("x25519", wg))

    show("sealed file, RFC 9106 second option", sealed_file(PASSPHRASE, 65_536, 3, 4, SIG_SEED))
    show("sealed file, empty plaintext", sealed_file(PASSPHRASE, 65_536, 3, 4, b""))
    # Above the floor in memory and in passes, so that the parameters of the header show in the key.
    show("sealed file, 65 MiB and 4 passes", sealed_file(PASSPHRASE, 66_560, 4, 4, SIG_SEED))
    if "--first" in sys.argv:
        show("sealed file, RFC 9106 first option", sealed_file(PASSPHRASE, 2_097_152, 1, 4, SIG_SEED))


if __name__ == "__main__":
    main()
