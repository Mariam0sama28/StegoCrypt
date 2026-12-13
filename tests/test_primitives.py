"""Known-answer tests (official standard vectors) for the from-scratch primitives."""
from stegocrypt.crypto import gcm
from stegocrypt.crypto.aes import AES, SBOX, gmul, ginv
from stegocrypt.crypto.kdf import hmac_sha256, pbkdf2_hmac_sha256
from stegocrypt.crypto.sha256 import sha256

PT = bytes.fromhex("00112233445566778899aabbccddeeff")


def test_sha256_abc():
    assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_two_blocks():
    m = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    assert sha256(m).hex() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"


def test_hmac_rfc4231_case1():
    assert hmac_sha256(b"\x0b" * 20, b"Hi There").hex() == \
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def test_pbkdf2_rfc7914():
    assert pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 32).hex() == \
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"


def test_gf256_math():
    assert gmul(0x57, 0x83) == 0xC1          # FIPS 197 example
    assert all(gmul(a, ginv(a)) == 1 for a in range(1, 256))
    assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED


def test_aes128_fips197():
    assert AES(bytes(range(16))).encrypt_block(PT).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_aes256_fips197():
    assert AES(bytes(range(32))).encrypt_block(PT).hex() == "8ea2b7ca516745bfeafc49904b496089"


def test_gcm_nist_case2():
    out = gcm.seal(bytes(16), bytes(12), bytes(16))
    assert out.hex() == "0388dace60b6a392f328c2b971b2fe78" + "ab6e47d42cec13bdf53a67b21257bddf"
