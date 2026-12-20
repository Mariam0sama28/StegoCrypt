"""Independent reference comparisons and standard vectors."""
import hashlib
import hmac
import random

import pytest

from stegocrypt.crypto import gcm, kdf
from stegocrypt.crypto.aes import AES, SBOX, SHIFT, MUL2, MUL3
from stegocrypt.crypto.sha256 import SHA256, sha256


@pytest.mark.parametrize("n", [0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000])
def test_sha256_reference(n):
    data = bytes(i % 251 for i in range(n))
    expected = hashlib.sha256(data).digest()
    assert sha256(data) == expected
    stream = SHA256(data[:n // 2])
    clone = stream.copy()
    assert stream.update(data[n // 2:]).digest() == expected
    assert clone.update(data[n // 2:]).digest() == expected


@pytest.mark.parametrize("size", [0, 1, 32, 63, 64, 65, 131])
@pytest.mark.parametrize("message", [b"", b"normal message", bytes(range(256))])
def test_hmac_reference(size, message):
    key = bytes(i % 256 for i in range(size))
    assert kdf.hmac_sha256(key, message) == hmac.new(key, message, hashlib.sha256).digest()


@pytest.mark.parametrize("iterations", [1, 2, 17])
@pytest.mark.parametrize("length", [1, 16, 32, 33, 64, 65])
@pytest.mark.parametrize("password,salt", [(b"", b""), (b"password", b"salt"), ("كلمة".encode(), bytes(range(20)))])
def test_pbkdf2_reference(iterations, length, password, salt):
    assert kdf.pbkdf2_hmac_sha256(password, salt, iterations, length) == hashlib.pbkdf2_hmac(
        "sha256", password, salt, iterations, length
    )


@pytest.mark.xfail(strict=True, reason="Original PBKDF2 does not reject zero iterations")
def test_pbkdf2_rejects_zero_iterations():
    with pytest.raises(ValueError):
        kdf.pbkdf2_hmac_sha256(b"p", b"s", 0, 32)


@pytest.mark.xfail(strict=True, reason="Original PBKDF2 does not reject zero derived length")
def test_pbkdf2_rejects_zero_length():
    with pytest.raises(ValueError):
        kdf.pbkdf2_hmac_sha256(b"p", b"s", 1, 0)


def test_key_purposes_are_not_separated_for_equal_salts():
    # Both encryption layers call the same derive_key(password, salt).
    # The positions layer supplies its own fixed salt, which is not reserved.
    from stegocrypt import stego
    password = "same"
    assert kdf.derive_key(password, stego._POS_SALT, 2) == kdf.pbkdf2_hmac_sha256(
        password.encode(), stego._POS_SALT, 2, 32
    )
    assert kdf.derive_key(password, b"salt A", 2) != kdf.derive_key(password, b"salt B", 2)


def test_aes128_expansion_and_transforms():
    aes = AES(bytes(range(16)))
    assert bytes(aes.round_keys[1]).hex() == "d6aa74fdd2af72fadaa678f1d6ab76fe"
    assert bytes(aes.round_keys[10]).hex() == "13111d7fe3944a17f307a78b4d2b30c5"
    assert SBOX[0x53] == 0xED
    assert SHIFT[:8] == [0, 5, 10, 15, 4, 9, 14, 3]
    assert (MUL2[0xDB] ^ MUL3[0x13] ^ 0x53 ^ 0x45) == 0x8E


def test_aes256_expansion():
    aes = AES(bytes(range(32)))
    assert aes.rounds == 14
    assert bytes(aes.round_keys[2]).hex() == "a573c29fa176c498a97fce93a572c09c"
    assert bytes(aes.round_keys[14]).hex() == "24fc79ccbf0979e9371ac23c6d68de36"


def test_aes128_fips_intermediate_rounds():
    aes = AES(bytes(range(16)))
    initial = bytes(a ^ b for a, b in zip(bytes.fromhex("00112233445566778899aabbccddeeff"), aes.round_keys[0]))
    assert initial.hex() == "00102030405060708090a0b0c0d0e0f0"
    shifted = [SBOX[initial[SHIFT[i]]] for i in range(16)]
    mixed = []
    for i in range(0, 16, 4):
        a, b, c, d = shifted[i:i + 4]
        mixed.extend([MUL2[a] ^ MUL3[b] ^ c ^ d, a ^ MUL2[b] ^ MUL3[c] ^ d,
                      a ^ b ^ MUL2[c] ^ MUL3[d], MUL3[a] ^ b ^ c ^ MUL2[d]])
    first = bytes(a ^ b for a, b in zip(mixed, aes.round_keys[1]))
    assert first.hex() == "89d810e8855ace682d1843d8cb128fe4"
    # FIPS 197 Appendix C round 9 output is the final round input.
    last_input = bytes.fromhex("bd6e7c3df2b5779e0b61216e8b10b689")
    final = bytes(SBOX[last_input[SHIFT[i]]] ^ aes.round_keys[10][i] for i in range(16))
    assert final.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def _multiply_reference(x, y):
    # SP 800-38D, algorithm 1, reflected bit representation.
    z, v = 0, y
    for i in range(128):
        if x & (1 << (127 - i)):
            z ^= v
        v = (v >> 1) ^ ((0xE1 << 120) if v & 1 else 0)
    return z


def test_ghash_tables_against_bitwise_reference():
    rng = random.Random(145)
    for _ in range(12):
        x, h = rng.getrandbits(128), rng.getrandbits(128)
        tables = gcm._mul_tables(h)
        actual = 0
        for i, byte in enumerate(x.to_bytes(16, "big")):
            actual ^= tables[i][byte]
        assert actual == _multiply_reference(x, h)


@pytest.mark.parametrize("plain,expected", [
    (b"", "530f8afbc74536b9a963b4f1c4cb738b"),
    (bytes(16), "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
])
def test_nist_aes256_gcm_zero_vectors(plain, expected):
    assert gcm.seal(bytes(32), bytes(12), plain).hex() == expected
    assert gcm.open_(bytes(32), bytes(12), bytes.fromhex(expected)) == plain


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 49])
def test_gcm_against_optional_reference(length):
    key, nonce = bytes(range(32)), bytes(range(12))
    plain, aad = bytes(range(length)), b"associated data"
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        from attacks.reference_evidence import node_reference
        try:
            expected = node_reference("aes-256-gcm", key, plain, nonce, aad)
        except FileNotFoundError:
            pytest.skip("Neither cryptography nor Node.js is available")
    else:
        expected = AESGCM(key).encrypt(nonce, plain, aad)
    assert gcm.seal(key, nonce, plain, aad) == expected
    assert gcm.open_(key, nonce, expected, aad) == plain


@pytest.mark.parametrize("size", [16, 24, 32])
def test_aes_block_against_node_reference(size):
    from attacks.reference_evidence import node_reference
    key, block = bytes(range(size)), bytes(range(16))
    try:
        expected = node_reference(f"aes-{size * 8}-ecb", key, block)
    except FileNotFoundError:
        pytest.skip("Node.js is unavailable")
    assert AES(key).encrypt_block(block) == expected


@pytest.mark.parametrize("failure", ["ciphertext", "tag", "key", "aad"])
def test_gcm_authentication_rejection(failure):
    key, nonce, aad = bytes(32), bytes(12), b"context"
    data = bytearray(gcm.seal(key, nonce, b"partial and multiple blocks" * 2, aad))
    if failure == "ciphertext":
        data[0] ^= 1
    elif failure == "tag":
        data[-1] ^= 1
    elif failure == "key":
        key = b"x" * 32
    else:
        aad = b"other"
    with pytest.raises(gcm.AuthenticationError):
        gcm.open_(key, nonce, bytes(data), aad)


@pytest.mark.parametrize("length", [0, 8, 11, 13, 16])
def test_gcm_rejects_non_96_bit_nonce(length):
    with pytest.raises(ValueError, match="12 bytes"):
        gcm.seal(bytes(32), bytes(length), b"")
