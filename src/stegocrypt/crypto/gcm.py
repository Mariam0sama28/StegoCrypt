"""AES-GCM (NIST SP 800-38D) from scratch, 96-bit nonces.

  ciphertext = plaintext XOR AES-CTR keystream (counter starts at 2)
  tag        = GHASH_H(aad, ciphertext) XOR AES_K(J0)       with H = AES_K(0^128)
GHASH works in GF(2^128) with  x^128 + x^7 + x^2 + x + 1  (bit-reflected convention).
"""
from .aes import AES

_R = 0xE1 << 120


class AuthenticationError(Exception):
    """Wrong key/password or modified data (tag mismatch)."""


def _mul_tables(h: int):
    """Precompute byte-wise tables so that x*H costs 16 lookups instead of 128 shifts."""
    v = [h]
    for _ in range(127):
        x = v[-1]
        v.append((x >> 1) ^ (_R if x & 1 else 0))  # v[i] = H * x^i
    tables = []
    for p in range(16):
        base = v[8 * p:8 * p + 8]
        t = [0] * 256
        for b in range(1, 256):
            low = b & -b
            t[b] = t[b ^ low] ^ base[7 - (low.bit_length() - 1)]
        tables.append(t)
    return tables


def _ghash(tables, aad: bytes, ct: bytes) -> int:
    def mul(x):
        xb = x.to_bytes(16, "big")
        z = 0
        for p in range(16):
            z ^= tables[p][xb[p]]
        return z

    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            blk = data[i:i + 16].ljust(16, b"\x00")
            y = mul(y ^ int.from_bytes(blk, "big"))
    lens = (len(aad) * 8) << 64 | (len(ct) * 8)
    return mul(y ^ lens)


def _ctr(aes: AES, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for n, i in enumerate(range(0, len(data), 16)):
        ks = aes.encrypt_block(nonce + ((n + 2) & 0xFFFFFFFF).to_bytes(4, "big"))
        chunk = data[i:i + 16]
        x = int.from_bytes(chunk, "big") ^ (int.from_bytes(ks, "big") >> (8 * (16 - len(chunk))))
        out += x.to_bytes(len(chunk), "big")
    return bytes(out)


def _tag(aes, tables, nonce, aad, ct) -> bytes:
    j0 = aes.encrypt_block(nonce + b"\x00\x00\x00\x01")
    return (_ghash(tables, aad, ct) ^ int.from_bytes(j0, "big")).to_bytes(16, "big")


def _setup(key, nonce):
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    aes = AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    return aes, _mul_tables(h)


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Returns ciphertext || 16-byte tag."""
    aes, tables = _setup(key, nonce)
    ct = _ctr(aes, nonce, plaintext)
    return ct + _tag(aes, tables, nonce, aad, ct)


def open_(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    if len(data) < 16:
        raise AuthenticationError("data too short")
    aes, tables = _setup(key, nonce)
    ct, tag = data[:-16], data[-16:]
    expected = _tag(aes, tables, nonce, aad, ct)
    diff = 0
    for a, b in zip(tag, expected):  # constant-time comparison
        diff |= a ^ b
    if diff:
        raise AuthenticationError("authentication tag mismatch")
    return _ctr(aes, nonce, ct)
