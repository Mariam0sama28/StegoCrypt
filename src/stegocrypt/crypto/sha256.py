"""SHA-256 from scratch (FIPS 180-4).

The round constants are NOT hard-coded: they are computed from the math definition
  K[i]  = first 32 bits of the fractional part of cbrt(i-th prime)   (64 primes)
  H0[i] = first 32 bits of the fractional part of sqrt(i-th prime)   (8 primes)
using exact integer arithmetic.
"""
import math
import struct

M32 = 0xFFFFFFFF


def _primes(k):
    out, n = [], 2
    while len(out) < k:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def _icbrt(n):
    """Integer cube root (floor) by binary search."""
    lo, hi = 0, 1 << (n.bit_length() // 3 + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


# floor(cbrt(p) * 2^32) mod 2^32  ==  icbrt(p * 2^96) mod 2^32
_K = [_icbrt(p << 96) & M32 for p in _primes(64)]
_H0 = [math.isqrt(p << 64) & M32 for p in _primes(8)]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _compress(h, block):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)
        s1 = _rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + S1 + ch + _K[i] + w[i]) & M32
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        hh, g, f, e = g, f, e, (d + t1) & M32
        d, c, b, a = c, b, a, (t1 + t2) & M32
    return [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


class SHA256:
    block_size = 64

    def __init__(self, data=b""):
        self._h = list(_H0)
        self._buf = b""
        self._len = 0
        self.update(data)

    def update(self, data):
        self._len += len(data)
        buf = self._buf + data
        full = len(buf) - len(buf) % 64
        for i in range(0, full, 64):
            self._h = _compress(self._h, buf[i:i + 64])
        self._buf = buf[full:]
        return self

    def copy(self):
        c = SHA256()
        c._h, c._buf, c._len = list(self._h), self._buf, self._len
        return c

    def digest(self):
        pad = b"\x80" + b"\x00" * ((55 - self._len) % 64) + struct.pack(">Q", self._len * 8)
        c = self.copy()
        c.update(pad)
        return struct.pack(">8I", *c._h)


def sha256(data: bytes) -> bytes:
    return SHA256(data).digest()
