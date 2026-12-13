"""AES (FIPS 197) from scratch. Only the forward cipher is needed (GCM uses CTR mode).

Everything is derived from finite-field math over GF(2^8) with
the irreducible polynomial  m(x) = x^8 + x^4 + x^3 + x + 1  (0x11B):
  * S-box  = affine transform of the multiplicative inverse a^-1 = a^254
  * MixColumns = multiplication by the fixed matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
  * Round constants = successive powers of x in GF(2^8)
"""


def gmul(a: int, b: int) -> int:
    """Multiply in GF(2^8) (Russian peasant method, reduce by 0x11B)."""
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p


def ginv(a: int) -> int:
    """Multiplicative inverse a^254 (and 0 -> 0)."""
    if a == 0:
        return 0
    r, base, e = 1, a, 254
    while e:
        if e & 1:
            r = gmul(r, base)
        base = gmul(base, base)
        e >>= 1
    return r


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _sbox_value(x):
    b = ginv(x)
    return b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63


SBOX = [_sbox_value(x) for x in range(256)]
MUL2 = [gmul(x, 2) for x in range(256)]
MUL3 = [gmul(x, 3) for x in range(256)]
# ShiftRows: row r rotates left by r (state is column-major: index = r + 4*c)
SHIFT = [(i % 4) + 4 * (((i // 4) + (i % 4)) % 4) for i in range(16)]


class AES:
    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("key must be 16, 24 or 32 bytes")
        nk = len(key) // 4
        self.rounds = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [SBOX[b] for b in t[1:] + t[:1]]  # RotWord + SubWord
                t[0] ^= rcon
                rcon = gmul(rcon, 2)
            elif nk > 6 and i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        self.round_keys = [sum(w[4 * r:4 * r + 4], []) for r in range(self.rounds + 1)]

    def encrypt_block(self, block: bytes) -> bytes:
        rk = self.round_keys
        s = [b ^ k for b, k in zip(block, rk[0])]
        for r in range(1, self.rounds):
            t = [SBOX[s[SHIFT[i]]] for i in range(16)]            # SubBytes + ShiftRows
            s = []
            for c in range(0, 16, 4):                             # MixColumns
                a0, a1, a2, a3 = t[c:c + 4]
                s += [MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3,
                      a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3,
                      a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3],
                      MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]]
            s = [x ^ k for x, k in zip(s, rk[r])]                 # AddRoundKey
        t = [SBOX[s[SHIFT[i]]] for i in range(16)]
        return bytes(x ^ k for x, k in zip(t, rk[self.rounds]))
