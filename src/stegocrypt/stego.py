"""Layer 2: LSB steganography with key-dependent pseudo-random pixel positions.

Positions come from a partial Fisher-Yates shuffle driven by a SHA-256 counter-mode
stream seeded with PBKDF2(stego_key) (all from-scratch primitives in .crypto).
Payload:  [ 4-byte big-endian length ][ blob ].  Always save as PNG (lossless).
"""
import struct

import numpy as np
from PIL import Image

from .crypto import kdf
from .crypto.sha256 import sha256

HEADER_BITS = 32
_POS_SALT = b"stegocrypt/positions"


class _Stream:
    """Deterministic 32-bit word stream: SHA256(seed || counter)."""

    def __init__(self, seed: bytes):
        self.seed, self.ctr, self.buf = seed, 0, []

    def word(self) -> int:
        if not self.buf:
            d = sha256(self.seed + self.ctr.to_bytes(8, "big"))
            self.ctr += 1
            self.buf = list(struct.unpack(">8I", d))[::-1]
        return self.buf.pop()

    def below(self, m: int) -> int:
        """Uniform in [0, m) by rejection sampling (no modulo bias)."""
        limit = (1 << 32) - ((1 << 32) % m)
        while True:
            w = self.word()
            if w < limit:
                return w % m


class PositionStream:
    """Yields a secret random permutation of range(n), one incremental chunk at a time."""

    def __init__(self, n: int, stego_key: str):
        self.n, self.i = n, 0
        self.arr = list(range(n))
        self.rng = _Stream(kdf.derive_key(stego_key, _POS_SALT))

    def take(self, k: int) -> np.ndarray:
        out, a = [], self.arr
        for _ in range(k):
            i = self.i
            j = i + self.rng.below(self.n - i)
            a[i], a[j] = a[j], a[i]
            out.append(a[i])
            self.i += 1
        return np.array(out, dtype=np.int64)


def capacity_bytes(img_path: str) -> int:
    img = Image.open(img_path).convert("RGB")
    return max(0, (img.width * img.height * 3 - HEADER_BITS) // 8)


def embed(img_path: str, blob: bytes, out_path: str, stego_key: str) -> None:
    img = np.array(Image.open(img_path).convert("RGB"))
    flat = img.flatten()
    data = len(blob).to_bytes(4, "big") + blob
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    if len(bits) > len(flat):
        raise ValueError(f"message too large: needs {len(bits)} bits, image holds {len(flat)}")
    pos = PositionStream(len(flat), stego_key).take(len(bits))
    flat[pos] = (flat[pos] & 0xFE) | bits
    Image.fromarray(flat.reshape(img.shape)).save(out_path, "PNG")


def extract(img_path: str, stego_key: str) -> bytes:
    flat = np.array(Image.open(img_path).convert("RGB")).flatten()
    stream = PositionStream(len(flat), stego_key)
    n = int.from_bytes(np.packbits(flat[stream.take(HEADER_BITS)] & 1).tobytes(), "big")
    if HEADER_BITS + 8 * n > len(flat):
        raise ValueError("no valid hidden message (wrong key or no payload)")
    return np.packbits(flat[stream.take(8 * n)] & 1).tobytes()
