"""HMAC-SHA256 (RFC 2104) and PBKDF2-HMAC-SHA256 (RFC 8018), from scratch."""
from .sha256 import SHA256, sha256

# Pure Python is slow, so the default is far below what a production system
# should use (>= 600,000). Raise it if you can afford the time.
ITERATIONS = 5_000


def _pads(key: bytes):
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    return SHA256(bytes(b ^ 0x36 for b in key)), SHA256(bytes(b ^ 0x5C for b in key))


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    inner, outer = _pads(key)
    inner.update(msg)
    outer.update(inner.digest())
    return outer.digest()


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int, dklen: int) -> bytes:
    inner0, outer0 = _pads(password)  # mid-states reused every iteration

    def prf(msg):
        i = inner0.copy()
        i.update(msg)
        o = outer0.copy()
        o.update(i.digest())
        return o.digest()

    out = b""
    block = 1
    while len(out) < dklen:
        u = prf(salt + block.to_bytes(4, "big"))
        acc = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf(u)
            acc ^= int.from_bytes(u, "big")
        out += acc.to_bytes(32, "big")
        block += 1
    return out[:dklen]


def derive_key(password: str, salt: bytes, iterations: int = None) -> bytes:
    """Password -> 256-bit key."""
    return pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations or ITERATIONS, 32)
