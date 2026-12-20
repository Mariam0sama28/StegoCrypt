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


def embed(
    img_path: str,
    blob: bytes,
    out_path: str,
    stego_key: str,
    trace=None,
) -> None:
    img = np.array(Image.open(img_path).convert("RGB"))
    height, width, _ = img.shape

    flat = img.flatten()
    data = len(blob).to_bytes(4, "big") + blob
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))

    if len(bits) > len(flat):
        raise ValueError(
            f"message too large: needs {len(bits)} bits, "
            f"image holds {len(flat)}"
        )

    if trace:
        trace.record(
            "steganography",
            "started",
            {
                "image_width": width,
                "image_height": height,
                "payload_bytes": len(blob),
                "total_bytes_with_header": len(data),
                "total_bits": len(bits),
                "available_channels": len(flat),
            },
        )

    pos = PositionStream(len(flat), stego_key).take(len(bits))

    # Capture original values before modifying the image.
    original_values = flat[pos].copy()

    flat[pos] = (flat[pos] & 0xFE) | bits

    if trace:
        modified_values = flat[pos]

        # Convert flattened RGB-channel positions to image coordinates.
        pixel_indices = pos // 3
        x_coordinates = pixel_indices % width
        y_coordinates = pixel_indices // width

        channel_names = np.array(["R", "G", "B"])

        # Keep the trace compact: record the first 100 positions.
        sample_count = min(100, len(pos))

        samples = []
        for i in range(sample_count):
            samples.append({
                "bit_index": i,
                "x": int(x_coordinates[i]),
                "y": int(y_coordinates[i]),
                "channel": str(channel_names[pos[i] % 3]),
                "bit_value": int(bits[i]),
                "original_value": int(original_values[i]),
                "modified_value": int(modified_values[i]),
            })

        trace.record(
            "steganography",
            "completed",
            {
                "embedded_bits": len(bits),
                "changed_values": int(
                    np.count_nonzero(original_values != modified_values)
                ),
                "sample_count": sample_count,
                "samples": samples,
            },
        )

    Image.fromarray(flat.reshape(img.shape)).save(out_path, "PNG")



def extract(img_path: str, stego_key: str, trace=None) -> bytes:
    image = Image.open(img_path).convert("RGB")
    width, height = image.size

    flat = np.array(image).flatten()
    stream = PositionStream(len(flat), stego_key)

    if trace:
        trace.record(
            "extraction",
            "started",
            {
                "image_width": width,
                "image_height": height,
                "available_channels": len(flat),
            },
        )

    # Read the 32-bit payload length header.
    header_positions = stream.take(HEADER_BITS)
    header_bits = flat[header_positions] & 1

    n = int.from_bytes(
        np.packbits(header_bits).tobytes(),
        "big",
    )

    if trace:
        trace.record(
            "extraction",
            "header_read",
            {
                "header_bits": HEADER_BITS,
                "payload_bytes": n,
            },
        )

    if HEADER_BITS + 8 * n > len(flat):
        if trace:
            trace.record(
                "extraction",
                "failed",
                {"reason": "invalid_payload_length"},
            )

        raise ValueError(
            "no valid hidden message (wrong key or no payload)"
        )

    # Read the actual hidden payload.
    payload_positions = stream.take(8 * n)
    payload_bits = flat[payload_positions] & 1

    blob = np.packbits(payload_bits).tobytes()

    if trace:
        pixel_indices = payload_positions // 3
        x_coordinates = pixel_indices % width
        y_coordinates = pixel_indices // width
        channel_names = np.array(["R", "G", "B"])

        sample_count = min(100, len(payload_positions))

        samples = []

        for i in range(sample_count):
            samples.append({
                "bit_index": i,
                "x": int(x_coordinates[i]),
                "y": int(y_coordinates[i]),
                "channel": str(channel_names[payload_positions[i] % 3]),
                "bit_value": int(payload_bits[i]),
            })

        trace.record(
            "extraction",
            "completed",
            {
                "recovered_bytes": len(blob),
                "recovered_bits": len(payload_bits),
                "sample_count": sample_count,
                "samples": samples,
            },
        )

    return blob
