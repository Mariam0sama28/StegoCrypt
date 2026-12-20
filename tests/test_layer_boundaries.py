"""Boundary and failure tests for the existing image and message interfaces."""
import numpy as np
import pytest
from PIL import Image

from stegocrypt import crypto, image_crypto, stego


def make_cover(tmp_path, size):
    w, h = size
    arr = np.random.default_rng(42).integers(0, 256, (h, w, 3), dtype=np.uint8)
    path = tmp_path / "cover.png"
    Image.fromarray(arr).save(path)
    return path, arr


@pytest.mark.parametrize("size", [(4, 3), (8, 8), (17, 9), (9, 17), (32, 32)])
def test_capacity_and_exact_fill(tmp_path, size):
    cover, original = make_cover(tmp_path, size)
    before = cover.read_bytes()
    capacity = (original.size - 32) // 8
    assert stego.capacity_bytes(cover) == capacity
    payload = bytes(i % 256 for i in range(capacity))
    out = tmp_path / "stego.png"
    stego.embed(cover, payload, out, "key")
    assert stego.extract(out, "key") == payload
    changed = np.array(Image.open(out))
    assert np.array_equal(original & 0xFE, changed & 0xFE)
    assert cover.read_bytes() == before
    with pytest.raises(ValueError, match="too large"):
        stego.embed(cover, payload + b"x", tmp_path / "overflow.png", "key")
    assert not (tmp_path / "overflow.png").exists()


def test_empty_payload_and_wrong_key(cover, tmp_path):
    out = tmp_path / "empty.png"
    stego.embed(cover, b"", out, "right")
    assert stego.extract(out, "right") == b""
    with pytest.raises(ValueError):
        stego.extract(out, "wrong")


def test_header_claims_more_than_available(cover, tmp_path):
    arr = np.array(Image.open(cover).convert("RGB"))
    flat = arr.flatten()
    positions = stego.PositionStream(flat.size, "key").take(32)
    flat[positions] = (flat[positions] & 0xFE) | np.unpackbits(np.frombuffer(b"\xff" * 4, dtype=np.uint8))
    out = tmp_path / "invalid.png"
    Image.fromarray(flat.reshape(arr.shape)).save(out)
    with pytest.raises(ValueError, match="no valid hidden message"):
        stego.extract(out, "key")


def test_truncated_authenticated_payload_is_rejected(cover, tmp_path):
    blob = crypto.encrypt("message", "pw")
    out = tmp_path / "truncated.png"
    stego.embed(cover, blob[:-8], out, "key")
    extracted = stego.extract(out, "key")
    assert extracted == blob[:-8]
    with pytest.raises((crypto.AuthenticationError, ValueError)):
        crypto.decrypt(extracted, "pw")


@pytest.mark.xfail(strict=True, reason="Original extraction reads a 32-bit header without checking tiny image size")
def test_tiny_image_extraction_rejects_cleanly(tmp_path):
    cover, _ = make_cover(tmp_path, (1, 1))
    with pytest.raises(ValueError):
        stego.extract(cover, "key")


@pytest.mark.parametrize("case", ["password", "tamper", "truncate", "short"])
def test_container_rejects_invalid_without_plaintext(cover, tmp_path, case):
    enc, damaged, output = (tmp_path / n for n in ("a.enc", "bad.enc", "out.png"))
    original = open(cover, "rb").read()
    image_crypto.encrypt_file(cover, enc, "right")
    image_crypto.decrypt_file(enc, output, "right")
    assert output.read_bytes() == original
    output.unlink()
    data = bytearray(enc.read_bytes())
    if case == "tamper":
        data[28] ^= 1
    elif case == "truncate":
        del data[-9:]
    elif case == "short":
        data = data[:10]
    damaged.write_bytes(data)
    with pytest.raises((crypto.AuthenticationError, ValueError)):
        image_crypto.decrypt_file(damaged, output, "wrong" if case == "password" else "right")
    # The original opens the destination before authentication, leaving an empty file.
    assert not output.exists() or output.read_bytes() == b""
    assert open(cover, "rb").read() == original


@pytest.mark.xfail(strict=True, reason="Original decrypt_file truncates an existing destination before authentication")
def test_failed_decryption_preserves_existing_destination(cover, tmp_path):
    enc, output = tmp_path / "a.enc", tmp_path / "existing.png"
    image_crypto.encrypt_file(cover, enc, "right")
    output.write_bytes(b"existing content")
    with pytest.raises(crypto.AuthenticationError):
        image_crypto.decrypt_file(enc, output, "wrong")
    assert output.read_bytes() == b"existing content"


@pytest.mark.parametrize("message", ["Hello 🌍", "مرحبا بالعالم — رسالة سرية"])
def test_full_pipeline_utf8(cover, tmp_path, message):
    png, enc, restored = (tmp_path / n for n in ("s.png", "s.enc", "restored.png"))
    stego.embed(cover, crypto.encrypt(message, "message"), png, "positions")
    image_crypto.encrypt_file(png, enc, "container")
    image_crypto.decrypt_file(enc, restored, "container")
    assert restored.read_bytes() == png.read_bytes()
    assert crypto.decrypt(stego.extract(restored, "positions"), "message") == message
