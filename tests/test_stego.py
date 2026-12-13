import numpy as np
import pytest
from PIL import Image

from stegocrypt import stego


def test_roundtrip(cover, tmp_path):
    out = str(tmp_path / "s.png")
    stego.embed(cover, b"secret-bytes", out, "k")
    assert stego.extract(out, "k") == b"secret-bytes"


def test_wrong_key_gives_garbage(cover, tmp_path):
    out = str(tmp_path / "s.png")
    stego.embed(cover, b"secret-bytes", out, "k")
    try:
        assert stego.extract(out, "other") != b"secret-bytes"
    except ValueError:
        pass  # also acceptable


def test_pixels_change_by_at_most_one(cover, tmp_path):
    out = str(tmp_path / "s.png")
    stego.embed(cover, b"x" * 200, out, "k")
    a = np.array(Image.open(cover).convert("RGB")).astype(int)
    b = np.array(Image.open(out).convert("RGB")).astype(int)
    assert np.abs(a - b).max() <= 1


def test_too_large(cover, tmp_path):
    with pytest.raises(ValueError):
        stego.embed(cover, b"x" * stego.capacity_bytes(cover) + b"y", str(tmp_path / "s.png"), "k")
