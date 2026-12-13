import numpy as np
import pytest
from PIL import Image

from stegocrypt.crypto import kdf

kdf.ITERATIONS = 50  # fast KDF for tests only


@pytest.fixture
def cover(tmp_path):
    rng = np.random.default_rng(1)
    arr = rng.integers(0, 256, (64, 64, 3), dtype=np.uint8)
    p = tmp_path / "cover.png"
    Image.fromarray(arr).save(p)
    return str(p)
