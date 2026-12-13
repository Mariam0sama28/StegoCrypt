"""Attack: modify bytes of the encrypted container / pixels of the stego image."""
import tempfile

import numpy as np
from PIL import Image
from _common import build, crypto, image_crypto, stego

with tempfile.TemporaryDirectory() as t:
    png, enc = build(t)

    raw = bytearray(open(enc, "rb").read())
    raw[len(raw) // 2] ^= 1
    open(enc, "wb").write(bytes(raw))
    try:
        image_crypto.decrypt_file(enc, t + "/x.png", "pw-img")
        print("container tamper: BROKEN (not detected)")
    except Exception as e:
        print("container tamper: detected ->", type(e).__name__)

    arr = np.array(Image.open(png).convert("RGB"))
    arr[:40] = 255 - arr[:40]  # damage part of the image
    Image.fromarray(arr).save(png)
    try:
        crypto.decrypt(stego.extract(png, "stego-key"), "pw-msg")
        print("pixel tamper    : message survived (damage missed the payload)")
    except Exception as e:
        print("pixel tamper    : detected ->", type(e).__name__)
