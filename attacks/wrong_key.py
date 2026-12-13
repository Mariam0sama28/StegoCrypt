"""Attack: wrong stego key / wrong message password / wrong image password."""
import tempfile

from _common import build, crypto, image_crypto, stego

with tempfile.TemporaryDirectory() as t:
    png, enc = build(t)

    try:
        image_crypto.decrypt_file(enc, t + "/x.png", "WRONG")
        print("image password : BROKEN (should fail)")
    except Exception as e:
        print("image password : rejected ->", type(e).__name__)

    try:
        crypto.decrypt(stego.extract(png, "WRONG-KEY"), "pw-msg")
        print("stego key      : BROKEN (should fail)")
    except Exception as e:
        print("stego key      : rejected ->", type(e).__name__)

    try:
        crypto.decrypt(stego.extract(png, "stego-key"), "WRONG")
        print("message pw     : BROKEN (should fail)")
    except Exception as e:
        print("message pw     : rejected ->", type(e).__name__)
