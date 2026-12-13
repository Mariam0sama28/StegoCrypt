import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
COVER = os.path.join(ROOT, "examples", "cover.png")
RESULTS = os.path.join(ROOT, "results")

from stegocrypt import crypto, image_crypto, stego  # noqa: E402
crypto.kdf.ITERATIONS = 1000  # faster attack demos


def build(tmp_dir, message="top secret", p1="pw-msg", key="stego-key", p2="pw-img"):
    png = os.path.join(tmp_dir, "stego.png")
    enc = os.path.join(tmp_dir, "stego.enc")
    stego.embed(COVER, crypto.encrypt(message, p1), png, key)
    image_crypto.encrypt_file(png, enc, p2)
    return png, enc
