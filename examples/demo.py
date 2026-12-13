"""End-to-end demo with three independent secrets."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from stegocrypt import crypto, image_crypto, stego  # noqa: E402

COVER = os.path.join(os.path.dirname(__file__), "cover.png")
MSG, MSG_PW, STEGO_KEY, IMG_PW = "الرسالة السرية الحقيقية", "pw-1", "stego-key", "pw-2"

with tempfile.TemporaryDirectory() as t:
    png, enc, back = (os.path.join(t, n) for n in ("stego.png", "secret.enc", "back.png"))
    stego.embed(COVER, crypto.encrypt(MSG, MSG_PW), png, STEGO_KEY)   # layers 1 + 2
    image_crypto.encrypt_file(png, enc, IMG_PW)                        # layer 3
    print("encrypted container size:", os.path.getsize(enc), "bytes")

    image_crypto.decrypt_file(enc, back, IMG_PW)
    print("recovered:", crypto.decrypt(stego.extract(back, STEGO_KEY), MSG_PW))
