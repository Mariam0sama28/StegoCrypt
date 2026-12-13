"""Attack: save the stego image as JPEG. LSB data is destroyed (lossy compression)."""
import tempfile

from PIL import Image
from _common import build, crypto, stego

with tempfile.TemporaryDirectory() as t:
    png, _ = build(t)
    for q in (95, 75):
        jpg = f"{t}/s{q}.jpg"
        Image.open(png).convert("RGB").save(jpg, quality=q)
        try:
            crypto.decrypt(stego.extract(jpg, "stego-key"), "pw-msg")
            print(f"JPEG q={q}: message survived")
        except Exception as e:
            print(f"JPEG q={q}: message LOST ->", type(e).__name__)
