"""Record extraction and authentication outcomes on temporary copies."""
import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from stegocrypt import crypto, image_crypto, stego  # noqa: E402
from stegocrypt.crypto import kdf  # noqa: E402

MESSAGE = "Verification — رسالة سرية"
PASSWORD, KEY, IMAGE_PASSWORD = "message-password", "position-key", "image-password"


def run():
    cover = ROOT / "examples" / "cover.png"
    original = cover.read_bytes()
    records = []
    with tempfile.TemporaryDirectory() as temp, patch.object(kdf, "ITERATIONS", 1000):
        folder = Path(temp)
        png, enc = folder / "stego.png", folder / "container.enc"
        blob = crypto.encrypt(MESSAGE, PASSWORD)
        stego.embed(cover, blob, png, KEY)
        image_crypto.encrypt_file(png, enc, IMAGE_PASSWORD)

        def record(name, modification, image, key=KEY, password=PASSWORD, container=False, image_password=IMAGE_PASSWORD):
            extraction, authentication, recovered = "not attempted", "not attempted", False
            try:
                if container:
                    restored = folder / "restored.png"
                    image_crypto.decrypt_file(image, restored, image_password)
                    image = restored
                try:
                    extracted = stego.extract(image, key)
                    extraction = f"returned {len(extracted)} bytes"
                except Exception as exc:
                    extraction = type(exc).__name__
                    raise
                try:
                    message = crypto.decrypt(extracted, password)
                    authentication = "accepted"
                    recovered = message == MESSAGE
                except Exception as exc:
                    authentication = type(exc).__name__
                    raise
            except Exception as exc:
                if container and extraction == "not attempted":
                    authentication = "container " + type(exc).__name__
            records.append({"attack": name, "modification": modification, "extraction": extraction,
                            "authentication": authentication, "original_message_recovered": recovered,
                            "cover_unchanged": cover.read_bytes() == original})

        record("baseline", "none", png)
        record("wrong message password", "replace message password", png, password="wrong")
        record("wrong stego key", "replace position key", png, key="wrong")
        record("wrong image password", "replace container password", enc, container=True, image_password="wrong")
        for name, data in (
            ("container tamper", bytes([enc.read_bytes()[0] ^ 1]) + enc.read_bytes()[1:]),
            ("container truncated", enc.read_bytes()[:-9]),
        ):
            path = folder / (name + ".enc")
            path.write_bytes(data)
            record(name, "flip first salt bit" if name.endswith("tamper") else "remove final 9 bytes",
                   path, container=True)

        with Image.open(png) as im:
            rgb = np.array(im.convert("RGB"))
        for name, bit, value in (("stego tamper", 32, None), ("invalid header", None, 0xFFFFFFFF)):
            flat = rgb.copy().flatten()
            stream = stego.PositionStream(flat.size, KEY)
            if bit is not None:
                pos = stream.take(33)[bit]
                flat[pos] ^= 1
            else:
                positions = stream.take(32)
                flat[positions] |= 1
            path = folder / (name + ".png")
            Image.fromarray(flat.reshape(rgb.shape)).save(path)
            record(name, "flip first payload LSB" if bit is not None else "set 32 header bits to 1", path)

        truncated = folder / "truncated-payload.png"
        stego.embed(cover, blob[:-9], truncated, KEY)
        record("payload truncated", "embed encrypted blob without final 9 bytes", truncated)
        for quality in (95, 75, 40):
            path = folder / f"quality-{quality}.jpg"
            Image.fromarray(rgb).save(path, "JPEG", quality=quality)
            record("JPEG " + str(quality), f"JPEG encode quality={quality} (Pillow defaults)", path)
        resized = folder / "resized.png"
        im = Image.fromarray(rgb)
        im.resize((max(1, im.width // 2), max(1, im.height // 2)), Image.Resampling.BILINEAR).save(resized)
        record("resize", "resize to half width and height using bilinear interpolation", resized)
    assert cover.read_bytes() == original
    return {"cover_sha256": hashlib.sha256(original).hexdigest(), "kdf_iterations": 1000, "records": records}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "attack_matrix.json")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result = run()
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved {len(result['records'])} attack records to {args.output}")
