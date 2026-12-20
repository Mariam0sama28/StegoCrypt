"""Adapter between the web layer and the existing stegocrypt package.

No cryptography lives here: every call below goes to the original implementation
(stegocrypt.crypto, stegocrypt.stego, stegocrypt.image_crypto), in exactly the order
the CLI (stegocrypt/cli.py) uses.
"""
import os
import tempfile

from PIL import Image

from stegocrypt import crypto, image_crypto, stego

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PIXELS = 1_000_000  # pure-Python crypto is slow; keeps requests to a few seconds


class ServiceError(Exception):
    """An error whose message is safe to show to the user."""


def validate_png(path: str) -> None:
    """Accept only real, fully decodable PNG files of a sane size (no silent conversion)."""
    with open(path, "rb") as f:
        if f.read(8) != PNG_SIGNATURE:
            raise ServiceError("The file is not a PNG image.")
    try:
        with Image.open(path) as im:
            if im.size[0] * im.size[1] > MAX_PIXELS:
                raise ServiceError("The image is too large (maximum is about 1 megapixel).")
            im.load()  # fully decode: catches truncated or corrupted files
    except ServiceError:
        raise
    except Exception:
        raise ServiceError("The PNG image is damaged or cannot be read.") from None


def check_capacity(cover_path: str, message: str) -> None:
    needed = len(message.encode("utf-8")) + crypto.SALT_LEN + crypto.NONCE_LEN + 16
    available = stego.capacity_bytes(cover_path)
    if needed > available:
        raise ServiceError(
            f"The message is too large for this image (needs {needed} bytes, "
            f"the image holds {available}). Use a larger cover image or a shorter message."
        )


def protect(
    cover_path,
    message,
    message_password,
    stego_key,
    out_path,
    image_password=None,
    trace=None,
):
    """Layers 1+2 (stealth) or 1+2+3 (maximum protection)."""

    if trace:
        trace.record(
            "pipeline",
            "started",
            {
                "mode": (
                    "stealth"
                    if image_password is None
                    else "maximum_protection"
                )
            },
        )

    # Layer 1: Message encryption
    blob = crypto.encrypt(
        message,
        message_password,
        trace=trace,
    )

    # Stealth mode: Layer 2 only
    if image_password is None:
        stego.embed(
            cover_path,
            blob,
            out_path,
            stego_key,
            trace=trace,
        )

        if trace:
            trace.record("pipeline", "completed")

        return

    # Maximum Protection: Layer 2 + Layer 3
    with tempfile.TemporaryDirectory() as tmp:
        tmp_png = os.path.join(tmp, "stego.png")

        stego.embed(
            cover_path,
            blob,
            tmp_png,
            stego_key,
            trace=trace,
        )

        if trace:
            trace.record(
                "image_encryption",
                "started",
            )

        image_crypto.encrypt_file(
            tmp_png,
            out_path,
            image_password,
        )

        if trace:
            trace.record(
                "image_encryption",
                "completed",
            )

    if trace:
        trace.record("pipeline", "completed")


def recover(
    input_path,
    message_password,
    stego_key,
    image_password=None,
    trace=None,
) -> str:
    """Reverse of protect(). Raises on any wrong secret or modified data."""

    if trace:
        trace.record(
            "recovery_pipeline",
            "started",
            {
                "mode": (
                    "stealth"
                    if image_password is None
                    else "maximum_protection"
                )
            },
        )

    with tempfile.TemporaryDirectory() as tmp:
        png = input_path

        if image_password is not None:
            if trace:
                trace.record(
                    "image_decryption",
                    "started",
                )

            png = os.path.join(tmp, "stego.png")

            image_crypto.decrypt_file(
                input_path,
                png,
                image_password,
            )

            validate_png(png)

            if trace:
                trace.record(
                    "image_decryption",
                    "completed",
                )

        blob = stego.extract(
            png,
            stego_key,
            trace=trace,
        )

        message = crypto.decrypt(
            blob,
            message_password,
        )

        if trace:
            trace.record(
                "recovery_pipeline",
                "completed",
                {"recovered_message_bytes": len(message.encode("utf-8"))},
            )

        return message
