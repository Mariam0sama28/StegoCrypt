"""Layer 1: authenticated encryption built from first principles (no crypto libraries).

SHA-256 -> HMAC -> PBKDF2 (key derivation) -> AES-256 -> GCM (CTR + GHASH).
The only external input is os.urandom for random salts/nonces.

Blob layout:  [ salt 16B ][ nonce 12B ][ ciphertext + 16B tag ]
"""
import os

from . import kdf
from .gcm import AuthenticationError, open_, seal

SALT_LEN = 16
NONCE_LEN = 12
__all__ = ["encrypt", "decrypt", "encrypt_bytes", "decrypt_bytes", "AuthenticationError", "kdf"]


def encrypt_bytes(data, password, trace=None):
    """Encrypt bytes and optionally record execution events."""

    if trace:
        trace.record(
            "message_encryption",
            "started",
            {"input_bytes": len(data)},
        )

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)

    if trace:
        trace.record(
            "key_derivation",
            "started",
            {"salt_bytes": len(salt)},
        )

    key = kdf.derive_key(password, salt)

    if trace:
        trace.record("key_derivation", "completed")

        trace.record(
            "aes_gcm",
            "started",
            {"input_bytes": len(data)},
        )

    encrypted = seal(key, nonce, data)

    if trace:
        trace.record(
            "aes_gcm",
            "completed",
            {"encrypted_bytes": len(encrypted)},
        )

    result = salt + nonce + encrypted

    if trace:
        trace.record(
            "message_encryption",
            "completed",
            {"output_bytes": len(result)},
        )

    return result

def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < SALT_LEN + NONCE_LEN + 16:
        raise ValueError("blob too short")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:SALT_LEN + NONCE_LEN]
    return open_(kdf.derive_key(password, salt), nonce, blob[SALT_LEN + NONCE_LEN:])

def encrypt(message: str, password: str, trace=None) -> bytes:
    return encrypt_bytes(
        message.encode("utf-8"),
        password,
        trace=trace,
    )


def decrypt(blob: bytes, password: str) -> str:
    return decrypt_bytes(blob, password).decode("utf-8")
