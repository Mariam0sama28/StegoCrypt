"""Layer 3: encrypt the whole image file (AES-256-GCM, separate password)."""
from .crypto import decrypt_bytes, encrypt_bytes


def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as f:
        data = f.read()
    with open(out_path, "wb") as f:
        f.write(encrypt_bytes(data, password))


def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as f:
        blob = f.read()
    with open(out_path, "wb") as f:
        f.write(decrypt_bytes(blob, password))
