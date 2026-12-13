import pytest
from stegocrypt.crypto import AuthenticationError

from stegocrypt.image_crypto import decrypt_file, encrypt_file


def test_roundtrip_and_tamper(cover, tmp_path):
    enc, dec = str(tmp_path / "a.enc"), str(tmp_path / "a.png")
    encrypt_file(cover, enc, "pw")
    decrypt_file(enc, dec, "pw")
    assert open(cover, "rb").read() == open(dec, "rb").read()

    raw = bytearray(open(enc, "rb").read())
    raw[40] ^= 1
    open(enc, "wb").write(bytes(raw))
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, dec, "pw")
