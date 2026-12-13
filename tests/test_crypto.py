import pytest

from stegocrypt.crypto import AuthenticationError, decrypt, encrypt


def test_roundtrip():
    assert decrypt(encrypt("رسالة سرية", "pw"), "pw") == "رسالة سرية"


def test_wrong_password():
    with pytest.raises(AuthenticationError):
        decrypt(encrypt("hello", "right"), "wrong")


def test_tampering_detected():
    blob = bytearray(encrypt("hello", "pw"))
    blob[-1] ^= 1
    with pytest.raises(AuthenticationError):
        decrypt(bytes(blob), "pw")


def test_randomized_output():
    assert encrypt("hello", "pw") != encrypt("hello", "pw")


def test_overhead_is_44_bytes():
    assert len(encrypt("hello", "pw")) == len("hello") + 44
