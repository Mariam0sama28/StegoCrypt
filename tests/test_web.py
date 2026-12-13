
"""Tests for the Flask front end (routes, validation, error handling)."""
import io

import pytest
from PIL import Image

from web.app import create_app

MSG, PW, KEY, IMGPW = "الرسالة السرية / secret <b>message</b>", "pw-one", "stego-key", "pw-img"


@pytest.fixture
def client():
    app = create_app({"TESTING": True})
    return app.test_client()


def csrf(client, path="/encrypt"):
    html = client.get(path).get_data(as_text=True)
    import re
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def encrypt(client, cover_path, mode="stealth", **over):
    with open(cover_path, "rb") as f:
        cover_data = f.read()

    data = {
        "csrf_token": csrf(client),
        "mode": mode,
        "message": MSG,
        "message_password": PW,
        "stego_key": KEY,
        "image_password": IMGPW,
        "cover": (io.BytesIO(cover_data), "cover.png")
    }
    data.update(over)
    return client.post("/encrypt", data=data, content_type="multipart/form-data")


def decrypt(client, blob, name, mode, **over):
    data = {
        "csrf_token": csrf(client, "/decrypt"),
        "mode": mode,
        "message_password": PW,
        "stego_key": KEY,
        "image_password": IMGPW,
        "file": (io.BytesIO(blob), name)
    }
    data.update(over)
    return client.post("/decrypt", data=data, content_type="multipart/form-data")


def test_pages_load(client):
    for path in ("/", "/encrypt", "/decrypt"):
        assert client.get(path).status_code == 200


def test_stealth_end_to_end(client, cover):
    r = encrypt(client, cover)

    assert r.status_code == 200
    assert r.mimetype == "image/png"
    assert "attachment" in r.headers["Content-Disposition"]

    blob = r.data
    assert blob.startswith(b"\x89PNG")

    out = decrypt(client, blob, "x.png", "stealth")
    assert out.status_code == 200
    assert "secret &lt;b&gt;message&lt;/b&gt;" in out.get_data(as_text=True)


def test_maximum_protection_end_to_end(client, cover):
    r = encrypt(client, cover, "max")

    assert r.status_code == 200
    assert r.mimetype == "application/octet-stream"
    assert "attachment" in r.headers["Content-Disposition"]

    blob = r.data
    assert not blob.startswith(b"\x89PNG")

    out = decrypt(client, blob, "x.enc", "max")
    assert out.status_code == 200
    assert "الرسالة السرية" in out.get_data(as_text=True)


def test_encrypt_returns_file_directly(client, cover):
    r = encrypt(client, cover)

    assert r.status_code == 200
    assert r.data.startswith(b"\x89PNG")
    assert client.get("/download/not-a-token").status_code == 404


def test_wrong_passwords_and_keys(client, cover):
    stealth = encrypt(client, cover).data
    maxed = encrypt(client, cover, "max").data

    cases = [
        (stealth, "a.png", "stealth", {"message_password": "WRONG"}),
        (stealth, "a.png", "stealth", {"stego_key": "WRONG"}),
        (maxed, "a.enc", "max", {"image_password": "WRONG"}),
        (maxed, "a.enc", "max", {"message_password": "WRONG"}),
        (maxed, "a.enc", "max", {"stego_key": "WRONG"})
    ]

    for blob, name, mode, over in cases:
        r = decrypt(client, blob, name, mode, **over)
        text = r.get_data(as_text=True)

        assert r.status_code == 400
        assert "could not be recovered" in text
        assert "Traceback" not in text
        assert "secret" not in text.lower().replace("secrets", "")


def test_invalid_and_corrupted_files(client, cover):
    r = decrypt(client, b"this is not an image", "fake.png", "stealth")
    assert r.status_code == 400
    assert "not a PNG" in r.get_data(as_text=True)

    maxed = bytearray(encrypt(client, cover, "max").data)
    maxed[len(maxed) // 2] ^= 1

    r = decrypt(client, bytes(maxed), "a.enc", "max")
    assert r.status_code == 400
    assert "could not be recovered" in r.get_data(as_text=True)

    r = decrypt(client, b"tiny", "a.enc", "max")
    assert r.status_code == 400


def test_encrypt_validation(client, cover):
    assert encrypt(client, cover, message="  ").status_code == 400
    assert encrypt(client, cover, mode="max", image_password="").status_code == 400
    assert encrypt(client, cover, mode="bogus").status_code == 400
    assert encrypt(client, cover, message="x" * 3000).status_code == 400

    jpeg = io.BytesIO()
    Image.open(cover).convert("RGB").save(jpeg, "JPEG")

    r = encrypt(client, cover, cover=(io.BytesIO(jpeg.getvalue()), "c.jpg"))
    assert r.status_code == 400
    assert "not a PNG" in r.get_data(as_text=True)


def test_csrf_required(client, cover):
    r = encrypt(client, cover, csrf_token="forged")
    assert r.status_code == 400
    assert "session expired" in r.get_data(as_text=True)


def test_passwords_not_echoed_and_no_cache(client, cover):
    r = encrypt(client, cover, message_password="UNIQUE-PW-123", message="")

    assert b"UNIQUE-PW-123" not in r.data
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
