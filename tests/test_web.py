"""Tests for the Flask front end (routes, validation, error handling)."""
import io
import re

import pytest
from PIL import Image

from web.app import create_app

MSG, PW, KEY, IMGPW = "الرسالة السرية / secret <b>message</b>", "pw-one", "stego-key", "pw-img"


@pytest.fixture
def client(tmp_path):
    app = create_app({"TESTING": True, "STORE_DIR": str(tmp_path / "store")})
    return app.test_client()


def csrf(client, path="/encrypt"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def encrypt(client, cover_path, mode="stealth", **over):
    data = {"csrf_token": csrf(client), "mode": mode, "message": MSG, "message_password": PW,
            "stego_key": KEY, "image_password": IMGPW,
            "cover": (io.BytesIO(open(cover_path, "rb").read()), "cover.png")}
    data.update(over)
    return client.post("/encrypt", data=data, content_type="multipart/form-data")


def download(client, html):
    link = re.search(r'href="(/download/[^"]+)"', html).group(1)
    with client.get(link) as resp:  # closing the response triggers the single-use delete
        return resp.data


def decrypt(client, blob, name, mode, **over):
    data = {"csrf_token": csrf(client, "/decrypt"), "mode": mode, "message_password": PW,
            "stego_key": KEY, "image_password": IMGPW, "file": (io.BytesIO(blob), name)}
    data.update(over)
    return client.post("/decrypt", data=data, content_type="multipart/form-data")


def test_pages_load(client):
    for path in ("/", "/encrypt", "/decrypt"):
        assert client.get(path).status_code == 200


def test_stealth_end_to_end(client, cover):
    r = encrypt(client, cover)
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "PNG image (Stealth mode)" in html and ".png" in html
    blob = download(client, html)
    assert blob.startswith(b"\x89PNG")
    out = decrypt(client, blob, "x.png", "stealth")
    assert out.status_code == 200
    assert "secret &lt;b&gt;message&lt;/b&gt;" in out.get_data(as_text=True)  # escaped


def test_maximum_protection_end_to_end(client, cover):
    html = encrypt(client, cover, "max").get_data(as_text=True)
    assert "Encrypted container" in html
    blob = download(client, html)
    assert not blob.startswith(b"\x89PNG")
    out = decrypt(client, blob, "x.enc", "max")
    assert "الرسالة السرية" in out.get_data(as_text=True)


def test_download_is_single_use(client, cover):
    html = encrypt(client, cover).get_data(as_text=True)
    link = re.search(r'href="(/download/[^"]+)"', html).group(1)
    with client.get(link) as first:
        assert first.status_code == 200
    with client.get(link) as second:
        assert second.status_code == 404
    assert client.get("/download/not-a-token").status_code == 404


def test_wrong_passwords_and_keys(client, cover):
    stealth = download(client, encrypt(client, cover).get_data(as_text=True))
    maxed = download(client, encrypt(client, cover, "max").get_data(as_text=True))
    cases = [(stealth, "a.png", "stealth", {"message_password": "WRONG"}),
             (stealth, "a.png", "stealth", {"stego_key": "WRONG"}),
             (maxed, "a.enc", "max", {"image_password": "WRONG"}),
             (maxed, "a.enc", "max", {"message_password": "WRONG"}),
             (maxed, "a.enc", "max", {"stego_key": "WRONG"})]
    for blob, name, mode, over in cases:
        r = decrypt(client, blob, name, mode, **over)
        text = r.get_data(as_text=True)
        assert r.status_code == 400 and "could not be recovered" in text
        assert "Traceback" not in text and "secret" not in text.lower().replace("secrets", "")


def test_invalid_and_corrupted_files(client, cover):
    r = decrypt(client, b"this is not an image", "fake.png", "stealth")
    assert r.status_code == 400 and "not a PNG" in r.get_data(as_text=True)
    maxed = bytearray(download(client, encrypt(client, cover, "max").get_data(as_text=True)))
    maxed[len(maxed) // 2] ^= 1
    r = decrypt(client, bytes(maxed), "a.enc", "max")
    assert r.status_code == 400 and "could not be recovered" in r.get_data(as_text=True)
    r = decrypt(client, b"tiny", "a.enc", "max")
    assert r.status_code == 400


def test_encrypt_validation(client, cover, tmp_path):
    assert encrypt(client, cover, message="  ").status_code == 400
    assert encrypt(client, cover, mode="max", image_password="").status_code == 400
    assert encrypt(client, cover, mode="bogus").status_code == 400
    assert encrypt(client, cover, message="x" * 3000).status_code == 400  # exceeds capacity
    jpeg = io.BytesIO()
    Image.open(cover).convert("RGB").save(jpeg, "JPEG")
    r = encrypt(client, cover, cover=(io.BytesIO(jpeg.getvalue()), "c.jpg"))
    assert r.status_code == 400 and "not a PNG" in r.get_data(as_text=True)


def test_csrf_required(client, cover):
    r = encrypt(client, cover, csrf_token="forged")
    assert r.status_code == 400 and "session expired" in r.get_data(as_text=True)


def test_passwords_not_echoed_and_no_cache(client, cover):
    r = encrypt(client, cover, message_password="UNIQUE-PW-123", message="")
    assert b"UNIQUE-PW-123" not in r.data
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
