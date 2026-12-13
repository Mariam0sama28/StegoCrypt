from stegocrypt import crypto, image_crypto, stego


def test_full_pipeline(cover, tmp_path):
    png, enc, back = (str(tmp_path / n) for n in ("s.png", "s.enc", "b.png"))
    stego.embed(cover, crypto.encrypt("الرسالة الحقيقية", "p1"), png, "k")
    image_crypto.encrypt_file(png, enc, "p2")

    image_crypto.decrypt_file(enc, back, "p2")
    assert crypto.decrypt(stego.extract(back, "k"), "p1") == "الرسالة الحقيقية"
