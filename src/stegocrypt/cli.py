"""Command line interface:  stegocrypt send | receive"""
import argparse
import getpass
import os
import sys
import tempfile

from . import crypto, image_crypto, stego


def _ask(label: str, given):
    return given if given else getpass.getpass(f"{label}: ")


def cmd_send(a):
    msg_pw = _ask("Message password", None)
    key = _ask("Stego key", None)
    if a.stealth:
        stego.embed(a.cover, crypto.encrypt(a.message, msg_pw), a.out, key)
        print(f"[stealth] looks like a normal image: {a.out}")
        return
    img_pw = _ask("Image password", None)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_png = os.path.join(tmp, "stego.png")
        stego.embed(a.cover, crypto.encrypt(a.message, msg_pw), tmp_png, key)
        image_crypto.encrypt_file(tmp_png, a.out, img_pw)
    print(f"[max protection] encrypted container: {a.out}")


def cmd_receive(a):
    img_pw = None if a.stealth else _ask("Image password", None)
    msg_pw = _ask("Message password", None)
    key = _ask("Stego key", None)
    with tempfile.TemporaryDirectory() as tmp:
        png = a.input
        if not a.stealth:
            png = os.path.join(tmp, "stego.png")
            image_crypto.decrypt_file(a.input, png, img_pw)
        print(crypto.decrypt(stego.extract(png, key), msg_pw))


def main(argv=None):
    p = argparse.ArgumentParser(prog="stegocrypt")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("send", help="encrypt, hide and (optionally) encrypt image")
    s.add_argument("--cover", required=True, help="cover image")
    s.add_argument("--out", required=True, help="output file")
    s.add_argument("--message", required=True)
    s.add_argument("--stealth", action="store_true",
                   help="skip layer 3; output is a normal-looking PNG")
    s.set_defaults(fn=cmd_send)

    r = sub.add_parser("receive", help="recover the hidden message")
    r.add_argument("--input", required=True)
    r.add_argument("--stealth", action="store_true")
    r.set_defaults(fn=cmd_receive)

    args = p.parse_args(argv)
    try:
        args.fn(args)
    except Exception as e:  # keep errors short for end users
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
