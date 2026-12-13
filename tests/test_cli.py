"""The original command line interface must keep working."""
import contextlib
import io
from unittest import mock

from stegocrypt import cli


def run(argv, secrets):
    out = io.StringIO()
    with mock.patch("stegocrypt.cli.getpass.getpass", side_effect=secrets), contextlib.redirect_stdout(out):
        code = cli.main(argv)
    return code, out.getvalue()


def test_cli_maximum_protection(cover, tmp_path):
    enc = str(tmp_path / "s.enc")
    assert run(["send", "--cover", cover, "--out", enc, "--message", "hello cli"], ["p1", "k", "p2"])[0] == 0
    code, out = run(["receive", "--input", enc], ["p2", "p1", "k"])
    assert code == 0 and out.strip() == "hello cli"


def test_cli_stealth(cover, tmp_path):
    png = str(tmp_path / "s.png")
    assert run(["send", "--cover", cover, "--out", png, "--message", "hi", "--stealth"], ["p1", "k"])[0] == 0
    code, out = run(["receive", "--input", png, "--stealth"], ["p1", "k"])
    assert code == 0 and out.strip() == "hi"


def test_cli_and_web_files_are_compatible(cover, tmp_path):
    """A file made by the CLI can be opened through the web adapter (same formats)."""
    from web import service
    png = str(tmp_path / "s.png")
    run(["send", "--cover", cover, "--out", png, "--message", "same format", "--stealth"], ["p1", "k"])
    assert service.recover(png, "p1", "k") == "same format"
