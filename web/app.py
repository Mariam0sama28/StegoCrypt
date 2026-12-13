"""Flask front end for StegoCrypt. Routes only: all crypto goes through web/service.py."""
import io
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

try:
    import stegocrypt  # noqa: F401  (installed with `pip install -e .`)
except ImportError:  # running straight from a checkout
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from flask import Flask, abort, render_template, request, send_file, session
from werkzeug.exceptions import HTTPException

from . import service
from .service import ServiceError

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
TTL_SECONDS = 15 * 60
MAX_SECRET_LEN = 256
MAX_MESSAGE_CHARS = 4000
EXT = {"stealth": ".png", "max": ".enc"}
GENERIC_FAIL = ("The message could not be recovered. Check the file, the passwords and the "
                "steganography key, or the file may have been modified or damaged.")
CSRF_FAIL = "Your session expired. Please try again."


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("STEGOCRYPT_SECRET_KEY") or os.urandom(32),
        MAX_CONTENT_LENGTH=8 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        STORE_DIR=str(Path(tempfile.gettempdir()) / "stegocrypt_web"),
    )
    if config:
        app.config.update(config)

    # ---------- helpers ----------
    def store() -> Path:
        p = Path(app.config["STORE_DIR"])
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        now = time.time()
        for f in p.iterdir():  # expire old results
            try:
                if f.is_file() and now - f.stat().st_mtime > TTL_SECONDS:
                    f.unlink()
            except OSError:
                pass
        return p

    def csrf_ok() -> bool:
        sent, real = request.form.get("csrf_token", ""), session.get("csrf", "")
        return bool(real) and secrets.compare_digest(sent, real)

    def check_secrets(errors, mode):
        for name, label in (("message_password", "Message password"),
                            ("stego_key", "Steganography key")):
            v = request.form.get(name, "")
            if not v:
                errors.append(f"{label} is required.")
            elif len(v) > MAX_SECRET_LEN:
                errors.append(f"{label} is too long.")
        if mode == "max":
            v = request.form.get("image_password", "")
            if not v:
                errors.append("Image password is required in Maximum Protection mode.")
            elif len(v) > MAX_SECRET_LEN:
                errors.append("Image password is too long.")

    @app.context_processor
    def inject_csrf():
        session.setdefault("csrf", secrets.token_urlsafe(32))
        return {"csrf_token": session["csrf"]}

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------- pages ----------
    @app.get("/")
    def index():
        return render_template("index.html")

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt_page():
        if request.method == "GET":
            return render_template("encrypt.html", mode="stealth")
        errors = []
        mode = request.form.get("mode", "")
        if not csrf_ok():
            errors.append(CSRF_FAIL)
        if mode not in EXT:
            errors.append("Choose a protection mode.")
        message = request.form.get("message", "")
        if not message.strip():
            errors.append("The secret message is required.")
        elif len(message) > MAX_MESSAGE_CHARS:
            errors.append(f"The message is limited to {MAX_MESSAGE_CHARS} characters.")
        check_secrets(errors, mode)
        cover = request.files.get("cover")
        if cover is None or not cover.filename:
            errors.append("Upload a PNG cover image.")
        if errors:
            return render_template("encrypt.html", errors=errors, mode=mode or "stealth"), 400

        work = tempfile.mkdtemp(prefix="stegocrypt_")
        token = secrets.token_urlsafe(16)
        out = store() / f"{token}{EXT[mode]}"
        try:
            cover_path = os.path.join(work, "cover.png")
            cover.save(cover_path)
            service.validate_png(cover_path)
            service.check_capacity(cover_path, message)
            service.protect(cover_path, message, request.form["message_password"],
                            request.form["stego_key"], str(out),
                            request.form["image_password"] if mode == "max" else None)
            result = {"token": token, "mode": mode, "size": out.stat().st_size,
                      "filename": f"stegocrypt-{token[:8]}{EXT[mode]}"}
            return render_template("encrypt.html", result=result, mode=mode)
        except Exception as e:
            out.unlink(missing_ok=True)
            if isinstance(e, ServiceError):
                errors.append(str(e))
            else:
                app.logger.warning("encrypt failed: %s", type(e).__name__)
                errors.append("The image could not be processed. Try a different PNG image.")
            return render_template("encrypt.html", errors=errors, mode=mode), 400
        finally:
            shutil.rmtree(work, ignore_errors=True)

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt_page():
        if request.method == "GET":
            return render_template("decrypt.html", mode="stealth")
        errors = []
        mode = request.form.get("mode", "")
        if not csrf_ok():
            errors.append(CSRF_FAIL)
        if mode not in EXT:
            errors.append("Choose the kind of file you are uploading.")
        check_secrets(errors, mode)
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            errors.append("Upload the protected file.")
        if errors:
            return render_template("decrypt.html", errors=errors, mode=mode or "stealth"), 400

        work = tempfile.mkdtemp(prefix="stegocrypt_")
        try:
            path = os.path.join(work, "input.bin")
            upload.save(path)
            if mode == "stealth":
                service.validate_png(path)
            message = service.recover(path, request.form["message_password"],
                                      request.form["stego_key"],
                                      request.form["image_password"] if mode == "max" else None)
            return render_template("decrypt.html", recovered=message, mode=mode)
        except ServiceError as e:
            errors.append(str(e))
        except Exception as e:  # wrong secret, modified data, garbage: never show details
            app.logger.info("decrypt failed: %s", type(e).__name__)
            errors.append(GENERIC_FAIL)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return render_template("decrypt.html", errors=errors, mode=mode), 400

    @app.get("/download/<token>")
    def download(token):
        if not TOKEN_RE.match(token):
            abort(404)
        base = store()
        for ext, mime in ((".png", "image/png"), (".enc", "application/octet-stream")):
            path = base / f"{token}{ext}"
            try:
                data = path.read_bytes()
                path.unlink()  # single use: deleted before it is sent
            except FileNotFoundError:
                continue
            return send_file(io.BytesIO(data), mimetype=mime, as_attachment=True,
                             download_name=f"stegocrypt-{token[:8]}{ext}")
        abort(404)

    # ---------- errors (never leak internals) ----------
    texts = {404: "That page or file does not exist (download links work once and expire).",
             405: "That action is not allowed here.",
             413: "The upload is too large (maximum 8 MB)."}

    @app.errorhandler(HTTPException)
    def http_error(e):
        return render_template("error.html", code=e.code,
                               text=texts.get(e.code, "The request could not be processed.")), e.code

    @app.errorhandler(Exception)
    def unexpected(e):
        app.logger.error("unexpected error: %s", type(e).__name__)
        return render_template("error.html", code=500, text="Something went wrong on our side."), 500

    return app
