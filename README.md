# StegoCrypt

A three-layer message protection system (university cryptography project).

```
message -> [1] AES-256-GCM -> [2] LSB steganography -> [3] encrypted image container
```

| Layer | What it does | Protects against |
|---|---|---|
| 1. AES-256-GCM (+ PBKDF2), **from scratch** | Encrypts and authenticates the message | Reading or modifying the content |
| 2. LSB steganography | Hides the ciphertext in pixel LSBs at key-dependent random positions | Anyone noticing a message exists |
| 3. Image encryption | Encrypts the whole PNG with AES-256-GCM | Inspecting or editing the carrier image |

Three independent secrets are used: **message password**, **stego key**, **image password**.

## No crypto libraries
All of layer 1 is implemented from the mathematics, in `src/stegocrypt/crypto/`:

| File | Implements |
|---|---|
| `sha256.py` | SHA-256 (constants computed from cube/square roots of primes) |
| `kdf.py` | HMAC-SHA256 and PBKDF2 |
| `aes.py` | AES-128/192/256 over GF(2^8) (S-box computed from field inverses) |
| `gcm.py` | GCM: CTR mode + GHASH over GF(2^128) |

Only `os.urandom` (OS randomness) is used for salts and nonces; `numpy` and `Pillow` are used
for pixel I/O only. Every primitive is tested against official standard test vectors
(`tests/test_primitives.py`) and was cross-checked against reference libraries.
See `docs/math.md` for the math.

## Two modes
- **Stealth** (`--stealth`): output is a normal-looking PNG (layers 1 + 2).
- **Maximum protection** (default): output is an encrypted container (layers 1 + 2 + 3). It looks like random data, so it reveals that *something* is hidden.

## Install
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,web]"
```

## Usage
```bash
stegocrypt send --cover examples/cover.png --out secret.enc --message "hello"
stegocrypt receive --input secret.enc

stegocrypt send --cover examples/cover.png --out stego.png --message "hello" --stealth
stegocrypt receive --input stego.png --stealth
```
Passwords are asked interactively (never put them on the command line).
Quick demo: `python examples/demo.py`

## Web interface (Flask)

A vintage-styled website on top of the same code. It calls the existing functions through a thin adapter
(`web/service.py`); no cryptography lives in the web layer.

```bash
pip install -r requirements.txt
pip install -e .                 # optional; web/app.py also finds ./src by itself
python -m flask --app web.app run --debug
```
Open **http://127.0.0.1:5000**. (Use `--debug` only on your own machine.)

### How to use it
- **Stealth mode** (Encrypt & Hide page): enter the message, upload a **PNG** cover image, choose the
  message password and the steganography key, pick *Stealth*. You download a normal-looking PNG.
- **Maximum Protection mode**: same, plus an image password. You download an encrypted `.enc` file.
- **Extract & Decrypt page**: upload the PNG (Stealth) or the `.enc` file (Maximum Protection), pick the
  matching option, and enter the key and passwords. The message is shown only if every check passes.

Files are exactly the same formats as the command line produces, so CLI and web are interchangeable.

### Web behaviour and limits
- Cover images must be real PNGs (JPEG is refused, not silently converted), up to about 1 megapixel;
  uploads are limited to 8 MB; messages to 4,000 characters. The output PNG is RGB (no transparency).
- Results are kept in a temporary folder with an unguessable name, can be downloaded **once**, and expire
  after 15 minutes. Secret messages are never written to disk by the web layer; uploads are processed in a
  private temporary folder that is deleted afterwards.
- Passwords travel in POST bodies only, are never logged or echoed back, and error pages never show
  internal exceptions. Forms are CSRF-protected; responses are `no-store`, with a strict CSP.
- The hand-written ciphers are slow (about 5 s per operation), so the page shows a busy message.
- **The website adds no cryptographic security.** The server sees your secrets while it works. Run it
  locally; if you ever deploy it, use HTTPS and set `STEGOCRYPT_SECRET_KEY`. It is an educational project.

### Web architecture
```
web/app.py        Flask routes, validation, CSRF, temp files, error pages
web/service.py    adapter: calls stegocrypt.crypto / stego / image_crypto (same order as the CLI)
web/templates/    base, index, encrypt, decrypt, error
web/static/       css/style.css, js/main.js, images/ (cipher-disc emblem, paper texture)
tests/test_web.py end-to-end route tests;  tests/test_cli.py keeps the CLI covered
```

## Tests and attack simulation
```bash
pytest -v
python attacks/wrong_key.py
python attacks/tamper.py
python attacks/jpeg_compression.py
python attacks/detection_analysis.py   # PSNR, histograms, chi-square -> results/
```

## Known limitations
- Output must stay **PNG**; JPEG compression destroys the hidden bits.
- LSB replacement is detectable by strong steganalysis (e.g. RS analysis). Layer 1 still keeps the content secret.
- Pure Python is slow: PBKDF2 uses 5,000 iterations by default (`crypto/kdf.py`); real systems use 600,000+.
- Educational project: homemade crypto is not audited and not for real-world use (not constant-time).

## Project layout
See `docs/architecture.md`, `docs/threat_model.md` and `docs/report.md`.
