# Architecture

## Send
1. `crypto.encrypt(message, message_password)` -> blob `[salt 16B][nonce 12B][ciphertext+tag]`
   (key = PBKDF2-HMAC-SHA256(password, salt), 256 bit; all primitives written from scratch).
2. `stego.embed(cover, blob, out, stego_key)`: payload `[4B length][blob]` is written into
   the LSB of RGB values; positions come from a Fisher-Yates shuffle driven by a SHA-256 counter stream seeded with PBKDF2(stego_key).
3. `image_crypto.encrypt_file(png, out, image_password)` (skipped in stealth mode).

## Receive
Reverse order: decrypt file -> extract bits -> decrypt message.

## Design decisions
- GCM gives confidentiality and integrity; any modified byte raises `InvalidTag`.
- Fresh random salt and nonce per encryption (no (key, nonce) reuse).
- Separate secrets per layer so one leak does not break the others.
- PNG only (lossless).
