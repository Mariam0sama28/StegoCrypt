"""Generate deterministic primitive comparison evidence using independent libraries."""
import argparse
import hashlib
import hmac
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from stegocrypt.crypto import gcm, kdf  # noqa: E402
from stegocrypt.crypto.aes import AES  # noqa: E402
from stegocrypt.crypto.sha256 import sha256  # noqa: E402

NODE_REFERENCE = """
const crypto = require('node:crypto');
const p = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const buf = s => Buffer.from(s, 'hex');
const c = crypto.createCipheriv(p.mode, buf(p.key), p.mode.endsWith('gcm') ? buf(p.nonce) : null);
c.setAutoPadding(false);
if (p.mode.endsWith('gcm')) c.setAAD(buf(p.aad));
const out = Buffer.concat([c.update(buf(p.data)), c.final()]);
process.stdout.write(Buffer.concat([out, p.mode.endsWith('gcm') ? c.getAuthTag() : Buffer.alloc(0)]).toString('hex'));
"""


def node_reference(mode, key, data, nonce=b"", aad=b""):
    node = shutil.which("node")
    if not node:
        raise FileNotFoundError("Node.js is unavailable")
    params = dict(mode=mode, key=key.hex(), data=data.hex(), nonce=nonce.hex(), aad=aad.hex())
    result = subprocess.run([node, "-e", NODE_REFERENCE], input=json.dumps(params),
                            text=True, capture_output=True, check=True)
    return bytes.fromhex(result.stdout)


def run():
    records = []

    def compare(name, parameters, actual, expected, reference):
        records.append({"test": name, "parameters": parameters, "reference": reference,
                        "actual_hex": actual.hex(), "expected_hex": expected.hex(), "match": actual == expected})

    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 129, 1000):
        data = bytes(i % 251 for i in range(n))
        compare("sha256", {"length": n}, sha256(data), hashlib.sha256(data).digest(), "hashlib.sha256")
    for size in (0, 32, 63, 64, 65, 131):
        key = bytes(i % 256 for i in range(size))
        for data in (b"", b"normal message"):
            compare("hmac", {"key_length": size, "message_length": len(data)},
                    kdf.hmac_sha256(key, data), hmac.new(key, data, hashlib.sha256).digest(), "hmac")
    for iterations in (1, 2, 17):
        for length in (1, 16, 32, 33, 65):
            compare("pbkdf2", {"iterations": iterations, "length": length},
                    kdf.pbkdf2_hmac_sha256(b"password", b"salt", iterations, length),
                    hashlib.pbkdf2_hmac("sha256", b"password", b"salt", iterations, length), "hashlib.pbkdf2_hmac")
    unavailable = []
    try:
        for size in (16, 32):
            key, data = bytes(range(size)), bytes(range(16))
            compare("aes_ecb_block", {"key_length": size}, AES(key).encrypt_block(data),
                    node_reference(f"aes-{size * 8}-ecb", key, data), "Node.js crypto")
        for n in (0, 1, 15, 16, 17, 32, 49):
            key, nonce, aad, data = bytes(range(32)), bytes(range(12)), b"associated data", bytes(range(n))
            compare("aes256_gcm", {"length": n, "aad_length": len(aad)}, gcm.seal(key, nonce, data, aad),
                    node_reference("aes-256-gcm", key, data, nonce, aad), "Node.js crypto")
    except FileNotFoundError:
        unavailable.append("Node.js crypto reference unavailable")
    return {"comparisons": records, "unavailable": unavailable, "all_comparisons_match": all(r["match"] for r in records)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "primitive_comparisons.json")
    args = parser.parse_args()
    result = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{len(result['comparisons'])} comparisons; all match: {result['all_comparisons_match']}")
    if not result["all_comparisons_match"]:
        raise SystemExit(1)
