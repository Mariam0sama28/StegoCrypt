"""Run independent StegoCrypt stages. Run with python -m benchmarks.benchmark."""
import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import numpy as np
import PIL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from stegocrypt import crypto, image_crypto, stego  # noqa: E402
from stegocrypt.crypto import gcm, kdf  # noqa: E402
from .helpers import (RAW_FIELDS, SUMMARY_FIELDS, STAGES, capacity_reason, configurations,
                      make_cover, make_payload, rss_reader, run_repetitions, summarize,
                      utc_now, write_csv)

WARMUPS = 3
REPETITIONS = 30
PASSWORD = "benchmark-message-password"
POSITION_KEY = "benchmark-position-key"
IMAGE_PASSWORD = "benchmark-image-password"


def require_equal(actual, expected):
    if actual != expected:
        raise AssertionError("Recovered data differs from the original")


def unique_nonce(used):
    while True:
        nonce = os.urandom(12)
        if nonce not in used:
            used.add(nonce)
            return nonce


def stage_operations(folder, config):
    """Prepare valid inputs once. Return per-stage preparation and validation functions."""
    width, height, size = (config[k] for k in ("image_width", "image_height", "payload_bytes"))
    cover, stego_input, container_input = (folder / n for n in ("cover.png", "input.png", "input.enc"))
    embed_output, enc_output, dec_output = (folder / n for n in ("embed.png", "output.enc", "output.png"))
    make_cover(cover, width, height)
    payload = make_payload(size)
    blob = crypto.encrypt_bytes(payload, PASSWORD)
    stego.embed(cover, blob, stego_input, POSITION_KEY)
    image_crypto.encrypt_file(stego_input, container_input, IMAGE_PASSWORD)
    original_image = stego_input.read_bytes()

    salt = os.urandom(16)
    key = kdf.derive_key(PASSWORD, salt)
    expected_key = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, kdf.ITERATIONS, 32)
    used_nonces = set()
    decrypt_nonce = unique_nonce(used_nonces)
    ciphertext = gcm.seal(key, decrypt_nonce, payload)

    def prepare_encrypt():
        nonce = unique_nonce(used_nonces)
        return lambda: (nonce, gcm.seal(key, nonce, payload))

    def check_encrypt(result):
        nonce, encrypted = result
        require_equal(gcm.open_(key, nonce, encrypted), payload)

    def embed():
        stego.embed(cover, blob, embed_output, POSITION_KEY)
        return embed_output

    def encrypt_container():
        image_crypto.encrypt_file(stego_input, enc_output, IMAGE_PASSWORD)
        return enc_output

    def decrypt_container():
        image_crypto.decrypt_file(container_input, dec_output, IMAGE_PASSWORD)
        return dec_output

    def check_embedding(path):
        require_equal(stego.extract(path, POSITION_KEY), blob)

    def check_container(path):
        # Authentication and recovery are outside the timed encryption stage.
        verify = folder / "verify.png"
        image_crypto.decrypt_file(path, verify, IMAGE_PASSWORD)
        require_equal(verify.read_bytes(), original_image)

    return {
        "pbkdf2": (lambda: lambda: kdf.derive_key(PASSWORD, salt), lambda r: require_equal(r, expected_key)),
        "gcm_encrypt": (prepare_encrypt, check_encrypt),
        "gcm_decrypt": (lambda: lambda: gcm.open_(key, decrypt_nonce, ciphertext),
                        lambda r: require_equal(r, payload)),
        "lsb_embed": (lambda: embed, check_embedding),
        "lsb_extract": (lambda: lambda: stego.extract(stego_input, POSITION_KEY),
                        lambda r: require_equal(r, blob)),
        "container_encrypt": (lambda: encrypt_container, check_container),
        "container_decrypt": (lambda: decrypt_container,
                              lambda path: require_equal(path.read_bytes(), original_image)),
    }


def optional_version(package):
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def total_memory():
    try:
        import psutil
        return int(psutil.virtual_memory().total)
    except ImportError:
        pass
    if os.name == "nt":
        import ctypes
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (n, ctypes.c_ulonglong) for n in ("total_phys", "avail_phys", "total_page",
                    "avail_page", "total_virtual", "avail_virtual", "avail_extended")]
        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.total_phys)
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, OSError, ValueError):
        return None


def git_commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def metadata(iterations):
    return {
        "python_version": sys.version, "operating_system": platform.platform(),
        "cpu": platform.processor() or os.environ.get("PROCESSOR_IDENTIFIER") or platform.machine() or None,
        "total_system_memory_bytes": total_memory(), "numpy_version": np.__version__,
        "pillow_version": PIL.__version__, "cryptography_version": optional_version("cryptography"),
        "git_commit": git_commit(), "project_kdf_iterations": kdf.ITERATIONS,
        "benchmark_kdf_iterations": iterations, "image_dimensions": [256, 512, 1024],
        "payload_sizes_bytes": [100, 1024, 10240], "warmup_count": WARMUPS,
        "measured_repetitions": REPETITIONS, "stages": list(STAGES),
        "timing_method": "time.perf_counter_ns around the operation only",
        "memory_method": "Sampled process RSS every 2 ms; peak/current are nonnegative increases over pre-operation RSS",
        "percentile_method": "NumPy percentile method=linear, successful runs only",
        "limitations": [
            "RSS is process-wide, sampled and allocator-dependent; short peaks may be missed.",
            "Sampling runs concurrently and can affect timings.",
            "GCM uses pre-derived keys and fresh random nonces; container and LSB APIs include KDF.",
            "Any KDF override applies only inside this benchmark process.",
            "Image file sizes depend on the deterministic cover pattern and PNG compression.",
        ],
    }


def run(output, iterations=None, config_index=None):
    if iterations is None:
        iterations = kdf.ITERATIONS
    if iterations < 1:
        raise ValueError("KDF iterations must be positive")
    output.mkdir(parents=True, exist_ok=True)
    info = metadata(iterations)
    info.update(start_timestamp=utc_now(), end_timestamp=None, status="running", issues=[])
    rows = []
    read_rss = rss_reader()

    def save():
        write_csv(output / "benchmark_raw.csv", RAW_FIELDS, rows)
        write_csv(output / "benchmark_summary.csv", SUMMARY_FIELDS, summarize(rows))
        (output / "benchmark_metadata.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")

    try:
        # The override is process-local and restored even on failure.
        with patch.object(kdf, "ITERATIONS", iterations), tempfile.TemporaryDirectory() as temp:
            selected = list(enumerate(configurations()))
            if config_index is not None:
                selected = [selected[config_index]]
                info["configuration_indices"] = [config_index]
            for index, config in selected:
                reason = capacity_reason(config["image_width"], config["image_height"], config["payload_bytes"])
                folder = Path(temp) / str(index)
                folder.mkdir()
                try:
                    operations = None if reason else stage_operations(folder, config)
                except Exception as exc:
                    reason = f"Setup failed: {type(exc).__name__}: {exc}"
                    operations = None
                for stage in STAGES:
                    base = dict(config, stage=stage)
                    if reason:
                        status = "skipped" if reason.startswith("Encrypted payload") else "failed"
                        rows.append(dict(base, timestamp=utc_now(), status=status, error=reason))
                        info["issues"].append(dict(base, status=status, reason=reason))
                        continue
                    prepare, validate = operations[stage]
                    measured, errors = run_repetitions(prepare, validate, WARMUPS, REPETITIONS, read_rss, base)
                    rows.extend(measured)
                    if errors:
                        info["issues"].append(dict(base, status="warmup_failed", errors=errors))
                save()
                print(f"Completed {config['image_width']}×{config['image_height']} / "
                      f"{config['payload_bytes']} bytes", flush=True)
        info["status"] = "completed" if all(r["status"] == "success" for r in rows) else "completed_with_issues"
    except BaseException:
        info["status"] = "interrupted"
        raise
    finally:
        info["end_timestamp"] = utc_now()
        save()
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument("--kdf-iterations", type=int, default=None,
                        help="Benchmark-process-only override; default is the application's setting")
    parser.add_argument("--config-index", type=int, choices=range(9), default=None,
                        help="Run one configuration by index")
    args = parser.parse_args()
    info = run(args.output, args.kdf_iterations, args.config_index)
    if info["status"] != "completed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
