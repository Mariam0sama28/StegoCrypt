"""Measurement, configuration and output helpers for the benchmark."""
import csv
import ctypes
import os
import platform
import threading
import time
from datetime import datetime, timezone

import numpy as np

IMAGE_SIZES = (("small", 256), ("medium", 512), ("large", 1024))
PAYLOAD_SIZES = (("small", 100), ("medium", 1024), ("large", 10240))
STAGES = ("pbkdf2", "gcm_encrypt", "gcm_decrypt", "lsb_embed", "lsb_extract",
          "container_encrypt", "container_decrypt")
RAW_FIELDS = ("timestamp", "image_width", "image_height", "image_size_label",
              "payload_bytes", "payload_size_label", "stage", "repetition",
              "elapsed_ns", "elapsed_ms", "peak_memory_bytes", "current_memory_bytes",
              "status", "error", "baseline_rss_bytes", "peak_rss_bytes", "current_rss_bytes")
SUMMARY_FIELDS = ("image_width", "image_height", "payload_bytes", "stage",
                  "successful_runs", "failed_runs", "skipped_runs", "median_ms", "p95_ms",
                  "median_peak_memory_bytes", "p95_peak_memory_bytes")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def configurations():
    return [{"image_width": n, "image_height": n, "image_size_label": label,
             "payload_bytes": size, "payload_size_label": size_label}
            for label, n in IMAGE_SIZES for size_label, size in PAYLOAD_SIZES]


def capacity_reason(width, height, payload_bytes, overhead=44):
    # The encrypted message includes a 16-byte salt, 12-byte nonce and 16-byte tag.
    available = max(0, (width * height * 3 - 32) // 8)
    needed = payload_bytes + overhead
    if width * height * 3 < 32 or needed > available:
        return f"Encrypted payload needs {needed} bytes; image capacity is {available} bytes"
    return None


def make_cover(path, width, height):
    # A deterministic, compressible RGB pattern with spatial variation.
    y, x = np.indices((height, width), dtype=np.int32)
    rgb = np.stack(((x * 3 + y) % 256, (x + y * 2) % 256,
                    ((x // 8) * 11 + (y // 8) * 7) % 256), axis=2).astype(np.uint8)
    from PIL import Image
    Image.fromarray(rgb).save(path, format="PNG")


def make_payload(size):
    return bytes((i * 73 + 19) % 256 for i in range(size))


def rss_reader():
    """Return a current resident-set reader, or a reader returning None."""
    if os.name == "nt":
        try:
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                    (name, ctypes.c_size_t) for name in (
                        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
                        "PagefileUsage", "PeakPagefileUsage")]

            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            handle = kernel.GetCurrentProcess()
            get = psapi.GetProcessMemoryInfo
            get.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
            get.restype = wintypes.BOOL

            def read():
                counters = Counters()
                counters.cb = ctypes.sizeof(counters)
                return int(counters.WorkingSetSize) if get(handle, ctypes.byref(counters), counters.cb) else None
            return read
        except (AttributeError, OSError):
            pass
    if platform.system() == "Linux":
        def read():
            try:
                with open("/proc/self/statm", encoding="ascii") as f:
                    return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
            except (OSError, ValueError, IndexError):
                return None
        return read
    return lambda: None


def measure(operation, read_rss):
    """Time one operation while sampling process RSS. Validation is caller-owned."""
    baseline = read_rss()
    samples = [baseline] if baseline is not None else []
    stop = threading.Event()

    def sample():
        while not stop.wait(0.002):
            value = read_rss()
            if value is not None:
                samples.append(value)

    thread = threading.Thread(target=sample, daemon=True)
    thread.start()
    try:
        start = time.perf_counter_ns()
        result = operation()
        elapsed = time.perf_counter_ns() - start
    finally:
        stop.set()
        thread.join()
    current = read_rss()
    if current is not None:
        samples.append(current)
    peak = max(samples) if samples else None
    return result, {"elapsed_ns": elapsed, "elapsed_ms": elapsed / 1_000_000,
                    "baseline_rss_bytes": baseline, "peak_rss_bytes": peak,
                    "current_rss_bytes": current,
                    "peak_memory_bytes": max(0, peak - baseline) if peak is not None and baseline is not None else None,
                    "current_memory_bytes": max(0, current - baseline) if current is not None and baseline is not None else None}


def run_repetitions(prepare, validate, warmups, repetitions, read_rss, base):
    """Prepare outside timing, validate after timing, retain only measured rows."""
    rows, warmup_errors = [], []
    for index in range(-warmups, repetitions):
        try:
            operation = prepare()
            if index < 0:
                result = operation()
                metrics = {}
            else:
                result, metrics = measure(operation, read_rss)
            validate(result)
            if index >= 0:
                rows.append({**base, "timestamp": utc_now(), "repetition": index + 1,
                             **metrics, "status": "success", "error": ""})
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if index < 0:
                warmup_errors.append(error)
            else:
                rows.append({**base, "timestamp": utc_now(), "repetition": index + 1,
                             "status": "failed", "error": error})
    return rows, warmup_errors


def summarize(rows):
    groups = {}
    for row in rows:
        key = tuple(row[k] for k in ("image_width", "image_height", "payload_bytes", "stage"))
        groups.setdefault(key, []).append(row)
    result = []
    for key, group in groups.items():
        good = [r for r in group if r["status"] == "success"]
        times = [r["elapsed_ms"] for r in good]
        memory = [r["peak_memory_bytes"] for r in good if r.get("peak_memory_bytes") is not None]

        def stats(values):
            return (float(np.median(values)), float(np.percentile(values, 95, method="linear"))) if values else (None, None)

        median, p95 = stats(times)
        mem_median, mem_p95 = stats(memory)
        result.append(dict(zip(SUMMARY_FIELDS[:4], key), successful_runs=len(good),
                           failed_runs=sum(r["status"] == "failed" for r in group),
                           skipped_runs=sum(r["status"] == "skipped" for r in group),
                           median_ms=median, p95_ms=p95, median_peak_memory_bytes=mem_median,
                           p95_peak_memory_bytes=mem_p95))
    return result


def write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
