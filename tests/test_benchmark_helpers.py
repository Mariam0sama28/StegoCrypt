"""Fast tests for the independent benchmark harness."""
import csv
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from benchmarks import benchmark
from benchmarks.helpers import (RAW_FIELDS, SUMMARY_FIELDS, STAGES, capacity_reason, configurations,
                                make_cover, make_payload, measure, run_repetitions, summarize, write_csv)


def test_configurations_and_capacity():
    configs = configurations()
    assert len(configs) == 9
    assert {(c["image_width"], c["payload_bytes"]) for c in configs} == {
        (w, p) for w in (256, 512, 1024) for p in (100, 1024, 10240)
    }
    assert all(c["image_width"] == c["image_height"] for c in configs)
    assert all(capacity_reason(c["image_width"], c["image_height"], c["payload_bytes"]) is None for c in configs)
    assert capacity_reason(8, 8, 16, overhead=4) is None
    assert capacity_reason(8, 8, 17, overhead=4) is not None
    assert capacity_reason(1, 1, 0, overhead=0) is not None


def test_warmups_and_repetitions():
    calls, validations = [], []

    def prepare():
        return lambda: calls.append(1) or len(calls)

    rows, errors = run_repetitions(prepare, validations.append, 3, 30, lambda: 100,
                                   dict(image_width=1, image_height=1, payload_bytes=1, stage="x"))
    assert len(calls) == len(validations) == 33
    assert not errors
    assert [r["repetition"] for r in rows] == list(range(1, 31))
    assert all(r["status"] == "success" for r in rows)
    assert rows[0]["peak_memory_bytes"] == 0


def test_failure_and_skip_not_success():
    def fail():
        raise ValueError("bad input")

    base = dict(image_width=1, image_height=1, payload_bytes=1, stage="x")
    rows, errors = run_repetitions(lambda: fail, lambda _: None, 1, 2, lambda: None, base)
    assert errors and len(rows) == 2
    assert all(r["status"] == "failed" and "elapsed_ns" not in r for r in rows)
    rows.append(dict(base, status="skipped", error="capacity"))
    summary = summarize(rows)[0]
    assert (summary["successful_runs"], summary["failed_runs"], summary["skipped_runs"]) == (0, 2, 1)
    assert summary["median_ms"] is None


def test_linear_percentiles_ignore_failures():
    base = dict(image_width=1, image_height=1, payload_bytes=1, stage="x")
    rows = [dict(base, status="success", elapsed_ms=t, peak_memory_bytes=t * 10) for t in (1, 2, 3, 4)]
    rows.append(dict(base, status="failed", elapsed_ms=999, peak_memory_bytes=999))
    s = summarize(rows)[0]
    assert s["median_ms"] == 2.5
    assert s["p95_ms"] == pytest.approx(3.85)
    assert s["median_peak_memory_bytes"] == 25
    assert s["p95_peak_memory_bytes"] == pytest.approx(38.5)


def test_csv_and_metadata_fields(tmp_path):
    for fields in (RAW_FIELDS, SUMMARY_FIELDS):
        path = tmp_path / "test.csv"
        write_csv(path, fields, [])
        with path.open(newline="", encoding="utf-8") as f:
            assert next(csv.reader(f)) == list(fields)
    meta = benchmark.metadata(5)
    assert {"python_version", "operating_system", "cpu", "total_system_memory_bytes",
            "numpy_version", "pillow_version", "cryptography_version", "git_commit",
            "image_dimensions", "payload_sizes_bytes", "warmup_count", "measured_repetitions",
            "timing_method", "memory_method"} <= meta.keys()
    assert json.loads(json.dumps(meta))["benchmark_kdf_iterations"] == 5


def test_real_stages_recover_exact_data(tmp_path):
    config = dict(image_width=16, image_height=16, payload_bytes=8)
    with patch.object(benchmark.kdf, "ITERATIONS", 2):
        operations = benchmark.stage_operations(tmp_path, config)
        assert set(operations) == set(STAGES)
        for stage in STAGES:
            prepare, validate = operations[stage]
            result, metrics = measure(prepare(), lambda: None)
            validate(result)
            assert metrics["elapsed_ns"] > 0
    assert make_payload(8) == make_payload(8)


def test_deterministic_cover(tmp_path):
    a, b = tmp_path / "a.png", tmp_path / "b.png"
    make_cover(a, 16, 8)
    make_cover(b, 16, 8)
    assert a.read_bytes() == b.read_bytes()
