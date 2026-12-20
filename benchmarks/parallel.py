"""Run independent configuration workers, optionally continuing a saved benchmark."""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .helpers import RAW_FIELDS, SUMMARY_FIELDS, configurations, summarize, utc_now, write_csv

FIELDS = (*RAW_FIELDS, "execution_mode")
ROOT = Path(__file__).resolve().parents[1]


def read_rows(path):
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for row in rows:
        for k in ("image_width", "image_height", "payload_bytes", "repetition",
                  "elapsed_ns", "peak_memory_bytes", "current_memory_bytes",
                  "baseline_rss_bytes", "peak_rss_bytes", "current_rss_bytes"):
            if k in row:
                row[k] = int(row[k]) if row[k] else None
        if row.get("elapsed_ms"):
            row["elapsed_ms"] = float(row["elapsed_ms"])
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    raw = args.output / "benchmark_raw.csv"
    meta = args.output / "benchmark_metadata.json"
    rows, info, completed = [], {}, set()
    configs = configurations()
    if args.resume:
        rows = read_rows(raw)
        info = json.loads(meta.read_text(encoding="utf-8"))
        if info["benchmark_kdf_iterations"] != info["project_kdf_iterations"]:
            parser.error("Resume requires the project default KDF count")
        for index, c in enumerate(configs):
            group = [r for r in rows if all(r[k] == c[k] for k in ("image_width", "image_height", "payload_bytes"))]
            if group:
                from .helpers import STAGES
                if len(group) != 30 * len(STAGES) or any(r["status"] != "success" for r in group):
                    parser.error("Resume requires complete successful configurations")
                if any(sum(r["stage"] == stage for r in group) != 30 for stage in STAGES):
                    parser.error("Incomplete stage in saved results")
                completed.add(index)
        for row in rows:
            row.setdefault("execution_mode", "serial")
    else:
        from .benchmark import metadata
        info = metadata(None)
        info["benchmark_kdf_iterations"] = info["project_kdf_iterations"]
        info.update(start_timestamp=utc_now(), issues=[])
    info.setdefault("configuration_execution", {})
    for index in completed:
        info["configuration_execution"].setdefault(str(index), "serial")
    info["worker_limit"] = args.workers
    info["status"] = "running"
    info["end_timestamp"] = None
    info["limitations"].append("Parallel configuration workers can contend for CPU, memory and disk; execution mode is recorded per row.")

    def save():
        write_csv(raw, FIELDS, rows)
        write_csv(args.output / "benchmark_summary.csv", SUMMARY_FIELDS, summarize(rows))
        meta.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")

    pending = [i for i in range(len(configs)) if i not in completed]
    active = {}
    try:
        with tempfile.TemporaryDirectory() as temp:
            try:
                while pending or active:
                    while pending and len(active) < args.workers:
                        index = pending.pop(0)
                        folder = Path(temp) / str(index)
                        folder.mkdir()
                        log = (folder / "worker.log").open("w", encoding="utf-8")
                        proc = subprocess.Popen([sys.executable, "-B", "-m", "benchmarks.benchmark",
                                                 "--config-index", str(index), "--output", str(folder)],
                                                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
                        active[index] = (proc, folder, log)
                    for index, (proc, folder, log) in list(active.items()):
                        code = proc.poll()
                        if code is None:
                            continue
                        log.close()
                        if code != 0:
                            info["issues"].append({"configuration_index": index, "worker_error":
                                                   (folder / "worker.log").read_text(encoding="utf-8", errors="replace")})
                            raise RuntimeError(f"Worker {index} failed with exit code {code}")
                        worker = json.loads((folder / "benchmark_metadata.json").read_text(encoding="utf-8"))
                        group = read_rows(folder / "benchmark_raw.csv")
                        rows.extend(dict(r, execution_mode="parallel") for r in group)
                        info["issues"].extend(worker["issues"])
                        info["configuration_execution"][str(index)] = {
                            "mode": "parallel", "start": worker["start_timestamp"], "end": worker["end_timestamp"]}
                        del active[index]
                        save()
                        print(f"Completed configuration {index}", flush=True)
                    if active:
                        time.sleep(2)
            finally:
                for proc, _, log in active.values():
                    if proc.poll() is None:
                        proc.terminate()
                    proc.wait()
                    log.close()
        info["status"] = "completed"
    except BaseException:
        info["status"] = "interrupted"
        raise
    finally:
        info["end_timestamp"] = utc_now()
        save()


if __name__ == "__main__":
    main()
