"""Empirical local performance & concurrency benchmark for AegisVoice."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import POLICY_PATH
from app.db import AuditDatabase
from app.ingestion import parse_turns_from_text
from app.safety.engine import SafetyEngine
from app.service import AuditService


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def run_benchmark(num_conversations: int = 500, concurrency_workers: int = 8) -> dict:
    sample_path = ROOT_DIR / "data" / "sample_conversations.json"
    with sample_path.open("r", encoding="utf-8") as fh:
        base_samples = json.load(fh)

    with tempfile.TemporaryDirectory() as tmpdir:
        db_seq = AuditDatabase(Path(tmpdir) / "seq.db")
        engine = SafetyEngine(POLICY_PATH)
        service_seq = AuditService(db=db_seq, engine=engine)

        # 1. Pure engine evaluation benchmark (no DB I/O)
        parsed_inputs = [
            (parse_turns_from_text(s["transcript"]), s["transcript"])
            for s in base_samples
        ]
        engine_latencies_ms: list[float] = []
        t0 = time.perf_counter()
        for i in range(num_conversations):
            turns, raw = parsed_inputs[i % len(parsed_inputs)]
            st = time.perf_counter()
            engine.evaluate(turns, raw)
            engine_latencies_ms.append((time.perf_counter() - st) * 1000.0)
        engine_total_s = time.perf_counter() - t0
        engine_latencies_ms.sort()

        # 2. Sequential end-to-end (normalize + evaluate + SQLite WAL write)
        seq_latencies_ms: list[float] = []
        t1 = time.perf_counter()
        for i in range(num_conversations):
            sample = dict(base_samples[i % len(base_samples)])
            sample["external_id"] = f"bench-seq-{i}"
            sample["allow_duplicate"] = True
            st = time.perf_counter()
            service_seq.audit_single(sample)
            seq_latencies_ms.append((time.perf_counter() - st) * 1000.0)
        seq_total_s = time.perf_counter() - t1
        seq_latencies_ms.sort()

        # 3. Concurrent end-to-end (ThreadPoolExecutor hitting shared WAL SQLite)
        db_conc = AuditDatabase(Path(tmpdir) / "conc.db")
        service_conc = AuditService(db=db_conc, engine=engine)

        def worker(idx: int) -> float:
            sample = dict(base_samples[idx % len(base_samples)])
            sample["external_id"] = f"bench-conc-{idx}"
            sample["allow_duplicate"] = True
            st = time.perf_counter()
            service_conc.audit_single(sample)
            return (time.perf_counter() - st) * 1000.0

        conc_latencies_ms: list[float] = []
        t2 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency_workers) as pool:
            futures = [pool.submit(worker, i) for i in range(num_conversations)]
            for fut in as_completed(futures):
                conc_latencies_ms.append(fut.result())
        conc_total_s = time.perf_counter() - t2
        conc_latencies_ms.sort()

        metrics_conc = db_conc.get_dashboard_metrics()

    report = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count() or 1,
        },
        "workload_size": num_conversations,
        "concurrency_workers": concurrency_workers,
        "engine_only": {
            "total_seconds": round(engine_total_s, 4),
            "throughput_conv_per_sec": round(num_conversations / engine_total_s, 2),
            "p50_ms": round(percentile(engine_latencies_ms, 50), 3),
            "p95_ms": round(percentile(engine_latencies_ms, 95), 3),
            "p99_ms": round(percentile(engine_latencies_ms, 99), 3),
        },
        "end_to_end_sequential": {
            "total_seconds": round(seq_total_s, 4),
            "throughput_conv_per_sec": round(num_conversations / seq_total_s, 2),
            "p50_ms": round(percentile(seq_latencies_ms, 50), 3),
            "p95_ms": round(percentile(seq_latencies_ms, 95), 3),
            "p99_ms": round(percentile(seq_latencies_ms, 99), 3),
        },
        "end_to_end_concurrent": {
            "total_seconds": round(conc_total_s, 4),
            "throughput_conv_per_sec": round(num_conversations / conc_total_s, 2),
            "p50_ms": round(percentile(conc_latencies_ms, 50), 3),
            "p95_ms": round(percentile(conc_latencies_ms, 95), 3),
            "p99_ms": round(percentile(conc_latencies_ms, 99), 3),
            "persisted_count": metrics_conc["total_conversations"],
        },
    }
    return report


if __name__ == "__main__":
    results = run_benchmark(num_conversations=500, concurrency_workers=8)
    print(json.dumps(results, indent=2))
