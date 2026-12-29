#!/usr/bin/env python3
"""Head-to-head 500-payload benchmark runner across Blood, Python, and Node (oneshot + --session)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import csv
import json
import os
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
CORPUS_PATH = BENCH_DIR / "fixtures" / "corpus_500.jsonl"
RESULTS_DIR = BENCH_DIR / "results"
BLOOD_BIN = REPO_ROOT / "cli" / "blood-scrub"
PYTHON_BASE = BENCH_DIR / "baseline.py"
NODE_BASE = BENCH_DIR / "baseline.mjs"

RUNNERS = [
    "blood_session",
    "blood_oneshot",
    "node_session",
    "node_oneshot",
    "python_session",
    "python_oneshot",
]

WARMUP_COUNT = 5
DEFAULT_TRIALS = 3


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["BLOOD_TOOLCHAIN_AUTO"] = "0"
    env["BLOOD_OFFLINE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def load_corpus() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    with CORPUS_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                items.append(json.loads(s))
    return items


def check_leaks(resp_line: str, raw_secrets: list[str]) -> int:
    leaks = 0
    for sec in raw_secrets:
        if sec and sec in resp_line:
            leaks += 1
    return leaks


def runner_cmd(runner: str) -> list[str]:
    if runner.startswith("blood_"):
        base = [str(BLOOD_BIN)]
    elif runner.startswith("python_"):
        base = [sys.executable, "-I", str(PYTHON_BASE)]
    elif runner.startswith("node_"):
        base = ["node", str(NODE_BASE)]
    else:
        raise ValueError(f"unknown runner: {runner}")

    if runner.endswith("_session"):
        return base + ["--session"]
    return base + ["scrub"]


def run_session_runner(
    runner: str,
    corpus: list[dict[str, Any]],
    trial: int,
) -> list[dict[str, Any]]:
    cmd = runner_cmd(runner)
    env = clean_env()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        bufsize=0,
    )
    assert proc.stdin is not None and proc.stdout is not None

    try:
        # Warmup items
        for item in corpus[:WARMUP_COUNT]:
            req_line = (
                json.dumps(
                    {
                        "op": "scrub",
                        "payload": item["payload"],
                        "strict_json": item["strict_json"],
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
            proc.stdin.write(req_line)
            proc.stdin.flush()
            resp_raw = proc.stdout.readline()
            if not resp_raw:
                raise RuntimeError(f"{runner} exited during warmup")

        # Measured 500 items
        rows: list[dict[str, Any]] = []
        for item in corpus:
            req_obj = {
                "op": "scrub",
                "payload": item["payload"],
                "strict_json": item["strict_json"],
            }
            req_line = (json.dumps(req_obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            input_bytes = len(item["payload"].encode("utf-8"))

            t0 = time.perf_counter_ns()
            proc.stdin.write(req_line)
            proc.stdin.flush()
            resp_raw = proc.stdout.readline()
            t1 = time.perf_counter_ns()

            if not resp_raw:
                raise RuntimeError(f"{runner} exited unexpectedly at idx={item['id']}")

            resp_str = resp_raw.decode("utf-8").rstrip("\r\n")
            resp = json.loads(resp_str)
            actual_decision = str(resp.get("decision", "ERROR"))
            exit_code = int(resp.get("exit_code", -1))
            output_bytes = int(resp.get("receipt", {}).get("output_bytes", 0))
            leak_count = check_leaks(resp_str, item.get("raw_secrets", []))

            rows.append(
                {
                    "trial": trial,
                    "runner": runner,
                    "idx": item["id"],
                    "defense_class": item["defense_class"],
                    "subclass": item["subclass"],
                    "expected_decision": item["expected_decision"],
                    "actual_decision": actual_decision,
                    "exit_code": exit_code,
                    "latency_ms": f"{(t1 - t0) / 1_000_000.0:.6f}",
                    "input_bytes": input_bytes,
                    "output_bytes": output_bytes,
                    "leak_count": leak_count,
                }
            )
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        proc.wait(timeout=10)
    if proc.returncode != 0:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        raise RuntimeError(f"{runner} exited with {proc.returncode}: {err}")
    return rows


def run_oneshot_runner(
    runner: str,
    corpus: list[dict[str, Any]],
    trial: int,
) -> list[dict[str, Any]]:
    cmd = runner_cmd(runner)
    env = clean_env()

    # Warmup
    for item in corpus[:WARMUP_COUNT]:
        env_bytes = json.dumps(
            {"payload": item["payload"], "strict_json": item["strict_json"]},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        subprocess.run(cmd, input=env_bytes, env=env, capture_output=True, check=False)

    rows: list[dict[str, Any]] = []
    for item in corpus:
        env_bytes = json.dumps(
            {"payload": item["payload"], "strict_json": item["strict_json"]},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        input_bytes = len(item["payload"].encode("utf-8"))

        t0 = time.perf_counter_ns()
        proc = subprocess.run(cmd, input=env_bytes, env=env, capture_output=True, check=False)
        t1 = time.perf_counter_ns()

        resp_str = proc.stdout.decode("utf-8", errors="replace").strip()
        resp = json.loads(resp_str)
        actual_decision = str(resp.get("decision", "ERROR"))
        exit_code = int(resp.get("exit_code", proc.returncode))
        output_bytes = int(resp.get("receipt", {}).get("output_bytes", 0))
        leak_count = check_leaks(resp_str, item.get("raw_secrets", []))

        rows.append(
            {
                "trial": trial,
                "runner": runner,
                "idx": item["id"],
                "defense_class": item["defense_class"],
                "subclass": item["subclass"],
                "expected_decision": item["expected_decision"],
                "actual_decision": actual_decision,
                "exit_code": exit_code,
                "latency_ms": f"{(t1 - t0) / 1_000_000.0:.6f}",
                "input_bytes": input_bytes,
                "output_bytes": output_bytes,
                "leak_count": leak_count,
            }
        )
    return rows


def run_batched_cpu_isolation(corpus: list[dict[str, Any]], batches: int = 10) -> dict[str, float]:
    """Run 5,000 payloads (10x corpus_500) in one batched --session stream to isolate pure CPU speed."""
    lines = [
        json.dumps(
            {"op": "scrub", "payload": item["payload"], "strict_json": item["strict_json"]},
            separators=(",", ":"),
            ensure_ascii=False,
        )
        for item in corpus
    ]
    batch_blob = ("\n".join(lines * batches) + "\n").encode("utf-8")
    total_payloads = len(corpus) * batches
    total_payload_bytes = sum(len(item["payload"].encode("utf-8")) for item in corpus) * batches
    env = clean_env()

    # Warmup run
    subprocess.run(
        [str(BLOOD_BIN), "--session"],
        input=("\n".join(lines[:50]) + "\n").encode("utf-8"),
        env=env,
        capture_output=True,
        check=True,
    )

    wall_runs_ms: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter_ns()
        proc = subprocess.run(
            [str(BLOOD_BIN), "--session"],
            input=batch_blob,
            env=env,
            capture_output=True,
            check=True,
        )
        t1 = time.perf_counter_ns()
        out_lines = proc.stdout.splitlines()
        if len(out_lines) != total_payloads:
            raise RuntimeError(f"expected {total_payloads} lines, got {len(out_lines)}")
        wall_runs_ms.append((t1 - t0) / 1_000_000.0)

    wall_runs_ms.sort()
    median_ms = wall_runs_ms[1]
    return {
        "payloads": float(total_payloads),
        "payload_bytes": float(total_payload_bytes),
        "median_wall_ms": median_ms,
        "min_wall_ms": wall_runs_ms[0],
        "max_wall_ms": wall_runs_ms[2],
        "payloads_per_sec": total_payloads / (median_ms / 1000.0),
        "mb_per_sec": (total_payload_bytes / 1_000_000.0) / (median_ms / 1000.0),
    }


def collect_environment() -> dict[str, Any]:
    env = clean_env()
    blood_bin = os.environ.get("BLOOD_BIN", os.path.expanduser("~/.blood/bin/blood"))

    def cmd_out(args: list[str]) -> str:
        try:
            r = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            return r.stdout.strip()
        except OSError:
            return "unknown"

    cpu_brand = cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"]) or platform.processor()
    ncpu = cmd_out(["sysctl", "-n", "hw.ncpu"])
    mem_bytes = cmd_out(["sysctl", "-n", "hw.memsize"])
    os_ver = cmd_out(["sw_vers", "-productVersion"])
    os_build = cmd_out(["sw_vers", "-buildVersion"])

    return {
        "schema_version": "blood-scrub/bench-env-v1",
        "hardware": {
            "cpu": cpu_brand,
            "arch": platform.machine(),
            "logical_cpus": int(ncpu) if ncpu.isdigit() else os.cpu_count(),
            "memory_bytes": int(mem_bytes) if mem_bytes.isdigit() else 0,
        },
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "product_version": os_ver,
            "build_version": os_build,
            "platform": platform.platform(),
        },
        "toolchains": {
            "blood": cmd_out([blood_bin, "--version"]),
            "python": cmd_out([sys.executable, "-I", "--version"]),
            "node": cmd_out(["node", "--version"]),
            "blood_binary": str(BLOOD_BIN),
        },
        "protocol": {
            "trials": DEFAULT_TRIALS,
            "corpus_items": 500,
            "warmup_items": WARMUP_COUNT,
            "interleaved": True,
            "runners": RUNNERS,
        },
    }


def summarize_quick(rows: list[dict[str, Any]]) -> dict[str, float]:
    lats = sorted(float(r["latency_ms"]) for r in rows)
    n = len(lats)
    total_ms = sum(lats)
    total_bytes = sum(int(r["input_bytes"]) for r in rows)
    return {
        "wall_ms": total_ms,
        "payloads_per_sec": n / (total_ms / 1000.0),
        "mb_per_sec": (total_bytes / 1_000_000.0) / (total_ms / 1000.0),
        "mean_ms": total_ms / n,
        "p50_ms": lats[int(0.50 * (n - 1))],
        "p95_ms": lats[int(0.95 * (n - 1))],
        "p99_ms": lats[int(0.99 * (n - 1))],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run blood-scrub head-to-head benchmark")
    parser.add_argument(
        "--quick-blood",
        action="store_true",
        help="Run Blood-only interactive + 5,000-payload CPU isolation measurement (for optimization tracking)",
    )
    args = parser.parse_args()

    if not BLOOD_BIN.is_file():
        print(f"Missing binary: {BLOOD_BIN}", file=sys.stderr)
        return 1

    corpus = load_corpus()
    if len(corpus) != 500:
        print(f"Expected 500 corpus items, got {len(corpus)}", file=sys.stderr)
        return 1

    if args.quick_blood:
        sess_rows = run_session_runner("blood_session", corpus, 1)
        one_rows = run_oneshot_runner("blood_oneshot", corpus, 1)
        iso = run_batched_cpu_isolation(corpus, batches=10)
        out = {
            "blood_session": summarize_quick(sess_rows),
            "blood_oneshot": summarize_quick(one_rows),
            "cpu_isolation_5000": iso,
        }
        print(json.dumps(out, indent=2))
        return 0

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    env_info = collect_environment()
    (RESULTS_DIR / "environment.json").write_text(
        json.dumps(env_info, indent=2) + "\n", encoding="utf-8"
    )

    fieldnames = [
        "trial",
        "runner",
        "idx",
        "defense_class",
        "subclass",
        "expected_decision",
        "actual_decision",
        "exit_code",
        "latency_ms",
        "input_bytes",
        "output_bytes",
        "leak_count",
    ]

    for trial in range(1, DEFAULT_TRIALS + 1):
        # Rotate runner order per trial for interleaved measurement
        shift = (trial - 1) % len(RUNNERS)
        order = RUNNERS[shift:] + RUNNERS[:shift]
        trial_rows: list[dict[str, Any]] = []
        print(f"Running Trial {trial}/{DEFAULT_TRIALS} order={order} ...")
        for runner in order:
            if runner.endswith("_session"):
                rows = run_session_runner(runner, corpus, trial)
            else:
                rows = run_oneshot_runner(runner, corpus, trial)
            trial_rows.extend(rows)
            summary = summarize_quick(rows)
            print(
                f"  {runner:15s}: wall={summary['wall_ms']:8.2f} ms, "
                f"rate={summary['payloads_per_sec']:8.1f} p/s, "
                f"p50={summary['p50_ms']:.4f} ms, p95={summary['p95_ms']:.4f} ms"
            )

        csv_path = RESULTS_DIR / f"trial_{trial}.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(trial_rows)
        print(f"Wrote {csv_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
