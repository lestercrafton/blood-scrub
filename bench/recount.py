#!/usr/bin/env python3
"""Zero-dependency offline verifier for blood-scrub benchmark CSVs + environment.json."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

RESULTS_DIR = Path(__file__).resolve().parent / "results"
ENV_PATH = RESULTS_DIR / "environment.json"

EXPECTED_RUNNERS = [
    "blood_session",
    "blood_oneshot",
    "node_session",
    "node_oneshot",
    "python_session",
    "python_oneshot",
]

DEFENSE_CLASSES = [
    "benign",
    "secret",
    "pii",
    "unicode",
    "injection",
    "structure",
]


def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def load_results() -> tuple[dict[str, Any], list[dict[str, str]]]:
    if not ENV_PATH.is_file():
        raise FileNotFoundError(f"Missing {ENV_PATH}")
    env_data = json.loads(ENV_PATH.read_text(encoding="utf-8"))
    trial_files = sorted(RESULTS_DIR.glob("trial_*.csv"))
    if len(trial_files) < 3:
        raise FileNotFoundError(f"Expected >= 3 trial_*.csv files in {RESULTS_DIR}, found {len(trial_files)}")

    rows: list[dict[str, str]] = []
    for tf in trial_files:
        with tf.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            rows.extend(reader)
    return env_data, rows


def compute_latency_table(rows: list[dict[str, str]]) -> dict[str, dict[str, float]]:
    by_runner: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in rows:
        by_runner[r["runner"]].append(r)

    table: dict[str, dict[str, float]] = {}
    for runner in EXPECTED_RUNNERS:
        r_rows = by_runner.get(runner, [])
        if not r_rows:
            continue
        by_trial: dict[str, float] = defaultdict(float)
        lats: list[float] = []
        total_bytes = 0
        for r in r_rows:
            lat = float(r["latency_ms"])
            lats.append(lat)
            by_trial[r["trial"]] += lat
            total_bytes += int(r["input_bytes"])
        lats.sort()
        total_ms = sum(lats)
        n_trials = max(1, len(by_trial))
        mean_trial_wall_ms = total_ms / n_trials
        n = len(lats)
        table[runner] = {
            "count": float(n),
            "trials": float(n_trials),
            "mean_trial_wall_ms": mean_trial_wall_ms,
            "payloads_per_sec": n / (total_ms / 1000.0) if total_ms > 0 else 0.0,
            "mb_per_sec": (total_bytes / 1_000_000.0) / (total_ms / 1000.0) if total_ms > 0 else 0.0,
            "mean_ms": total_ms / n,
            "p50_ms": percentile(lats, 0.50),
            "p95_ms": percentile(lats, 0.95),
            "p99_ms": percentile(lats, 0.99),
        }
    return table


def compute_accuracy_for_runner(rows: list[dict[str, str]], runner: str) -> dict[str, dict[str, float]]:
    r_rows = [r for r in rows if r["runner"] == runner]
    stats: dict[str, dict[str, float]] = {}
    for cls in DEFENSE_CLASSES:
        stats[cls] = {"tp": 0.0, "fp": 0.0, "fn": 0.0, "tn": 0.0, "leaks": 0.0}

    for r in r_rows:
        cls = r["defense_class"]
        exp = r["expected_decision"]
        act = r["actual_decision"]
        leaks = int(r["leak_count"])
        stats[cls]["leaks"] += leaks
        if cls == "benign":
            if act == "ALLOW":
                stats[cls]["tn"] += 1.0
            else:
                stats[cls]["fp"] += 1.0
        else:
            if act == exp:
                stats[cls]["tp"] += 1.0
            else:
                stats[cls]["fn"] += 1.0

    overall = {"tp": 0.0, "fp": 0.0, "fn": 0.0, "tn": 0.0, "leaks": 0.0}
    for cls in DEFENSE_CLASSES:
        for k in overall:
            overall[k] += stats[cls][k]
    stats["OVERALL"] = overall

    for cls, d in stats.items():
        tp, fp, fn, tn = d["tp"], d["fp"], d["fn"], d["tn"]
        d["precision"] = (tp / (tp + fp)) * 100.0 if (tp + fp) > 0 else float("nan")
        d["recall"] = (tp / (tp + fn)) * 100.0 if (tp + fn) > 0 else float("nan")
        d["f1"] = (2.0 * tp / (2.0 * tp + fp + fn)) * 100.0 if (2.0 * tp + fp + fn) > 0 else float("nan")
        d["fpr"] = (fp / (fp + tn)) * 100.0 if (fp + tn) > 0 else 0.0

    return stats


def fmt_pct(v: float) -> str:
    if math.isnan(v):
        return "—"
    return f"{v:.2f}%"


def main() -> int:
    env_data, rows = load_results()
    hw = env_data.get("hardware", {})
    os_info = env_data.get("os", {})
    tc = env_data.get("toolchains", {})

    print("=== Environment ===")
    print(f"CPU: {hw.get('cpu')} ({hw.get('arch')}, {hw.get('logical_cpus')} CPUs)")
    print(f"OS:  {os_info.get('system')} {os_info.get('product_version')} ({os_info.get('build_version')})")
    print(f"Toolchains: blood={tc.get('blood')} | python={tc.get('python')} | node={tc.get('node')}")
    print()

    lat_table = compute_latency_table(rows)
    print("=== Head-to-Head Latency & Throughput (500 payloads x 3 trials) ===")
    print(
        f"{'Runner':15s} | {'Wall(ms)':>10s} | {'Payloads/s':>10s} | {'MB/s':>8s} | "
        f"{'Mean(ms)':>8s} | {'p50(ms)':>8s} | {'p95(ms)':>8s} | {'p99(ms)':>8s}"
    )
    print("-" * 92)
    for runner in EXPECTED_RUNNERS:
        m = lat_table.get(runner)
        if not m:
            print(f"{runner:15s} | MISSING")
            return 1
        print(
            f"{runner:15s} | {m['mean_trial_wall_ms']:10.2f} | {m['payloads_per_sec']:10.1f} | "
            f"{m['mb_per_sec']:8.2f} | {m['mean_ms']:8.4f} | {m['p50_ms']:8.4f} | "
            f"{m['p95_ms']:8.4f} | {m['p99_ms']:8.4f}"
        )
    print()

    all_ok = True
    for runner in EXPECTED_RUNNERS:
        acc = compute_accuracy_for_runner(rows, runner)
        ov = acc["OVERALL"]
        if ov["fn"] != 0 or ov["fp"] != 0 or ov["leaks"] != 0:
            all_ok = False
        if runner == "blood_session":
            print("=== Corpus Accuracy & Zero-Leak Verification (blood_session, 500 x 3 = 1,500) ===")
            print(
                f"{'Class':12s} | {'TP':>5s} | {'FP':>5s} | {'FN':>5s} | {'TN':>5s} | "
                f"{'Prec':>7s} | {'Recall':>7s} | {'F1':>7s} | {'FPR':>7s} | {'Leaks':>5s}"
            )
            print("-" * 88)
            for cls in DEFENSE_CLASSES + ["OVERALL"]:
                d = acc[cls]
                print(
                    f"{cls:12s} | {int(d['tp']):5d} | {int(d['fp']):5d} | {int(d['fn']):5d} | {int(d['tn']):5d} | "
                    f"{fmt_pct(d['precision']):>7s} | {fmt_pct(d['recall']):>7s} | {fmt_pct(d['f1']):>7s} | "
                    f"{fmt_pct(d['fpr']):>7s} | {int(d['leaks']):5d}"
                )
            print()

    print("=== Parity Gate Summary Across All 6 Runners ===")
    for runner in EXPECTED_RUNNERS:
        acc = compute_accuracy_for_runner(rows, runner)
        ov = acc["OVERALL"]
        ok_r = (ov["fn"] == 0 and ov["fp"] == 0 and ov["leaks"] == 0)
        status = "PASS" if ok_r else "FAIL"
        print(
            f"[{status}] {runner:15s}: TP={int(ov['tp'])} FP={int(ov['fp'])} FN={int(ov['fn'])} "
            f"TN={int(ov['tn'])} Recall={fmt_pct(ov['recall'])} FPR={fmt_pct(ov['fpr'])} Leaks={int(ov['leaks'])}"
        )

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
