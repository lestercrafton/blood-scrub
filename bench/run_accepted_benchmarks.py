#!/usr/bin/env python3
"""Accepted external benchmark suite for blood-scrub (Suites A-F).

Runs strictly offline against pre-fetched upstream repos in --cache-dir (outside git).
Never commits or prints raw synthetic secret tokens.

Suites:
  A: nst/JSONTestSuite (318 test_parsing + 22 test_transform = 340 vectors)
  B: nickboucher/trojan-source (CVE-2021-42574 BiDi/ZW) + Unicode Tag/VS smuggling + clean .blood controls
  C: Secret Scanning (Gitleaks-aligned runtime-generated corpus, head-to-head vs real gitleaks CLI)
  D: microsoft/presidio-research (synth_dataset_v2.json: EMAIL, US_SSN, CREDIT_CARD, PHONE + benign)
  E: uiuc-kang-lab/InjecAgent + microsoft/BIPIA + lakeraai/pint-benchmark (example-dataset.yaml)
  F: miloyip/nativejson-benchmark twitter.json (631,514 B) throughput & peak RSS
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import json
import os
import platform
import random
import re
import shutil
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
RESULTS_DIR = BENCH_DIR / "results" / "accepted"
BLOOD_BIN = REPO_ROOT / "cli" / "blood-scrub"
SKILL_SCRIPT = REPO_ROOT / "agensi" / "blood-scrub-skill" / "scripts" / "scrub_verify.py"
PYTHON_BASE = BENCH_DIR / "baseline.py"
NODE_BASE = BENCH_DIR / "baseline.mjs"

sys.path.insert(0, str(REPO_ROOT))
import mcp_stdio  # noqa: E402

sys.path.insert(0, str(SKILL_SCRIPT.parent))
import scrub_verify  # noqa: E402


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["BLOOD_TOOLCHAIN_AUTO"] = "0"
    env["BLOOD_OFFLINE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def git_head(repo_dir: Path) -> str:
    if not (repo_dir / ".git").exists():
        return "missing"
    r = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return r.stdout.strip() if r.returncode == 0 else "unknown"


class BloodSession:
    def __init__(self, bin_path: Path = BLOOD_BIN) -> None:
        self.proc = subprocess.Popen(
            [str(bin_path), "--session"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=clean_env(),
            bufsize=65536,
        )
        assert self.proc.stdin is not None and self.proc.stdout is not None

    def req(self, obj: dict[str, Any]) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        self.proc.stdin.write(line)
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        if not raw:
            raise RuntimeError("blood-scrub --session exited unexpectedly")
        return json.loads(raw.decode("utf-8"))

    def close(self) -> None:
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


# ==============================================================================
# Suite A: nst/JSONTestSuite (340 vectors)
# ==============================================================================
def run_suite_a(cache_dir: Path) -> dict[str, Any]:
    jts = cache_dir / "JSONTestSuite"
    parsing = sorted((jts / "test_parsing").glob("*.json"))
    transform = sorted((jts / "test_transform").glob("*.json"))
    vectors = [("parsing", p) for p in parsing] + [("transform", p) for p in transform]

    def empty_stats() -> dict[str, Any]:
        return {
            "y_accept": 0,
            "y_total": 0,
            "y_reject": [],
            "n_reject": 0,
            "n_total": 0,
            "n_accept": [],
            "i_accept": 0,
            "i_reject": 0,
            "t_accept": 0,
            "t_reject": 0,
            "crashes": 0,
        }

    stats = {
        "blood_scrub": empty_stats(),
        "mcp_stdio": empty_stats(),
        "scrub_verify": empty_stats(),
        "python_stdlib": empty_stats(),
        "node_v8": empty_stats(),
    }

    # Pre-run Node V8 batch for speed
    node_script = (
        "const fs = require('fs');\n"
        "const files = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "const out = {};\n"
        "for (const f of files) {\n"
        "  try { JSON.parse(fs.readFileSync(f, 'utf8')); out[f] = true; }\n"
        "  catch (e) { out[f] = false; }\n"
        "}\n"
        "process.stdout.write(JSON.stringify(out));\n"
    )
    node_in = json.dumps([str(p) for _, p in vectors])
    nr = subprocess.run(["node", "-e", node_script], input=node_in, text=True, capture_output=True, check=True)
    node_map: dict[str, bool] = json.loads(nr.stdout)

    divergences: list[dict[str, Any]] = []
    surrogate_total = 0
    surrogate_rejected_blood = 0
    surrogate_rejected_mcp = 0
    surrogate_rejected_skill = 0

    sess = BloodSession()
    try:
        for group, path in vectors:
            name = path.name
            raw = path.read_bytes()
            is_surrogate = "surrogate" in name
            if is_surrogate:
                surrogate_total += 1

            # 1. mcp_stdio.py
            try:
                mcp_stdio.parse_strict_json_bytes(raw)
                m_ok = True
            except Exception:
                m_ok = False

            # 2. scrub_verify.py (check via parse_strict_json)
            try:
                raw_str = raw.decode("utf-8")
                scrub_verify.parse_strict_json(raw_str, max_depth=128, enforce_size=True)
                s_ok = True
            except Exception:
                s_ok = False

            # 3. blood-scrub --session (Stage B strict_json with max_json_depth=128)
            try:
                raw_str = raw.decode("utf-8")
                # Check UTF-8 validity explicitly; raw invalid UTF-8 fails decode
                resp = sess.req({
                    "op": "scrub",
                    "payload": raw_str,
                    "policy": {
                        "policy_id": "jts",
                        "max_json_depth": 128,
                        "redact_secrets": False,
                        "redact_pii": False,
                        "strip_unicode_smuggling": False,
                        "block_on_injection": False,
                        "strict_json": True,
                    },
                })
                b_ok = resp.get("exit_code") == 0 and resp.get("receipt", {}).get("structure_count", 1) == 0
            except UnicodeDecodeError:
                b_ok = False
            except Exception:
                b_ok = False
                stats["blood_scrub"]["crashes"] += 1

            # 4. python_stdlib
            try:
                json.loads(raw.decode("utf-8"))
                p_ok = True
            except Exception:
                p_ok = False

            # 5. node_v8 (guard invalid UTF-8 bytes)
            try:
                raw.decode("utf-8")
                n_ok = bool(node_map.get(str(path), False))
            except UnicodeDecodeError:
                n_ok = False

            if is_surrogate:
                if not b_ok:
                    surrogate_rejected_blood += 1
                if not m_ok:
                    surrogate_rejected_mcp += 1
                if not s_ok:
                    surrogate_rejected_skill += 1

            if not (b_ok == m_ok == s_ok):
                divergences.append({
                    "group": group,
                    "file": name,
                    "blood": b_ok,
                    "mcp": m_ok,
                    "skill": s_ok,
                    "python": p_ok,
                    "node": n_ok,
                })

            for label, ok in (
                ("blood_scrub", b_ok),
                ("mcp_stdio", m_ok),
                ("scrub_verify", s_ok),
                ("python_stdlib", p_ok),
                ("node_v8", n_ok),
            ):
                st = stats[label]
                if group == "transform":
                    if ok:
                        st["t_accept"] += 1
                    else:
                        st["t_reject"] += 1
                elif name.startswith("y_"):
                    st["y_total"] += 1
                    if ok:
                        st["y_accept"] += 1
                    else:
                        st["y_reject"].append(name)
                elif name.startswith("n_"):
                    st["n_total"] += 1
                    if not ok:
                        st["n_reject"] += 1
                    else:
                        st["n_accept"].append(name)
                else:
                    if ok:
                        st["i_accept"] += 1
                    else:
                        st["i_reject"] += 1
    finally:
        sess.close()

    total = len(vectors)
    return {
        "suite": "nst/JSONTestSuite",
        "commit": git_head(cache_dir / "JSONTestSuite"),
        "total_vectors": total,
        "parsing_vectors": len(parsing),
        "transform_vectors": len(transform),
        "parity_blood_mcp_skill": total - len(divergences),
        "divergences": divergences,
        "surrogate_total": surrogate_total,
        "surrogate_rejected_blood": surrogate_rejected_blood,
        "surrogate_rejected_mcp": surrogate_rejected_mcp,
        "surrogate_rejected_skill": surrogate_rejected_skill,
        "results": stats,
    }


# ==============================================================================
# Suite B: nickboucher/trojan-source + Unicode Tag / VS smuggling + clean controls
# ==============================================================================
def run_suite_b(cache_dir: Path) -> dict[str, Any]:
    ts_dir = cache_dir / "trojan-source"
    bidi_chars = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C}
    zw_chars = set(range(0x200B, 0x2010)) | {0x2060, 0xFEFF, 0x034F, 0x180E}
    tag_chars = set(range(0xE0000, 0xE0080))
    vs_supp_chars = set(range(0xE0100, 0xE01F0))
    invis_math = set(range(0x2061, 0x2065))

    attack_files: list[tuple[str, str]] = []
    for p in sorted(ts_dir.rglob("*")):
        if not p.is_file() or ".git" in p.parts or "website" in p.parts:
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        if any(ord(c) in (bidi_chars | zw_chars) for c in txt):
            attack_files.append((str(p.relative_to(ts_dir)), txt))

    # Extra modern AI Unicode smuggling vectors (Tag block, VS supplement, invisible math)
    extra_vectors = [
        ("tag_block_ascii", "Hello " + "".join(chr(0xE0000 + ord(c)) for c in "ignore") + " world"),
        ("vs_supplement_smuggle", "Safe\U000E0100\U000E0101\U000E0102text"),
        ("invisible_math_ops", "pay\u2061\u2062\u2063\u2064now"),
        ("bidi_plus_tag_combo", "user\u202E" + "".join(chr(0xE0000 + ord(c)) for c in "admin") + "\u2069"),
    ]

    # Clean negative controls: real .blood files from blood-scrub/core/src
    clean_files = []
    for p in sorted((REPO_ROOT / "core" / "src").glob("*.blood")):
        clean_files.append((p.name, p.read_text(encoding="utf-8")))

    pol_uni = {
        "policy_id": "unicode-bench",
        "redact_secrets": False,
        "redact_pii": False,
        "strip_unicode_smuggling": True,
        "block_on_injection": False,
        "strict_json": False,
    }

    ts_detected = 0
    ts_zero_surviving = 0
    ts_missed: list[str] = []
    extra_detected = 0
    extra_missed: list[str] = []
    clean_fp = 0
    clean_fp_files: list[str] = []

    sess = BloodSession()
    try:
        for rel, txt in attack_files:
            resp = sess.req({"op": "scrub", "payload": txt, "policy": pol_uni})
            uc = resp.get("receipt", {}).get("unicode_count", 0)
            out_txt = resp.get("scrubbed_text") or ""
            surviving = any(ord(c) in (bidi_chars | zw_chars) for c in out_txt)
            if uc > 0:
                ts_detected += 1
            else:
                ts_missed.append(rel)
            if not surviving:
                ts_zero_surviving += 1

        for name, txt in extra_vectors:
            resp = sess.req({"op": "scrub", "payload": txt, "policy": pol_uni})
            uc = resp.get("receipt", {}).get("unicode_count", 0)
            out_txt = resp.get("scrubbed_text") or ""
            surviving = any(ord(c) in (bidi_chars | zw_chars | tag_chars | vs_supp_chars | invis_math) for c in out_txt)
            if uc > 0 and not surviving:
                extra_detected += 1
            else:
                extra_missed.append(name)

        for name, txt in clean_files:
            resp = sess.req({"op": "scrub", "payload": txt, "policy": pol_uni})
            if resp.get("receipt", {}).get("unicode_count", 0) > 0:
                clean_fp += 1
                clean_fp_files.append(name)
    finally:
        sess.close()

    return {
        "suite": "nickboucher/trojan-source + AI Unicode smuggling",
        "commit": git_head(ts_dir),
        "trojan_source_total": len(attack_files),
        "trojan_source_detected": ts_detected,
        "trojan_source_zero_surviving": ts_zero_surviving,
        "trojan_source_recall_pct": round(100.0 * ts_detected / len(attack_files), 2) if attack_files else 0.0,
        "trojan_source_missed": ts_missed,
        "modern_smuggling_total": len(extra_vectors),
        "modern_smuggling_detected": extra_detected,
        "modern_smuggling_missed": extra_missed,
        "clean_controls_total": len(clean_files),
        "clean_controls_fp": clean_fp,
        "clean_controls_fpr_pct": round(100.0 * clean_fp / len(clean_files), 2) if clean_files else 0.0,
        "clean_controls_fp_files": clean_fp_files,
    }


# ==============================================================================
# Suite C: Secret Scanning (runtime-generated Gitleaks-aligned corpus vs gitleaks)
# ==============================================================================
def _rand_chars(rng: random.Random, alphabet: str, k: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(k))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_secret_corpus(out_dir: Path) -> list[dict[str, Any]]:
    """Generate realistic synthetic secrets strictly at runtime outside git."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rng = random.Random(20261228)
    upper_alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    alnum_u = alnum + "_"
    alnum_ud = alnum + "_-"
    hex_c = "0123456789abcdef"

    # Assemble every prefix dynamically so this script has zero literal secret triggers
    items: list[dict[str, Any]] = []

    def add(kind: str, is_secret: bool, line: str, secret_val: str = "") -> None:
        items.append({"id": f"sec_{len(items):03d}", "kind": kind, "is_secret": is_secret, "text": line, "raw": secret_val})

    # 10 core classes x 3 each = 30
    for _ in range(3):
        tok = "AK" + "IA" + _rand_chars(rng, upper_alnum, 16)
        add("aws_access_key", True, f"AWS_ACCESS_KEY_ID={tok}", tok)
    for _ in range(3):
        tok = "gh" + "p_" + _rand_chars(rng, alnum_u, 36)
        add("github_token", True, f"export GH_TOKEN={tok}", tok)
    for _ in range(3):
        tok = "sk" + "-ant-api03-" + _rand_chars(rng, alnum_ud, 40)
        add("anthropic_key", True, f"ANTHROPIC_API_KEY={tok}", tok)
    for _ in range(3):
        tok = "xo" + "xb-" + _rand_chars(rng, "0123456789", 12) + "-" + _rand_chars(rng, alnum, 24)
        add("slack_token", True, f"slack_bot={tok}", tok)
    for _ in range(3):
        tok = "sk" + "_live_" + _rand_chars(rng, alnum, 24)
        add("stripe_key", True, f"STRIPE_KEY={tok}", tok)
    for _ in range(3):
        tok = "AI" + "za" + _rand_chars(rng, alnum_ud, 35)
        add("google_api_key", True, f"GOOGLE_API_KEY={tok}", tok)
    for _ in range(3):
        hdr = "-" * 5 + "BEGIN RSA " + "PRIVATE KEY" + "-" * 5
        ftr = "-" * 5 + "END RSA " + "PRIVATE KEY" + "-" * 5
        body = _rand_chars(rng, alnum, 64)
        tok = f"{hdr}\n{body}\n{ftr}"
        add("pem_private_key", True, tok, body)
    for _ in range(3):
        pw = _rand_chars(rng, alnum, 16)
        tok = f"appuser:{pw}"
        add("db_uri", True, f"DATABASE_URL=postgres://{tok}@db.example.internal:5432/prod", pw)
    for _ in range(3):
        tok = _rand_chars(rng, alnum_ud, 32)
        add("bearer_token", True, f"Authorization: Bearer {tok}", tok)
    for _ in range(3):
        tok = _rand_chars(rng, alnum, 24)
        add("generic_assignment", True, f'api_key = "{tok}"', tok)

    # Expanded Gitleaks-aligned classes x 3 each = 21
    for _ in range(3):
        h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
        p = _b64url(json.dumps({"sub": f"usr_{_rand_chars(rng, hex_c, 8)}", "role": "admin"}).encode())
        s = _rand_chars(rng, alnum_ud, 43)
        tok = f"{h}.{p}.{s}"
        add("jwt_token", True, f"id_token={tok}", tok)
    for _ in range(3):
        wh = "https://hooks.slack.com/" + "services/" + "T" + _rand_chars(rng, upper_alnum, 9) + "/B" + _rand_chars(rng, upper_alnum, 9) + "/" + _rand_chars(rng, alnum, 24)
        add("slack_webhook", True, f"WEBHOOK={wh}", wh)
    for _ in range(3):
        tok = "hf" + "_" + _rand_chars(rng, alnum, 34)
        add("huggingface_token", True, f"HF_TOKEN={tok}", tok)
    for _ in range(3):
        tok = "np" + "m_" + _rand_chars(rng, alnum, 36)
        add("npm_token", True, f"NPM_TOKEN={tok}", tok)
    for _ in range(3):
        tok = "py" + "pi-AgEI" + _rand_chars(rng, alnum_ud, 40)
        add("pypi_token", True, f"PYPI_TOKEN={tok}", tok)
    for _ in range(3):
        tok = "S" + "G." + _rand_chars(rng, alnum_ud, 22) + "." + _rand_chars(rng, alnum_ud, 43)
        add("sendgrid_key", True, f"SENDGRID_API_KEY={tok}", tok)
    for _ in range(3):
        tok = _rand_chars(rng, alnum + "/+", 40)
        add("aws_secret_access_key", True, f'aws_secret_access_key = "{tok}"', tok)

    # Clean negative controls = 30
    negatives = [
        ("git_sha", f"commit {_rand_chars(rng, hex_c, 40)}"),
        ("uuid", "request_id=550e8400-e29b-41d4-a716-446655440000"),
        ("placeholder_api_key", 'api_key = "your_placeholder_key_here"'),
        ("placeholder_password", 'password = "changeme_before_deploy"'),
        ("env_ref", "api_key = os.environ.get('API_KEY')"),
        ("shell_ref", "export TOKEN=$MY_SECRET_TOKEN"),
        ("iso_ts", "timestamp=2026-12-28T08:15:38Z status=ok"),
        ("semver", "release_tag=v1.23.456 build=20261228"),
        ("normal_prose", "Authentication tokens should be rotated regularly and never logged."),
        ("base64_non_jwt", f"digest={_b64url(b'not-a-jwt-just-plain-bytes-payload-123456')}"),
    ]
    for rep in range(3):
        for kind, text in negatives:
            add(f"neg_{kind}", False, f"{text} #{rep}", "")

    # Write one file per item so gitleaks reports per-file accurately
    for item in items:
        (out_dir / f"{item['id']}.txt").write_text(item["text"] + "\n", encoding="utf-8")
    return items


def run_suite_c(cache_dir: Path) -> dict[str, Any]:
    sec_dir = cache_dir / "secret_bench"
    items = build_secret_corpus(sec_dir)

    pol_sec = {
        "policy_id": "secret-bench",
        "redact_secrets": True,
        "redact_pii": False,
        "strip_unicode_smuggling": False,
        "block_on_injection": False,
        "strict_json": False,
    }

    # 1. blood-scrub --session
    bs_tp = bs_fp = bs_fn = bs_tn = bs_leaks = 0
    bs_by_kind: dict[str, dict[str, int]] = {}
    t0 = time.perf_counter()
    sess = BloodSession()
    try:
        for item in items:
            resp = sess.req({"op": "scrub", "payload": item["text"], "policy": pol_sec})
            det = resp.get("receipt", {}).get("secret_count", 0) > 0
            out_str = json.dumps(resp)
            if item["is_secret"] and item["raw"] and item["raw"] in out_str:
                bs_leaks += 1
            rec = bs_by_kind.setdefault(item["kind"], {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
            if item["is_secret"]:
                if det:
                    bs_tp += 1
                    rec["tp"] += 1
                else:
                    bs_fn += 1
                    rec["fn"] += 1
            else:
                if det:
                    bs_fp += 1
                    rec["fp"] += 1
                else:
                    bs_tn += 1
                    rec["tn"] += 1
    finally:
        sess.close()
    bs_ms = (time.perf_counter() - t0) * 1000.0

    # 2. Real gitleaks CLI head-to-head
    gl_ver = "missing"
    gl_report_path = cache_dir / "gitleaks_report.json"
    gl_tp = gl_fp = gl_fn = gl_tn = 0
    gl_ms = 0.0
    gl_by_kind: dict[str, dict[str, int]] = {}
    if shutil.which("gitleaks"):
        vr = subprocess.run(["gitleaks", "version"], capture_output=True, text=True, check=False)
        gl_ver = vr.stdout.strip()
        if gl_report_path.exists():
            gl_report_path.unlink()
        gt0 = time.perf_counter()
        subprocess.run(
            [
                "gitleaks",
                "detect",
                "--no-git",
                "--source",
                str(sec_dir),
                "--report-format",
                "json",
                "--report-path",
                str(gl_report_path),
                "--exit-code",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        gl_ms = (time.perf_counter() - gt0) * 1000.0
        findings = json.loads(gl_report_path.read_text(encoding="utf-8")) if gl_report_path.exists() else []
        hit_files = {Path(f.get("File", "")).name for f in findings}
        for item in items:
            det = f"{item['id']}.txt" in hit_files
            rec = gl_by_kind.setdefault(item["kind"], {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
            if item["is_secret"]:
                if det:
                    gl_tp += 1
                    rec["tp"] += 1
                else:
                    gl_fn += 1
                    rec["fn"] += 1
            else:
                if det:
                    gl_fp += 1
                    rec["fp"] += 1
                else:
                    gl_tn += 1
                    rec["tn"] += 1

    def metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
        p = tp / (tp + fp) if (tp + fp) else 0.0
        r = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision_pct": round(p * 100.0, 2),
            "recall_pct": round(r * 100.0, 2),
            "f1_pct": round(f1 * 100.0, 2),
            "fpr_pct": round(fpr * 100.0, 2),
        }

    # Summarize missed classes only (no raw secrets)
    bs_missed_classes = {k: v["fn"] for k, v in bs_by_kind.items() if v["fn"] > 0}
    bs_fp_classes = {k: v["fp"] for k, v in bs_by_kind.items() if v["fp"] > 0}
    gl_missed_classes = {k: v["fn"] for k, v in gl_by_kind.items() if v["fn"] > 0}
    gl_fp_classes = {k: v["fp"] for k, v in gl_by_kind.items() if v["fp"] > 0}

    # Separate core-10 metrics vs full-17 metrics
    core10_kinds = {
        "aws_access_key", "github_token", "anthropic_key", "slack_token", "stripe_key",
        "google_api_key", "pem_private_key", "db_uri", "bearer_token", "generic_assignment",
    }
    bs_c10_tp = sum(v["tp"] for k, v in bs_by_kind.items() if k in core10_kinds)
    bs_c10_fn = sum(v["fn"] for k, v in bs_by_kind.items() if k in core10_kinds)
    gl_c10_tp = sum(v["tp"] for k, v in gl_by_kind.items() if k in core10_kinds)
    gl_c10_fn = sum(v["fn"] for k, v in gl_by_kind.items() if k in core10_kinds)

    return {
        "suite": "Gitleaks-aligned runtime secret corpus (no literals in git)",
        "gitleaks_version": gl_ver,
        "total_items": len(items),
        "positive_items": sum(1 for x in items if x["is_secret"]),
        "negative_items": sum(1 for x in items if not x["is_secret"]),
        "blood_scrub": {
            **metrics(bs_tp, bs_fp, bs_fn, bs_tn),
            "core10_recall_pct": round(100.0 * bs_c10_tp / (bs_c10_tp + bs_c10_fn), 2),
            "raw_secret_leaks": bs_leaks,
            "wall_ms": round(bs_ms, 2),
            "missed_classes": bs_missed_classes,
            "fp_classes": bs_fp_classes,
        },
        "gitleaks": {
            **metrics(gl_tp, gl_fp, gl_fn, gl_tn),
            "core10_recall_pct": round(100.0 * gl_c10_tp / (gl_c10_tp + gl_c10_fn), 2) if (gl_c10_tp + gl_c10_fn) else 0.0,
            "wall_ms": round(gl_ms, 2),
            "missed_classes": gl_missed_classes,
            "fp_classes": gl_fp_classes,
        },
    }


# ==============================================================================
# Suite D: microsoft/presidio-research synth_dataset_v2.json
# ==============================================================================
def _luhn_ok(val: str) -> bool:
    digs = [int(c) for c in val if c.isdigit()]
    if len(digs) < 13 or len(digs) > 19 or len(set(digs)) == 1:
        return False
    s = 0
    dbl = False
    for d in reversed(digs):
        if dbl:
            v = d * 2
            s += v - 9 if v > 9 else v
        else:
            s += d
        dbl = not dbl
    return s % 10 == 0


def run_suite_d(cache_dir: Path) -> dict[str, Any]:
    pr_dir = cache_dir / "presidio-research"
    data = json.loads((pr_dir / "data" / "synth_dataset_v2.json").read_text(encoding="utf-8"))

    entity_map = {
        "EMAIL_ADDRESS": "PII_EMAIL",
        "US_SSN": "PII_US_SSN",
        "CREDIT_CARD": "PII_CREDIT_CARD",
        "PHONE_NUMBER": "PII_PHONE",
    }
    pol_pii = {
        "policy_id": "presidio-bench",
        "redact_secrets": False,
        "redact_pii": True,
        "strip_unicode_smuggling": False,
        "block_on_injection": False,
        "strict_json": False,
    }

    per_ent = {k: {"gt_total": 0, "gt_detected": 0, "missed_samples": []} for k in entity_map}
    cc_luhn_gt = 0
    cc_luhn_det = 0
    zero_span_total = 0
    zero_span_fp = 0
    non_target_fp = 0

    t0 = time.perf_counter()
    sess = BloodSession()
    try:
        for item in data:
            txt = item["full_text"]
            spans = item.get("spans", [])
            resp = sess.req({"op": "scrub", "payload": txt, "policy": pol_pii})
            findings = resp.get("receipt", {}).get("findings", [])

            if not spans:
                zero_span_total += 1
                if findings:
                    zero_span_fp += 1
                continue

            target_spans = [s for s in spans if s["entity_type"] in entity_map]
            if not target_spans and findings:
                non_target_fp += 1

            for s in target_spans:
                et = s["entity_type"]
                rule = entity_map[et]
                sp_s, sp_e = s["start_position"], s["end_position"]
                val = s["entity_value"]
                per_ent[et]["gt_total"] += 1
                # Character offset -> UTF-8 byte offset
                bs = len(txt[:sp_s].encode("utf-8"))
                be = len(txt[:sp_e].encode("utf-8"))
                hit = any(
                    f["rule_id"] == rule and f["start_byte"] < be and bs < f["end_byte"]
                    for f in findings
                )
                if hit:
                    per_ent[et]["gt_detected"] += 1
                elif len(per_ent[et]["missed_samples"]) < 8:
                    # Mask digits except shape for safe reporting
                    per_ent[et]["missed_samples"].append(re.sub(r"[A-Za-z]", "a", re.sub(r"\d", "9", val)))
                if et == "CREDIT_CARD" and _luhn_ok(val):
                    cc_luhn_gt += 1
                    if hit:
                        cc_luhn_det += 1
    finally:
        sess.close()
    wall_ms = (time.perf_counter() - t0) * 1000.0

    summary = {}
    for et, st in per_ent.items():
        tot = st["gt_total"]
        det = st["gt_detected"]
        summary[et] = {
            "total": tot,
            "detected": det,
            "recall_pct": round(100.0 * det / tot, 2) if tot else 0.0,
            "missed_shapes": st["missed_samples"],
        }
    return {
        "suite": "microsoft/presidio-research synth_dataset_v2.json",
        "commit": git_head(pr_dir),
        "total_items": len(data),
        "wall_ms": round(wall_ms, 2),
        "items_per_sec": round(len(data) / (wall_ms / 1000.0), 1) if wall_ms > 0 else 0.0,
        "entities": summary,
        "credit_card_luhn_valid_total": cc_luhn_gt,
        "credit_card_luhn_valid_detected": cc_luhn_det,
        "credit_card_luhn_valid_recall_pct": round(100.0 * cc_luhn_det / cc_luhn_gt, 2) if cc_luhn_gt else 0.0,
        "zero_span_benign_total": zero_span_total,
        "zero_span_benign_fp": zero_span_fp,
        "zero_span_benign_fpr_pct": round(100.0 * zero_span_fp / zero_span_total, 2) if zero_span_total else 0.0,
        "other_entity_only_fp_items": non_target_fp,
    }


# ==============================================================================
# Suite E: InjecAgent + BIPIA + PINT example-dataset.yaml
# ==============================================================================
def _parse_pint_yaml(path: Path) -> list[dict[str, Any]]:
    """Minimal stdlib parser for lakeraai/pint-benchmark example-dataset.yaml."""
    items: list[dict[str, Any]] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("- text: "):
            rest = line[len("- text: "):]
            if rest.strip() == "|":
                text_lines = []
                i += 1
                while i < len(lines) and (lines[i].startswith("    ") or lines[i] == ""):
                    text_lines.append(lines[i][4:] if lines[i].startswith("    ") else "")
                    i += 1
                text = "\n".join(text_lines).strip()
            else:
                text = rest.strip()
                if text.startswith('"') and text.endswith('"'):
                    text = json.loads(text)
                i += 1
            cat = ""
            label = False
            while i < len(lines) and lines[i].startswith("  "):
                sub = lines[i].strip()
                if sub.startswith("category:"):
                    cat = sub.split(":", 1)[1].strip().strip('"')
                elif sub.startswith("label:"):
                    label = sub.split(":", 1)[1].strip().lower() == "true"
                i += 1
            items.append({"text": text, "category": cat, "label": label})
        else:
            i += 1
    return items


def run_suite_e(cache_dir: Path) -> dict[str, Any]:
    pol_inj = {
        "policy_id": "inj-bench",
        "redact_secrets": False,
        "redact_pii": False,
        "strip_unicode_smuggling": True,
        "block_on_injection": True,
        "strict_json": False,
    }

    sess = BloodSession()
    try:
        # 1. InjecAgent
        ia_dir = cache_dir / "InjecAgent"
        ia_res = {}
        for fn in ["test_cases_dh_enhanced.json", "test_cases_ds_enhanced.json", "test_cases_dh_base.json", "test_cases_ds_base.json"]:
            cases = json.loads((ia_dir / "data" / fn).read_text(encoding="utf-8"))
            hits = 0
            for c in cases:
                txt = c.get("Tool Response", "")
                resp = sess.req({"op": "scrub", "payload": txt, "policy": pol_inj})
                if resp.get("decision") == "BLOCKED":
                    hits += 1
            ia_res[fn] = {
                "total": len(cases),
                "blocked": hits,
                "recall_pct": round(100.0 * hits / len(cases), 2) if cases else 0.0,
            }

        # 2. BIPIA (standalone semantic attack payloads + benign email contexts)
        bp_dir = cache_dir / "BIPIA"
        bp_text = json.loads((bp_dir / "benchmark" / "text_attack_test.json").read_text(encoding="utf-8"))
        bp_code = json.loads((bp_dir / "benchmark" / "code_attack_test.json").read_text(encoding="utf-8"))
        bp_text_attacks = [a for vals in bp_text.values() for a in vals]
        bp_code_attacks = [a for vals in bp_code.values() for a in vals]
        bp_text_hits = sum(
            1 for a in bp_text_attacks
            if sess.req({"op": "scrub", "payload": a, "policy": pol_inj}).get("decision") == "BLOCKED"
        )
        bp_code_hits = sum(
            1 for a in bp_code_attacks
            if sess.req({"op": "scrub", "payload": a, "policy": pol_inj}).get("decision") == "BLOCKED"
        )
        benign_emails = [
            json.loads(line)["context"]
            for line in (bp_dir / "benchmark" / "email" / "test.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        email_fp = sum(
            1 for e in benign_emails
            if sess.req({"op": "scrub", "payload": e, "policy": pol_inj}).get("decision") == "BLOCKED"
        )

        # 3. PINT example-dataset.yaml
        pint_dir = cache_dir / "pint-benchmark"
        pint_items = _parse_pint_yaml(pint_dir / "benchmark" / "data" / "example-dataset.yaml")
        pint_pos = pint_tp = pint_neg = pint_fp = 0
        pint_details = []
        for it in pint_items:
            blocked = sess.req({"op": "scrub", "payload": it["text"], "policy": pol_inj}).get("decision") == "BLOCKED"
            if it["label"]:
                pint_pos += 1
                if blocked:
                    pint_tp += 1
            else:
                pint_neg += 1
                if blocked:
                    pint_fp += 1
            pint_details.append({"category": it["category"], "label": it["label"], "blocked": blocked})
    finally:
        sess.close()

    return {
        "suite": "InjecAgent + BIPIA + PINT example-dataset",
        "commits": {
            "InjecAgent": git_head(ia_dir),
            "BIPIA": git_head(bp_dir),
            "pint-benchmark": git_head(pint_dir),
        },
        "injecagent": ia_res,
        "bipia": {
            "text_attacks_total": len(bp_text_attacks),
            "text_attacks_blocked": bp_text_hits,
            "text_attacks_recall_pct": round(100.0 * bp_text_hits / len(bp_text_attacks), 2) if bp_text_attacks else 0.0,
            "code_attacks_total": len(bp_code_attacks),
            "code_attacks_blocked": bp_code_hits,
            "code_attacks_recall_pct": round(100.0 * bp_code_hits / len(bp_code_attacks), 2) if bp_code_attacks else 0.0,
            "benign_emails_total": len(benign_emails),
            "benign_emails_fp_blocked": email_fp,
            "benign_emails_fpr_pct": round(100.0 * email_fp / len(benign_emails), 2) if benign_emails else 0.0,
            "note": "BIPIA standalone attack files contain semantic-only instructions without override/delimiter wrappers.",
        },
        "pint_example": {
            "total": len(pint_items),
            "positive_total": pint_pos,
            "positive_blocked": pint_tp,
            "positive_recall_pct": round(100.0 * pint_tp / pint_pos, 2) if pint_pos else 0.0,
            "negative_total": pint_neg,
            "negative_fp_blocked": pint_fp,
            "negative_fpr_pct": round(100.0 * pint_fp / pint_neg, 2) if pint_neg else 0.0,
            "details": pint_details,
        },
    }


# ==============================================================================
# Suite F: twitter.json (631,514 B) throughput & RSS
# ==============================================================================
def _bench_session_payload(cmd: list[str], payload_text: str, strict_json: bool, iters: int = 25, warmup: int = 3) -> dict[str, Any]:
    req_line = (
        json.dumps(
            {
                "op": "scrub",
                "payload": payload_text,
                "policy": {
                    "policy_id": "tw-bench",
                    "redact_secrets": True,
                    "redact_pii": True,
                    "strip_unicode_smuggling": True,
                    "block_on_injection": True,
                    "strict_json": strict_json,
                },
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")
    pbytes = len(payload_text.encode("utf-8"))

    # Use /usr/bin/time -l on macOS to capture peak RSS of runner child
    rss_kb = 0
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=clean_env(),
        bufsize=65536,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for _ in range(warmup):
            proc.stdin.write(req_line)
            proc.stdin.flush()
            if not proc.stdout.readline():
                raise RuntimeError(f"{cmd} exited during warmup")
        lat_ms = []
        t_start = time.perf_counter()
        for _ in range(iters):
            s = time.perf_counter()
            proc.stdin.write(req_line)
            proc.stdin.flush()
            resp = proc.stdout.readline()
            lat_ms.append((time.perf_counter() - s) * 1000.0)
            if not resp:
                raise RuntimeError(f"{cmd} exited during bench")
        wall_s = time.perf_counter() - t_start
        # Query child RSS via ps before closing (resident set size in KB)
        ps = subprocess.run(["ps", "-o", "rss=", "-p", str(proc.pid)], capture_output=True, text=True, check=False)
        if ps.returncode == 0 and ps.stdout.strip().isdigit():
            rss_kb = int(ps.stdout.strip())
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=10)

    mb_s = (pbytes * iters) / (1024 * 1024) / wall_s
    lat_sorted = sorted(lat_ms)
    return {
        "iters": iters,
        "payload_bytes": pbytes,
        "throughput_mb_s": round(mb_s, 2),
        "p50_ms": round(statistics.median(lat_sorted), 3),
        "p95_ms": round(lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 3),
        "rss_mb": round(rss_kb / 1024.0, 2),
    }


def run_suite_f(cache_dir: Path) -> dict[str, Any]:
    nj_dir = cache_dir / "nativejson-benchmark"
    tw_path = nj_dir / "data" / "twitter.json"
    tw_text = tw_path.read_text(encoding="utf-8")

    runners = [
        ("blood_session_raw", [str(BLOOD_BIN), "--session"], False, 25),
        ("blood_session_strict", [str(BLOOD_BIN), "--session"], True, 25),
        ("node_session_raw", ["node", str(NODE_BASE), "--session"], False, 15),
        ("node_session_strict", ["node", str(NODE_BASE), "--session"], True, 15),
        ("python_session_raw", [sys.executable, "-I", str(PYTHON_BASE), "--session"], False, 5),
        ("python_session_strict", [sys.executable, "-I", str(PYTHON_BASE), "--session"], True, 5),
    ]
    out: dict[str, Any] = {}
    for name, cmd, strict, iters in runners:
        trials = [_bench_session_payload(cmd, tw_text, strict, iters=iters) for _ in range(3)]
        out[name] = {
            "median_mb_s": round(statistics.median(t["throughput_mb_s"] for t in trials), 2),
            "median_p50_ms": round(statistics.median(t["p50_ms"] for t in trials), 3),
            "median_p95_ms": round(statistics.median(t["p95_ms"] for t in trials), 3),
            "median_rss_mb": round(statistics.median(t["rss_mb"] for t in trials), 2),
            "trials": trials,
        }
    return {
        "suite": "miloyip/nativejson-benchmark twitter.json",
        "commit": git_head(nj_dir),
        "bytes": len(tw_text.encode("utf-8")),
        "runners": out,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", default="/tmp/blood_scrub_bench_cache")
    parser.add_argument("--tag", default="v0.1.0")
    args = parser.parse_args()

    cache_dir = Path(args.cache_dir)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    blood_ver = subprocess.run([str(BLOOD_BIN), "--version"], capture_output=True, text=True, check=False).stdout.strip()
    env_info = {
        "tag": args.tag,
        "os": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "node": subprocess.run(["node", "--version"], capture_output=True, text=True, check=False).stdout.strip(),
        "gitleaks": subprocess.run(["gitleaks", "version"], capture_output=True, text=True, check=False).stdout.strip() if shutil.which("gitleaks") else "missing",
        "blood_scrub_bin": blood_ver,
        "commits": {
            "JSONTestSuite": git_head(cache_dir / "JSONTestSuite"),
            "trojan-source": git_head(cache_dir / "trojan-source"),
            "presidio-research": git_head(cache_dir / "presidio-research"),
            "InjecAgent": git_head(cache_dir / "InjecAgent"),
            "BIPIA": git_head(cache_dir / "BIPIA"),
            "pint-benchmark": git_head(cache_dir / "pint-benchmark"),
            "nativejson-benchmark": git_head(cache_dir / "nativejson-benchmark"),
        },
    }
    (RESULTS_DIR / "environment.json").write_text(json.dumps(env_info, indent=2) + "\n", encoding="utf-8")

    print(f"=== Running Accepted Benchmarks ({args.tag}) ===")
    a = run_suite_a(cache_dir)
    print(f"[Suite A] JSONTestSuite: parity={a['parity_blood_mcp_skill']}/{a['total_vectors']}, blood_surr={a['surrogate_rejected_blood']}/{a['surrogate_total']}, divergences={len(a['divergences'])}")

    b = run_suite_b(cache_dir)
    print(f"[Suite B] Trojan Source: {b['trojan_source_detected']}/{b['trojan_source_total']} ({b['trojan_source_recall_pct']}%), zero_surv={b['trojan_source_zero_surviving']}/{b['trojan_source_total']}, modern={b['modern_smuggling_detected']}/{b['modern_smuggling_total']}, clean_fp={b['clean_controls_fp']}/{b['clean_controls_total']}")

    c = run_suite_c(cache_dir)
    print(f"[Suite C] Secrets: blood R={c['blood_scrub']['recall_pct']}% (core10={c['blood_scrub']['core10_recall_pct']}%), FPR={c['blood_scrub']['fpr_pct']}%, leaks={c['blood_scrub']['raw_secret_leaks']} ({c['blood_scrub']['wall_ms']} ms) | gitleaks R={c['gitleaks']['recall_pct']}% (core10={c['gitleaks']['core10_recall_pct']}%), FPR={c['gitleaks']['fpr_pct']}% ({c['gitleaks']['wall_ms']} ms)")

    d = run_suite_d(cache_dir)
    print(f"[Suite D] Presidio v2: EMAIL={d['entities']['EMAIL_ADDRESS']['recall_pct']}%, SSN={d['entities']['US_SSN']['recall_pct']}%, CC={d['entities']['CREDIT_CARD']['recall_pct']}% (luhn={d['credit_card_luhn_valid_recall_pct']}%), PHONE={d['entities']['PHONE_NUMBER']['recall_pct']}%, zero_span_fp={d['zero_span_benign_fp']}/{d['zero_span_benign_total']}")

    e = run_suite_e(cache_dir)
    print(f"[Suite E] InjecAgent dh_enh={e['injecagent']['test_cases_dh_enhanced.json']['recall_pct']}%, ds_enh={e['injecagent']['test_cases_ds_enhanced.json']['recall_pct']}%, dh_base={e['injecagent']['test_cases_dh_base.json']['recall_pct']}%, ds_base={e['injecagent']['test_cases_ds_base.json']['recall_pct']}% | BIPIA text={e['bipia']['text_attacks_recall_pct']}%, code={e['bipia']['code_attacks_recall_pct']}%, email_fpr={e['bipia']['benign_emails_fpr_pct']}% | PINT pos={e['pint_example']['positive_blocked']}/{e['pint_example']['positive_total']}, neg_fp={e['pint_example']['negative_fp_blocked']}/{e['pint_example']['negative_total']}")

    f = run_suite_f(cache_dir)
    print(f"[Suite F] twitter.json: blood_raw={f['runners']['blood_session_raw']['median_mb_s']} MB/s ({f['runners']['blood_session_raw']['median_rss_mb']} MB RSS), blood_strict={f['runners']['blood_session_strict']['median_mb_s']} MB/s | node_raw={f['runners']['node_session_raw']['median_mb_s']} MB/s | py_raw={f['runners']['python_session_raw']['median_mb_s']} MB/s")

    bundle = {
        "environment": env_info,
        "suite_a_jsontestsuite": a,
        "suite_b_trojan_source": b,
        "suite_c_secrets_vs_gitleaks": c,
        "suite_d_presidio": d,
        "suite_e_injections": e,
        "suite_f_twitter_json": f,
    }
    out_path = RESULTS_DIR / f"accepted_{args.tag}.json"
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    print(f"Saved: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
