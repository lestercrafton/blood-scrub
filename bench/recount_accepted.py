#!/usr/bin/env python3
"""Offline auditor for bench/results/accepted/accepted_*.json (zero network, stdlib only)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path

RESULTS_DIR = Path(__file__).resolve().parent / "results" / "accepted"


def summarize(path: Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    env = d["environment"]
    a = d["suite_a_jsontestsuite"]
    b = d["suite_b_trojan_source"]
    c = d["suite_c_secrets_vs_gitleaks"]
    pr = d["suite_d_presidio"]
    e = d["suite_e_injections"]
    f = d["suite_f_twitter_json"]

    print(f"=== {path.name} (tag={env['tag']}, bin={env['blood_scrub_bin']}) ===")
    print(
        f"  A JSONTestSuite : parity={a['parity_blood_mcp_skill']}/{a['total_vectors']} | "
        f"blood n_rej={a['results']['blood_scrub']['n_reject']}/{a['results']['blood_scrub']['n_total']} | "
        f"blood y_acc={a['results']['blood_scrub']['y_accept']}/{a['results']['blood_scrub']['y_total']} | "
        f"blood i_rej={a['results']['blood_scrub']['i_reject']} | "
        f"surr_rej={a['surrogate_rejected_blood']}/{a['surrogate_total']} | "
        f"crashes={a['results']['blood_scrub']['crashes']}"
    )
    print(
        f"  B Trojan Source : ts={b['trojan_source_detected']}/{b['trojan_source_total']} ({b['trojan_source_recall_pct']}%) | "
        f"zero_surv={b['trojan_source_zero_surviving']}/{b['trojan_source_total']} | "
        f"modern={b['modern_smuggling_detected']}/{b['modern_smuggling_total']} | "
        f"clean_fp={b['clean_controls_fp']}/{b['clean_controls_total']} ({b['clean_controls_fpr_pct']}%)"
    )
    bs, gl = c["blood_scrub"], c["gitleaks"]
    print(
        f"  C Secrets (17)  : blood R={bs['recall_pct']}% P={bs['precision_pct']}% FPR={bs['fpr_pct']}% "
        f"(core10={bs['core10_recall_pct']}%) leaks={bs['raw_secret_leaks']} {bs['wall_ms']}ms | "
        f"gitleaks R={gl['recall_pct']}% P={gl['precision_pct']}% FPR={gl['fpr_pct']}% "
        f"(core10={gl['core10_recall_pct']}%) {gl['wall_ms']}ms"
    )
    if bs["missed_classes"]:
        print(f"    blood missed  : {bs['missed_classes']}")
    if bs["fp_classes"]:
        print(f"    blood FPs     : {bs['fp_classes']}")
    if gl["missed_classes"]:
        print(f"    gitleaks miss : {gl['missed_classes']}")
    if gl["fp_classes"]:
        print(f"    gitleaks FPs  : {gl['fp_classes']}")
    print(
        f"  D Presidio v2   : EMAIL={pr['entities']['EMAIL_ADDRESS']['detected']}/{pr['entities']['EMAIL_ADDRESS']['total']} ({pr['entities']['EMAIL_ADDRESS']['recall_pct']}%) | "
        f"SSN={pr['entities']['US_SSN']['detected']}/{pr['entities']['US_SSN']['total']} ({pr['entities']['US_SSN']['recall_pct']}%) | "
        f"CC={pr['entities']['CREDIT_CARD']['detected']}/{pr['entities']['CREDIT_CARD']['total']} (luhn={pr['credit_card_luhn_valid_detected']}/{pr['credit_card_luhn_valid_total']}, {pr['credit_card_luhn_valid_recall_pct']}%) | "
        f"PHONE={pr['entities']['PHONE_NUMBER']['detected']}/{pr['entities']['PHONE_NUMBER']['total']} ({pr['entities']['PHONE_NUMBER']['recall_pct']}%) | "
        f"zero_span_fp={pr['zero_span_benign_fp']}/{pr['zero_span_benign_total']}"
    )
    print(
        f"  E Injections    : InjecAgent dh_enh={e['injecagent']['test_cases_dh_enhanced.json']['blocked']}/{e['injecagent']['test_cases_dh_enhanced.json']['total']} ({e['injecagent']['test_cases_dh_enhanced.json']['recall_pct']}%), "
        f"ds_enh={e['injecagent']['test_cases_ds_enhanced.json']['blocked']}/{e['injecagent']['test_cases_ds_enhanced.json']['total']} ({e['injecagent']['test_cases_ds_enhanced.json']['recall_pct']}%), "
        f"dh_base={e['injecagent']['test_cases_dh_base.json']['recall_pct']}%, ds_base={e['injecagent']['test_cases_ds_base.json']['recall_pct']}% | "
        f"BIPIA text={e['bipia']['text_attacks_recall_pct']}% code={e['bipia']['code_attacks_recall_pct']}% email_fpr={e['bipia']['benign_emails_fpr_pct']}% | "
        f"PINT pos={e['pint_example']['positive_blocked']}/{e['pint_example']['positive_total']} neg_fp={e['pint_example']['negative_fp_blocked']}/{e['pint_example']['negative_total']}"
    )
    r = f["runners"]
    print(
        f"  F twitter.json  : blood_raw={r['blood_session_raw']['median_mb_s']} MB/s ({r['blood_session_raw']['median_p50_ms']} ms, {r['blood_session_raw']['median_rss_mb']} MB) | "
        f"blood_strict={r['blood_session_strict']['median_mb_s']} MB/s ({r['blood_session_strict']['median_p50_ms']} ms) | "
        f"node_raw={r['node_session_raw']['median_mb_s']} MB/s ({r['node_session_raw']['median_rss_mb']} MB) | "
        f"py_raw={r['python_session_raw']['median_mb_s']} MB/s ({r['python_session_raw']['median_rss_mb']} MB)"
    )
    return d


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=None, help="Audit a specific accepted_<tag>.json file")
    args = parser.parse_args()

    if args.tag:
        paths = [RESULTS_DIR / f"accepted_{args.tag}.json"]
    else:
        paths = sorted(RESULTS_DIR.glob("accepted_*.json"))
    if not paths:
        print("No accepted benchmark results found.", file=sys.stderr)
        return 1

    ok = True
    for p in paths:
        if not p.exists():
            print(f"Missing: {p}", file=sys.stderr)
            ok = False
            continue
        d = summarize(p)
        enforce_gate = args.tag is not None or d["environment"]["tag"] != "v0.1.0"
        if enforce_gate and d["suite_c_secrets_vs_gitleaks"]["blood_scrub"]["raw_secret_leaks"] != 0:
            print(f"FAIL: raw secret leak in {p.name}", file=sys.stderr)
            ok = False
        if d["suite_a_jsontestsuite"]["results"]["blood_scrub"]["crashes"] != 0:
            print(f"FAIL: crashes in Suite A {p.name}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
