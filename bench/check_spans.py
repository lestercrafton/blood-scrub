#!/usr/bin/env python3
"""Audit exact, typed byte spans on a pinned synthetic Presidio corpus."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_accepted_benchmarks import BLOOD_BIN, BloodSession

DIGEST = "ec08a771ba8135314cafb60752b2295212222ba3a4cd75d73811839c699e0012"
TARGETS = {
    "PII_EMAIL": "EMAIL_ADDRESS",
    "PII_PHONE": "PHONE_NUMBER",
    "PII_US_SSN": "US_SSN",
    "PII_CREDIT_CARD": "CREDIT_CARD",
}


def audit(corpus, binary):
    raw = corpus.read_bytes()
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Expected synth_dataset_v2.json at Presidio Research 0cee076")
    messages = json.loads(raw)
    totals, matches, extras = Counter(), Counter(), Counter()
    controls = flagged = 0
    session = BloodSession(binary)
    try:
        for row in messages:
            text = row["full_text"]
            response = session.req({
                "op": "scrub", "payload": text,
                "policy": {"policy_id": "presidio-bench", "redact_secrets": False,
                           "redact_pii": True, "strip_unicode_smuggling": False,
                           "block_on_injection": False, "strict_json": False},
            })
            if not response.get("ok"):
                raise RuntimeError("Scrub failed during span audit")
            found = Counter((TARGETS[f["rule_id"]], f["start_byte"], f["end_byte"])
                            for f in response["receipt"]["findings"])
            if not row["spans"]:
                controls += 1
                flagged += bool(found)
            for span in row["spans"]:
                entity = span["entity_type"]
                if entity not in TARGETS.values():
                    continue
                start = len(text[:span["start_position"]].encode("utf-8"))
                end = len(text[:span["end_position"]].encode("utf-8"))
                totals[entity] += 1
                key = (entity, start, end)
                if found[key]:
                    matches[entity] += 1
                    found[key] -= 1
            extras.update(k[0] for k in found.elements())
    finally:
        session.close()
    print(json.dumps({"messages": len(messages), "expected": totals, "exact": matches,
                      "extra": extras, "controls": controls, "controls_flagged": flagged},
                     indent=2, sort_keys=True))
    return 0 if matches == totals and not flagged and sum(extras.values()) <= 3 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--binary", type=Path, default=BLOOD_BIN)
    args = parser.parse_args()
    raise SystemExit(audit(args.corpus, args.binary.resolve()))
