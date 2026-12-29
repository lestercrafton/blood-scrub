#!/usr/bin/env python3
"""Verify negative compiler fixtures against blood --json check in isolated temp workspaces."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

BLOOD_BIN = os.environ.get("BLOOD_BIN", os.path.expanduser("~/.blood/bin/blood"))
REPO_ROOT = Path(__file__).resolve().parent.parent
NEGATIVE_DIR = REPO_ROOT / "negative"
CORE_DIR = REPO_ROOT / "core"

FIXTURES = [
    {
        "file": "linear_payload_dropped.txt",
        "expected_code": "linear_not_consumed",
        "caps": "[.Stdio, .Env]",
    },
    {
        "file": "linear_permit_double_use.txt",
        "expected_code": "use_after_move",
        "caps": "[.Stdio, .Env]",
    },
    {
        "file": "linear_taint_type_mismatch.txt",
        "expected_code": "type_mismatch",
        "caps": "[.Stdio, .Env]",
    },
    {
        "file": "cli_fs_escape.txt",
        "expected_code": "service_wiring",
        "caps": "[.Stdio, .Env]",
        "entry": '    entry: "neg.main"\n',
    },
    {
        "file": "core_stdio_escape.txt",
        "expected_code": "service_wiring",
        "caps": "[]",
        "entry": '    entry: "neg.main"\n',
    },
    {
        "file": "immutable_borrow_mut.txt",
        "expected_code": "cannot_mutate_immutable_borrow",
        "caps": "[.Stdio, .Env]",
    },
    {
        "file": "unhandled_scrub_error.txt",
        "expected_code": "unhandled_failure",
        "caps": "[.Stdio, .Env]",
    },
]


def run_fixture(spec: dict[str, str]) -> tuple[bool, str]:
    fixture_path = NEGATIVE_DIR / spec["file"]
    if not fixture_path.is_file():
        return False, f"missing fixture file: {fixture_path}"

    snippet = fixture_path.read_text(encoding="utf-8")
    expected_code = spec["expected_code"]
    caps = spec["caps"]

    with tempfile.TemporaryDirectory(prefix="blood_scrub_neg_") as tmp:
        ws = Path(tmp)
        (ws / "workspace.blood").write_text(
            'Workspace {\n    toolchain: "0.0.25"\n    members: ["core", "neg"]\n}\n',
            encoding="utf-8",
        )

        tmp_core = ws / "core"
        tmp_core_src = tmp_core / "src"
        tmp_core_src.mkdir(parents=True, exist_ok=True)
        shutil.copy2(CORE_DIR / "package.blood", tmp_core / "package.blood")
        for src_file in sorted((CORE_DIR / "src").glob("*.blood")):
            shutil.copy2(src_file, tmp_core_src / src_file.name)

        neg_pkg = ws / "neg"
        neg_src = neg_pkg / "src"
        neg_src.mkdir(parents=True, exist_ok=True)
        entry_line = spec.get("entry", "")
        (neg_pkg / "package.blood").write_text(
            f'Package {{\n'
            f'    name: "neg"\n'
            f'{entry_line}'
            f'    caps: {caps}\n'
            f'    deps: [\n'
            f'        Dep {{ name: "core", source: .Path {{ path: "../core" }}, caps: [] }}\n'
            f'    ]\n'
            f'}}\n',
            encoding="utf-8",
        )
        (neg_src / "neg.blood").write_text(snippet, encoding="utf-8")

        env = os.environ.copy()
        env["BLOOD_TOOLCHAIN_AUTO"] = "0"
        env["BLOOD_OFFLINE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        proc = subprocess.run(
            [BLOOD_BIN, "--json", "check"],
            cwd=str(ws),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

        first_line = proc.stdout.splitlines()[0] if proc.stdout.splitlines() else ""
        if not first_line:
            return False, f"empty stdout (rc={proc.returncode}, stderr={proc.stderr.strip()!r})"

        try:
            payload = json.loads(first_line)
        except json.JSONDecodeError as exc:
            return False, f"invalid JSON from blood --json check: {exc}; line={first_line!r}"

        if payload.get("ok") is not False:
            return False, f"expected ok=false, got {payload.get('ok')!r}"

        diagnostics = payload.get("diagnostics", [])
        joined = "\n".join(str(d) for d in diagnostics)
        if expected_code not in joined:
            return False, f"expected diagnostic {expected_code!r}, got diagnostics={diagnostics!r}"

        return True, f"rejected with {expected_code}"


def main() -> int:
    all_passed = True
    for spec in FIXTURES:
        ok, detail = run_fixture(spec)
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {spec['file']}: {detail}")
        if not ok:
            all_passed = False
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
