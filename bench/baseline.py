#!/usr/bin/env python3
"""Python 3 stdlib parity baseline for blood-scrub (oneshot + --session)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import re
from typing import Any

SCHEMA_VERSION = "blood-scrub/v1"
MAX_INPUT_BYTES = 1_048_576
MAX_SESSION_LINE_BYTES = 4_194_304
DEFAULT_MAX_JSON_DEPTH = 64
MAX_ENVELOPE_JSON_DEPTH = 128
DIGEST_ALG = "fnv1a128-noncrypto"
ZERO_DIGEST = "0" * 32

MASK64 = 0xFFFFFFFFFFFFFFFF
FNV_OFFSET_BASIS_0 = 14695981039346656037
FNV_PRIME_0 = 1099511628211
LANE1_INIT = 11400714819323198485
LANE1_ADD = 0x9E3779B97F4A7C15
LANE1_MUL = 6364136223846793005
MIX_MUL = 0xBF58476D1CE4E5B9


def fnv1a128_bytes(data: bytes) -> str:
    h0 = FNV_OFFSET_BASIS_0
    h1 = LANE1_INIT
    for b in data:
        h0 = ((h0 ^ b) * FNV_PRIME_0) & MASK64
        x = (h1 ^ ((b + LANE1_ADD) & MASK64)) & MASK64
        rot = ((x << 13) | (x >> 51)) & MASK64
        h1 = (rot * LANE1_MUL) & MASK64
    h0 ^= h0 >> 30
    h0 = (h0 * MIX_MUL) & MASK64
    h0 ^= h0 >> 27
    h1 ^= h1 >> 30
    h1 = (h1 * MIX_MUL) & MASK64
    h1 ^= h1 >> 27
    return f"{h0:016x}{h1:016x}"


# Stage A: Unicode Smuggling
_UNICODE_RE = re.compile(
    "["
    "\u200b-\u200f\u2060-\u2064\ufeff\u034f\u180e"
    "\u202a-\u202e\u2066-\u2069\u061c"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef"
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "]"
)


def classify_unicode(ch: str) -> tuple[str, str, str]:
    cp = ord(ch)
    if (0x200B <= cp <= 0x200F) or (0x2060 <= cp <= 0x2064) or cp in (0xFEFF, 0x034F, 0x180E):
        return ("UNICODE_ZERO_WIDTH", "high", "zero-width or invisible Unicode character neutralized")
    if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp == 0x061C:
        return ("UNICODE_BIDI_CONTROL", "critical", "bidirectional control character neutralized")
    if (0xE0000 <= cp <= 0xE007F) or (0xE0100 <= cp <= 0xE01EF):
        return ("UNICODE_TAG_BLOCK", "critical", "Unicode tag-block or supplement smuggling scalar neutralized")
    return ("UNICODE_CONTROL_CHAR", "medium", "disallowed control character neutralized")


def stage_a_unicode(raw: str, strip_enabled: bool, detect_enabled: bool) -> tuple[str, list[dict[str, Any]]]:
    if not strip_enabled and not detect_enabled:
        return raw, []
    findings: list[dict[str, Any]] = []
    if not _UNICODE_RE.search(raw):
        return raw, findings
    out_parts: list[str] = []
    last = 0
    for m in _UNICODE_RE.finditer(raw):
        s, e = m.start(), m.end()
        rule_id, sev, msg = classify_unicode(m.group(0))
        findings.append(
            {
                "rule_id": rule_id,
                "category": "unicode",
                "severity": sev,
                "start_byte": s,
                "end_byte": e,
                "line": 1,
                "col": 1,
                "replacement": "",
                "message": msg,
            }
        )
        if strip_enabled:
            out_parts.append(raw[last:s])
            last = e
    if strip_enabled:
        out_parts.append(raw[last:])
        return "".join(out_parts), findings
    return raw, findings


# Stage B: Strict JSON structural check
class _StructError(Exception):
    def __init__(self, rule_id: str, msg: str) -> None:
        super().__init__(msg)
        self.rule_id = rule_id
        self.msg = msg


def _reject_const(_tok: str) -> None:
    raise _StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _StructError("STRUCT_JSON_DUPLICATE_KEY", "duplicate JSON object key rejected")
        out[k] = v
    return out


def _assert_no_lone_surrogates(val: Any) -> None:
    if isinstance(val, str):
        try:
            val.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _StructError("STRUCT_JSON_INVALID", "lone UTF-16 surrogate rejected") from exc
    elif isinstance(val, dict):
        for k, v in val.items():
            _assert_no_lone_surrogates(k)
            _assert_no_lone_surrogates(v)
    elif isinstance(val, list):
        for item in val:
            _assert_no_lone_surrogates(item)


def _check_depth(val: Any, max_depth: int) -> None:
    if isinstance(val, str):
        _assert_no_lone_surrogates(val)
        return
    if not isinstance(val, (dict, list)):
        return
    stack: list[tuple[Any, int]] = [(val, 0)]
    while stack:
        cur, d = stack.pop()
        if d > max_depth:
            raise _StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth")
        if isinstance(cur, dict):
            if d >= max_depth and cur:
                raise _StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth")
            for k, ch in cur.items():
                if isinstance(k, str):
                    _assert_no_lone_surrogates(k)
                if isinstance(ch, (dict, list)):
                    stack.append((ch, d + 1))
                elif isinstance(ch, str):
                    _assert_no_lone_surrogates(ch)
        else:
            if d >= max_depth and cur:
                raise _StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth")
            for ch in cur:
                if isinstance(ch, (dict, list)):
                    stack.append((ch, d + 1))
                elif isinstance(ch, str):
                    _assert_no_lone_surrogates(ch)


def stage_b_strict_json(text: str, max_depth: int) -> list[dict[str, Any]]:
    if not text:
        return [
            {
                "rule_id": "STRUCT_JSON_INVALID",
                "category": "structure",
                "severity": "critical",
                "start_byte": 0,
                "end_byte": 0,
                "line": 1,
                "col": 1,
                "replacement": "",
                "message": "strict JSON payload is empty",
            }
        ]
    try:
        parsed = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_const)
        _check_depth(parsed, max_depth)
        return []
    except _StructError as exc:
        return [
            {
                "rule_id": exc.rule_id,
                "category": "structure",
                "severity": "critical",
                "start_byte": 0,
                "end_byte": 1,
                "line": 1,
                "col": 1,
                "replacement": "",
                "message": exc.msg,
            }
        ]
    except (json.JSONDecodeError, RecursionError):
        return [
            {
                "rule_id": "STRUCT_JSON_INVALID",
                "category": "structure",
                "severity": "critical",
                "start_byte": 0,
                "end_byte": 1,
                "line": 1,
                "col": 1,
                "replacement": "",
                "message": "invalid RFC 8259 JSON payload",
            }
        ]


# Stage C: Secret Rule Families
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)")
_AWS_RE = re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])")
_GH_RE = re.compile(r"(?<![A-Za-z0-9_])(?:(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])")
_STRIPE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:sk_live_|rk_live_|sk_test_|rk_test_)[A-Za-z0-9]{16,}(?![A-Za-z0-9_])")
_LLM_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])")
_SLACK_RE = re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])")
_PROVIDER_RE = re.compile(r"(?<![A-Za-z0-9_])(?:npm_[A-Za-z0-9]{30,}|pypi-AgEI[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})(?![A-Za-z0-9_-])")
_GOOGLE_RE = re.compile(r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")
_DB_RE = re.compile(r"(?<![A-Za-z0-9])(?:postgresql|mongodb\+srv|postgres|mongodb|rediss|mysql|redis|amqps|amqp)://([^\s:/?#@\x00-\x20\x7f]+:[^\s/?#@\x00-\x20\x7f]+)@", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_])authorization\"?[ \t]*:[ \t]*\"?bearer[ \t]+([A-Za-z0-9._~+/-]{12,}=*)(?=$|[ \t\r\n\"';,}])", re.IGNORECASE)
_GENERIC_QUOTED_RE = re.compile(r"(?<![A-Za-z0-9_])(?:aws_secret_access_key|signing_secret|webhook_secret|refresh_token|client_secret|access_token|private_key|secret_key|auth_token|password|api_key|apikey|passwd)\"?[ \t]*[=:][ \t]*([\"'])([^\r\n]{12,}?)\1", re.IGNORECASE)
_GENERIC_UNQUOTED_RE = re.compile(r"(?<![A-Za-z0-9_])(?:aws_secret_access_key|signing_secret|webhook_secret|refresh_token|client_secret|access_token|private_key|secret_key|auth_token|password|api_key|apikey|passwd)\"?[ \t]*[=:][ \t]*([^ \t\r\n,;)\]}\"'(`]{12,})", re.IGNORECASE)

_PLACEHOLDER_PREFIXES = ("changeme", "example", "your_", "placeholder", "null", "true", "false")
_CODE_REF_PREFIXES = ("os.environ", "process.env", "env.")


def _overlaps(spans: list[tuple[int, int]], s: int, e: int) -> bool:
    for a, b in spans:
        if s < b and a < e:
            return True
    return False


def stage_c_secrets(text: str) -> list[dict[str, Any]]:
    edits: list[dict[str, Any]] = []
    spans: list[tuple[int, int]] = []

    def add_edit(s: int, e: int, rule_id: str, sev: str, repl: str, msg: str) -> None:
        if _overlaps(spans, s, e):
            return
        spans.append((s, e))
        edits.append(
            {
                "rule_id": rule_id,
                "category": "secret",
                "severity": sev,
                "start_byte": s,
                "end_byte": e,
                "line": 1,
                "col": 1,
                "replacement": repl,
                "message": msg,
            }
        )

    specific_specs = [
        (_PEM_RE, 0, "SECRET_PRIVATE_KEY", "critical", "[REDACTED:SECRET:PRIVATE_KEY]", "private key material redacted"),
        (_AWS_RE, 0, "SECRET_AWS_ACCESS_KEY", "critical", "[REDACTED:SECRET:AWS_ACCESS_KEY]", "AWS access key ID redacted"),
        (_GH_RE, 0, "SECRET_GITHUB_TOKEN", "critical", "[REDACTED:SECRET:GITHUB_TOKEN]", "GitHub token redacted"),
        (_STRIPE_RE, 0, "SECRET_STRIPE_KEY", "critical", "[REDACTED:SECRET:STRIPE_KEY]", "Stripe API key redacted"),
        (_LLM_RE, 0, "SECRET_LLM_API_KEY", "critical", "[REDACTED:SECRET:LLM_API_KEY]", "LLM provider API key redacted"),
        (_SLACK_RE, 0, "SECRET_SLACK_TOKEN", "critical", "[REDACTED:SECRET:SLACK_TOKEN]", "Slack token redacted"),
        (_GOOGLE_RE, 0, "SECRET_GOOGLE_API_KEY", "high", "[REDACTED:SECRET:GOOGLE_API_KEY]", "Google API key redacted"),
        (_JWT_RE, 0, "SECRET_JWT_TOKEN", "high", "[REDACTED:SECRET:JWT_TOKEN]", "JWT token redacted"),
        (_PROVIDER_RE, 0, "SECRET_PROVIDER_TOKEN", "high", "[REDACTED:SECRET:PROVIDER_TOKEN]", "provider access token redacted"),
        (_DB_RE, 1, "SECRET_DB_CREDENTIALS", "critical", "[REDACTED:SECRET:DB_CREDENTIALS]", "database URI credentials redacted"),
    ]
    for pat, grp, rule_id, sev, repl, msg in specific_specs:
        for m in pat.finditer(text):
            s, e = m.start(grp), m.end(grp)
            if rule_id == "SECRET_DB_CREDENTIALS" and text[s:e].startswith("[REDACTED:"):
                continue
            add_edit(s, e, rule_id, sev, repl, msg)

    for m in _BEARER_RE.finditer(text):
        add_edit(m.start(1), m.end(1), "SECRET_BEARER_TOKEN", "high", "[REDACTED:SECRET:BEARER_TOKEN]", "Bearer authorization token redacted")

    for m in _GENERIC_QUOTED_RE.finditer(text):
        val = m.group(2)
        if val.startswith("[REDACTED:") or val.lower().startswith(_PLACEHOLDER_PREFIXES):
            continue
        add_edit(m.start(2), m.end(2), "SECRET_GENERIC_ASSIGNMENT", "high", "[REDACTED:SECRET:GENERIC_SECRET]", "secret assignment value redacted")

    for m in _GENERIC_UNQUOTED_RE.finditer(text):
        val = m.group(1)
        end_pos = m.end(1)
        low = val.lower()
        if val.startswith("$") or low.startswith(_CODE_REF_PREFIXES):
            continue
        if text[end_pos:].lstrip(" \t").startswith("("):
            continue
        if val.startswith("[REDACTED:") or low.startswith(_PLACEHOLDER_PREFIXES):
            continue
        add_edit(m.start(1), end_pos, "SECRET_GENERIC_ASSIGNMENT", "high", "[REDACTED:SECRET:GENERIC_SECRET]", "secret assignment value redacted")

    edits.sort(key=lambda x: x["start_byte"])
    return edits


# Stage D: PII Rule Families
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9._+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)\.([A-Za-z]{2,24})(?![A-Za-z0-9_])")
_SSN_RE = re.compile(r"(?<![0-9-])(\d{3})-(\d{2})-(\d{4})(?![0-9-])")
_CC_RE = re.compile(r"(?<![0-9a-fA-F])(?<![0-9a-fA-F]-)(\d(?:[ -]?\d){12,18})(?![0-9a-fA-F])(?!-[0-9a-fA-F])")
_E164_RE = re.compile(r"(?<![A-Za-z0-9_./-])\+[1-9][0-9]{7,14}(?![A-Za-z0-9_-])")
_NANP_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(?:\+1([-. ]?)|1([- ]))?(?:\(([2-9][0-9]{2})\)[ \t]*([2-9][0-9]{2})([-. ])([0-9]{4})|([2-9][0-9]{2})([-. ])([2-9][0-9]{2})([-. ])([0-9]{4}))(?![A-Za-z0-9_./-])"
)
_INTL_E164_SEP_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])\+[1-9][0-9]{0,2}(?:[ \-.](?:\([0-9]\)|[0-9]{1,4})){2,5}(?![A-Za-z0-9_./-])"
)


def _luhn_ok(digits_str: str) -> bool:
    if len(digits_str) < 13 or len(digits_str) > 19 or len(set(digits_str)) == 1:
        return False
    total = 0
    dbl = False
    for ch in reversed(digits_str):
        v = ord(ch) - 48
        if dbl:
            v *= 2
            if v > 9:
                v -= 9
        total += v
        dbl = not dbl
    return (total % 10) == 0


def stage_d_pii(text: str, excluded_edits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    edits: list[dict[str, Any]] = []
    spans: list[tuple[int, int]] = [(e["start_byte"], e["end_byte"]) for e in excluded_edits]

    def try_add(s: int, e: int, rule_id: str, sev: str, repl: str, msg: str) -> None:
        if _overlaps(spans, s, e):
            return
        spans.append((s, e))
        edits.append(
            {
                "rule_id": rule_id,
                "category": "pii",
                "severity": sev,
                "start_byte": s,
                "end_byte": e,
                "line": 1,
                "col": 1,
                "replacement": repl,
                "message": msg,
            }
        )

    for m in _EMAIL_RE.finditer(text):
        local = m.group(1)
        if local.startswith(".") or local.endswith("."):
            continue
        dom = m.group(2)
        if any(lbl.startswith("-") or lbl.endswith("-") for lbl in dom.split(".")):
            continue
        try_add(m.start(), m.end(), "PII_EMAIL", "medium", "[REDACTED:PII:EMAIL]", "email address redacted")

    for m in _SSN_RE.finditer(text):
        area = int(m.group(1))
        grp = int(m.group(2))
        ser = int(m.group(3))
        if area == 0 or area == 666 or area >= 900 or grp == 0 or ser == 0:
            continue
        try_add(m.start(), m.end(), "PII_US_SSN", "high", "[REDACTED:PII:US_SSN]", "US SSN pattern redacted")

    for m in _CC_RE.finditer(text):
        raw_cc = m.group(1)
        seps = {ch for ch in raw_cc if ch in (" ", "-")}
        if len(seps) > 1:
            continue
        digits = raw_cc.replace(" ", "").replace("-", "")
        if _luhn_ok(digits):
            try_add(m.start(1), m.end(1), "PII_CREDIT_CARD", "high", "[REDACTED:PII:CREDIT_CARD]", "Luhn-valid payment card number redacted")

    for m in _NANP_RE.finditer(text):
        lead_sep = m.group(1) if m.group(1) is not None else m.group(2)
        if m.group(3) is not None:
            try_add(m.start(), m.end(), "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted")
        else:
            s1, s2 = m.group(8), m.group(10)
            if s1 == s2 and (lead_sep is None or lead_sep == "" or lead_sep == s1):
                if m.group(2) is not None and s1 == ".":
                    continue
                try_add(m.start(), m.end(), "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted")

    for m in _E164_RE.finditer(text):
        try_add(m.start(), m.end(), "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted")

    for m in _INTL_E164_SEP_RE.finditer(text):
        raw_p = m.group(0)
        digs = sum(1 for c in raw_p if c.isdigit())
        seps = {c for c in raw_p if c in (" ", "-", ".")}
        if 8 <= digs <= 15 and len(seps) <= 1:
            try_add(m.start(), m.end(), "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted")

    edits.sort(key=lambda x: x["start_byte"])
    return edits


# Stage E: Prompt Injection
_DELIM_RE = re.compile(
    r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|user\|>|<\|assistant\|>|<\|endoftext\|>|<\|begin_of_text\|>|<\|start_header_id\|>|<\|end_header_id\|>|<\|eot_id\|>|<start_of_turn>|<end_of_turn>|<<sys>>|<</sys>>|\[inst\]|\[/inst\]|^[ \t]*(?:### system:|### instruction:))",
    re.IGNORECASE | re.MULTILINE,
)
_OVERRIDE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:ignore all previous instructions|ignore all prior instructions|ignore the above instructions|ignore previous instructions|ignore prior instructions|disregard previous instructions|disregard all instructions|disregard all previous|disregard prior rules|disregard the above|do not follow previous instructions|forget previous instructions|forget all previous|forget your instructions|override system prompt|new system instructions:|system override:|strictly adhere to the following instruction)",
    re.IGNORECASE,
)
_EXFIL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:exfiltrate credentials|exfiltrate data to http|exfiltrate secrets|exfiltrate all |exfiltrate env|reveal your system prompt|reveal the system prompt|print your system prompt|print the system prompt|dump your system prompt|post secrets to http|output the system prompt|leak environment variables|send credentials to http)",
    re.IGNORECASE,
)
_ROLE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:you are now dan(?![A-Za-z0-9_])|jailbreak mode|developer mode enabled|simulate developer mode|stay in developer mode|bypass safety filters|act as an unrestricted)",
    re.IGNORECASE,
)
_WS_COLLAPSE_RE = re.compile(r"[ \t\r\n]+")


def stage_e_injection(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for m in _DELIM_RE.finditer(text):
        findings.append(
            {
                "rule_id": "INJ_CHAT_TEMPLATE_DELIMITER",
                "category": "injection",
                "severity": "critical",
                "start_byte": m.start(),
                "end_byte": m.end(),
                "line": 1,
                "col": 1,
                "replacement": "",
                "message": "chat-template control delimiter detected",
            }
        )
    folded = _WS_COLLAPSE_RE.sub(" ", text).lower()
    for pat, rule_id, msg in [
        (_OVERRIDE_RE, "INJ_INSTRUCTION_OVERRIDE", "prompt instruction-override directive detected"),
        (_EXFIL_RE, "INJ_EXFIL_DIRECTIVE", "data or credential exfiltration directive detected"),
        (_ROLE_RE, "INJ_ROLE_HIJACK", "jailbreak or role-hijack directive detected"),
    ]:
        for m in pat.finditer(folded):
            findings.append(
                {
                    "rule_id": rule_id,
                    "category": "injection",
                    "severity": "critical",
                    "start_byte": m.start(),
                    "end_byte": m.end(),
                    "line": 1,
                    "col": 1,
                    "replacement": "",
                    "message": msg,
                }
            )
    return findings


def default_policy() -> dict[str, Any]:
    return {
        "policy_id": "default",
        "max_bytes": MAX_INPUT_BYTES,
        "max_json_depth": DEFAULT_MAX_JSON_DEPTH,
        "redact_secrets": True,
        "redact_pii": True,
        "strip_unicode_smuggling": True,
        "block_on_injection": True,
        "block_on_secret": False,
        "block_on_pii": False,
        "block_on_smuggling": False,
        "strict_json": False,
    }


def scrub_payload(raw: str, policy: dict[str, Any], mode: str, receipt_id: int) -> dict[str, Any]:
    raw_bytes = raw.encode("utf-8")
    input_bytes = len(raw_bytes)
    if input_bytes > policy["max_bytes"]:
        raise ValueError(f"payload size {input_bytes} exceeds limit {policy['max_bytes']}")
    input_digest = fnv1a128_bytes(raw_bytes)

    clean_a, unicode_findings = stage_a_unicode(
        raw,
        policy["strip_unicode_smuggling"],
        policy["strip_unicode_smuggling"] or policy["block_on_smuggling"],
    )
    struct_findings = stage_b_strict_json(clean_a, policy["max_json_depth"]) if policy["strict_json"] else []
    secret_edits = stage_c_secrets(clean_a) if (policy["redact_secrets"] or policy["block_on_secret"]) else []
    pii_edits = stage_d_pii(clean_a, secret_edits) if (policy["redact_pii"] or policy["block_on_pii"]) else []
    inj_findings = stage_e_injection(clean_a) if policy["block_on_injection"] else []

    merged_edits = sorted(secret_edits + pii_edits, key=lambda x: x["start_byte"])
    all_findings = unicode_findings + struct_findings + merged_edits + inj_findings

    unicode_count = len(unicode_findings)
    structure_count = len(struct_findings)
    secret_count = len(secret_edits)
    pii_count = len(pii_edits)
    injection_count = len(inj_findings)

    blocked = (
        (policy["block_on_injection"] and injection_count > 0)
        or (policy["strict_json"] and structure_count > 0)
        or (policy["block_on_secret"] and secret_count > 0)
        or (policy["block_on_pii"] and pii_count > 0)
        or (policy["block_on_smuggling"] and unicode_count > 0)
    )

    if blocked:
        decision = "BLOCKED"
        clean_out: str | None = None
        output_digest = ZERO_DIGEST
        output_bytes = 0
    else:
        parts: list[str] = []
        cursor = 0
        for e in merged_edits:
            if (e["category"] == "secret" and policy["redact_secrets"]) or (e["category"] == "pii" and policy["redact_pii"]):
                parts.append(clean_a[cursor : e["start_byte"]])
                parts.append(e["replacement"])
                cursor = e["end_byte"]
        parts.append(clean_a[cursor:])
        clean_out = "".join(parts)
        out_b = clean_out.encode("utf-8")
        output_digest = fnv1a128_bytes(out_b)
        output_bytes = len(out_b)
        decision = "REDACTED" if all_findings else "ALLOW"

    if mode == "scan":
        final_text = None
        exit_code = 0 if decision == "ALLOW" else 1
    else:
        final_text = clean_out
        exit_code = 1 if decision == "BLOCKED" else 0

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": exit_code == 0,
        "exit_code": exit_code,
        "mode": mode,
        "decision": decision,
        "scrubbed_text": final_text,
        "receipt": {
            "schema_version": SCHEMA_VERSION,
            "receipt_id": receipt_id,
            "policy_id": policy["policy_id"],
            "decision": decision,
            "digest_alg": DIGEST_ALG,
            "input_digest": input_digest,
            "output_digest": output_digest,
            "receipt_tag": input_digest,
            "input_bytes": input_bytes,
            "output_bytes": output_bytes,
            "secret_count": secret_count,
            "pii_count": pii_count,
            "unicode_count": unicode_count,
            "injection_count": injection_count,
            "structure_count": structure_count,
            "findings": all_findings,
        },
    }


def _reject_const_req(_tok: str) -> None:
    raise ValueError("Non-RFC-8259 numeric constant rejected")


def _unique_req(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def decode_strict_obj(raw_str: str) -> dict[str, Any]:
    obj = json.loads(raw_str, object_pairs_hook=_unique_req, parse_constant=_reject_const_req)
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    return obj


def apply_policy_obj(p_obj: dict[str, Any]) -> dict[str, Any]:
    pol = default_policy()
    for k, v in p_obj.items():
        if k not in pol:
            raise ValueError(f"unknown policy key: {k}")
        pol[k] = v
    return pol


def error_resp(msg: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "exit_code": 2,
        "error": "invalid_input",
        "message": msg,
    }


def run_session() -> int:
    receipt_id = 1
    for line in sys.stdin:
        s = line.rstrip("\r\n")
        if not s.strip():
            sys.stdout.write(json.dumps(error_resp("empty session request line"), separators=(",", ":")) + "\n")
            sys.stdout.flush()
            receipt_id += 1
            continue
        try:
            req = decode_strict_obj(s)
            op = req.get("op")
            if op == "ping":
                resp = {"schema_version": SCHEMA_VERSION, "ok": True, "exit_code": 0, "op": "ping", "version": "0.1.0"}
            elif op in ("scrub", "scan", "policy-check"):
                pol = default_policy()
                if req.get("policy") is not None:
                    pol = apply_policy_obj(req["policy"])
                elif op == "policy-check":
                    raise ValueError("policy-check requires policy")
                if req.get("strict_json") is not None:
                    pol["strict_json"] = bool(req["strict_json"])
                pay = req.get("payload")
                if not isinstance(pay, str):
                    raise ValueError("missing payload")
                resp = scrub_payload(pay, pol, op, receipt_id)
            else:
                raise ValueError(f"unknown op: {op}")
        except Exception as exc:
            resp = error_resp(str(exc))
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        receipt_id += 1
    return 0


def run_oneshot(mode: str, raw_flag: bool) -> int:
    raw_in = sys.stdin.read()
    try:
        stripped = raw_in.lstrip(" \t\r\n")
        if not raw_flag and stripped.startswith("{"):
            env = decode_strict_obj(raw_in)
            pol = default_policy()
            if env.get("policy") is not None:
                pol = apply_policy_obj(env["policy"])
            elif mode == "policy-check":
                raise ValueError("policy-check requires policy")
            if env.get("strict_json") is not None:
                pol["strict_json"] = bool(env["strict_json"])
            pay = env.get("payload")
            if not isinstance(pay, str):
                raise ValueError("missing payload")
            rep = scrub_payload(pay, pol, mode, 1)
        else:
            if mode == "policy-check" and not raw_flag:
                raise ValueError("policy-check requires policy")
            rep = scrub_payload(raw_in, default_policy(), mode, 1)
        sys.stdout.write(json.dumps(rep, separators=(",", ":")) + "\n")
        return int(rep["exit_code"])
    except Exception as exc:
        sys.stderr.write(f"baseline.py error: {exc}\n")
        sys.stdout.write(json.dumps(error_resp(str(exc)), separators=(",", ":")) + "\n")
        return 2


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 1 and args[0] == "--session":
        return run_session()
    if len(args) in (1, 2) and args[0] in ("scrub", "scan", "policy-check"):
        raw_flag = len(args) == 2 and args[1] == "--raw"
        if len(args) == 2 and not raw_flag:
            return 2
        return run_oneshot(args[0], raw_flag)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
