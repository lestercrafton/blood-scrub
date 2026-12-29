# Security Policy

## Supported Versions

Security fixes apply to the current `blood-scrub` `0.3.x` release line and the `blood-scrub/v1` schema.

## Threat Model & Architecture

`blood-scrub` isolates untrusted payload sanitization from process I/O and editor bridges using Blood's linear type system, least-privilege capabilities, and Python isolated execution:

- **Compile-time linear taint boundaries (`core/src/linear.blood`)**:
  - Untrusted input is wrapped in linear `UntrustedPayload` (`priv raw: str` has **no** public accessor).
  - The only way to transform or release data for a model is `ingest_untrusted -> scrub_with_permit(payload, permit) -> emit_for_model(scrubbed, permit)`.
  - Dropping `UntrustedPayload` or `ScrubbedPayload`, double-consuming `ScrubPermit`, or passing `UntrustedPayload` directly to `emit_for_model` fails compilation (`linear_not_consumed`, `use_after_move`, `type_mismatch`), verified by `negative/*.txt`.
  - When `decision == BLOCKED` (e.g., prompt injection or `strict_json` bomb), `emit_for_model` forces `scrubbed_text` to `null` (`Option.None`).
- **Least-privilege capability boundaries**:
  - **`core/` (`caps: []`)**: Zero capabilities, zero `unsafe` blocks, and zero I/O. Cannot access the filesystem, network, stdio, environment, clock, randomness, databases, processes, or FFI.
  - **`cli/` (`caps: [.Stdio, .Env]`)**: Reads bounded stdin payloads and writes structured JSON to stdout. Strictly withholds `.Fs`, `.Net`, `.Process`, `.Clock`, `.Random`, `.Db`, `.Tty`, `.Scheduler`, and `.Ffi`.
- **Bounded input limits**:
  - One-shot CLI payloads and decoded `--session` `"payload"` fields are strictly capped at **1 MiB (`1,048,576` bytes)**.
  - Persistent `--session` NDJSON wrapper lines are capped at **4 MiB (`4,194,304` bytes)**, draining oversized lines past `\n` without unbounded buffering.
  - `mcp_stdio.py` enforces a **1 MiB (`1,048,576`-byte)** stdin line cap, a `60 calls / 10.0s` sliding-window rate limit, and a `10.0s` worker read timeout with automatic respawn.
- **Zero raw secret leakage**:
  - Findings, `ScrubReceipt`, CLI stdout/stderr, and `mcp_stdio.py` error payloads never echo raw matched secrets or sensitive PII values.
- **Zero filesystem paths in MCP**:
  - All MCP tools (`scrub_payload`, `scan_payload`, `scrub_policy_check`) accept bounded inline strings/objects only (`additionalProperties: false`) and expose zero filesystem path arguments.
  - `mcp_stdio.py` sanitizes error outputs so local filesystem paths, environment variables, Python tracebacks, and raw secrets are never leaked to callers.
- **Strict RFC 8259 JSON parsing**:
  - Both the Blood core (`std.json.Cursor` with `Field.key_str()` duplicate detection) and `mcp_stdio.py` (`_unique_keys` / `_reject_constant`) reject duplicate keys (including `\uXXXX` escapes) at all nesting levels, non-RFC-8259 `NaN`/`Infinity`/`-Infinity`, trailing tokens, unknown fields, lone UTF-16 surrogates, and invalid UTF-8.
- **Non-cryptographic structural receipt notice (`fnv1a128-noncrypto`)**:
  - `blood-scrub` intentionally makes **zero** use of `std.crypto`, `pkg/tls`, `pkg/jwt`, `std.hash` BLAKE3, or `std.SecureMap.new()`.
  - `ScrubReceipt` digests (`input_digest`, `output_digest`, `receipt_tag`) use a pure-Blood non-cryptographic 128-bit dual-lane digest (`fnv1a128-noncrypto`). This provides **structural tamper-evidence for audit receipts only — it is NOT a cryptographic hash, MAC, or HMAC**, and must not be relied upon to resist intentional cryptographic collision or forgery attacks by an adversary with control over the receipt channel.
- **Offline isolated helpers**:
  - `mcp_stdio.py` and `agensi/blood-scrub-skill/scripts/scrub_verify.py` run under `python3 -I` using Python standard library modules only, with zero network calls.

## Explicit Non-Goals ("What This Does Not Prove")

- **Heuristic secret/PII/injection detection**: `blood-scrub` catches structured secret token families, synthetic PII patterns (email, SSN, Luhn CC, phone), Unicode smuggling scalars, strict JSON structure violations, and known OWASP LLM01 / BIPIA / InjecAgent prompt-injection patterns. It does not guarantee detection of arbitrary novel/paraphrased jailbreaks, encoded/encrypted exfiltration, or custom proprietary secret formats.
- **Not a runtime LLM or OS sandbox**: `blood-scrub` sanitizes supplied inline payloads before or after tool/model calls; it does not sandbox model tool execution or verify downstream access controls.

## Reporting a Vulnerability

If you discover a security issue (such as a secret/PII echo leak, parser panic, capability boundary bypass, linear-type soundness bypass, input-bound bypass, or path/traceback leak in `mcp_stdio.py`):

1. **Do not** open a public issue with exploit details prior to coordination.
2. Report the issue privately to the repository maintainer (Lester Crafton) with:
   - Affected component (`core/`, `cli/`, `mcp_stdio.py`, or `agensi/`) and tested Blood/Python version.
   - A minimal, redacted reproduction payload.
   - Expected vs. observed behavior.
3. Initial acknowledgement target: within 72 hours, followed by a coordinated fix and regression fixture in `negative/` or `bench/test_mcp.py`.
