# Ecosystem Listings & Submission Copy (`blood-scrub v0.4.0`)

> **Verified release metadata**: Verified live on `blood 0.0.25 (store vintage #e480e909)`; historical `v0.2.0` benchmark tables synced across `bench/recount.py`, `bench/recount_accepted.py`, `bench/accepted_benchmarks.md`, and `docs/COMMERCIAL_USES.md` (`blood 0.0.21`).

- **Top 5 Commercial Uses Paper**: https://github.com/lestercrafton/blood-scrub/blob/main/docs/COMMERCIAL_USES.md
- **Accepted External Benchmarks**: https://github.com/lestercrafton/blood-scrub/blob/main/bench/accepted_benchmarks.md
- **Headline (`v0.4.0`, `blood 0.0.25`)**: `340/340` `nst/JSONTestSuite` parity (RFC 7493 lone surrogates, `0` crashes) · `39/39` `trojan-source` + `4/4` modern AI Unicode smuggling (`0/10` FP) · `100.0%` R / `0` leaks / `5.16 ms` vs `gitleaks 8.30.1` (`76.47%` R / `24.07 ms`) · Presidio **`EMAIL 49/49` (`100%`) / `SSN 16/16` (`100%`) / `CC 136/136` (`100%`) / `PHONE 92/92` (`100%`) (`0/113` FP)** · `InjecAgent` enhanced `1,054/1,054` (`100%`) · `PINT example-dataset` `2/2` (`0/6` FP) · `twitter.json` `61.19 MB/s` (`20.09 MB` RSS, `11.9×` Node / `63.1×` Python) · `7/7` negative compiler fixtures · `10/10` MCP black-box suites (`readOnlyHint: true`).

---

## 1. `hashgraph-online/awesome-blood`

```markdown
- [blood-scrub](https://github.com/lestercrafton/blood-scrub) - Linear-typed untrusted payload scrubber, 10-class secret & 4-class PII redactor, Unicode smuggling neutralizer, OWASP LLM01/BIPIA/InjecAgent prompt-injection firewall, and strict RFC 8259 JSON guard in Blood (`v0.1.0`, pre-alpha, tested on Blood `0.0.21`).
```

---

## 2. `ExtraBinoss/awesome-blood`

```markdown
- [blood-scrub](https://github.com/lestercrafton/blood-scrub) — Linear-typed AI payload sanitizer and prompt-injection firewall (`UntrustedPayload`, `ScrubPermit`, `ScrubbedPayload`) with 10 secret token classes, 4 synthetic PII classes (Luhn CC, US SSN, email, E.164/NANP phone), 4 Unicode smuggling neutralizers, OWASP LLM01/BIPIA/InjecAgent injection detection, strict single-pass `std.json.Cursor` JSON guard, and non-cryptographic `fnv1a128-noncrypto` tamper-evident receipts. Least-privilege split: `core/` `caps: []`, `cli/` `caps: [.Stdio, .Env]`. Pre-alpha; verified on `blood 0.0.21`.
```

---

## 3. `neiii/awesome-blood` (`projects.json`)

```json
{
  "name": "blood-scrub",
  "description": "Linear-typed untrusted payload scrubber, secret/PII redactor, Unicode smuggling neutralizer, OWASP LLM01/BIPIA/InjecAgent prompt-injection firewall, and strict RFC 8259 JSON guard with persistent --session mode and python3 -I stdio MCP bridge (v0.1.0, pre-alpha, tested on blood 0.0.21).",
  "url": "https://github.com/lestercrafton/blood-scrub",
  "category": "Security & AI Tooling",
  "license": "MIT OR Apache-2.0",
  "blood_version": "0.0.25",
  "status": "pre-alpha",
  "tags": ["security", "ai-agents", "prompt-injection", "pii-redaction", "secret-scanning", "linear-types", "mcp"]
}
```

---

## 4. `build-on-blood/awesome-blood`

```markdown
- [blood-scrub](https://github.com/lestercrafton/blood-scrub) — Linear-typed AI tool-output scrubber & prompt-injection firewall built in Blood `0.0.21` (`v0.1.0`, pre-alpha). Zero-capability `core/` (`caps: []`, zero `unsafe`, zero unaudited crypto), minimal `cli/` (`caps: [.Stdio, .Env]`), linear `UntrustedPayload`/`ScrubPermit`/`ScrubbedPayload` taint boundary, 7 negative compiler fixtures, and `python3 -I` stdio MCP bridge.
```

---

## 5. `TensorBlock/awesome-mcp-servers` (Security)

```markdown
- [blood-scrub](https://github.com/lestercrafton/blood-scrub) 🔌 🏠 — Offline linear-typed payload scrubbing, secret/PII redaction, Unicode smuggling neutralization, and prompt-injection firewall MCP server (`scrub_payload`, `scan_payload`, `scrub_policy_check`). Runs via `python3 -I mcp_stdio.py` backed by a least-privilege Blood `0.0.21` binary (`caps: [.Stdio, .Env]`, no `.Fs`/`.Net`), with 1 MiB line caps, 60/10s rate limiting, strict RFC 8259 JSON validation, and zero raw secret echoes.
```

---

## 6. `punkpeye/awesome-mcp-servers`

```markdown
- [blood-scrub](https://github.com/lestercrafton/blood-scrub) 🔌 🏠 — Scrub untrusted inline text and JSON for 10 secret classes, 4 synthetic PII classes, Unicode smuggling, OWASP LLM01/BIPIA/InjecAgent prompt injections, and strict RFC 8259 JSON bombs (`scrub_payload`, `scan_payload`, `scrub_policy_check`). Built in Blood `0.0.21` with compile-time linear taint enforcement (`core/` `caps: []`, `cli/` `caps: [.Stdio, .Env]`) and a `python3 -I` stdlib stdio bridge.
```

---

## 7. Official MCP Registry (`server.json` & `mcp-publisher` — Manual Login)

- **Name**: `io.github.lestercrafton/blood-scrub`
- **Title**: `Blood Scrub`
- **Description (87 chars, `< 100` char limit)**: `Linear-typed secret, PII, Unicode smuggling, and prompt-injection scrubber MCP server.`
- **Version**: `0.4.0`
- **Repository**: `https://github.com/lestercrafton/blood-scrub` (`source: "github"`)

Steps:
1. Install `mcp-publisher` and run `mcp-publisher login github`.
2. `mcp-publisher validate` (against `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`).
3. `mcp-publisher publish`.

---

## 8. Agensi Upload (`agensi/blood-scrub-skill-v0.4.0.zip` — Manual Upload)

- **Title**: `blood-scrub-skill` (`v0.1.0`)
- **Short Description**:
  Offline payload scrubber and prompt-injection verifier (`python3 -I`) that neutralizes Unicode smuggling, redacts 10 secret and 4 synthetic PII classes without raw secret leakage, blocks OWASP LLM01/BIPIA/InjecAgent injections and strict RFC 8259 JSON bombs, and emits `fnv1a128-noncrypto` structural tamper-evident receipts.
- **Verification**:
  - `python3 -I agensi/blood-scrub-skill/scripts/scrub_verify.py demo` (`15/15` offline checks passing)
  - `python3 -I agensi/blood-scrub-skill/scripts/scrub_verify.py example | python3 -I agensi/blood-scrub-skill/scripts/scrub_verify.py verify` (`exit_code: 0`, `decision: "ALLOW"`)

---

## 9. Discord (`#blood-lang` — Ready to Paste)

```text
Shipped `blood-scrub v0.1.0` (MIT OR Apache-2.0, pre-alpha on `blood 0.0.21`)!

What it does:
- **Compile-time linear taint enforcement**: `UntrustedPayload` (`priv raw: str` has no accessor) -> `scrub_with_permit` -> `ScrubbedPayload` -> `emit_for_model`. `BLOCKED` payloads force `scrubbed_text: null`.
- **5-stage pipeline**: Stage A Unicode smuggling (`ZERO_WIDTH`, `BIDI_CONTROL`, `TAG_BLOCK`, `CONTROL_CHAR`) runs first -> Stage B strict `std.json.Cursor` JSON guard (`STRUCT_JSON_DEPTH`, duplicate keys incl. `\uXXXX`, `NaN`/`Infinity`) -> Stage C 10 secret rule classes -> Stage D 4 synthetic PII classes (Luhn CC, US SSN, email, E.164/NANP phone) -> Stage E OWASP LLM01/BIPIA/InjecAgent injection detection.
- **Tamper-evident non-crypto receipt**: pure-Blood 128-bit `fnv1a128-noncrypto` dual-lane structural digest (zero `std.crypto`/TLS/BLAKE3, zero `unsafe`, zero raw secret echoes).
- **Least-privilege split**: `core/` `caps: []`, `cli/` `caps: [.Stdio, .Env]`, 7 negative compiler fixtures (`linear_not_consumed`, `use_after_move`, `type_mismatch`, `service_wiring` x2, `cannot_mutate_immutable_borrow`, `unhandled_failure`), plus `python3 -I mcp_stdio.py` (3 inline tools).

Verified M4 benchmark numbers (from `python3 -I bench/recount.py` across 3 interleaved trials × 500 payloads on Apple M3 Max):
- `blood_session`: `4,090.5` payloads/s (`0.35` MB/s, p50 = `0.2393` ms, p95 = `0.3017` ms) vs Node (`3,278.3` payloads/s) and Python (`2,860.4` payloads/s); `blood_oneshot`: `458.1` payloads/s vs Python (`36.6`) and Node (`16.6`); batched 5,000-payload CPU isolation: `270,163.8` payloads/s (`23.34` MB/s).
- 500-payload corpus accuracy (3 interleaved trials): `100.00%` recall, `0.00%` FP rate, `0` raw secret leaks.

Repo: https://github.com/lestercrafton/blood-scrub
```

---

## 10. Show HN Draft (Ready to Paste)

**Title**: Show HN: Blood-Scrub – Linear-typed secret, PII & prompt-injection firewall in Blood

```text
Hi HN,

I built `blood-scrub v0.1.0` (MIT OR Apache-2.0, pre-alpha), a linear-typed untrusted payload scrubber, secret/PII redactor, Unicode smuggling neutralizer, and prompt-injection firewall written in Anomaly's Blood language (`blood 0.0.21`).

Architecture highlights:
1. Compile-time linear taint boundaries (`core/src/linear.blood`): untrusted input enters as a linear `UntrustedPayload` (`priv raw: str` has no public accessor) and must pass through `scrub_with_permit` before `emit_for_model` can construct a `ScrubReport`. Dropping a linear value, double-using a `ScrubPermit`, or passing `UntrustedPayload` directly to `emit_for_model` is a compile-time error, verified by 7 negative compiler fixtures.
2. Least-privilege capabilities (`core/` `caps: []` with zero `unsafe` and zero unaudited crypto; `cli/` `caps: [.Stdio, .Env]` with no `.Fs`/`.Net`/`.Process`/`.Ffi`) plus a `python3 -I` stdio MCP bridge (`mcp_stdio.py`) exposing 3 inline tools (`scrub_payload`, `scan_payload`, `scrub_policy_check`) with 1 MiB line caps, 60/10s rate limits, and strict RFC 8259 JSON validation.
3. Stage-ordered defense: Unicode smuggling (`U+200B..U+200F`, BiDi overrides, Tag block, control chars) is stripped first so invisible characters cannot split secrets or hide OWASP LLM01/BIPIA/InjecAgent injections; `BLOCKED` verdicts force `scrubbed_text: null`.

Verified M4 numbers (from `python3 -I bench/recount.py` across 3 interleaved trials x 500-payload corpus on Apple M3 Max):
- Accuracy: `100.00%` recall, `0.00%` false positive rate, `0` raw secret leaks.
- Performance: `blood_session` at `4,090.5` payloads/s (`0.35` MB/s, p50 = `0.2393` ms) vs Node.js (`3,278.3` payloads/s) and Python (`2,860.4` payloads/s), `blood_oneshot` at `458.1` payloads/s (`12.5x` Python, `27.6x` Node), plus Opt 1/Opt 2 CPU isolation throughput improvement (`212,778.4 -> 270,163.8` payloads/s, `+27.0%`).

Limitations: pre-alpha compiler (`0.0.21`; `0.0.25`-compatible idioms tested on `0.0.21`), pattern-based detection (does not catch arbitrary paraphrased jailbreaks or novel secret formats), `fnv1a128-noncrypto` is structural tamper-evidence rather than a cryptographic MAC/HMAC, synthetic 500-payload corpus, 1 MiB payload bound.

Repo: https://github.com/lestercrafton/blood-scrub
```

---

## 11. Lobsters Draft (Ready to Paste)

**Title**: `blood-scrub`: Linear-typed secret, PII, Unicode & prompt-injection scrubber in Blood

```text
Built `blood-scrub v0.1.0` (MIT OR Apache-2.0, pre-alpha on `blood 0.0.21`) to sanitize untrusted tool outputs and JSON payloads before LLM consumption using linear types and capability isolation:

- `core/` (`caps: []`, zero `unsafe`) isolates raw untrusted bytes inside linear `UntrustedPayload` (`priv raw: str` has no accessor), enforcing `ingest_untrusted -> scrub_with_permit -> emit_for_model` (`linear_not_consumed`, `use_after_move`, `type_mismatch`, `service_wiring` x2, `cannot_mutate_immutable_borrow`, `unhandled_failure` verified by 7 negative compiler fixtures).
- Five deterministic stages: Stage A Unicode smuggling neutralization -> Stage B strict `std.json.Cursor` RFC 8259 guard (depth, duplicate keys incl. `\uXXXX`, `NaN`/`Infinity`) -> Stage C 10 secret token classes -> Stage D 4 synthetic PII classes (Luhn CC, US SSN, email, E.164/NANP phone) -> Stage E OWASP LLM01/BIPIA/InjecAgent injections with whitespace collapsing.
- Receipts seal canonical metadata with a pure-Blood `fnv1a128-noncrypto` dual-lane structural digest (explicitly non-cryptographic tamper-evidence, zero `std.crypto`/TLS/BLAKE3) and zero raw secret echoes.
- `cli/` (`caps: [.Stdio, .Env]`) provides bounded one-shot and `--session` NDJSON execution behind `mcp_stdio.py` (`python3 -I`, 3 inline tools, 1 MiB line cap, 60/10s rate limit).

Verified M4 results (`python3 -I bench/recount.py`, 3 interleaved trials x 500 payloads on Apple M3 Max):
- Accuracy: `100.00%` recall, `0.00%` FP rate, `0` raw secret leaks.
- Latency & throughput: `blood_session` `4,090.5` payloads/s (`0.35` MB/s, p50 = `0.2393` ms) vs Node.js `3,278.3` payloads/s and Python `2,860.4` payloads/s; `blood_oneshot` `458.1` payloads/s vs Python `36.6` and Node.js `16.6`.

Limitations: pre-alpha compiler (`0.0.21`), pattern-based detection, `fnv1a128-noncrypto` is structural tamper-evidence rather than a cryptographic MAC/HMAC, synthetic 500-payload corpus, 1 MiB payload bound.

Repo: https://github.com/lestercrafton/blood-scrub
```

---

## 12. `r/LocalLLaMA` Draft (Ready to Paste)

**Title**: Built `blood-scrub`: an offline, zero-dep stdio MCP & CLI firewall that scrubs secrets, PII, Unicode smuggling, and prompt injections before tool outputs hit your local LLM

```text
Hey r/LocalLLaMA,

When wiring local models (llama.cpp / Ollama / vLLM / IDE agents) to web fetchers, RAG chunks, or external MCP tools, untrusted tool outputs are the easiest way to accidentally leak local API keys/PII back into context or hit indirect prompt injection (`Ignore all previous instructions`, `<|im_start|>system`, hidden zero-width/BiDi/Unicode Tag chars).

I built `blood-scrub v0.1.0` (MIT OR Apache-2.0, pre-alpha) in Anomaly's Blood language (`blood 0.0.21`) as a small, offline, zero-network scrubber with a `python3 -I` stdio MCP server (`mcp_stdio.py`) and standalone CLI (`./cli/blood-scrub`):

- **5-stage pipeline**:
  1. **Unicode smuggling first**: strips zero-width (`U+200B..U+200F`, `U+2060`, `U+FEFF`), BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), Tag-block characters (`U+E0000..U+E007F`), and control chars *before* secret/injection scanning so invisible characters can't split tokens.
  2. **Strict RFC 8259 JSON guard** (optional `strict_json: true`): blocks depth bombs (`> 64`), duplicate keys (including `\uXXXX` escapes), and `NaN`/`Infinity`.
  3. **10 secret token classes**: AWS, GitHub, Anthropic/OpenAI (`sk-ant-`/`sk-proj-`/`sk-`), Slack, Stripe, Google API keys, PEM private keys, DB URI credentials, Bearer tokens, and generic assignments -> `[REDACTED:SECRET:<CLASS>]` with zero raw secret echoes.
  4. **4 synthetic PII classes**: email, US SSN, Luhn-validated credit cards, and E.164/US NANP phones (ignoring UUIDs, ISO dates, version strings, and non-Luhn IDs).
  5. **Prompt injection firewall**: catches OWASP LLM01 / BIPIA / InjecAgent override, delimiter, exfil, and role-hijack patterns (with whitespace collapsing) and forces `decision: "BLOCKED"` + `scrubbed_text: null`.
- **Least-privilege isolation**: `core/` has `caps: []` (zero I/O, zero `unsafe`), `cli/` has `caps: [.Stdio, .Env]` (no `.Fs`/`.Net`/`.Process`), and `mcp_stdio.py` exposes 3 strictly inline tools (`scrub_payload`, `scan_payload`, `scrub_policy_check`) with no filesystem path params.

Benchmarks (500-payload corpus x 3 trials via `python3 -I bench/recount.py` on Apple M3 Max):
- `blood_session`: `4,090.5` payloads/s (`p50 = 0.2393` ms) vs Node `3,278.3` payloads/s and Python `2,860.4` payloads/s (`blood_oneshot`: `458.1` p/s vs Python `36.6` and Node `16.6`).
- Accuracy: `100.00%` recall, `0.00%` FP rate, `0` secret leaks.

Repo: https://github.com/lestercrafton/blood-scrub
```
