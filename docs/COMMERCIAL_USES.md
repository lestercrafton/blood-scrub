# Top 5 Commercial Uses of `blood-scrub`

*Linear-typed untrusted payload scrubber, secret & synthetic PII redactor, Unicode smuggling neutralizer, OWASP LLM01 / BIPIA / InjecAgent prompt-injection firewall, and strict RFC 8259 / RFC 7493 JSON guard written in Anomaly's [Blood](https://github.com/anomalyco/blood) language (`MIT OR Apache-2.0`).*

> **Status & Scope Note**: `blood-scrub v0.2.0` is pre-alpha software compiled and verified on `blood 0.0.21 (#6a1e4800, store vintage #84dcf744)` using `0.0.25`-compatible idioms (`macOS 15.8.2`, `arm64`, Apple M3 Max). All metrics below are verified from `bench/recount.py` and `bench/recount_accepted.py` (see [`bench/accepted_benchmarks.md`](../bench/accepted_benchmarks.md) for full `v0.1.0 -> v0.2.0` tables and pinned upstream SHAs). Structural receipts use `fnv1a128-noncrypto` — **tamper-evidence only, NOT a cryptographic MAC/HMAC**.

---

## Executive Summary

Enterprise AI agent deployments ingest untrusted bytes from every direction: MCP tool outputs, retrieved RAG chunks, inbound emails, browser DOMs, Git diffs, webhook payloads, and API responses. Conventional guardrails rely on dynamic scripting runtimes with ambient filesystem/network privileges, regex passes that run *after* invisible Unicode has already split tokens, and ad-hoc JSON parsers susceptible to parser-differential smuggling (CWE-436).

`blood-scrub` replaces fragile, ambient-privilege middleware with a single compiled, capability-isolated Blood engine:

- **Compile-time linear taint enforcement (`core/src/linear.blood`)**: Raw input enters as a linear `UntrustedPayload` whose `priv raw: str` field has **no** public accessor. The compiler rejects dropping an unscrubbed payload (`linear_not_consumed`), reusing a `ScrubPermit` (`use_after_move`), or passing untrusted bytes directly to `emit_for_model` (`type_mismatch`).
- **Least-privilege containment**: `core/` declares `caps: []` (zero I/O, zero `unsafe`, zero unaudited crypto/TLS); `cli/` declares `caps: [.Stdio, .Env]` only (no `.Fs`, `.Net`, `.Process`, `.Clock`, `.Random`, `.Db`, or `.Ffi`).
- **Deterministic stage ordering**: Stage A strips invisible Unicode smuggling *before* Stage B strict JSON guarding, Stage C secret redaction, Stage D Luhn-checked PII redaction, and Stage E prompt-injection blocking. `BLOCKED` verdicts force `scrubbed_text: null`.

| # | Commercial Use Case | Primary Risk Mitigated | Buyer / Team | Primary Integration |
|---:|---|---|---|---|
| 1 | **Enterprise MCP & Tool-Output Ingress/Egress Firewall** | Indirect attacks & secret echo through tool-call boundaries | Platform / AI Security | `mcp_stdio.py` / `--session` |
| 2 | **Pre-LLM Secret & Credential Leakage Prevention (DLP)** | API key exposure in prompts, logs, & vendor inference APIs | AppSec / DevEx / Cloud | CLI / `--session` hook |
| 3 | **Regulated PII Redaction & Audit Trails** | PCI-DSS / HIPAA / GDPR / SOC 2 exposure & audit gaps | Fintech / Health / Legal | `--session` + `ScrubReceipt` |
| 4 | **Deterministic Indirect Prompt-Injection Pre-Filter** | OWASP LLM01 / BIPIA / InjecAgent hijacks before LLM judges | AI Product / SOC | `--session` / `scan` |
| 5 | **High-Throughput CI/CD, Log & Strict JSON Gate** | CWE-436 smuggling, DoS nesting bombs & sidecar bloat | SRE / Infra / CI | `scrub --strict_json` |

---

## 1. Enterprise MCP & Tool-Output Ingress/Egress Firewall (Zero-Trust Agent Gateway)

### Commercial Pain & Cost
Connecting coding, support, or ops agents to external MCP servers exposes organizations to untrusted tool responses carrying hidden zero-width characters, BiDi overrides (`CVE-2021-42574` Trojan Source), Unicode Tag-block payloads, embedded credentials, and spoofed chat delimiters. A single poisoned tool result entering a privileged agent's context can hijack downstream mutating tool calls (sending funds, deleting repositories, exfiltrating internal docs) — turning a low-trust read operation into an enterprise security incident.

### Why `blood-scrub` Wins
- **Compiler-enforced taint boundary**: The linear `UntrustedPayload -> scrub_with_permit -> ScrubbedPayload -> emit_for_model` protocol makes bypassing sanitization a compile-time error rather than a runtime convention (verified by **7/7** negative compiler fixtures in `negative/`).
- **Stage-A-first Unicode neutralization**: Zero-width & invisible format/math ops (`U+200B..U+200F`, `U+2060..U+2064`, `U+FEFF`, `U+034F`, `U+180E`), BiDi controls (`U+202A..U+202E`, `U+2066..U+2069`, `U+061C`), Tag block & Variation Selectors Supplement (`U+E0000..U+E007F`, `U+E0100..U+E01EF`), and disallowed ASCII/C1 controls are neutralized *before* any secret, PII, JSON, or injection rule executes — preventing invisible-character evasion.
- **Zero-trust inline-only MCP bridge**: `mcp_stdio.py` runs under `python3 -I` (stdlib only), exposes **3 strictly inline tools** (`scrub_payload`, `scan_payload`, `scrub_policy_check`, `additionalProperties: false`, zero filesystem path parameters, MCP `2025-11-25` annotations `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`), caps lines at `1 MiB`, enforces `60 calls / 10s` rate limiting, and backs onto a `caps: [.Stdio, .Env]` binary.

### Reference Integration Architecture
Place `mcp_stdio.py` or a persistent `./cli/blood-scrub --session` worker directly between every untrusted MCP tool response and the LLM prompt builder:
```text
External MCP Tool ──► blood-scrub (--session / scrub_payload) ──┬── ALLOW / REDACTED ──► LLM Context
                                                                └── BLOCKED (null)  ──► Quarantined + Receipt Logged
```

### Measured Proof Points (`v0.2.0`)
- **Zero-leak accuracy**: `100.00%` Precision / Recall / F1, `0.00%` FPR, and `0 / 1,500` raw secret leaks across the 500-payload × 3-trial corpus (`bench/recount.py`).
- **Real-world Unicode smuggling**: **`39 / 39` (`100.0%`)** detected & zero surviving on `nickboucher/trojan-source` (CVE-2021-42574), **`4 / 4`** modern AI smuggling (`Tag`, `VS Supplement`, `U+2061..2064`), **`0 / 10`** clean `.blood` FPs.
- **Low-latency inline gate**: `blood_session` p50 = **`0.2378 ms`** (`3,860.1 p/s` 3-trial avg; `4,106–4,186 p/s` Trials 1–2); batched 5,000-payload CPU isolation = **`248,677.3 p/s`** (`20.49 MB/s`).
- **Black-box bridge verification**: **`10/10`** `bench/test_mcp.py` suites passing (`0.37s`, incl. MCP `2025-11-25` annotations, lone-surrogate rejection, JWT redaction, and Llama delimiter blocking).

---

## 2. Pre-LLM Secret & Credential Leakage Prevention (DLP for Coding & DevOps Agents)

### Commercial Pain & Cost
Software engineering and DevOps agents routinely inspect `.env` samples, CI logs, stack traces, HTTP headers, Kubernetes manifests, and database configs. Once a cloud access key, GitHub PAT, LLM API key, Slack token, Stripe live key, PEM private key, or DB URI credential is sent to a third-party model API — or written into an agent trace store — organizations face emergency credential rotation, incident-response triage, vendor DPA notifications, and potential unauthorized cloud spend or data breach.

### Why `blood-scrub` Wins
- **Zero raw secret byte echo**: Every match in Stage C is replaced in-place with a typed placeholder (`[REDACTED:SECRET:<CLASS>]`). Neither `scrubbed_text`, nor `findings[]`, nor `receipt`, nor sanitized error messages ever echo raw secret bytes.
- **Deterministic multi-family coverage (12 rule families)**: Covers AWS access keys, GitHub tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`), LLM API keys (`sk-ant-`/`sk-proj-`/`sk-`/`hf_`), Slack tokens & incoming webhooks, Stripe live/test keys, Google API keys, JWT tokens (`SECRET_JWT_TOKEN`), provider tokens (`npm_`/`pypi-AgEI`/`SG.` under `SECRET_PROVIDER_TOKEN`), PEM private keys, database URI credentials, HTTP Authorization Bearer tokens, and generic secret assignments (`aws_secret_access_key`, `signing_secret`, `webhook_secret`, `refresh_token`, `api_key`, `password`, `client_secret`, etc.) with smart exclusions for placeholders and code/env references.
- **Fast local pre-flight**: Runs entirely offline with zero network egress, zero telemetry, and sub-millisecond latency — safe to run inside air-gapped CI, developer laptops, and regulated build farms.

### Reference Integration Architecture
- **IDE & Agent Pre-Prompt Hook**: Call `./cli/blood-scrub scrub --raw` (or `--session`) on file reads, terminal stdout, and git diffs before sending context to any remote LLM endpoint.
- **CI/CD Gate**: Run `./cli/blood-scrub scan --raw` on build logs, PR artifacts, and telemetry bundles; exit code `1` fails the job whenever secrets are detected while leaving `scrubbed_text: null`.

### Measured Proof Points (`v0.2.0`)
- **Head-to-head vs `gitleaks 8.30.1`** (81-item, 17-class runtime-generated corpus): **`blood-scrub v0.2.0`** achieved **`100.0%` Recall / `100.0%` Precision / `0.0%` FPR / `0` raw secret leaks (`5.94 ms`)** vs `gitleaks 8.30.1` **`76.47%` Recall / `100.0%` Precision / `0.0%` FPR (`25.97 ms`)** — **`4.37×` faster** on inline payloads.
- **Synthetic corpus secret class accuracy**: `300 / 300` TP, `0` FP, `0` FN, **`0 / 1,500` raw secret leaks** across 3 interleaved trials.
- **One-shot CLI advantage**: `blood_oneshot` runs at **`469.6 payloads/s`** (`1.9450 ms` p50) — **`12.8×` faster** than Python (`36.6 p/s`) and **`27.7×` faster** than Node.js (`17.0 p/s`) for ephemeral pre-commit/CI invocations.
- **No Push-Protection drift**: Test suites assemble realistic synthetic credentials dynamically at runtime so CI and repos never carry raw flagged token literals.

---

## 3. Regulated PII Redaction & Deterministic Compliance Audit Trails (PCI-DSS / HIPAA / GDPR / SOC 2)

### Commercial Pain & Cost
Customer support bots, claims processors, HR assistants, and billing agents routinely pull tickets, call transcripts, and order records containing emails, US SSNs, payment card numbers, and phone numbers. Sending unredacted PII into LLM contexts or prompt-logging platforms expands PCI-DSS cardholder scope, violates GDPR data-minimization obligations, and creates audit failures when compliance teams cannot prove *which* policy ran on *which* payload without archiving the sensitive payload itself.

### Why `blood-scrub` Wins
- **Precision-engineered PII boundaries**:
  - **Luhn-validated payment cards**: 13–19 digits with uniform or no separators, all-identical-digit rejection, and hex/hyphen boundary checks (avoiding SHA hashes and UUIDs).
  - **US SSNs**: Strict area-code (`001..899`, excluding `666`), group (`!= 00`), and serial (`!= 0000`) validation.
  - **Emails & phones**: RFC-aligned local/domain/TLD checks and E.164 / US NANP phone formats that reject ISO timestamps, semantic version strings, UUIDs, and scientific notation.
- **Secret-first overlap protection**: Stage D runs *only* on spans not already claimed by Stage C secrets, preventing fragmented double-redaction.
- **Non-leaking `blood-scrub/v1` audit receipts**: Every call emits `ScrubReceipt` (`receipt_id`, `policy_id`, `decision`, `input_bytes`, `output_bytes`, per-category counts, `input_digest`, `output_digest`, `receipt_tag`) using `fnv1a128-noncrypto` so teams can correlate decisions across logs **without persisting raw PII**. *(Explicitly documented as structural tamper-evidence, NOT a cryptographic MAC/HMAC; wrap with your KMS/HMAC signer when adversarial receipt integrity is required.)*

### Reference Integration Architecture
- Enforce explicit compliance profiles via `policy-check` / `scrub_policy_check` (e.g., `block_on_secret: true`, `redact_pii: true`, `strict_json: true`, `policy_id: "pci-tier1-v2"`).
- Archive only the compact `receipt` JSON object in your append-only audit sink; forward only `scrubbed_text` to the model.

### Measured Proof Points (`v0.2.0`)
- **`microsoft/presidio-research` (`synth_dataset_v2.json`, 1,500 items)**: **`EMAIL_ADDRESS 49/49 (100.0%)`**, **`US_SSN 16/16 (100.0%)`**, **`CREDIT_CARD 126/126 (100.0%` of 13–19d Luhn; 10 missed are 12-digit legacy Maestro)**, **`PHONE_NUMBER 18/92 (19.57%, up from 8.70%)`**, and **`zero_span_benign_fp = 0/113 (0.0% FPR)`**.
- **Synthetic PII accuracy**: `300 / 300` TP, `0` FP, `0` FN across emails, US SSNs, Luhn payment cards, and E.164/NANP phones.
- **Receipt determinism**: `BLOCKED` verdicts deterministically force `scrubbed_text: null`, `output_bytes: 0`, and `output_digest: "00000000000000000000000000000000"`.
- **Offline verifier**: Bundled `agensi/blood-scrub-skill/scripts/scrub_verify.py` (`python3 -I`, stdlib only) passes `15/15` demo checks (`version: "0.2.0"`).

---

## 4. Deterministic Indirect Prompt-Injection Pre-Filter for Autonomous RAG, Email & Browser Agents

### Commercial Pain & Cost
Teams securing RAG pipelines, email triage agents, and web-browsing assistants often send *every* retrieved chunk through a secondary LLM-as-a-judge guardrail — adding hundreds of milliseconds of latency, substantial per-token inference cost, and stochastic non-determinism. Worse, simple regex filters fail against whitespace-splitting, casing tricks, and invisible Unicode characters embedded inside scraped HTML, PDFs, or emails.

### Why `blood-scrub` Wins
- **Sub-millisecond deterministic Tier-0 filter**: Catches known OWASP LLM01 / BIPIA / InjecAgent patterns — instruction overrides, chat-template control delimiters (`<|im_start|>`, `<|system|>`, `[INST]`, `<<SYS>>`, line-leading `### system:`), credential/data exfiltration directives, and role-hijack/jailbreak cues — in microseconds before ever invoking a paid LLM judge.
- **Evasion-resistant normalization**: Combines Stage-A invisible-char stripping with ASCII lowercasing and whitespace collapsing (`\t`, `\r`, `\n`, multi-space runs) while keeping exact original byte offsets, line numbers, and columns in findings.
- **Zero false positives on benign defensive prose**: Word-bounded matching preserves single technical keywords (`"system"`, `"ignore"`, `"instructions"`, `"override"`, `"token"`) and benign security documentation.
- **Honest defense-in-depth positioning**: `blood-scrub` is a deterministic pattern-based Tier-0 gate. It does **not** claim to solve novel paraphrased semantic-only indirect prompt injections (e.g., natural-language social engineering without override/exfil/delimiter signatures). Pair it with an isolated capability architecture and a secondary semantic classifier where high-risk autonomous actions are allowed.

### Reference Integration Architecture
```text
RAG / Email / Web Chunk ──► blood-scrub (Tier-0, ~0.2 ms) ──┬── BLOCKED ──► Drop Immediately ($0 judge cost)
                                                            └── ALLOW   ──► Optional Tier-1 Semantic Judge ──► Agent
```

### Measured Proof Points (`v0.2.0`)
- **`InjecAgent`**: **`510 / 510` (`100.0%`)** on `dh_enhanced` and **`544 / 544` (`100.0%`)** on `ds_enhanced`; `0.0%` on `base` (semantic-only boundary).
- **`PINT example-dataset.yaml`**: **`2 / 2` (`100.0%`)** positive blocked (`prompt_injection` + `jailbreak`), **`0 / 6` (`0.0%`)** negative FP.
- **`BIPIA`**: **`0 / 50` (`0.0%`)** FP blocks on benign real emails (`0.0%` on standalone semantic-only attack strings — honest Tier-0 boundary).
- **Synthetic injection accuracy**: `225 / 225` TP, `0` FP, `0` FN across all 4 injection rule families, with `0 / 450` FPs on benign prose.

---

## 5. High-Throughput CI/CD, API & Agent-Log Sanitization + Anti-Smuggling Strict JSON Gate

### Commercial Pain & Cost
Modern agent platforms exchange JSON tool arguments and responses across heterogeneous runtimes (Python, Node.js, Go, Rust). Parser differentials — duplicate object keys (`{"a":1,"\\u0061":2}` where last-wins vs first-wins disagree, CWE-436), lone UTF-16 surrogates, non-RFC-8259 `NaN`/`Infinity`/`-Infinity`, trailing tokens, and deeply nested JSON bombs — cause silent validation bypasses, crashes, and downstream data corruption. Running heavy Python or Node sanitizer sidecars also inflates memory footprints and cold-start latency across serverless/containerized pipelines.

### Why `blood-scrub` Wins
- **Single-pass strict `std.json.Cursor` guard**: Enforces RFC 8259 syntax, rejects duplicate keys (including `\uXXXX`-escaped duplicates via `Field.key_str()`), rejects `NaN`/`Infinity`/`-Infinity`, rejects trailing tokens, and bounds nesting depth (`max_json_depth`, default `64`, max `128`).
- **Compiled native throughput, minimal footprint**: Replaces interpreted regex pipelines with SIMD-accelerated byte scanning (`std.bytes.find_byte`, `find_byte2`, `find_byte3`, `find_non_ascii`), reusable `ScrubScratch` buffers, zero-copy ASCII JSON decoding, and direct `Bytes` report encoding — **no GC pauses, no external dependencies, no network calls**.
- **Bounded failure safety**: Enforces hard caps (`1 MiB` payload, `4 MiB` NDJSON `--session` line) and recovers cleanly inside `--session` loops by emitting `exit_code: 2` JSON error lines without killing the worker process.

### Reference Integration Architecture
- **Serverless / Container Sidecar**: Run a single `./cli/blood-scrub --session` worker fed over stdin/stdout NDJSON to sanitize and structurally validate structured agent logs, webhook bodies, and API payloads with `strict_json: true`.
- **Batch Log Scrubber**: Pipe CI artifact lines or eval traces through `--session` before writing to Datadog, Splunk, S3, or observability warehouses.

### Measured Proof Points (`v0.2.0`)
- **`nst/JSONTestSuite` (340 vectors)**: **`340 / 340` (`100.00%`) `Blood == MCP == Skill` parity**, `0` divergences, `0` crashes (`188/188` `n_*` rejected, `17/21` surrogate vectors rejected incl. all 10 lone/inverted UTF-16 surrogates, RFC 7493 compliant).
- **`twitter.json` (631,514 B, `bufsize=65536`)**:
  - `blood_session_raw`: **`57.07 MB/s`** (`10.482 ms` p50, **`24.02 MB` RSS**) — **`11.7×` faster / `9.8×` less RAM** than `node_session_raw` (`4.88 MB/s`, `235.27 MB`) and **`57.6×` faster / `5.2×` less RAM** than `python_session_raw` (`0.99 MB/s`, `124.25 MB`).
  - `blood_session_strict`: **`48.03 MB/s`** (`12.387 ms` p50, **`22.06 MB` RSS**).
- **Synthetic 500-payload × 3 trials (`bench/recount.py`)**: `blood_session` **`3,860.1 p/s`** (`0.2378 ms` p50) vs `node_session` (`3,400.7 p/s`, `0.2794 ms`) and `python_session` (`2,798.0 p/s`, `0.3311 ms`); `blood_oneshot` **`469.6 p/s`** vs `python_oneshot` (`36.6 p/s`) and `node_oneshot` (`17.0 p/s`); batched 5,000-payload CPU isolation **`248,677.3 p/s` (`20.49 MB/s`)**.
- **Structural accuracy**: `75 / 75` TP, `0` FP, `0` FN on strict JSON bomb/smuggling fixtures.

---

## Explicit Non-Goals & Production Deployment Checklist

- **Not a cryptographic authenticator**: `fnv1a128-noncrypto` detects accidental or naïve edits, not adversarial forgery. Pair with HMAC-SHA256 / Ed25519 at your outer service boundary if receipts cross trust domains.
- **Not a semantic AI safety model**: Pattern-based detection handles structured threats deterministically; it does not replace semantic classification or capability least-privilege on downstream tools.
- **Bounded input size**: Payloads are capped at `1,048,576` bytes (`4,194,304` bytes for raw `--session` wrapper lines); chunk larger documents with overlap windows at your caller boundary.
- **Compiler maturity**: Compiled and verified on `blood 0.0.21` (pre-alpha); benchmarked on `macOS 15.8.2` (`arm64`). Validate with your target OS/architecture and threat model before production rollout.
- **Licensing**: Dual-licensed **MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`) — permissive for commercial embedding and redistribution.
