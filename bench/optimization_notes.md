# `blood-scrub` Iterative Optimization Notes (Milestone 4)

Measured on `macOS 15.8.2 (24H232)` (`arm64`), `blood 0.0.21 (#6a1e4800, store vintage #84dcf744)`, `--release --opt 3`, `BLOOD_TOOLCHAIN_AUTO=0 BLOOD_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1`.

Workloads:
- **Interactive `blood_session` (500 payloads)**: `python3 -I bench/run_bench.py --quick-blood` (5 warmup items, per-line stdin/stdout IPC round-trips over `./cli/blood-scrub --session` across `bench/fixtures/corpus_500.jsonl`, `43,199` payload bytes).
- **Interactive `blood_oneshot` (500 payloads)**: 500 fresh `./cli/blood-scrub scrub` subprocess invocations (5 warmup items).
- **Batched 5,000-payload CPU isolation**: 10× `corpus_500.jsonl` (`5,000` payloads, `431,990` payload bytes) streamed in a single batch into `./cli/blood-scrub --session` (median of 3 measured runs after warmup), isolating pure parse + scrub + JSON encode CPU throughput from per-line Python IPC overhead.

---

## Summary Table (Baseline -> Opt 1 -> Opt 2)

| Workload | Stage | Wall (ms) | Throughput (payloads/s) | Throughput (MB/s) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Interactive `blood_session` (500 payloads) | Baseline (Unoptimized) | 125.96 | 3,969.4 | 0.34 | 0.2519 | 0.2447 | 0.3151 | 0.3628 |
| Interactive `blood_session` (500 payloads) | After Opt 1 | 121.54 | 4,113.8 | 0.36 | 0.2431 | 0.2371 | 0.3008 | 0.3312 |
| Interactive `blood_session` (500 payloads) | **After Opt 2 (Final)** | **124.09** | **4,029.4** | **0.35** | **0.2482** | **0.2435** | **0.3025** | **0.3501** |
| Interactive `blood_oneshot` (500 payloads) | Baseline (Unoptimized) | 1,195.12 | 418.4 | 0.04 | 2.3902 | 2.2890 | 3.2381 | 3.7276 |
| Interactive `blood_oneshot` (500 payloads) | After Opt 1 | 1,155.84 | 432.6 | 0.04 | 2.3117 | 2.2591 | 2.8738 | 3.2360 |
| Interactive `blood_oneshot` (500 payloads) | **After Opt 2 (Final)** | **1,062.82** | **470.4** | **0.04** | **2.1256** | **2.0539** | **2.6237** | **2.7875** |
| Batched 5,000-payload CPU isolation | Baseline (Unoptimized) | 23.50 | 212,778.4 | 18.38 | — | — | — | — |
| Batched 5,000-payload CPU isolation | After Opt 1 | 22.62 | 221,061.2 | 19.10 | — | — | — | — |
| Batched 5,000-payload CPU isolation | **After Opt 2 (Final)** | **18.51** | **270,163.8** | **23.34** | — | — | — | — |

Net gains (Baseline -> Final Opt 2):
- **Batched 5,000-payload CPU isolation**: `23.50 ms -> 18.51 ms` (**-21.2% wall**, **+27.0% throughput**: `212,778 -> 270,164 payloads/s`).
- **Interactive `blood_session`**: `125.96 ms -> 124.09 ms` (**+1.5% throughput**, `p50: 0.2447 -> 0.2435 ms`, `p95: 0.3151 -> 0.3025 ms`; `4,090.5 payloads/s` / `p50=0.2393 ms` across 3-trial `recount.py`).
- **Interactive `blood_oneshot`**: `1,195.12 ms -> 1,062.82 ms` (**+12.4% throughput**, `p50: 2.2890 -> 2.0539 ms`).

---

## Optimization 1: Printable-ASCII Fast Path & Reusable `ScrubScratch` Buffers

**Bottlenecks diagnosed**:
1. `core/src/linear.blood` computed `fnv1a128_str(raw)`, ran `scan_and_strip_unicode`, then allocated a fresh `Vec<u8>` via `std.bytes.of_str(clean_a)` on every payload, and re-hashed `clean_out` via `fnv1a128_str` even when `ALLOW` / unmodified.
2. `core/src/pii.blood` (`try_match_cc_at`) allocated a fresh `Vec<u8>` (`Vec.with_capacity(20)`) on every ASCII digit in the payload.
3. `core/src/injection.blood` (`build_folded_text`) allocated two fresh `Vec`s (`Vec<u8>` + `Vec<u64>`) on every payload and rescanned from byte `0` in `compute_line_col_at` per finding.
4. `merge_and_sort_edits` cloned all `TextEdit` records even when either `secret_edits` or `pii_edits` was empty.

**Changes implemented** (preserving `core/` `caps: []`, `cli/` `caps: [.Stdio, .Env]`, zero `unsafe`, zero `std.crypto`, and existing 2-arg `scrub_with_permit` signature):
- Added `ScrubScratch` in `core/src/types.blood` holding reusable `raw_bytes`, `uni_out`, `redact_out`, `fold_bytes`, `fold_offs`, and `cc_digits` buffers, persisted across `--session` requests in `cli/src/cli.blood`.
- Added `scan_and_strip_unicode_bytes_scratch` in `core/src/unicode.blood` using `std.bytes.find_non_ascii` + fast control-byte scan to skip `uni_out` allocation on printable ASCII.
- Added `scan_pii_bytes_scratch` (`core/src/pii.blood`), `scan_injection_bytes_scratch` (`core/src/injection.blood`), `check_strict_json_bytes` (`core/src/json_guard.blood`), `apply_redactions_scratch` & `scrub_with_permit_scratch` (`core/src/linear.blood`), and `run_scrub_with_policy_scratch` (`core/src/engine.blood`).
- Reused `input_digest` as `output_digest` on unmodified payloads (`!uni_changed && merged_edits.is_empty()`), and skipped cloning in `merge_and_sort_edits` when one side is empty.

---

## Optimization 2: SIMD Skip-Ahead Prefix Dispatch, Single-Pass Zero-Copy ASCII JSON Decoding & Direct `Bytes` Report Encoding

**Bottlenecks diagnosed**:
1. `core/src/json_guard.blood` parsed every envelope and `--session` JSON line **twice** (`check_single_json_doc_bytes` via `probe.next_doc()?` followed by `Cursor.new(raw)`) and heap-allocated `f.key_str()` + `Vec<str>` for every key.
2. `core/src/secrets.blood` ran 3 sequential byte-by-byte passes across the entire payload (`Pass 1` with 15 branch comparisons per byte, `Pass 2` scanning for `authorization`, `Pass 3` matching 9 assignment keywords at every byte offset).
3. `core/src/pii.blood` checked non-trigger ASCII letters/punctuation individually and repeated `is_digit` 3 times per digit.
4. `core/src/injection.blood` scanned byte-by-byte for `<`, `[`, `#` and built/scanned `fold_bytes` even on whitespace-free payloads.
5. `core/src/engine.blood` + `cli/src/cli.blood` serialized every `ScrubReport` via reflection (`std.json.encode`) into a new `str` before copying into `out_buf`.

**Changes implemented**:
- **`core/src/json_guard.blood`**: Eliminated double-parsing in `decode_envelope_bytes` and `decode_session_request_bytes` (single `std.json.Cursor` pass + `cur.at_end()` trailing-token check); replaced per-key `f.key_str()` + `Vec<str>` allocations with `f.key_eq(...)` + `u64` seen-field bitmasks; added `read_str_fast` zero-escape ASCII fast path via `c.as_str_raw()` + `std.bytes.find_byte(..., 92u8)` + `std.bytes.find_non_ascii(...)` + `std.bytes.to_str_ascii(...)`.
- **`core/src/secrets.blood`**: Added 64-bit trigger bitmask (`PASS1_MASK_HI`) for Pass 1, SIMD `std.bytes.find_byte` / `find_byte2` skip-ahead for Pass 2 (`:` + `'a'`/`'A'`), and `std.bytes.find_byte2(..., '=', ':')` jump-to-delimiter reverse-key matching (`has_generic_key_ending_at`) for Pass 3.
- **`core/src/pii.blood`**: Added `b < 40u8 || b > 64u8` fast range skip and unified digit branch.
- **`core/src/injection.blood`**: Used SIMD `std.bytes.find_byte3(raw, ri, n, '<', '[', '#')` skip-ahead for chat-template delimiters and skipped the folded phrase scan when `fill_folded_text` observes zero ASCII whitespace bytes (`!has_ws`).
- **`core/src/engine.blood` & `cli/src/cli.blood`**: Added `encode_report_json_into` and `process_session_request_into` writing `ScrubReport` JSON directly into `cli.blood`'s reusable `out_buf` via `std.bytes.Bytes` + `std.json.push_str`.

---

## `v0.2.0` Rebenchmark Note

With the `v0.2.0` security expansions enabled (`validate_all_json_surrogates` RFC 7493 check + eliminated double parse in `check_strict_json_bytes`, `U+E0100..E01EF` / `U+2061..U+2064` Unicode smuggling, `SECRET_JWT_TOKEN`, Slack webhooks, `hf_`, `SECRET_PROVIDER_TOKEN`, expanded NANP/international E.164 phone formats, and Llama/Gemma delimiters + PINT Developer Mode jailbreak):

- **Batched 5,000-payload CPU isolation**: `20.11 ms` median (`248,677.3 p/s`, `20.49 MB/s`; runs `[20.11, 19.74, 20.40] ms`) — modest `+1.60 ms` delta vs `v0.1.0` (`18.51 ms`) for substantially broader detection coverage.
- **Interactive 500-payload × 3 trials (`bench/recount.py`)**: `blood_session` `p50=0.2378 ms` (`3,860.1 p/s` mean; Trials 1–2 were `4,186.0` & `4,106.6 p/s`), `blood_oneshot` `p50=1.9450 ms` (`469.6 p/s`, `12.8×` Python / `27.7×` Node).
- **Large payload (`twitter.json`, 631,514 B, `bufsize=65536` pipe fix)**: `blood_session_raw` **`57.07 MB/s`** (`10.482 ms` p50, **`24.02 MB` RSS**) vs `node_session_raw` (`4.88 MB/s`, `235.27 MB` RSS) and `python_session_raw` (`0.99 MB/s`, `124.25 MB` RSS); `blood_session_strict` **`48.03 MB/s`** (`12.387 ms` p50, **`22.06 MB` RSS**). (Note: the initial `v0.1.0` accepted benchmark script inadvertently passed `bufsize=0` to `subprocess.Popen`, causing 1-byte `readline()` syscalls; only the apples-to-apples `bufsize=65536` `v0.2.0` run is cited.)
