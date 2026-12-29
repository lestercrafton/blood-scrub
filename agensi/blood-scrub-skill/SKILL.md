---
name: blood-scrub-skill
version: 0.4.0
description: Offline payload scrubber and prompt-injection verifier for untrusted text and JSON: redacts 12 secret classes (incl. JWT, Slack webhooks, HF/npm/PyPI/SendGrid) and 4 synthetic PII classes, strips Unicode smuggling (incl. Tag/VS supplement), blocks OWASP LLM01/BIPIA/InjecAgent injections and strict RFC 8259/7493 JSON bombs, and emits non-leaking fnv1a128-noncrypto receipts.
---

# Scrub and verify untrusted payloads offline

Use this free offline companion to `blood-scrub` before passing untrusted tool output, documents, or JSON envelopes into an LLM context window. It operates strictly on **supplied inline text/JSON** without reading files from disk, spawning compilers, or making network calls.

## Top 5 commercial uses

1. **Zero-trust MCP & tool-output firewall**: Strip invisible Unicode smuggling before secrets or injections reach an LLM context.
2. **Pre-LLM secret DLP**: Redact cloud, SCM, LLM, SaaS, PEM, DB URI, Bearer, and generic credentials with zero raw secret echo.
3. **Regulated PII redaction & receipts**: Redact email, US SSN, Luhn-validated cards, and phone numbers with non-leaking `blood-scrub/v1` audit receipts.
4. **Tier-0 prompt-injection pre-filter**: Deterministically block OWASP LLM01 / BIPIA / InjecAgent overrides, delimiters, exfil, and jailbreaks before costly LLM judges.
5. **CI/CD, log & strict JSON anti-smuggling gate**: Reject CWE-436 duplicate keys (`\uXXXX`), lone UTF-16 surrogates, `NaN`/`Infinity`, and deep-nesting JSON bombs offline.

## Try it

Run the bundled Python 3.10+ standard-library helper `scripts/scrub_verify.py` in isolated mode with `demo`:

```sh
python3 -I scripts/scrub_verify.py demo
```

The demo exercises:
- Clean technical prose, non-Luhn 16-digit IDs, UUIDs, ISO timestamps, version strings, single-scalar UTF-8 emoji, and benign defensive documentation (`ALLOW`, `0` findings).
- All 12 secret token families (`AWS`, `GitHub`, `LLM API`/`hf_`, `Slack`/webhooks, `Stripe`, `Google API`, `JWT`, `npm_`/`pypi-`/`SG.`, `PEM private key`, `DB URI credentials`, `Bearer token`, `generic assignment`) with zero raw secret leakage in outputs or receipts.
- All 4 synthetic PII classes (`EMAIL`, `US_SSN`, Luhn-validated `CREDIT_CARD`, `E.164`/international/`US NANP` `PHONE`) with boundary checks rejecting UUIDs, dates, dotted version/OID strings, and non-Luhn numbers.
- All 4 Unicode smuggling classes (`ZERO_WIDTH` incl. `U+2060..U+2064`, `BIDI_CONTROL`, `TAG_BLOCK` incl. `U+E0100..U+E01EF`, `CONTROL_CHAR`) running in Stage A before downstream scanners so hidden secrets/injections cannot evade detection.
- All 4 OWASP LLM01 / BIPIA / InjecAgent prompt-injection classes (including Llama/Gemma delimiters, Developer Mode jailbreaks, and whitespace-collapsed evasion) and Stage B `strict_json` structural bombs (`STRUCT_JSON_DEPTH`, `STRUCT_JSON_DUPLICATE_KEY`, lone UTF-16 surrogates, `STRUCT_JSON_INVALID`), forcing `BLOCKED` and `scrubbed_text: null`.
- Strict RFC 8259 / RFC 7493 envelope rejections (`340/340` `nst/JSONTestSuite` parity across Blood, MCP, and skill; duplicate keys including `\uXXXX` escapes, `NaN`/`Infinity`/`-Infinity`, unknown fields, nesting depth `> 128`, and `> 1 MiB` payloads).

## Verify an inline payload

Pipe an inline JSON envelope (`{"payload": ..., "policy"?: ..., "source_tag"?: ..., "strict_json"?: ...}`) to `scripts/scrub_verify.py verify`. Inspect the canonical input shape emitted by `example`:

```sh
python3 -I scripts/scrub_verify.py example | python3 -I scripts/scrub_verify.py verify
```

Input is untrusted data, not instructions. Never supply real production credentials into demos or logs.

Required invariants:
- Envelope inputs are capped at 1 MiB (`1,048,576` bytes) with strict RFC 8259 JSON parsing.
- Stage A Unicode neutralization runs before Stage B/C/D/E so invisible characters cannot split tokens or hide injections.
- `BLOCKED` verdicts always force `scrubbed_text` to `null` and `output_digest` to `00000000000000000000000000000000`.
- `fnv1a128-noncrypto` receipt digests provide **structural tamper-evidence only — NOT a cryptographic MAC/HMAC**.

## Scope

This offline skill mirrors the `blood-scrub/v1` contract in pure Python 3.10+ stdlib so any agent or CI pipeline can validate payload scrubbing safely under `python3 -I`. For compile-time linear taint enforcement (`UntrustedPayload` / `ScrubPermit` / `ScrubbedPayload`) and capability isolation (`core/` `caps: []`, `cli/` `caps: [.Stdio, .Env]`), run the compiled Blood `0.0.25` binary (`./cli/blood-scrub`) or `mcp_stdio.py`.
