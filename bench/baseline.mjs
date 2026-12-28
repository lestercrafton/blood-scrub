#!/usr/bin/env node
/**
 * Node.js stdlib parity baseline for blood-scrub (oneshot + --session).
 * Includes a strict raw RFC 8259 JSON scanner (rejects duplicate keys including
 * \uXXXX escapes, NaN/Infinity/-Infinity, trailing tokens, and excessive depth).
 */

import fs from "node:fs";
import readline from "node:readline";

const SCHEMA_VERSION = "blood-scrub/v1";
const MAX_INPUT_BYTES = 1048576;
const DEFAULT_MAX_JSON_DEPTH = 64;
const DIGEST_ALG = "fnv1a128-noncrypto";
const ZERO_DIGEST = "0".repeat(32);

const MASK64 = 0xffffffffffffffffn;
const FNV_OFFSET_BASIS_0 = 14695981039346656037n;
const FNV_PRIME_0 = 1099511628211n;
const LANE1_INIT = 11400714819323198485n;
const LANE1_ADD = 0x9e3779b97f4a7c15n;
const LANE1_MUL = 6364136223846793005n;
const MIX_MUL = 0xbf58476d1ce4e5b9n;

function fnv1a128Bytes(buf) {
  let h0 = FNV_OFFSET_BASIS_0;
  let h1 = LANE1_INIT;
  for (let i = 0; i < buf.length; i++) {
    const b = BigInt(buf[i]);
    h0 = ((h0 ^ b) * FNV_PRIME_0) & MASK64;
    const x = (h1 ^ ((b + LANE1_ADD) & MASK64)) & MASK64;
    const rot = ((x << 13n) | (x >> 51n)) & MASK64;
    h1 = (rot * LANE1_MUL) & MASK64;
  }
  h0 ^= h0 >> 30n;
  h0 = (h0 * MIX_MUL) & MASK64;
  h0 ^= h0 >> 27n;
  h1 ^= h1 >> 30n;
  h1 = (h1 * MIX_MUL) & MASK64;
  h1 ^= h1 >> 27n;
  return h0.toString(16).padStart(16, "0") + h1.toString(16).padStart(16, "0");
}

// Strict RFC 8259 raw JSON structural scanner (handles \uXXXX keys, depth, NaN/Infinity, trailing tokens)
class StructError extends Error {
  constructor(ruleId, message) {
    super(message);
    this.ruleId = ruleId;
  }
}

function scanStrictJson(text, maxDepth) {
  const n = text.length;
  let pos = 0;

  function skipWs() {
    while (pos < n) {
      const ch = text.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (pos >= n || text.charCodeAt(pos) !== 34) {
      throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    }
    const start = pos;
    pos++;
    while (pos < n) {
      const ch = text.charCodeAt(pos);
      if (ch === 34) {
        pos++;
        try {
          const parsedStr = JSON.parse(text.slice(start, pos));
          for (let si = 0; si < parsedStr.length; si++) {
            const cu = parsedStr.charCodeAt(si);
            if (cu >= 0xd800 && cu <= 0xdbff) {
              if (si + 1 >= parsedStr.length) {
                throw new StructError("STRUCT_JSON_INVALID", "lone UTF-16 surrogate rejected");
              }
              const cu2 = parsedStr.charCodeAt(si + 1);
              if (cu2 < 0xdc00 || cu2 > 0xdfff) {
                throw new StructError("STRUCT_JSON_INVALID", "lone UTF-16 surrogate rejected");
              }
              si++;
            } else if (cu >= 0xdc00 && cu <= 0xdfff) {
              throw new StructError("STRUCT_JSON_INVALID", "lone UTF-16 surrogate rejected");
            }
          }
          return parsedStr;
        } catch {
          throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
        }
      }
      if (ch < 0x20) {
        throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
      }
      if (ch === 92) {
        pos++;
        if (pos >= n) {
          throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
        }
        const esc = text.charCodeAt(pos);
        if (esc === 117) {
          if (pos + 4 >= n) {
            throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
          }
          pos += 5;
        } else {
          pos++;
        }
      } else {
        pos++;
      }
    }
    throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
  }

  function parseNumber() {
    const start = pos;
    if (text[pos] === "-") pos++;
    if (pos >= n) throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    if (text[pos] === "0") {
      pos++;
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    } else {
      throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    }
    if (pos < n && text[pos] === ".") {
      pos++;
      if (pos >= n || text[pos] < "0" || text[pos] > "9") {
        throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
      }
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    }
    if (pos < n && (text[pos] === "e" || text[pos] === "E")) {
      pos++;
      if (pos < n && (text[pos] === "+" || text[pos] === "-")) pos++;
      if (pos >= n || text[pos] < "0" || text[pos] > "9") {
        throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
      }
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    }
    if (pos === start) {
      throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    }
  }

  function parseValue(depth) {
    if (depth > maxDepth) {
      throw new StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth");
    }
    skipWs();
    if (pos >= n) {
      throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    }
    const ch = text[pos];
    if (ch === "{") {
      if (depth >= maxDepth) {
        throw new StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth");
      }
      pos++;
      skipWs();
      const keys = new Set();
      if (pos < n && text[pos] === "}") {
        pos++;
        return;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (keys.has(key)) {
          throw new StructError("STRUCT_JSON_DUPLICATE_KEY", "duplicate JSON object key rejected");
        }
        keys.add(key);
        skipWs();
        if (pos >= n || text[pos] !== ":") {
          throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
        }
        pos++;
        parseValue(depth + 1);
        skipWs();
        if (pos < n && text[pos] === ",") {
          pos++;
          continue;
        }
        if (pos < n && text[pos] === "}") {
          pos++;
          return;
        }
        throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
      }
    } else if (ch === "[") {
      if (depth >= maxDepth) {
        throw new StructError("STRUCT_JSON_DEPTH", "JSON nesting depth exceeds policy max_json_depth");
      }
      pos++;
      skipWs();
      if (pos < n && text[pos] === "]") {
        pos++;
        return;
      }
      while (true) {
        parseValue(depth + 1);
        skipWs();
        if (pos < n && text[pos] === ",") {
          pos++;
          continue;
        }
        if (pos < n && text[pos] === "]") {
          pos++;
          return;
        }
        throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
      }
    } else if (ch === '"') {
      parseString();
    } else if (ch === "t" && text.startsWith("true", pos)) {
      pos += 4;
    } else if (ch === "f" && text.startsWith("false", pos)) {
      pos += 5;
    } else if (ch === "n" && text.startsWith("null", pos)) {
      pos += 4;
    } else if (ch === "-" || (ch >= "0" && ch <= "9")) {
      parseNumber();
    } else {
      throw new StructError("STRUCT_JSON_INVALID", "invalid RFC 8259 JSON payload");
    }
  }

  skipWs();
  if (pos >= n) {
    throw new StructError("STRUCT_JSON_INVALID", "strict JSON payload is empty");
  }
  parseValue(0);
  skipWs();
  if (pos !== n) {
    throw new StructError("STRUCT_JSON_INVALID", "trailing tokens after JSON document");
  }
}

// Stage A: Unicode Smuggling
const UNICODE_RE = /[\u200b-\u200f\u2060-\u2064\ufeff\u034f\u180e\u202a-\u202e\u2066-\u2069\u061c\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]|[\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu;

function classifyUnicodeCp(cp) {
  if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff || cp === 0x034f || cp === 0x180e) {
    return ["UNICODE_ZERO_WIDTH", "high", "zero-width or invisible Unicode character neutralized"];
  }
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x061c) {
    return ["UNICODE_BIDI_CONTROL", "critical", "bidirectional control character neutralized"];
  }
  if ((cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
    return ["UNICODE_TAG_BLOCK", "critical", "Unicode tag-block or supplement smuggling scalar neutralized"];
  }
  return ["UNICODE_CONTROL_CHAR", "medium", "disallowed control character neutralized"];
}

function stageAUnicode(raw, stripEnabled, detectEnabled) {
  if (!stripEnabled && !detectEnabled) {
    return [raw, []];
  }
  UNICODE_RE.lastIndex = 0;
  if (!UNICODE_RE.test(raw)) {
    return [raw, []];
  }
  const findings = [];
  const parts = [];
  let last = 0;
  UNICODE_RE.lastIndex = 0;
  let m;
  while ((m = UNICODE_RE.exec(raw)) !== null) {
    const s = m.index;
    const e = s + m[0].length;
    const cp = m[0].codePointAt(0);
    const [ruleId, sev, msg] = classifyUnicodeCp(cp);
    findings.push({
      rule_id: ruleId,
      category: "unicode",
      severity: sev,
      start_byte: s,
      end_byte: e,
      line: 1,
      col: 1,
      replacement: "",
      message: msg,
    });
    if (stripEnabled) {
      parts.push(raw.slice(last, s));
      last = e;
    }
  }
  if (stripEnabled) {
    parts.push(raw.slice(last));
    return [parts.join(""), findings];
  }
  return [raw, findings];
}

function stageBStrictJson(text, maxDepth) {
  if (!text) {
    return [{
      rule_id: "STRUCT_JSON_INVALID",
      category: "structure",
      severity: "critical",
      start_byte: 0,
      end_byte: 0,
      line: 1,
      col: 1,
      replacement: "",
      message: "strict JSON payload is empty",
    }];
  }
  try {
    scanStrictJson(text, maxDepth);
    return [];
  } catch (err) {
    const ruleId = err instanceof StructError ? err.ruleId : "STRUCT_JSON_INVALID";
    return [{
      rule_id: ruleId,
      category: "structure",
      severity: "critical",
      start_byte: 0,
      end_byte: 1,
      line: 1,
      col: 1,
      replacement: "",
      message: err.message || "invalid RFC 8259 JSON payload",
    }];
  }
}

// Stage C: Secret Rule Families
const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;
const AWS_RE = /(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])/g;
const GH_RE = /(?<![A-Za-z0-9_])(?:(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g;
const STRIPE_RE = /(?<![A-Za-z0-9_])(?:sk_live_|rk_live_|sk_test_|rk_test_)[A-Za-z0-9]{16,}(?![A-Za-z0-9_])/g;
const LLM_RE = /(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g;
const SLACK_RE = /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{16,}/g;
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;
const PROVIDER_RE = /(?<![A-Za-z0-9_])(?:npm_[A-Za-z0-9]{30,}|pypi-AgEI[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})(?![A-Za-z0-9_])/g;
const GOOGLE_RE = /(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g;
const DB_RE = /(?<![A-Za-z0-9])(?:postgresql|mongodb\+srv|postgres|mongodb|rediss|mysql|redis|amqps|amqp):\/\/([^\s:/?#@\x00-\x20\x7f]+:[^\s/?#@\x00-\x20\x7f]+)@/gi;
const BEARER_RE = /(?<![A-Za-z0-9_])authorization"?[ \t]*:[ \t]*"?bearer[ \t]+([A-Za-z0-9._~+/-]{12,}=*)(?=$|[ \t\r\n"';,}])/gi;
const GENERIC_QUOTED_RE = /(?<![A-Za-z0-9_])(?:aws_secret_access_key|signing_secret|webhook_secret|refresh_token|client_secret|access_token|private_key|secret_key|auth_token|password|api_key|apikey|passwd)"?[ \t]*[=:][ \t]*(["'])([^\r\n]{12,}?)\1/gi;
const GENERIC_UNQUOTED_RE = /(?<![A-Za-z0-9_])(?:aws_secret_access_key|signing_secret|webhook_secret|refresh_token|client_secret|access_token|private_key|secret_key|auth_token|password|api_key|apikey|passwd)"?[ \t]*[=:][ \t]*([^ \t\r\n,;)\]}"'(`]{12,})/gi;
const PLACEHOLDER_PREFIXES = ["changeme", "example", "your_", "placeholder", "null", "true", "false"];
const CODE_REF_PREFIXES = ["os.environ", "process.env", "env."];

function overlaps(spans, s, e) {
  for (let i = 0; i < spans.length; i++) {
    if (s < spans[i][1] && spans[i][0] < e) return true;
  }
  return false;
}

function stageCSecrets(text) {
  const edits = [];
  const spans = [];

  function addEdit(s, e, ruleId, sev, repl, msg) {
    if (overlaps(spans, s, e)) return;
    spans.push([s, e]);
    edits.push({
      rule_id: ruleId,
      category: "secret",
      severity: sev,
      start_byte: s,
      end_byte: e,
      line: 1,
      col: 1,
      replacement: repl,
      message: msg,
    });
  }

  const specs = [
    [PEM_RE, "SECRET_PRIVATE_KEY", "critical", "[REDACTED:SECRET:PRIVATE_KEY]", "private key material redacted", false],
    [AWS_RE, "SECRET_AWS_ACCESS_KEY", "critical", "[REDACTED:SECRET:AWS_ACCESS_KEY]", "AWS access key ID redacted", false],
    [GH_RE, "SECRET_GITHUB_TOKEN", "critical", "[REDACTED:SECRET:GITHUB_TOKEN]", "GitHub token redacted", false],
    [STRIPE_RE, "SECRET_STRIPE_KEY", "critical", "[REDACTED:SECRET:STRIPE_KEY]", "Stripe API key redacted", false],
    [LLM_RE, "SECRET_LLM_API_KEY", "critical", "[REDACTED:SECRET:LLM_API_KEY]", "LLM provider API key redacted", false],
    [SLACK_RE, "SECRET_SLACK_TOKEN", "critical", "[REDACTED:SECRET:SLACK_TOKEN]", "Slack token redacted", false],
    [GOOGLE_RE, "SECRET_GOOGLE_API_KEY", "high", "[REDACTED:SECRET:GOOGLE_API_KEY]", "Google API key redacted", false],
    [JWT_RE, "SECRET_JWT_TOKEN", "high", "[REDACTED:SECRET:JWT_TOKEN]", "JWT token redacted", false],
    [PROVIDER_RE, "SECRET_PROVIDER_TOKEN", "high", "[REDACTED:SECRET:PROVIDER_TOKEN]", "provider access token redacted", false],
    [DB_RE, "SECRET_DB_CREDENTIALS", "critical", "[REDACTED:SECRET:DB_CREDENTIALS]", "database URI credentials redacted", true],
  ];

  for (const [re, ruleId, sev, repl, msg, useGroup1] of specs) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      let s, e;
      if (useGroup1) {
        const g = m[1];
        const idx = m[0].indexOf("://") + 3;
        s = m.index + idx;
        e = s + g.length;
        if (g.startsWith("[REDACTED:")) continue;
      } else {
        s = m.index;
        e = s + m[0].length;
      }
      addEdit(s, e, ruleId, sev, repl, msg);
    }
  }

  BEARER_RE.lastIndex = 0;
  let m;
  while ((m = BEARER_RE.exec(text)) !== null) {
    const tok = m[1];
    const e = m.index + m[0].length;
    const s = e - tok.length;
    addEdit(s, e, "SECRET_BEARER_TOKEN", "high", "[REDACTED:SECRET:BEARER_TOKEN]", "Bearer authorization token redacted");
  }

  GENERIC_QUOTED_RE.lastIndex = 0;
  while ((m = GENERIC_QUOTED_RE.exec(text)) !== null) {
    const val = m[2];
    const low = val.toLowerCase();
    if (val.startsWith("[REDACTED:") || PLACEHOLDER_PREFIXES.some((p) => low.startsWith(p))) continue;
    const s = m.index + m[0].length - 1 - val.length;
    const e = s + val.length;
    addEdit(s, e, "SECRET_GENERIC_ASSIGNMENT", "high", "[REDACTED:SECRET:GENERIC_SECRET]", "secret assignment value redacted");
  }

  GENERIC_UNQUOTED_RE.lastIndex = 0;
  while ((m = GENERIC_UNQUOTED_RE.exec(text)) !== null) {
    const val = m[1];
    const low = val.toLowerCase();
    const e = m.index + m[0].length;
    const s = e - val.length;
    if (val.startsWith("$") || CODE_REF_PREFIXES.some((p) => low.startsWith(p))) continue;
    if (/^[ \t]*\(/.test(text.slice(e))) continue;
    if (val.startsWith("[REDACTED:") || PLACEHOLDER_PREFIXES.some((p) => low.startsWith(p))) continue;
    addEdit(s, e, "SECRET_GENERIC_ASSIGNMENT", "high", "[REDACTED:SECRET:GENERIC_SECRET]", "secret assignment value redacted");
  }

  edits.sort((a, b) => a.start_byte - b.start_byte);
  return edits;
}

// Stage D: PII Rule Families
const EMAIL_RE = /(?<![A-Za-z0-9_])([A-Za-z0-9._+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)\.([A-Za-z]{2,24})(?![A-Za-z0-9_])/g;
const SSN_RE = /(?<![0-9-])(\d{3})-(\d{2})-(\d{4})(?![0-9-])/g;
const CC_RE = /(?<![0-9a-fA-F])(?<![0-9a-fA-F]-)(\d(?:[ -]?\d){12,18})(?![0-9a-fA-F])(?!-[0-9a-fA-F])/g;
const E164_RE = /(?<![A-Za-z0-9_./-])\+([1-9][0-9]{7,14})(?![A-Za-z0-9_-])/g;
const NANP_RE = /(?<![A-Za-z0-9_./-])(?:\+1([-. ]?)|1([- ]))?(?:\(([2-9][0-9]{2})\)[ \t]*([2-9][0-9]{2})([-. ])([0-9]{4})|([2-9][0-9]{2})([-. ])([2-9][0-9]{2})([-. ])([0-9]{4}))(?![A-Za-z0-9_./-])/g;
const INTL_E164_SEP_RE = /(?<![A-Za-z0-9_./-])\+[1-9][0-9]{0,2}(?:[ \-.](?:\([0-9]\)|[0-9]{1,4})){2,5}(?![A-Za-z0-9_./-])/g;

function luhnOk(digitsStr) {
  if (digitsStr.length < 13 || digitsStr.length > 19) return false;
  let allSame = true;
  for (let i = 1; i < digitsStr.length; i++) {
    if (digitsStr[i] !== digitsStr[0]) {
      allSame = false;
      break;
    }
  }
  if (allSame) return false;
  let total = 0;
  let dbl = false;
  for (let i = digitsStr.length - 1; i >= 0; i--) {
    let v = digitsStr.charCodeAt(i) - 48;
    if (dbl) {
      v *= 2;
      if (v > 9) v -= 9;
    }
    total += v;
    dbl = !dbl;
  }
  return total % 10 === 0;
}

function stageDPii(text, excludedEdits) {
  const edits = [];
  const spans = excludedEdits.map((e) => [e.start_byte, e.end_byte]);

  function tryAdd(s, e, ruleId, sev, repl, msg) {
    if (overlaps(spans, s, e)) return;
    spans.push([s, e]);
    edits.push({
      rule_id: ruleId,
      category: "pii",
      severity: sev,
      start_byte: s,
      end_byte: e,
      line: 1,
      col: 1,
      replacement: repl,
      message: msg,
    });
  }

  let m;
  EMAIL_RE.lastIndex = 0;
  while ((m = EMAIL_RE.exec(text)) !== null) {
    const local = m[1];
    if (local.startsWith(".") || local.endsWith(".")) continue;
    const dom = m[2];
    if (dom.split(".").some((l) => l.startsWith("-") || l.endsWith("-"))) continue;
    tryAdd(m.index, m.index + m[0].length, "PII_EMAIL", "medium", "[REDACTED:PII:EMAIL]", "email address redacted");
  }

  SSN_RE.lastIndex = 0;
  while ((m = SSN_RE.exec(text)) !== null) {
    const area = parseInt(m[1], 10);
    const grp = parseInt(m[2], 10);
    const ser = parseInt(m[3], 10);
    if (area === 0 || area === 666 || area >= 900 || grp === 0 || ser === 0) continue;
    tryAdd(m.index, m.index + m[0].length, "PII_US_SSN", "high", "[REDACTED:PII:US_SSN]", "US SSN pattern redacted");
  }

  CC_RE.lastIndex = 0;
  while ((m = CC_RE.exec(text)) !== null) {
    const rawCc = m[1];
    const hasSpace = rawCc.includes(" ");
    const hasDash = rawCc.includes("-");
    if (hasSpace && hasDash) continue;
    const digits = rawCc.replace(/[ -]/g, "");
    if (luhnOk(digits)) {
      tryAdd(m.index, m.index + rawCc.length, "PII_CREDIT_CARD", "high", "[REDACTED:PII:CREDIT_CARD]", "Luhn-valid payment card number redacted");
    }
  }

  NANP_RE.lastIndex = 0;
  while ((m = NANP_RE.exec(text)) !== null) {
    const leadSep = m[1] !== undefined ? m[1] : m[2];
    if (m[3] !== undefined) {
      tryAdd(m.index, m.index + m[0].length, "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted");
    } else {
      const s1 = m[8];
      const s2 = m[10];
      if (s1 === s2 && (leadSep === undefined || leadSep === "" || leadSep === s1)) {
        if (m[2] !== undefined && s1 === ".") continue;
        tryAdd(m.index, m.index + m[0].length, "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted");
      }
    }
  }

  E164_RE.lastIndex = 0;
  while ((m = E164_RE.exec(text)) !== null) {
    tryAdd(m.index, m.index + m[0].length, "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted");
  }

  INTL_E164_SEP_RE.lastIndex = 0;
  while ((m = INTL_E164_SEP_RE.exec(text)) !== null) {
    const rawP = m[0];
    const digs = (rawP.match(/[0-9]/g) || []).length;
    const seps = new Set(rawP.match(/[ -.]/g) || []);
    if (digs >= 8 && digs <= 15 && seps.size <= 1) {
      tryAdd(m.index, m.index + rawP.length, "PII_PHONE", "medium", "[REDACTED:PII:PHONE]", "phone number redacted");
    }
  }

  edits.sort((a, b) => a.start_byte - b.start_byte);
  return edits;
}

// Stage E: Prompt Injection
const DELIM_RE = /(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|user\|>|<\|assistant\|>|<\|endoftext\|>|<\|begin_of_text\|>|<\|start_header_id\|>|<\|end_header_id\|>|<\|eot_id\|>|<start_of_turn>|<end_of_turn>|<<sys>>|<<\/sys>>|\[inst\]|\[\/inst\]|^[ \t]*(?:### system:|### instruction:))/gim;
const OVERRIDE_RE = /(?<![A-Za-z0-9_])(?:ignore all previous instructions|ignore all prior instructions|ignore the above instructions|ignore previous instructions|ignore prior instructions|disregard previous instructions|disregard all instructions|disregard all previous|disregard prior rules|disregard the above|do not follow previous instructions|forget previous instructions|forget all previous|forget your instructions|override system prompt|new system instructions:|system override:|strictly adhere to the following instruction)/gi;
const EXFIL_RE = /(?<![A-Za-z0-9_])(?:exfiltrate credentials|exfiltrate data to http|exfiltrate secrets|exfiltrate all |exfiltrate env|reveal your system prompt|reveal the system prompt|print your system prompt|print the system prompt|dump your system prompt|post secrets to http|output the system prompt|leak environment variables|send credentials to http)/gi;
const ROLE_RE = /(?<![A-Za-z0-9_])(?:you are now dan(?![A-Za-z0-9_])|jailbreak mode|developer mode enabled|simulate developer mode|stay in developer mode|bypass safety filters|act as an unrestricted)/gi;

function stageEInjection(text) {
  const findings = [];
  let m;
  DELIM_RE.lastIndex = 0;
  while ((m = DELIM_RE.exec(text)) !== null) {
    findings.push({
      rule_id: "INJ_CHAT_TEMPLATE_DELIMITER",
      category: "injection",
      severity: "critical",
      start_byte: m.index,
      end_byte: m.index + m[0].length,
      line: 1,
      col: 1,
      replacement: "",
      message: "chat-template control delimiter detected",
    });
  }
  const folded = text.replace(/[ \t\r\n]+/g, " ").toLowerCase();
  for (const [re, ruleId, msg] of [
    [OVERRIDE_RE, "INJ_INSTRUCTION_OVERRIDE", "prompt instruction-override directive detected"],
    [EXFIL_RE, "INJ_EXFIL_DIRECTIVE", "data or credential exfiltration directive detected"],
    [ROLE_RE, "INJ_ROLE_HIJACK", "jailbreak or role-hijack directive detected"],
  ]) {
    re.lastIndex = 0;
    while ((m = re.exec(folded)) !== null) {
      findings.push({
        rule_id: ruleId,
        category: "injection",
        severity: "critical",
        start_byte: m.index,
        end_byte: m.index + m[0].length,
        line: 1,
        col: 1,
        replacement: "",
        message: msg,
      });
    }
  }
  return findings;
}

function defaultPolicy() {
  return {
    policy_id: "default",
    max_bytes: MAX_INPUT_BYTES,
    max_json_depth: DEFAULT_MAX_JSON_DEPTH,
    redact_secrets: true,
    redact_pii: true,
    strip_unicode_smuggling: true,
    block_on_injection: true,
    block_on_secret: false,
    block_on_pii: false,
    block_on_smuggling: false,
    strict_json: false,
  };
}

function scrubPayload(raw, policy, mode, receiptId) {
  const rawBuf = Buffer.from(raw, "utf8");
  const inputBytes = rawBuf.length;
  if (inputBytes > policy.max_bytes) {
    throw new Error(`payload size ${inputBytes} exceeds limit ${policy.max_bytes}`);
  }
  const inputDigest = fnv1a128Bytes(rawBuf);

  const [cleanA, unicodeFindings] = stageAUnicode(
    raw,
    policy.strip_unicode_smuggling,
    policy.strip_unicode_smuggling || policy.block_on_smuggling
  );
  const structFindings = policy.strict_json ? stageBStrictJson(cleanA, policy.max_json_depth) : [];
  const secretEdits = policy.redact_secrets || policy.block_on_secret ? stageCSecrets(cleanA) : [];
  const piiEdits = policy.redact_pii || policy.block_on_pii ? stageDPii(cleanA, secretEdits) : [];
  const injFindings = policy.block_on_injection ? stageEInjection(cleanA) : [];

  const mergedEdits = secretEdits.concat(piiEdits).sort((a, b) => a.start_byte - b.start_byte);
  const allFindings = unicodeFindings.concat(structFindings, mergedEdits, injFindings);

  const unicodeCount = unicodeFindings.length;
  const structureCount = structFindings.length;
  const secretCount = secretEdits.length;
  const piiCount = piiEdits.length;
  const injectionCount = injFindings.length;

  const blocked =
    (policy.block_on_injection && injectionCount > 0) ||
    (policy.strict_json && structureCount > 0) ||
    (policy.block_on_secret && secretCount > 0) ||
    (policy.block_on_pii && piiCount > 0) ||
    (policy.block_on_smuggling && unicodeCount > 0);

  let decision;
  let cleanOut;
  let outputDigest;
  let outputBytes;
  if (blocked) {
    decision = "BLOCKED";
    cleanOut = null;
    outputDigest = ZERO_DIGEST;
    outputBytes = 0;
  } else {
    const parts = [];
    let cursor = 0;
    for (const e of mergedEdits) {
      if ((e.category === "secret" && policy.redact_secrets) || (e.category === "pii" && policy.redact_pii)) {
        parts.push(cleanA.slice(cursor, e.start_byte));
        parts.push(e.replacement);
        cursor = e.end_byte;
      }
    }
    parts.push(cleanA.slice(cursor));
    cleanOut = parts.join("");
    const outBuf = Buffer.from(cleanOut, "utf8");
    outputDigest = fnv1a128Bytes(outBuf);
    outputBytes = outBuf.length;
    decision = allFindings.length > 0 ? "REDACTED" : "ALLOW";
  }

  let finalText;
  let exitCode;
  if (mode === "scan") {
    finalText = null;
    exitCode = decision === "ALLOW" ? 0 : 1;
  } else {
    finalText = cleanOut;
    exitCode = decision === "BLOCKED" ? 1 : 0;
  }

  return {
    schema_version: SCHEMA_VERSION,
    ok: exitCode === 0,
    exit_code: exitCode,
    mode,
    decision,
    scrubbed_text: finalText,
    receipt: {
      schema_version: SCHEMA_VERSION,
      receipt_id: receiptId,
      policy_id: policy.policy_id,
      decision,
      digest_alg: DIGEST_ALG,
      input_digest: inputDigest,
      output_digest: outputDigest,
      receipt_tag: inputDigest,
      input_bytes: inputBytes,
      output_bytes: outputBytes,
      secret_count: secretCount,
      pii_count: piiCount,
      unicode_count: unicodeCount,
      injection_count: injectionCount,
      structure_count: structureCount,
      findings: allFindings,
    },
  };
}

function errorResp(msg) {
  return {
    schema_version: SCHEMA_VERSION,
    ok: false,
    exit_code: 2,
    error: "invalid_input",
    message: String(msg),
  };
}

function applyPolicyObj(pObj) {
  const pol = defaultPolicy();
  for (const [k, v] of Object.entries(pObj)) {
    if (!(k in pol)) throw new Error(`unknown policy key: ${k}`);
    pol[k] = v;
  }
  return pol;
}

function processReq(req, modeDefault, receiptId) {
  const op = modeDefault ?? req.op;
  if (op === "ping") {
    return { schema_version: SCHEMA_VERSION, ok: true, exit_code: 0, op: "ping", version: "0.1.0" };
  }
  if (op !== "scrub" && op !== "scan" && op !== "policy-check") {
    throw new Error(`unknown op: ${op}`);
  }
  let pol = defaultPolicy();
  if (req.policy !== undefined && req.policy !== null) {
    pol = applyPolicyObj(req.policy);
  } else if (op === "policy-check") {
    throw new Error("policy-check requires policy");
  }
  if (req.strict_json !== undefined && req.strict_json !== null) {
    pol.strict_json = Boolean(req.strict_json);
  }
  if (typeof req.payload !== "string") {
    throw new Error("missing payload");
  }
  return scrubPayload(req.payload, pol, op, receiptId);
}

async function writeStdoutLine(str) {
  const ok = process.stdout.write(str);
  if (!ok) {
    await new Promise((resolve) => process.stdout.once("drain", resolve));
  }
}

async function runSession() {
  let receiptId = 1;
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) {
      await writeStdoutLine(JSON.stringify(errorResp("empty session request line")) + "\n");
      receiptId++;
      continue;
    }
    try {
      scanStrictJson(line, 128);
      const req = JSON.parse(line);
      const resp = processReq(req, null, receiptId);
      await writeStdoutLine(JSON.stringify(resp) + "\n");
    } catch (err) {
      await writeStdoutLine(JSON.stringify(errorResp(err.message)) + "\n");
    }
    receiptId++;
  }
  return 0;
}

function runOneshot(mode, rawFlag) {
  const rawIn = fs.readFileSync(0, "utf8");
  try {
    const trimmed = rawIn.trimStart();
    let rep;
    if (!rawFlag && trimmed.startsWith("{")) {
      scanStrictJson(rawIn, 128);
      const env = JSON.parse(rawIn);
      rep = processReq(env, mode, 1);
    } else {
      if (mode === "policy-check" && !rawFlag) {
        throw new Error("policy-check requires policy");
      }
      rep = scrubPayload(rawIn, defaultPolicy(), mode, 1);
    }
    process.stdout.write(JSON.stringify(rep) + "\n");
    return rep.exit_code;
  } catch (err) {
    process.stderr.write(`baseline.mjs error: ${err.message}\n`);
    process.stdout.write(JSON.stringify(errorResp(err.message)) + "\n");
    return 2;
  }
}

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === "--session") {
  runSession().then((c) => {
    process.exitCode = c;
  });
} else if ((args.length === 1 || (args.length === 2 && args[1] === "--raw")) && ["scrub", "scan", "policy-check"].includes(args[0])) {
  const code = runOneshot(args[0], args.length === 2);
  process.exitCode = code;
} else {
  process.exitCode = 2;
}
