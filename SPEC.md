# `holograph-proof-v1` Specification

**Status:** v1.0 Draft  
**Scope:** Tool-agnostic proof-of-composition format for written text. Completely independent of Git, Rust, or any specific editor. Any developer can implement a compliant verifier in under 200 lines of code using standard SHA-256 and Ed25519 primitives.

---

## Part 1: Mandatory Core

Every compliant producer and verifier MUST implement the four components below.

### 1.1 `Holograph-Norm-v1` Canonicalization

Publishing platforms routinely transform smart quotes, dashes, whitespace, and HTML markup. `Holograph-Norm-v1` maps both Markdown source and published HTML DOM into an identical ordered sequence of normalized text blocks.

#### Block Extraction
- **Emit** ordered visible text blocks for paragraphs (`<p>`), headings (`<h1>` to `<h6>`), list items (`<li>`), blockquote paragraphs, and code blocks (`<pre><code>`).
- If a `<blockquote>` or `<li>` contains multiple `<p>` elements or nested lists, emit each child block in document order.
- **Drop** `<script>`, `<style>`, `<nav>`, `<footer>`, `<aside>`, `<figcaption>`, `<img>`, `<svg>`, `<hr>`, `<noscript>`, `<template>`, and comments.
- For inline elements (`<a>`, `<em>`, `<strong>`, `<code>`, `<span>`, etc.), keep visible text only (strip markup and link URLs). Convert `<br>` and soft line breaks to a single ASCII space (`U+0020`).

#### Per-Block Normalization (Apply in Exact Order)
1. **Unicode NFKC:** Apply Unicode Compatibility Composition (`NFKC`).
2. **Strip exact invisibles:** Delete ONLY these four code points: `U+00AD`, `U+200B`, `U+2060`, `U+FEFF`. Preserve `U+200C` (ZWNJ) and `U+200D` (ZWJ).
3. **Fold typographic punctuation to ASCII:**
   - `U+2018`, `U+2019`, `U+201A`, `U+201B`, `U+2032` -> `'` (`0x27`)
   - `U+201C`, `U+201D`, `U+201E`, `U+201F`, `U+2033`, `U+00AB`, `U+00BB` -> `"` (`0x22`)
   - `U+2010`, `U+2011`, `U+2012`, `U+2013`, `U+2014`, `U+2015`, `U+2212` -> `-` (`0x2D`)
4. **Normalize whitespace:** Map the explicit 10-code-point set `{U+0009, U+000A, U+000B, U+000C, U+000D, U+0020, U+0085, U+1680, U+2028, U+2029}` to `U+0020`, collapse consecutive `U+0020` into one `U+0020`, and trim leading and trailing `U+0020`.

*Implementation guardrail:* Do not use regex `\s`, language-specific `is_whitespace()`, or DOM `element.innerText`. Always UTF-8 encode strings before hashing.

#### Canonical Hash
Drop any empty blocks (`""`). Join remaining blocks `P_0 .. P_{m-1}` with `0x0A` (no trailing newline):
- If `m > 0`: `canonical_sha256 = SHA-256(UTF8(P_0 || 0x0A || ... || 0x0A || P_{m-1}))`
- If `m == 0`: `canonical_sha256 = SHA-256("")`

---

### 1.2 `Holograph-Merkle-v1` (RFC 6962 Binary Merkle Tree)

Per-block leaf hashes allow verifiers to confirm partial matches and quoted excerpts without baking paragraph indices into leaves.

- **Leaf hash:** `H_leaf(P_i) = SHA-256(0x00 || UTF8(P_i))`
- **Internal node hash:** `H_node(L, R) = SHA-256(0x01 || L_32bytes || R_32bytes)`
- **Recursive Merkle Tree Hash `MTH(D_n)`:**
  - `n == 0`: `SHA-256("")`
  - `n == 1`: `H_leaf(P_0)`
  - `n > 1`: let `k` be the largest power of 2 strictly less than `n`; return `H_node(MTH(D[0..k]), MTH(D[k..n]))`.

Verifiers MUST recompute `MTH(block_hashes)` and confirm it equals `content.merkle_root` and that `block_hashes.length == content.block_count`.

---

### 1.3 JSON Schema (`holograph-proof-v1`)

All digests are lowercase hex; Ed25519 public keys (32 bytes raw) and signatures (64 bytes raw) use standard Base64.

```json
{
  "spec": "holograph-proof-v1",
  "author": {
    "name": "tom",
    "pubkey_id": "sha256:<64-char-hex>",
    "pubkey_ed25519": "<base64-32-byte-raw-key>"
  },
  "content": {
    "norm_version": "Holograph-Norm-v1",
    "raw_sha256": "<64-char-hex>",
    "canonical_sha256": "<64-char-hex>",
    "merkle_root": "<64-char-hex>",
    "block_count": 2,
    "block_hashes": ["<leaf-0-hex>", "<leaf-1-hex>"]
  },
  "process": {
    "started_utc": "2026-12-23T08:10:00Z",
    "sealed_utc": "2026-12-23T09:14:22Z",
    "elapsed_secs": 3862,
    "checkpoints": [
      {
        "seq": 0,
        "chain_hash": "<64-char-hex>",
        "ts_utc": "2026-12-23T08:10:00Z",
        "delta_added": 120,
        "delta_removed": 0,
        "drand_round": 4918201,
        "drand_randomness": "<64-char-hex>",
        "rfc3161_tsr_b64": "<optional-base64-der>"
      }
    ]
  },
  "signature": {
    "alg": "Ed25519",
    "signed_preimage_version": "Holograph-Sign-v1",
    "sig_b64": "<base64-64-byte-signature>"
  }
}
```

Verifiers MUST compute `sha256:<hex(SHA-256(raw_pubkey_bytes))>` and confirm it equals `author.pubkey_id`.

---

### 1.4 Deterministic Signing Preimage (`Holograph-Sign-v1`)

Producers MUST NOT sign serialized JSON. Sign the exact UTF-8 bytes of the 10-line newline-delimited preimage below (no trailing newline; use `none` for `drand_first` and `drand_last` when no `drand` rounds are present):

```text
holograph-sign-v1
raw=<raw_sha256>
norm=Holograph-Norm-v1
canonical=<canonical_sha256>
merkle=<merkle_root>
blocks=<block_count>
chain=<final_checkpoint_chain_hash>
drand_first=<first_drand_round_or_none>
drand_last=<last_drand_round_or_none>
sealed=<sealed_utc>
```

---

### 1.5 Graceful Content Verification Levels

Verifiers check content in descending strictness:
1. **`Exact Bytes`:** `SHA-256(raw_document_bytes) == content.raw_sha256`.
2. **`Canonical Match`:** `Holograph-Norm-v1` canonical digest matches `content.canonical_sha256`.
3. **`Partial Match (X/Y paragraphs)`:** `X` of `Y` leaves from `content.block_hashes` appear in the published document's leaf set; unmatched published blocks may be highlighted.
4. **`Content Mismatch`:** No leaves match.

---

## Part 2: Optional Time Anchoring & Discovery

### 2.1 UTC Sandwich (`drand` + RFC 3161)
Checkpoints MAY embed:
- `drand_round` and `drand_randomness` from the League of Entropy public randomness beacon (proving the checkpoint was created after that round existed). Verifiers MUST check that `drand_round` values are non-decreasing across `process.checkpoints`.
- `rfc3161_tsr_b64`: a Base64 DER RFC 3161 `TimeStampResp` over `SHA-256(UTF8(checkpoint.chain_hash))` (proving the checkpoint existed before the TSA's `genTime`).

Offline gaps (checkpoints without anchors between anchored checkpoints) are valid and MUST be reported transparently rather than failing verification.

### 2.2 Packaging & Web Discovery
- **Embedded Markdown (`.proof.md`):** Append `\n\n---\n<!-- holograph-proof-v1\n<json>\n-->\n` after the document body.
- **Detached HTML Discovery:** `<link rel="holograph-proof" href="./essay.proof.md">` (or `.json`).
- **Static Verifier URL (for script-stripping platforms):** `https://<verifier>/#article=<encoded-article-url>&proof=<encoded-proof-url>`.

---

## Conformance Test Vectors

Shared cross-language vectors live in [`tests/vectors/vectors.json`](tests/vectors/vectors.json) and are verified byte-identically by both Rust (`cargo test`) and JavaScript (`node tests/test_vectors.mjs`).
