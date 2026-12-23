/**
 * git-holograph-widget.js - Zero-dependency Holograph-Norm-v1, Holograph-Merkle-v1,
 * Holograph-Sign-v1 (Ed25519 WebCrypto), and Shadow DOM colophon verifier.
 */
(function (root) {
  "use strict";

  const SPEC = "holograph-proof-v1";
  const NORM_VERSION = "Holograph-Norm-v1";
  const SIGN_PREIMAGE_VERSION = "Holograph-Sign-v1";

  const IGNORED_TAGS = new Set([
    "SCRIPT", "STYLE", "NAV", "FOOTER", "ASIDE", "FIGCAPTION",
    "IMG", "SVG", "HR", "NOSCRIPT", "TEMPLATE"
  ]);
  const BLOCK_TAGS = new Set([
    "P", "H1", "H2", "H3", "H4", "H5", "H6",
    "LI", "BLOCKQUOTE", "PRE", "UL", "OL",
    "DIV", "SECTION", "ARTICLE", "HEADER", "MAIN", "FIGURE"
  ]);
  const WHITESPACE_CODES = new Set([
    0x0009, 0x000a, 0x000b, 0x000c, 0x000d,
    0x0020, 0x0085, 0x1680, 0x2028, 0x2029
  ]);
  const DELETE_CODES = new Set([0x00ad, 0x200b, 0x2060, 0xfeff]);
  const SINGLE_QUOTES = new Set([0x2018, 0x2019, 0x201a, 0x201b, 0x2032]);
  const DOUBLE_QUOTES = new Set([0x201c, 0x201d, 0x201e, 0x201f, 0x2033, 0x00ab, 0x00bb]);
  const DASH_CODES = new Set([0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212]);

  const utf8Encoder = new TextEncoder();

  function toHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function fromHex(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function b64ToBytes(b64) {
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(b64, "base64"));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    if (typeof Buffer !== "undefined") {
      return Buffer.from(bytes).toString("base64");
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function getSubtle() {
    if (typeof crypto !== "undefined" && crypto.subtle) return crypto.subtle;
    throw new Error("WebCrypto crypto.subtle is unavailable");
  }

  async function sha256Bytes(bytes) {
    const buf = await getSubtle().digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  async function sha256Hex(str) {
    return toHex(await sha256Bytes(utf8Encoder.encode(str)));
  }

  /**
   * Holograph-Norm-v1 per-block normalization (exact order):
   * 1. NFKC
   * 2. Delete ONLY U+00AD, U+200B, U+2060, U+FEFF (preserve U+200C / U+200D)
   * 3. Fold typographic punctuation to ASCII
   * 4. Map explicit 10-code-point whitespace set to U+0020, collapse runs, trim
   */
  function normalizeBlock(input) {
    const nfkc = String(input || "").normalize("NFKC");
    let out = "";
    let prevSpace = false;

    for (const ch of nfkc) {
      const cp = ch.codePointAt(0);
      if (DELETE_CODES.has(cp)) continue;

      let mapped = ch;
      if (SINGLE_QUOTES.has(cp)) mapped = "'";
      else if (DOUBLE_QUOTES.has(cp)) mapped = '"';
      else if (DASH_CODES.has(cp)) mapped = "-";
      else if (WHITESPACE_CODES.has(cp)) mapped = " ";

      if (mapped === " ") {
        if (out.length > 0 && !prevSpace) {
          out += " ";
          prevSpace = true;
        }
      } else {
        out += mapped;
        prevSpace = false;
      }
    }

    if (out.endsWith(" ")) out = out.slice(0, -1);
    return out;
  }

  /**
   * Extract ordered normalized text blocks from a DOM subtree (never uses innerText).
   * Returns array of { text, element }.
   */
  function extractBlocksFromDom(rootNode) {
    const blocks = [];
    let buf = "";
    let currentEl = null;

    function flush() {
      if (buf.length > 0) {
        const norm = normalizeBlock(buf);
        if (norm.length > 0) {
          blocks.push({ text: norm, element: currentEl });
        }
        buf = "";
      }
      currentEl = null;
    }

    function walk(node, activeBlockEl) {
      if (!node) return;
      // Text node
      if (node.nodeType === 3) {
        if (!currentEl && activeBlockEl) currentEl = activeBlockEl;
        buf += node.nodeValue || "";
        return;
      }
      // Comment node or non-element (except Document/DocumentFragment)
      if (node.nodeType === 8) return;
      if (node.nodeType === 9 || node.nodeType === 11) {
        const kids = node.childNodes || [];
        for (let i = 0; i < kids.length; i++) walk(kids[i], activeBlockEl);
        return;
      }
      if (node.nodeType !== 1) return;

      const tag = (node.tagName || "").toUpperCase();
      if (IGNORED_TAGS.has(tag)) return;
      if (tag === "BR") {
        buf += " ";
        return;
      }

      const isBlock = BLOCK_TAGS.has(tag);
      if (isBlock) {
        flush();
        const kids = node.childNodes || [];
        for (let i = 0; i < kids.length; i++) {
          walk(kids[i], node);
        }
        flush();
      } else {
        const kids = node.childNodes || [];
        for (let i = 0; i < kids.length; i++) {
          walk(kids[i], activeBlockEl);
        }
      }
    }

    walk(rootNode, null);
    flush();
    return blocks;
  }

  async function leafHash(blockText) {
    const textBytes = utf8Encoder.encode(blockText);
    const data = new Uint8Array(1 + textBytes.length);
    data[0] = 0x00;
    data.set(textBytes, 1);
    return sha256Bytes(data);
  }

  async function nodeHash(leftBytes, rightBytes) {
    const data = new Uint8Array(1 + 32 + 32);
    data[0] = 0x01;
    data.set(leftBytes, 1);
    data.set(rightBytes, 33);
    return sha256Bytes(data);
  }

  async function merkleTreeHash(leaves) {
    const n = leaves.length;
    if (n === 0) return sha256Bytes(new Uint8Array(0));
    if (n === 1) return leaves[0];
    let k = 1;
    while ((k << 1) < n) k <<= 1;
    const left = await merkleTreeHash(leaves.slice(0, k));
    const right = await merkleTreeHash(leaves.slice(k));
    return nodeHash(left, right);
  }

  async function digestBlocks(blockStrings) {
    const joined = blockStrings.join("\n");
    const canonicalSha256 = toHex(await sha256Bytes(utf8Encoder.encode(joined)));
    const leaves = [];
    const blockHashes = [];
    for (let i = 0; i < blockStrings.length; i++) {
      const lh = await leafHash(blockStrings[i]);
      leaves.push(lh);
      blockHashes.push(toHex(lh));
    }
    const merkleRoot = toHex(await merkleTreeHash(leaves));
    return {
      blocks: blockStrings,
      canonical_sha256: canonicalSha256,
      merkle_root: merkleRoot,
      block_hashes: blockHashes
    };
  }

  function signingPreimage(fields) {
    const df = fields.drand_first != null ? String(fields.drand_first) : "none";
    const dl = fields.drand_last != null ? String(fields.drand_last) : "none";
    return (
      "holograph-sign-v1\n" +
      "raw=" + fields.raw_sha256 + "\n" +
      "norm=" + NORM_VERSION + "\n" +
      "canonical=" + fields.canonical_sha256 + "\n" +
      "merkle=" + fields.merkle_root + "\n" +
      "blocks=" + fields.block_count + "\n" +
      "chain=" + fields.chain_hash + "\n" +
      "drand_first=" + df + "\n" +
      "drand_last=" + dl + "\n" +
      "sealed=" + fields.sealed_utc
    );
  }

  async function computePubkeyId(pubkeyEd25519B64) {
    const raw = b64ToBytes(pubkeyEd25519B64);
    if (raw.length !== 32) throw new Error("Ed25519 pubkey must be 32 bytes");
    return "sha256:" + toHex(await sha256Bytes(raw));
  }

  async function verifyEd25519Proof(proof) {
    try {
      const pubRaw = b64ToBytes(proof.author.pubkey_ed25519);
      if (pubRaw.length !== 32) return { sig_ok: false, pubkey_id_ok: false, merkle_ok: false };
      const computedId = "sha256:" + toHex(await sha256Bytes(pubRaw));
      const pubkeyIdOk = computedId === proof.author.pubkey_id;

      // Recompute Merkle root from block_hashes
      const bh = proof.content.block_hashes || [];
      const leaves = bh.map(fromHex);
      const recomputedMerkle = toHex(await merkleTreeHash(leaves));
      const merkleOk = bh.length === proof.content.block_count && recomputedMerkle === proof.content.merkle_root;

      const cps = (proof.process && proof.process.checkpoints) || [];
      const lastChain = cps.length ? cps[cps.length - 1].chain_hash : "";
      let drandFirst = null;
      let drandLast = null;
      let drandMonotonic = true;
      for (const cp of cps) {
        if (cp.drand_round != null) {
          if (drandLast != null && cp.drand_round < drandLast) drandMonotonic = false;
          if (drandFirst == null) drandFirst = cp.drand_round;
          drandLast = cp.drand_round;
        }
      }

      const preimage = signingPreimage({
        raw_sha256: proof.content.raw_sha256,
        canonical_sha256: proof.content.canonical_sha256,
        merkle_root: proof.content.merkle_root,
        block_count: proof.content.block_count,
        chain_hash: lastChain,
        drand_first: drandFirst,
        drand_last: drandLast,
        sealed_utc: proof.process.sealed_utc
      });

      const key = await getSubtle().importKey(
        "raw",
        pubRaw,
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      const sigBytes = b64ToBytes(proof.signature.sig_b64);
      const sigOk = await getSubtle().verify(
        { name: "Ed25519" },
        key,
        sigBytes,
        utf8Encoder.encode(preimage)
      );
      return {
        sig_ok: sigOk,
        pubkey_id_ok: pubkeyIdOk,
        computed_pubkey_id: computedId,
        merkle_ok: merkleOk,
        drand_monotonic: drandMonotonic,
        drand_first: drandFirst,
        drand_last: drandLast
      };
    } catch {
      return { sig_ok: false, pubkey_id_ok: false, merkle_ok: false, drand_monotonic: false };
    }
  }

  const HolographCore = {
    SPEC,
    NORM_VERSION,
    SIGN_PREIMAGE_VERSION,
    normalizeBlock,
    extractBlocksFromDom,
    leafHash,
    nodeHash,
    merkleTreeHash,
    digestBlocks,
    signingPreimage,
    computePubkeyId,
    verifyEd25519Proof,
    sha256Hex,
    sha256Bytes,
    toHex,
    fromHex,
    b64ToBytes,
    bytesToB64
  };

  root.HolographCore = HolographCore;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = HolographCore;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
