//! Holograph-Norm-v1, Holograph-Merkle-v1 (RFC 6962), and Holograph-Sign-v1.
//! Pure, tool-agnostic implementation decoupled from Git and filesystem I/O.

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

pub const NORM_VERSION: &str = "Holograph-Norm-v1";
pub const SIGN_PREIMAGE_VERSION: &str = "Holograph-Sign-v1";

#[derive(Debug, Clone)]
pub struct CanonicalDigest {
    #[allow(dead_code)]
    pub blocks: Vec<String>,
    pub canonical_sha256: String,
    pub merkle_root: String,
    pub block_hashes: Vec<String>,
}

/// Normalize a single extracted text block according to Holograph-Norm-v1:
/// 1. Unicode NFKC
/// 2. Delete ONLY U+00AD, U+200B, U+2060, U+FEFF (preserve U+200C / U+200D)
/// 3. Fold typographic quotes and dashes to ASCII
/// 4. Map explicit 10-code-point whitespace set to U+0020, collapse runs, trim
pub fn normalize_block(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;

    for ch in input.nfkc() {
        // Step 2: delete exact 4 invisible code points
        if matches!(ch, '\u{00AD}' | '\u{200B}' | '\u{2060}' | '\u{FEFF}') {
            continue;
        }

        // Step 3: fold typographic punctuation
        let mapped = match ch {
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{2032}' => '\'',
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' | '\u{2033}' | '\u{00AB}'
            | '\u{00BB}' => '"',
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'
            | '\u{2212}' => '-',
            // Step 4: explicit 10-code-point whitespace set
            '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | '\u{0020}'
            | '\u{0085}' | '\u{1680}' | '\u{2028}' | '\u{2029}' => ' ',
            other => other,
        };

        if mapped == ' ' {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Strip leading YAML frontmatter (`---\n...\n---\n` or CRLF equivalent) so
/// Obsidian, Hugo, Astro, Jekyll, and Eleventy drafts match their published HTML.
pub fn strip_yaml_frontmatter(md: &str) -> &str {
    let rest = if let Some(r) = md.strip_prefix("---\r\n") {
        r
    } else if let Some(r) = md.strip_prefix("---\n") {
        r
    } else {
        return md;
    };
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        offset += line.len();
        if trimmed == "---" || trimmed == "..." {
            return &rest[offset..];
        }
    }
    md
}

/// Extract ordered visible text blocks from Markdown AST using pulldown-cmark.
/// Matches the DOM block-extraction rules of Holograph-Norm-v1.
pub fn extract_blocks_markdown(md: &str) -> Vec<String> {
    let md = strip_yaml_frontmatter(md);
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    let parser = Parser::new_ext(md, opts);

    let mut blocks: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut image_depth: usize = 0;

    let flush = |buf: &mut String, blocks: &mut Vec<String>| {
        if !buf.is_empty() {
            let norm = normalize_block(buf);
            if !norm.is_empty() {
                blocks.push(norm);
            }
            buf.clear();
        }
    };

    for event in parser {
        match event {
            Event::Start(tag) => match tag {
                Tag::Paragraph
                | Tag::Heading { .. }
                | Tag::BlockQuote(_)
                | Tag::CodeBlock(_)
                | Tag::List(_)
                | Tag::Item => {
                    flush(&mut buf, &mut blocks);
                }
                Tag::Image { .. } => {
                    image_depth += 1;
                }
                _ => {}
            },
            Event::End(tag_end) => match tag_end {
                TagEnd::Paragraph
                | TagEnd::Heading(_)
                | TagEnd::BlockQuote(_)
                | TagEnd::CodeBlock
                | TagEnd::List(_)
                | TagEnd::Item => {
                    flush(&mut buf, &mut blocks);
                }
                TagEnd::Image => {
                    image_depth = image_depth.saturating_sub(1);
                }
                _ => {}
            },
            Event::Text(t) | Event::Code(t) => {
                if image_depth == 0 {
                    buf.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if image_depth == 0 {
                    buf.push(' ');
                }
            }
            Event::InlineHtml(h) => {
                if image_depth == 0 {
                    let lower = h.trim().to_ascii_lowercase();
                    if lower == "<br>" || lower == "<br/>" || lower == "<br />" {
                        buf.push(' ');
                    }
                }
            }
            Event::Rule | Event::Html(_) | Event::FootnoteReference(_) | Event::TaskListMarker(_) => {}
            _ => {}
        }
    }
    flush(&mut buf, &mut blocks);
    blocks
}

/// RFC 6962 leaf hash: SHA-256(0x00 || UTF8(P_i))
pub fn leaf_hash(block: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(block.as_bytes());
    h.finalize().into()
}

/// RFC 6962 internal node hash: SHA-256(0x01 || L_bytes || R_bytes)
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// RFC 6962 recursive Merkle Tree Hash MTH(D_n).
pub fn merkle_tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest(b"").into(),
        1 => leaves[0],
        n => {
            // Largest power of 2 strictly less than n
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            let left = merkle_tree_hash(&leaves[..k]);
            let right = merkle_tree_hash(&leaves[k..]);
            node_hash(&left, &right)
        }
    }
}

/// Compute canonical_sha256, RFC 6962 merkle_root, and per-block leaf hashes from normalized blocks.
pub fn digest_blocks(blocks: Vec<String>) -> CanonicalDigest {
    let joined = blocks.join("\n");
    let canonical_sha256 = hex::encode(Sha256::digest(joined.as_bytes()));
    let leaves: Vec<[u8; 32]> = blocks.iter().map(|b| leaf_hash(b)).collect();
    let merkle_root = hex::encode(merkle_tree_hash(&leaves));
    let block_hashes = leaves.iter().map(hex::encode).collect();
    CanonicalDigest {
        blocks,
        canonical_sha256,
        merkle_root,
        block_hashes,
    }
}

pub fn digest_markdown(md: &str) -> CanonicalDigest {
    digest_blocks(extract_blocks_markdown(md))
}

/// Deterministic signing preimage (Holograph-Sign-v1).
pub fn signing_preimage(
    raw_sha256: &str,
    canonical_sha256: &str,
    merkle_root: &str,
    block_count: usize,
    chain_hash: &str,
    drand_first: Option<u64>,
    drand_last: Option<u64>,
    sealed_utc: &str,
) -> String {
    let df = drand_first
        .map(|r| r.to_string())
        .unwrap_or_else(|| "none".to_string());
    let dl = drand_last
        .map(|r| r.to_string())
        .unwrap_or_else(|| "none".to_string());
    format!(
        "holograph-sign-v1\n\
         raw={raw_sha256}\n\
         norm={NORM_VERSION}\n\
         canonical={canonical_sha256}\n\
         merkle={merkle_root}\n\
         blocks={block_count}\n\
         chain={chain_hash}\n\
         drand_first={df}\n\
         drand_last={dl}\n\
         sealed={sealed_utc}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        pubkey_id_from_bytes, HolographProof, ProofAuthor, ProofCheckpoint, ProofContent,
        ProofProcess, ProofSignature, SPEC_VERSION,
    };
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use std::fs;
    use std::path::Path;

    #[test]
    fn test_shared_vectors_and_generate_golden() {
        let vec_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/vectors.json");
        let raw = fs::read_to_string(&vec_path).expect("read tests/vectors/vectors.json");
        let v: Value = serde_json::from_str(&raw).unwrap();

        let mut golden_cases = serde_json::Map::new();
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let md = case["markdown"].as_str().unwrap();
            let expected: Vec<String> = case["expected_blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect();
            let digest = digest_markdown(md);
            assert_eq!(digest.blocks, expected, "block extraction mismatch in {name}");
            golden_cases.insert(
                name.to_string(),
                json!({
                    "blocks": digest.blocks,
                    "canonical_sha256": digest.canonical_sha256,
                    "merkle_root": digest.merkle_root,
                    "block_hashes": digest.block_hashes,
                }),
            );
        }

        // Verify empty document invariant
        let empty_sha = hex::encode(Sha256::digest(b""));
        assert_eq!(golden_cases["empty_document"]["canonical_sha256"], empty_sha);
        assert_eq!(golden_cases["empty_document"]["merkle_root"], empty_sha);

        // Build deterministic signed proof using smart_quotes_and_dashes for cross-language Ed25519 test
        let first_md = v["cases"][0]["markdown"].as_str().unwrap();
        let d0 = digest_markdown(first_md);
        let raw_sha256 = hex::encode(Sha256::digest(first_md.as_bytes()));
        let seed_bytes: [u8; 32] = hex::decode(v["ed25519_test_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sk = SigningKey::from_bytes(&seed_bytes);
        let pk_bytes = sk.verifying_key().to_bytes();

        let chain_hash = hex::encode(Sha256::digest(b"vector-chain-0"));
        let sealed_utc = "2026-12-23T09:14:22Z";
        let preimage = signing_preimage(
            &raw_sha256,
            &d0.canonical_sha256,
            &d0.merkle_root,
            d0.block_hashes.len(),
            &chain_hash,
            Some(4918201),
            Some(4918205),
            sealed_utc,
        );
        let sig = sk.sign(preimage.as_bytes());

        let proof = HolographProof {
            spec: SPEC_VERSION.to_string(),
            author: ProofAuthor {
                name: "vector-author".to_string(),
                domain: None,
                pubkey_id: pubkey_id_from_bytes(&pk_bytes),
                pubkey_ed25519: B64.encode(pk_bytes),
            },
            content: ProofContent {
                norm_version: NORM_VERSION.to_string(),
                raw_sha256,
                canonical_sha256: d0.canonical_sha256,
                merkle_root: d0.merkle_root,
                block_count: d0.block_hashes.len(),
                block_hashes: d0.block_hashes,
            },
            process: ProofProcess {
                started_utc: "2026-12-23T08:10:00Z".to_string(),
                sealed_utc: sealed_utc.to_string(),
                elapsed_secs: 3862,
                checkpoints: vec![
                    ProofCheckpoint {
                        seq: 0,
                        chain_hash: hex::encode(Sha256::digest(b"vector-start")),
                        ts_utc: Some("2026-12-23T08:10:00Z".to_string()),
                        delta_added: Some(40),
                        delta_removed: Some(0),
                        drand_round: Some(4918201),
                        drand_randomness: Some(hex::encode(Sha256::digest(b"r1"))),
                        rfc3161_tsr_b64: None,
                    },
                    ProofCheckpoint {
                        seq: 1,
                        chain_hash,
                        ts_utc: Some(sealed_utc.to_string()),
                        delta_added: Some(15),
                        delta_removed: Some(4),
                        drand_round: Some(4918205),
                        drand_randomness: Some(hex::encode(Sha256::digest(b"r2"))),
                        rfc3161_tsr_b64: None,
                    },
                ],
            },
            signature: ProofSignature {
                alg: "Ed25519".to_string(),
                signed_preimage_version: SIGN_PREIMAGE_VERSION.to_string(),
                sig_b64: B64.encode(sig.to_bytes()),
            },
        };

        let rust_verify = crate::core::verify_proof_struct(&proof, Some(first_md.as_bytes())).unwrap();
        assert_eq!(rust_verify["verified"], Value::Bool(true));
        assert_eq!(rust_verify["match_level"], "exact");

        // Write golden output for Node JS parity check
        let golden_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/golden_from_rust.json");
        let golden = json!({
            "cases": golden_cases,
            "signed_proof": proof,
        });
        fs::write(golden_path, serde_json::to_string_pretty(&golden).unwrap()).unwrap();
    }
}
