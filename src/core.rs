use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner, Verifier as PqVerifier};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    DerSignature, SigningKey, VerifyingKey,
};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SPEC_VERSION: &str = "proof-of-composition/0.2-pq";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub op: String,
    #[serde(default)]
    pub pos: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub del_len: Option<usize>,
    #[serde(default)]
    pub dt_ms: i64,
    #[serde(default)]
    pub dwell_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chunk {
    #[serde(rename = "type")]
    pub kind: String,
    pub parent: Option<String>,
    pub server_ts_ms: i64,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    #[serde(default)]
    pub cursor_jumps: usize,
    pub deletions: usize,
    pub duration_ms: i64,
    pub external_edits: usize,
    pub keystrokes: usize,
    pub median_dwell_ms: i64,
    pub pastes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrandPulse {
    pub round: u64,
    pub randomness: String,
    pub fetched_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStart {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drand: Option<DrandPulse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webauthn_start: Option<WebAuthnProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsaAnchor {
    pub chunk_sha: String,
    pub tsa_token: String,
    pub recorded_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnProof {
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
    pub challenge_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealPayload {
    pub attestation: String,
    pub author: String,
    pub chain_root: String,
    pub created_at: String,
    pub file: String,
    pub seismograph: String,
    pub stats: Stats,
    pub text_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_start: Option<SessionStart>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tsa_anchors: Vec<TsaAnchor>,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Colophon {
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub file: String,
    pub author: String,
    pub fingerprint: String,
    pub attestation: String,
    pub pubkey: String,
    pub pq_pubkey: String,
    pub created_at: String,
    pub stats: Stats,
    pub seismograph: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_gz: Option<String>,
    pub text_sha256: String,
    pub chain_root: String,
    pub signature: String,
    pub pq_signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_start: Option<SessionStart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa_token: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tsa_anchors: Vec<TsaAnchor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnProof>,
}

pub struct ReplayResult {
    pub text: String,
    pub stats: Stats,
    pub seismograph: String,
    pub seismograph_raw: Vec<[i64; 3]>,
    pub events: Vec<Event>,
}

pub fn run_git(args: &[&str], cwd: &Path, input: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().with_context(|| format!("failed to spawn git {:?}", args))?;
    if let Some(bytes) = input {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes)?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

pub fn git_dir(repo: &Path) -> Result<PathBuf> {
    let out = run_git(&["rev-parse", "--git-dir"], repo, None)?;
    let p = PathBuf::from(String::from_utf8_lossy(&out).trim());
    Ok(if p.is_absolute() { p } else { repo.join(p) })
}

pub fn ref_name_for_file(rel_path: &str) -> String {
    let clean = rel_path.trim_matches('/').replace('\\', "/");
    format!("refs/compose/{clean}")
}

pub fn get_ref(repo: &Path, ref_name: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", ref_name])
        .current_dir(repo)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn hash_object_write(repo: &Path, data: &[u8]) -> Result<String> {
    let out = run_git(&["hash-object", "-w", "--stdin"], repo, Some(data))?;
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

pub fn cat_object(repo: &Path, sha: &str) -> Result<Vec<u8>> {
    run_git(&["cat-file", "-p", sha], repo, None)
}

pub fn canonical_json<T: Serialize>(val: &T) -> Result<Vec<u8>> {
    let v = serde_json::to_value(val)?;
    fn sort_val(v: Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut btree = BTreeMap::new();
                for (k, val) in map {
                    btree.insert(k, sort_val(val));
                }
                let mut out = serde_json::Map::new();
                for (k, val) in btree {
                    out.insert(k, val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.into_iter().map(sort_val).collect()),
            other => other,
        }
    }
    Ok(serde_json::to_vec(&sort_val(v))?)
}

pub fn ensure_keys(repo: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let cdir = git_dir(repo)?.join("compose");
    fs::create_dir_all(&cdir)?;
    let priv_path = cdir.join("author.pem");
    let pub_path = cdir.join("author.pub.pem");
    let pq_priv_path = cdir.join("author.mldsa65.sk");
    let pq_pub_path = cdir.join("author.mldsa65.pk");

    if !priv_path.exists() {
        let sk = SigningKey::random(&mut OsRng);
        let pk = VerifyingKey::from(&sk);
        fs::write(&priv_path, sk.to_pkcs8_pem(LineEnding::LF)?.as_bytes())?;
        fs::write(&pub_path, pk.to_public_key_pem(LineEnding::LF)?.as_bytes())?;
    }
    if !pq_priv_path.exists() {
        let (pk, sk) = ml_dsa_65::KG::try_keygen().map_err(|e| anyhow!("ML-DSA keygen: {e}"))?;
        fs::write(&pq_priv_path, sk.into_bytes())?;
        fs::write(&pq_pub_path, pk.into_bytes())?;
    }
    Ok((priv_path, pub_path, pq_priv_path, pq_pub_path))
}

pub fn load_public_key_pem(repo: &Path) -> Result<String> {
    let (_, pub_path, _, _) = ensure_keys(repo)?;
    Ok(fs::read_to_string(pub_path)?.trim().to_string())
}

pub fn load_pq_keys(repo: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let (_, _, pq_priv, pq_pub) = ensure_keys(repo)?;
    Ok((fs::read(pq_priv)?, fs::read(pq_pub)?))
}

pub fn key_fingerprint(repo: &Path) -> Result<String> {
    let pub_pem = load_public_key_pem(repo)?;
    let (_, pq_pk) = load_pq_keys(repo)?;
    let mut hasher = Sha256::new();
    hasher.update(pub_pem.as_bytes());
    hasher.update(&pq_pk);
    let h = hex::encode(hasher.finalize());
    Ok(format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16]))
}

pub fn export_identity_json(repo: &Path, author: &str) -> Result<Value> {
    let (_, pq_pk) = load_pq_keys(repo)?;
    Ok(serde_json::json!({
        "spec": SPEC_VERSION,
        "author": author,
        "fingerprint": key_fingerprint(repo)?,
        "pubkey": load_public_key_pem(repo)?,
        "pq_pubkey": format!("ml-dsa-65:{}", B64.encode(&pq_pk)),
    }))
}

pub fn init_repo(repo: &Path, author_name: &str, author_email: &str) -> Result<Value> {
    fs::create_dir_all(repo)?;
    if !repo.join(".git").exists() {
        run_git(&["init"], repo, None)?;
        run_git(&["config", "user.name", author_name], repo, None)?;
        run_git(&["config", "user.email", author_email], repo, None)?;
    }
    ensure_keys(repo)?;
    export_identity_json(repo, author_name)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn append_chunk(repo: &Path, rel_path: &str, events: Vec<Event>, server_ts_ms: Option<i64>) -> Result<String> {
    let ref_name = ref_name_for_file(rel_path);
    let parent = get_ref(repo, &ref_name);
    let chunk = Chunk {
        kind: "compose-chunk/0.1".to_string(),
        parent,
        server_ts_ms: server_ts_ms.unwrap_or_else(now_ms),
        events,
    };
    let sha = hash_object_write(repo, &canonical_json(&chunk)?)?;
    run_git(&["update-ref", &ref_name, &sha], repo, None)?;
    Ok(sha)
}

pub fn load_chain(repo: &Path, head_sha: &str) -> Result<Vec<(String, Chunk)>> {
    let mut chain = Vec::new();
    let mut cur = Some(head_sha.to_string());
    let mut seen = HashSet::new();
    while let Some(sha) = cur {
        if !seen.insert(sha.clone()) {
            bail!("cycle detected in compose chain at {sha}");
        }
        let bytes = cat_object(repo, &sha)?;
        let chunk: Chunk = serde_json::from_slice(&bytes)?;
        cur = chunk.parent.clone();
        chain.push((sha, chunk));
    }
    chain.reverse();
    Ok(chain)
}

fn char_to_byte_idx(s: &str, char_pos: usize) -> usize {
    s.char_indices().nth(char_pos).map(|(i, _)| i).unwrap_or(s.len())
}

pub fn replay_chain(chain: &[(String, Chunk)]) -> Result<ReplayResult> {
    let mut buf = String::new();
    let mut keystrokes = 0usize;
    let mut deletions = 0usize;
    let mut pastes = 0usize;
    let mut external_edits = 0usize;
    let mut cursor_jumps = 0usize;
    let mut last_pos: Option<usize> = None;
    let mut dwell_times: Vec<i64> = Vec::new();
    let mut first_ts: Option<i64> = None;
    let mut last_ts: Option<i64> = None;
    let mut seismo_raw: Vec<[i64; 3]> = Vec::new();
    let mut all_events: Vec<Event> = Vec::new();

    for (_, chunk) in chain {
        if first_ts.is_none() {
            first_ts = Some(chunk.server_ts_ms);
        }
        last_ts = Some(chunk.server_ts_ms);
        for ev in &chunk.events {
            if let Some(lp) = last_pos {
                if ev.pos + 20 < lp {
                    cursor_jumps += 1;
                }
            }
            last_pos = Some(ev.pos);
            if ev.dwell_ms > 0 {
                dwell_times.push(ev.dwell_ms);
            }
            match ev.op.as_str() {
                "ins" => {
                    let txt = ev.text.as_deref().unwrap_or("");
                    let idx = char_to_byte_idx(&buf, ev.pos);
                    buf.insert_str(idx, txt);
                    keystrokes += txt.chars().count();
                    seismo_raw.push([ev.dt_ms, 1, ev.dwell_ms]);
                }
                "paste" => {
                    let txt = ev.text.as_deref().unwrap_or("");
                    let idx = char_to_byte_idx(&buf, ev.pos);
                    buf.insert_str(idx, txt);
                    pastes += 1;
                    seismo_raw.push([ev.dt_ms, 2, ev.dwell_ms]);
                }
                "ext" => {
                    let txt = ev.text.as_deref().unwrap_or("");
                    let del_len = ev.del_len.unwrap_or(0);
                    let start = char_to_byte_idx(&buf, ev.pos);
                    let end = char_to_byte_idx(&buf, ev.pos + del_len);
                    buf.replace_range(start..end, txt);
                    external_edits += 1;
                    seismo_raw.push([ev.dt_ms, 3, 0]);
                }
                "del" => {
                    let len = ev.len.unwrap_or(1);
                    let start = char_to_byte_idx(&buf, ev.pos);
                    let end = char_to_byte_idx(&buf, ev.pos + len);
                    buf.replace_range(start..end, "");
                    deletions += len;
                    seismo_raw.push([ev.dt_ms, -1, ev.dwell_ms]);
                }
                _ => {}
            }
            all_events.push(ev.clone());
        }
    }

    let mut duration_ms = match (first_ts, last_ts) {
        (Some(a), Some(b)) if b > a => b - a,
        _ => 0,
    };
    let sum_dt: i64 = seismo_raw.iter().map(|x| x[0]).sum();
    if sum_dt > duration_ms {
        duration_ms = sum_dt;
    }
    dwell_times.sort();
    let median_dwell_ms = if dwell_times.is_empty() {
        0
    } else {
        dwell_times[dwell_times.len() / 2]
    };

    let seismo_b64 = compress_b64(&canonical_json(&seismo_raw)?)?;
    Ok(ReplayResult {
        text: buf,
        stats: Stats {
            cursor_jumps,
            deletions,
            duration_ms,
            external_edits,
            keystrokes,
            median_dwell_ms,
            pastes,
        },
        seismograph: seismo_b64,
        seismograph_raw: seismo_raw,
        events: all_events,
    })
}

pub fn compress_b64(data: &[u8]) -> Result<String> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(B64.encode(enc.finish()?))
}

pub fn decompress_b64(b64: &str) -> Result<Vec<u8>> {
    let raw = B64.decode(b64)?;
    let mut dec = ZlibDecoder::new(&raw[..]);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

pub fn checkpoint_external(repo: &Path, rel_path: &str) -> Result<Option<String>> {
    let actual_text = fs::read_to_string(repo.join(rel_path))?;
    let ref_name = ref_name_for_file(rel_path);
    let prev_text = match get_ref(repo, &ref_name) {
        Some(sha) => replay_chain(&load_chain(repo, &sha)?)?.text,
        None => String::new(),
    };
    if prev_text == actual_text {
        return Ok(None);
    }
    let prev_chars: Vec<char> = prev_text.chars().collect();
    let cur_chars: Vec<char> = actual_text.chars().collect();
    let mut start = 0;
    while start < prev_chars.len() && start < cur_chars.len() && prev_chars[start] == cur_chars[start] {
        start += 1;
    }
    let mut end_prev = prev_chars.len();
    let mut end_cur = cur_chars.len();
    while end_prev > start && end_cur > start && prev_chars[end_prev - 1] == cur_chars[end_cur - 1] {
        end_prev -= 1;
        end_cur -= 1;
    }
    let ev = Event {
        op: "ext".to_string(),
        pos: start,
        text: Some(cur_chars[start..end_cur].iter().collect()),
        len: None,
        del_len: Some(end_prev - start),
        dt_ms: 0,
        dwell_ms: 0,
    };
    Ok(Some(append_chunk(repo, rel_path, vec![ev], None)?))
}

pub fn fetch_rfc3161_timestamp(digest_32: &[u8], tsa_url: &str) -> Result<String> {
    if digest_32.len() != 32 {
        bail!("expected 32-byte SHA-256 digest");
    }
    // Minimal RFC 3161 TimeStampReq DER for SHA-256 with certReq=TRUE (60 bytes)
    let mut req = Vec::with_capacity(60);
    req.extend_from_slice(&[
        0x30, 0x3a, 0x02, 0x01, 0x01, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09,
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
        0x04, 0x20,
    ]);
    req.extend_from_slice(digest_32);
    req.extend_from_slice(&[0x01, 0x01, 0xff]);

    let mut child = Command::new("curl")
        .args([
            "-sf",
            "--max-time",
            "10",
            "-H",
            "Content-Type: application/timestamp-query",
            "--data-binary",
            "@-",
            tsa_url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run curl for RFC 3161 timestamp")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&req)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() || out.stdout.is_empty() {
        bail!(
            "RFC 3161 TSA request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(B64.encode(&out.stdout))
}

pub fn fetch_drand_latest() -> Result<DrandPulse> {
    let out = Command::new("curl")
        .args(["-sf", "--max-time", "6", "https://api.drand.sh/public/latest"])
        .output()
        .context("failed to run curl for drand beacon")?;
    if !out.status.success() || out.stdout.is_empty() {
        bail!("drand beacon fetch failed");
    }
    let v: Value = serde_json::from_slice(&out.stdout)?;
    let round = v["round"].as_u64().ok_or_else(|| anyhow!("missing drand round"))?;
    let randomness = v["randomness"]
        .as_str()
        .ok_or_else(|| anyhow!("missing drand randomness"))?
        .to_string();
    Ok(DrandPulse {
        round,
        randomness,
        fetched_at_ms: now_ms(),
    })
}

pub fn start_ref_name_for_file(rel_path: &str) -> String {
    let clean = rel_path.trim_matches('/').replace('\\', "/");
    format!("refs/compose-start/{clean}")
}

pub fn save_session_start(repo: &Path, rel_path: &str, start: &SessionStart) -> Result<String> {
    let sha = hash_object_write(repo, &canonical_json(start)?)?;
    run_git(&["update-ref", &start_ref_name_for_file(rel_path), &sha], repo, None)?;
    Ok(sha)
}

pub fn load_session_start(repo: &Path, rel_path: &str) -> Option<SessionStart> {
    let sha = get_ref(repo, &start_ref_name_for_file(rel_path))?;
    cat_object(repo, &sha)
        .ok()
        .and_then(|b| serde_json::from_slice::<SessionStart>(&b).ok())
}

pub fn tsa_ref_name_for_file(rel_path: &str) -> String {
    let clean = rel_path.trim_matches('/').replace('\\', "/");
    format!("refs/compose-tsa/{clean}")
}

pub fn load_tsa_anchors(repo: &Path, rel_path: &str) -> Vec<TsaAnchor> {
    let ref_name = tsa_ref_name_for_file(rel_path);
    match get_ref(repo, &ref_name) {
        Some(sha) => cat_object(repo, &sha)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<TsaAnchor>>(&b).ok())
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

pub fn append_tsa_anchor(repo: &Path, rel_path: &str, chunk_sha: &str, tsa_url: &str) -> Result<TsaAnchor> {
    let hash = Sha256::digest(chunk_sha.as_bytes());
    let tsa_token = fetch_rfc3161_timestamp(&hash, tsa_url)?;
    let anchor = TsaAnchor {
        chunk_sha: chunk_sha.to_string(),
        tsa_token,
        recorded_at_ms: now_ms(),
    };
    let mut list = load_tsa_anchors(repo, rel_path);
    list.push(anchor.clone());
    let sha = hash_object_write(repo, &canonical_json(&list)?)?;
    run_git(&["update-ref", &tsa_ref_name_for_file(rel_path), &sha], repo, None)?;
    Ok(anchor)
}

pub fn seal_file(
    repo: &Path,
    rel_path: &str,
    message: &str,
    author: &str,
    tsa_url: Option<&str>,
    webauthn: Option<WebAuthnProof>,
) -> Result<(Colophon, ReplayResult)> {
    let actual_text = fs::read_to_string(repo.join(rel_path))?;
    let ref_name = ref_name_for_file(rel_path);
    let head_sha = get_ref(repo, &ref_name).ok_or_else(|| anyhow!("no compose chain for {rel_path}"))?;
    let chain = load_chain(repo, &head_sha)?;
    let chain_shas: HashSet<&str> = chain.iter().map(|(s, _)| s.as_str()).collect();
    let replayed = replay_chain(&chain)?;
    if replayed.text != actual_text {
        bail!(
            "chain replay mismatch ({} vs {} chars)",
            replayed.text.len(),
            actual_text.len()
        );
    }

    // Collect only mid-session TSA anchors whose chunk_sha is actually in this verified chain
    let tsa_anchors: Vec<TsaAnchor> = load_tsa_anchors(repo, rel_path)
        .into_iter()
        .filter(|a| chain_shas.contains(a.chunk_sha.as_str()))
        .collect();
    let session_start = load_session_start(repo, rel_path);

    let text_sha256 = hex::encode(Sha256::digest(actual_text.as_bytes()));
    let created_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let has_start_wa = session_start.as_ref().and_then(|s| s.webauthn_start.as_ref()).is_some();
    let attestation = if webauthn.is_some() && has_start_wa {
        "webauthn-2pt:ecdsa-p256+ml-dsa-65".to_string()
    } else if webauthn.is_some() {
        "webauthn-enclave:ecdsa-p256+ml-dsa-65".to_string()
    } else {
        "local:ecdsa-p256+ml-dsa-65".to_string()
    };

    let payload = SealPayload {
        attestation: attestation.clone(),
        author: author.to_string(),
        chain_root: head_sha.clone(),
        created_at: created_at.clone(),
        file: rel_path.to_string(),
        seismograph: replayed.seismograph.clone(),
        stats: replayed.stats.clone(),
        text_sha256: text_sha256.clone(),
        session_start: session_start.clone(),
        tsa_anchors: tsa_anchors.clone(),
        version: SPEC_VERSION.to_string(),
    };
    let payload_bytes = canonical_json(&payload)?;

    let (priv_path, _, _, _) = ensure_keys(repo)?;
    let sk = SigningKey::from_pkcs8_pem(&fs::read_to_string(priv_path)?)?;
    let sig: DerSignature = sk.sign(&payload_bytes);
    let sig_b64 = B64.encode(sig.as_bytes());

    let (pq_sk_bytes, pq_pk_bytes) = load_pq_keys(repo)?;
    let pq_sk_arr: [u8; ml_dsa_65::SK_LEN] = pq_sk_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 sk length"))?;
    let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(pq_sk_arr)
        .map_err(|e| anyhow!("ML-DSA sk parse: {e}"))?;
    let pq_sig = pq_sk
        .try_sign(&payload_bytes, &[])
        .map_err(|e| anyhow!("ML-DSA sign: {e}"))?;
    let pq_sig_b64 = B64.encode(pq_sig);

    let tsa_token = match tsa_url {
        Some(url) => {
            let payload_hash = Sha256::digest(&payload_bytes);
            Some(fetch_rfc3161_timestamp(&payload_hash, url)?)
        }
        None => None,
    };

    run_git(&["add", rel_path], repo, None)?;
    let s = &replayed.stats;
    let tsa_trailer = match &tsa_token {
        Some(tok) => format!("Compose-TSA-Token: {tok}\n"),
        None => String::new(),
    };
    let anchors_trailer = if !tsa_anchors.is_empty() {
        format!("Compose-TSA-Anchors: {}\n", compress_b64(&canonical_json(&tsa_anchors)?)?)
    } else {
        String::new()
    };
    let start_trailer = match &session_start {
        Some(ss) => format!("Compose-Session-Start: {}\n", compress_b64(&canonical_json(ss)?)?),
        None => String::new(),
    };
    let webauthn_trailer = match &webauthn {
        Some(wa) => format!("Compose-WebAuthn: {}\n", compress_b64(&canonical_json(wa)?)?),
        None => String::new(),
    };
    let commit_msg = format!(
        "{message}\n\n\
        Compose-Spec: {SPEC_VERSION}\n\
        Compose-File: {rel_path}\n\
        Compose-Author: {author}\n\
        Compose-Attestation: {attestation}\n\
        Compose-Chain-Root: {head_sha}\n\
        Compose-Text-SHA256: {text_sha256}\n\
        Compose-Stats: keystrokes={} deletions={} pastes={} external_edits={} median_dwell_ms={} duration_ms={}\n\
        Compose-Created-At: {created_at}\n\
        Compose-Seismograph: {}\n\
        Compose-Signature: {sig_b64}\n\
        Compose-PQ-Signature: {pq_sig_b64}\n\
        {tsa_trailer}{anchors_trailer}{start_trailer}{webauthn_trailer}",
        s.keystrokes, s.deletions, s.pastes, s.external_edits, s.median_dwell_ms, s.duration_ms,
        replayed.seismograph
    );
    run_git(&["commit", "--allow-empty", "-m", &commit_msg], repo, None)?;
    let commit_sha = String::from_utf8_lossy(&run_git(&["rev-parse", "HEAD"], repo, None)?)
        .trim()
        .to_string();

    let colophon = Colophon {
        version: SPEC_VERSION.to_string(),
        commit: Some(commit_sha),
        file: rel_path.to_string(),
        author: author.to_string(),
        fingerprint: key_fingerprint(repo)?,
        attestation,
        pubkey: load_public_key_pem(repo)?,
        pq_pubkey: format!("ml-dsa-65:{}", B64.encode(&pq_pk_bytes)),
        created_at,
        stats: replayed.stats.clone(),
        seismograph: replayed.seismograph.clone(),
        events_gz: None,
        text_sha256,
        chain_root: head_sha,
        signature: sig_b64,
        pq_signature: pq_sig_b64,
        session_start,
        tsa_token,
        tsa_anchors,
        webauthn,
    };
    Ok((colophon, replayed))
}

pub fn parse_trailers(msg: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in msg.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            if k.starts_with("Compose-") {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

pub fn verify_commit(repo: &Path, commit_ref: &str) -> Result<(Colophon, ReplayResult)> {
    let commit_sha = String::from_utf8_lossy(&run_git(&["rev-parse", commit_ref], repo, None)?)
        .trim()
        .to_string();
    let msg = String::from_utf8_lossy(&run_git(&["log", "-1", "--format=%B", &commit_sha], repo, None)?)
        .to_string();
    let t = parse_trailers(&msg);
    let rel_path = t.get("Compose-File").ok_or_else(|| anyhow!("missing Compose-File"))?;
    let chain_root = t.get("Compose-Chain-Root").ok_or_else(|| anyhow!("missing Compose-Chain-Root"))?;
    let committed_text = String::from_utf8(run_git(&["show", &format!("{commit_sha}:{rel_path}")], repo, None)?)?;

    let actual_sha = hex::encode(Sha256::digest(committed_text.as_bytes()));
    if actual_sha != t["Compose-Text-SHA256"] {
        bail!("committed file SHA-256 mismatch");
    }

    let chain = load_chain(repo, chain_root)?;
    let chain_shas: HashSet<&str> = chain.iter().map(|(s, _)| s.as_str()).collect();
    let replayed = replay_chain(&chain)?;
    if replayed.text != committed_text {
        bail!("replayed chain does not match committed file");
    }

    let tsa_anchors: Vec<TsaAnchor> = t
        .get("Compose-TSA-Anchors")
        .and_then(|gz| decompress_b64(gz).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    for a in &tsa_anchors {
        if !chain_shas.contains(a.chunk_sha.as_str()) {
            bail!("TSA anchor {} is not part of the verified keystroke chain", a.chunk_sha);
        }
    }
    let session_start: Option<SessionStart> = t
        .get("Compose-Session-Start")
        .and_then(|gz| decompress_b64(gz).ok())
        .and_then(|b| serde_json::from_slice(&b).ok());
    let webauthn: Option<WebAuthnProof> = t
        .get("Compose-WebAuthn")
        .and_then(|gz| decompress_b64(gz).ok())
        .and_then(|b| serde_json::from_slice(&b).ok());

    let payload = SealPayload {
        attestation: t["Compose-Attestation"].clone(),
        author: t["Compose-Author"].clone(),
        chain_root: chain_root.clone(),
        created_at: t["Compose-Created-At"].clone(),
        file: rel_path.clone(),
        seismograph: t["Compose-Seismograph"].clone(),
        stats: replayed.stats.clone(),
        text_sha256: t["Compose-Text-SHA256"].clone(),
        session_start: session_start.clone(),
        tsa_anchors: tsa_anchors.clone(),
        version: t["Compose-Spec"].clone(),
    };
    let payload_bytes = canonical_json(&payload)?;

    let pub_pem = load_public_key_pem(repo)?;
    let vk = VerifyingKey::from_public_key_pem(&pub_pem)?;
    let sig = DerSignature::from_bytes(&B64.decode(&t["Compose-Signature"])?)?;
    vk.verify(&payload_bytes, &sig)?;

    let (_, pq_pk_bytes) = load_pq_keys(repo)?;
    if let Some(pq_sig_b64) = t.get("Compose-PQ-Signature") {
        let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = pq_pk_bytes
            .clone()
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 pk length"))?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|e| anyhow!("ML-DSA pk parse: {e}"))?;
        let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = B64
            .decode(pq_sig_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 sig length"))?;
        if !pq_pk.verify(&payload_bytes, &pq_sig_arr, &[]) {
            bail!("ML-DSA-65 signature verification failed");
        }
    }

    let colophon = Colophon {
        version: t["Compose-Spec"].clone(),
        commit: Some(commit_sha),
        file: rel_path.clone(),
        author: t["Compose-Author"].clone(),
        fingerprint: key_fingerprint(repo)?,
        attestation: t["Compose-Attestation"].clone(),
        pubkey: pub_pem,
        pq_pubkey: format!("ml-dsa-65:{}", B64.encode(&pq_pk_bytes)),
        created_at: t["Compose-Created-At"].clone(),
        stats: replayed.stats.clone(),
        seismograph: t["Compose-Seismograph"].clone(),
        events_gz: Some(compress_b64(&canonical_json(&replayed.events)?)?),
        text_sha256: t["Compose-Text-SHA256"].clone(),
        chain_root: chain_root.clone(),
        signature: t["Compose-Signature"].clone(),
        pq_signature: t.get("Compose-PQ-Signature").cloned().unwrap_or_default(),
        session_start,
        tsa_token: t.get("Compose-TSA-Token").cloned(),
        tsa_anchors,
        webauthn,
    };
    Ok((colophon, replayed))
}

pub fn export_proof_md(repo: &Path, commit_ref: &str, include_replay: bool) -> Result<String> {
    let (mut colophon, replayed) = verify_commit(repo, commit_ref)?;
    if !include_replay {
        colophon.events_gz = None;
    }
    let json_pretty = serde_json::to_string_pretty(&colophon)?;
    Ok(format!(
        "{}\n\n---\n<!-- {SPEC_VERSION}\n{json_pretty}\n-->\n",
        replayed.text
    ))
}

pub fn verify_proof_md_content(content: &str) -> Result<Value> {
    let marker = format!("\n\n---\n<!-- {SPEC_VERSION}\n");
    let Some((text_part, rest)) = content.split_once(&marker) else {
        return Ok(serde_json::json!({ "has_proof": false, "text": content }));
    };
    let json_str = rest.split("\n-->").next().unwrap_or("").trim();
    let colophon: Colophon = serde_json::from_str(json_str)?;

    let actual_sha = hex::encode(Sha256::digest(text_part.as_bytes()));
    let text_ok = actual_sha == colophon.text_sha256;

    let payload = SealPayload {
        attestation: colophon.attestation.clone(),
        author: colophon.author.clone(),
        chain_root: colophon.chain_root.clone(),
        created_at: colophon.created_at.clone(),
        file: colophon.file.clone(),
        seismograph: colophon.seismograph.clone(),
        stats: colophon.stats.clone(),
        text_sha256: colophon.text_sha256.clone(),
        session_start: colophon.session_start.clone(),
        tsa_anchors: colophon.tsa_anchors.clone(),
        version: colophon.version.clone(),
    };
    let payload_bytes = canonical_json(&payload)?;

    let sig_ok = (|| -> Result<()> {
        let vk = VerifyingKey::from_public_key_pem(&colophon.pubkey)?;
        let sig = DerSignature::from_bytes(&B64.decode(&colophon.signature)?)?;
        vk.verify(&payload_bytes, &sig)?;
        Ok(())
    })()
    .is_ok();

    let pq_ok = if !colophon.pq_signature.is_empty() && !colophon.pq_pubkey.is_empty() {
        (|| -> Result<bool> {
            let pk_b64 = colophon.pq_pubkey.split_once(':').map(|x| x.1).unwrap_or(&colophon.pq_pubkey);
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = B64.decode(pk_b64)?.try_into().map_err(|_| anyhow!("pk len"))?;
            let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|e| anyhow!("{e}"))?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = B64.decode(&colophon.pq_signature)?.try_into().map_err(|_| anyhow!("sig len"))?;
            Ok(pq_pk.verify(&payload_bytes, &sig_arr, &[]))
        })()
        .unwrap_or(false)
    } else {
        true
    };

    let seismo_raw: Vec<[i64; 3]> = decompress_b64(&colophon.seismograph)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let events: Vec<Event> = colophon
        .events_gz
        .as_deref()
        .and_then(|gz| decompress_b64(gz).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    Ok(serde_json::json!({
        "has_proof": true,
        "verified": text_ok && sig_ok && pq_ok,
        "text_ok": text_ok,
        "sig_ok": sig_ok,
        "pq_ok": pq_ok,
        "text": text_part,
        "colophon": colophon,
        "seismograph_raw": seismo_raw,
        "events": events,
    }))
}
