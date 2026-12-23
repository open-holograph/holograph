use crate::norm;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SPEC_VERSION: &str = "holograph-proof-v1";
const FREETSA_CA_PEM: &str = include_str!("../certs/freetsa-ca.pem");
const FREETSA_TSA_PEM: &str = include_str!("../certs/freetsa-tsa.pem");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    #[serde(rename = "type")]
    pub kind: String,
    pub seq: usize,
    pub parent: Option<String>,
    pub ts_ms: i64,
    pub ts_utc: String,
    pub text_sha256: String,
    pub char_count: usize,
    pub delta_added: usize,
    pub delta_removed: usize,
    pub chain_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drand_round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drand_randomness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc3161_tsr_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrandPulse {
    pub round: u64,
    pub randomness: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsaVerification {
    pub valid: bool,
    pub status_granted: bool,
    pub imprint_matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cms_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gen_time: Option<String>,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofAuthor {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub pubkey_id: String,
    pub pubkey_ed25519: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComposeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofCheckpoint {
    pub seq: usize,
    pub chain_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_added: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_removed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drand_round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drand_randomness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc3161_tsr_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofProcess {
    pub started_utc: String,
    pub sealed_utc: String,
    pub elapsed_secs: i64,
    pub checkpoints: Vec<ProofCheckpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofSignature {
    pub alg: String,
    pub signed_preimage_version: String,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofContent {
    pub norm_version: String,
    pub raw_sha256: String,
    pub canonical_sha256: String,
    pub merkle_root: String,
    pub block_count: usize,
    pub block_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolographProof {
    pub spec: String,
    pub author: ProofAuthor,
    pub content: ProofContent,
    pub process: ProofProcess,
    pub signature: ProofSignature,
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
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git {:?}", args))?;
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

fn read_ssh_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > data.len() {
        bail!("unexpected EOF reading OpenSSH length");
    }
    let len = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]) as usize;
    *pos += 4;
    if *pos + len > data.len() {
        bail!("unexpected EOF reading OpenSSH field");
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

/// Parse an OpenSSH `ssh-ed25519 <b64> [comment]` public key line into raw 32-byte Ed25519 pubkey.
pub fn parse_openssh_ed25519_pubkey(line: &str) -> Result<[u8; 32]> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "ssh-ed25519" {
        bail!("not an ssh-ed25519 public key line");
    }
    let blob = B64.decode(parts[1]).context("invalid ssh-ed25519 base64")?;
    let mut pos = 0;
    let keytype = read_ssh_string(&blob, &mut pos)?;
    if keytype != b"ssh-ed25519" {
        bail!("unexpected OpenSSH pubkey type");
    }
    let pk = read_ssh_string(&blob, &mut pos)?;
    pk.try_into()
        .map_err(|_| anyhow!("Ed25519 pubkey must be 32 bytes"))
}

/// Parse an unencrypted OpenSSH `openssh-key-v1` Ed25519 private key PEM file.
pub fn parse_openssh_ed25519_privkey(pem: &str) -> Result<SigningKey> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let raw = B64.decode(&body).context("invalid OpenSSH private key base64")?;
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !raw.starts_with(MAGIC) {
        bail!("not an openssh-key-v1 private key");
    }
    let mut pos = MAGIC.len();
    let cipher = read_ssh_string(&raw, &mut pos)?;
    let _kdf = read_ssh_string(&raw, &mut pos)?;
    let _kdf_opts = read_ssh_string(&raw, &mut pos)?;
    if cipher != b"none" {
        bail!(
            "passphrase-protected SSH key (cipher={}) is not supported directly; use an unencrypted Ed25519 SSH key or run `git holograph init` without --ssh",
            String::from_utf8_lossy(cipher)
        );
    }
    if pos + 4 > raw.len() {
        bail!("truncated OpenSSH key count");
    }
    let nkeys = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
    pos += 4;
    if nkeys < 1 {
        bail!("OpenSSH key contains zero keys");
    }
    let _pub_blob = read_ssh_string(&raw, &mut pos)?;
    let priv_section = read_ssh_string(&raw, &mut pos)?;

    let mut p = 0;
    if priv_section.len() < 8 {
        bail!("truncated OpenSSH private section");
    }
    let c1 = u32::from_be_bytes([priv_section[0], priv_section[1], priv_section[2], priv_section[3]]);
    let c2 = u32::from_be_bytes([priv_section[4], priv_section[5], priv_section[6], priv_section[7]]);
    if c1 != c2 {
        bail!("OpenSSH checkint mismatch");
    }
    p += 8;
    let keytype = read_ssh_string(priv_section, &mut p)?;
    if keytype != b"ssh-ed25519" {
        bail!(
            "SSH key type '{}' is not ssh-ed25519",
            String::from_utf8_lossy(keytype)
        );
    }
    let pub_bytes = read_ssh_string(priv_section, &mut p)?;
    let priv_bytes = read_ssh_string(priv_section, &mut p)?;
    if pub_bytes.len() != 32 || priv_bytes.len() != 64 {
        bail!("invalid Ed25519 key lengths inside OpenSSH key");
    }
    let seed: [u8; 32] = priv_bytes[..32].try_into().unwrap();
    let sk = SigningKey::from_bytes(&seed);
    if sk.verifying_key().to_bytes() != pub_bytes {
        bail!("OpenSSH Ed25519 seed/pubkey mismatch");
    }
    Ok(sk)
}

pub fn load_compose_config(repo: &Path) -> ComposeConfig {
    git_dir(repo)
        .ok()
        .and_then(|d| fs::read_to_string(d.join("compose/config.json")).ok())
        .and_then(|s| serde_json::from_str::<ComposeConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_compose_config(repo: &Path, cfg: &ComposeConfig) -> Result<()> {
    let cdir = git_dir(repo)?.join("compose");
    fs::create_dir_all(&cdir)?;
    fs::write(cdir.join("config.json"), serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

pub fn ensure_keys(repo: &Path) -> Result<(PathBuf, PathBuf)> {
    let cdir = git_dir(repo)?.join("compose");
    fs::create_dir_all(&cdir)?;
    let sk_path = cdir.join("author.ed25519.sk");
    let pk_path = cdir.join("author.ed25519.pk");
    let cfg = load_compose_config(repo);
    if cfg.ssh_key_path.is_none() && !sk_path.exists() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        fs::write(&sk_path, sk.to_bytes())?;
        fs::write(&pk_path, pk.to_bytes())?;
    }
    Ok((sk_path, pk_path))
}

pub fn load_signing_key(repo: &Path) -> Result<SigningKey> {
    let cfg = load_compose_config(repo);
    if let Some(ssh_path) = cfg.ssh_key_path {
        let pem = fs::read_to_string(&ssh_path)
            .with_context(|| format!("failed to read SSH key at {ssh_path}"))?;
        return parse_openssh_ed25519_privkey(&pem);
    }
    let (sk_path, _) = ensure_keys(repo)?;
    let raw = fs::read(sk_path)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 secret key length"))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_verifying_key(repo: &Path) -> Result<VerifyingKey> {
    let (_, pk_path) = ensure_keys(repo)?;
    if !pk_path.exists() {
        let sk = load_signing_key(repo)?;
        return Ok(sk.verifying_key());
    }
    let raw = fs::read(pk_path)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 public key length"))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| anyhow!("invalid Ed25519 public key: {e}"))
}

pub fn pubkey_id_from_bytes(pk_bytes: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(pk_bytes)))
}

pub fn pubkey_id_from_b64(pk_b64: &str) -> Result<String> {
    let raw = B64.decode(pk_b64).context("invalid pubkey_ed25519 base64")?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 public key must be 32 bytes"))?;
    Ok(pubkey_id_from_bytes(&arr))
}

pub fn export_identity_json(repo: &Path, author: &str) -> Result<Value> {
    let vk = load_verifying_key(repo)?;
    let pk_bytes = vk.to_bytes();
    let cfg = load_compose_config(repo);
    let mut obj = serde_json::json!({
        "spec": SPEC_VERSION,
        "name": author,
        "pubkey_id": pubkey_id_from_bytes(&pk_bytes),
        "pubkey_ed25519": B64.encode(pk_bytes),
    });
    if let Some(d) = cfg.domain {
        obj["domain"] = Value::String(d);
    }
    Ok(obj)
}

pub fn verify_domain_well_known(domain: &str, pubkey_ed25519: &str, pubkey_id: &str) -> Result<bool> {
    let clean = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let url = format!("https://{clean}/.well-known/holograph.json");
    let out = Command::new("curl")
        .args(["-sfL", "--max-time", "8", &url])
        .output()
        .context("failed to run curl for .well-known/holograph.json")?;
    if !out.status.success() || out.stdout.is_empty() {
        bail!("could not fetch {url}");
    }
    let v: Value = serde_json::from_slice(&out.stdout)?;
    Ok(v["pubkey_ed25519"].as_str() == Some(pubkey_ed25519)
        && v["pubkey_id"].as_str() == Some(pubkey_id))
}

pub fn verify_github_ssh_key(username: &str, pubkey_ed25519: &str) -> Result<bool> {
    let raw = B64.decode(pubkey_ed25519)?;
    let target: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 pubkey must be 32 bytes"))?;
    let url = format!("https://github.com/{}.keys", username.trim());
    let out = Command::new("curl")
        .args(["-sfL", "--max-time", "8", &url])
        .output()
        .context("failed to run curl for GitHub keys")?;
    if !out.status.success() || out.stdout.is_empty() {
        bail!("could not fetch {url}");
    }
    let body = String::from_utf8_lossy(&out.stdout);
    for line in body.lines() {
        if let Ok(pk) = parse_openssh_ed25519_pubkey(line) {
            if pk == target {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn default_author(repo: &Path) -> String {
    if let Ok(out) = Command::new("git")
        .args(["config", "user.name"])
        .current_dir(repo)
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "author".to_string())
}

pub fn default_email(repo: &Path) -> String {
    if let Ok(out) = Command::new("git")
        .args(["config", "user.email"])
        .current_dir(repo)
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    format!("{}@local", default_author(repo))
}

pub fn init_repo_with_options(
    repo: &Path,
    author_name: &str,
    author_email: &str,
    ssh_key_path: Option<&Path>,
    domain: Option<&str>,
) -> Result<Value> {
    fs::create_dir_all(repo)?;
    if !repo.join(".git").exists() {
        run_git(&["init"], repo, None)?;
        run_git(&["config", "user.name", author_name], repo, None)?;
        run_git(&["config", "user.email", author_email], repo, None)?;
    }

    let mut cfg = load_compose_config(repo);
    if let Some(d) = domain {
        let clean = d
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        if !clean.is_empty() {
            cfg.domain = Some(clean);
        }
    }

    if let Some(ssh_path) = ssh_key_path {
        let abs = fs::canonicalize(ssh_path)
            .with_context(|| format!("SSH key not found at {}", ssh_path.display()))?;
        let pem = fs::read_to_string(&abs)?;
        let sk = parse_openssh_ed25519_privkey(&pem)?;
        let pk_bytes = sk.verifying_key().to_bytes();
        let cdir = git_dir(repo)?.join("compose");
        fs::create_dir_all(&cdir)?;
        // Store only the public key and SSH key path (never duplicate the private SSH key)
        fs::write(cdir.join("author.ed25519.pk"), pk_bytes)?;
        cfg.ssh_key_path = Some(abs.display().to_string());
        save_compose_config(repo, &cfg)?;
    } else {
        save_compose_config(repo, &cfg)?;
        ensure_keys(repo)?;
    }

    export_identity_json(repo, author_name)
}

pub fn init_repo(repo: &Path, author_name: &str, author_email: &str) -> Result<Value> {
    init_repo_with_options(repo, author_name, author_email, None, None)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn compute_chain_hash(
    prev_chain_hash: Option<&str>,
    text_sha256: &str,
    ts_ms: i64,
    drand_randomness: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(prev_chain_hash.unwrap_or("genesis").as_bytes());
    h.update(b"\n");
    h.update(text_sha256.as_bytes());
    h.update(b"\n");
    h.update(ts_ms.to_string().as_bytes());
    h.update(b"\n");
    h.update(drand_randomness.unwrap_or("").as_bytes());
    hex::encode(h.finalize())
}

pub fn load_chain(repo: &Path, head_sha: &str) -> Result<Vec<(String, Checkpoint)>> {
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn git cat-file --batch")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("missing batch stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("missing batch stdout"))?;
    let mut reader = BufReader::new(stdout);

    let mut chain = Vec::new();
    let mut cur = Some(head_sha.to_string());
    let mut seen = HashSet::new();
    let mut header = String::new();

    while let Some(sha) = cur {
        if !seen.insert(sha.clone()) {
            bail!("cycle detected in compose chain at {sha}");
        }
        writeln!(stdin, "{sha}")?;
        stdin.flush()?;

        header.clear();
        if reader.read_line(&mut header)? == 0 {
            bail!("unexpected EOF from git cat-file --batch at {sha}");
        }
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() < 3 || parts[1] == "missing" {
            bail!("missing git object in compose chain: {sha}");
        }
        let size: usize = parts[2]
            .parse()
            .with_context(|| format!("invalid object size for {sha}"))?;
        let mut bytes = vec![0u8; size];
        reader.read_exact(&mut bytes)?;
        let mut nl = [0u8; 1];
        let _ = reader.read_exact(&mut nl);

        let cp: Checkpoint = serde_json::from_slice(&bytes)?;
        cur = cp.parent.clone();
        chain.push((sha, cp));
    }
    drop(stdin);
    let _ = child.wait();
    chain.reverse();
    Ok(chain)
}

pub fn record_checkpoint(
    repo: &Path,
    rel_path: &str,
    drand: Option<DrandPulse>,
    rfc3161_tsr_b64: Option<String>,
) -> Result<Option<(String, Checkpoint)>> {
    let raw = fs::read(repo.join(rel_path))?;
    let text_sha256 = hex::encode(Sha256::digest(&raw));
    let char_count = String::from_utf8_lossy(&raw).chars().count();

    let ref_name = ref_name_for_file(rel_path);
    let parent_sha = get_ref(repo, &ref_name);
    // O(1): read only the single HEAD checkpoint blob rather than traversing the entire chain
    let prev_cp: Option<Checkpoint> = match &parent_sha {
        Some(sha) => run_git(&["cat-file", "-p", sha], repo, None)
            .ok()
            .and_then(|b| serde_json::from_slice::<Checkpoint>(&b).ok()),
        None => None,
    };

    if let Some(prev) = &prev_cp {
        if prev.text_sha256 == text_sha256 && drand.is_none() && rfc3161_tsr_b64.is_none() {
            return Ok(None);
        }
    }

    let (seq, prev_chain_hash, delta_added, delta_removed) = match &prev_cp {
        Some(prev) => {
            let added = char_count.saturating_sub(prev.char_count);
            let removed = prev.char_count.saturating_sub(char_count);
            (prev.seq + 1, Some(prev.chain_hash.as_str()), added, removed)
        }
        None => (0, None, char_count, 0),
    };

    let ts_ms = now_ms();
    let ts_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let drand_round = drand.as_ref().map(|d| d.round);
    let drand_randomness = drand.as_ref().map(|d| d.randomness.clone());
    let chain_hash = compute_chain_hash(
        prev_chain_hash,
        &text_sha256,
        ts_ms,
        drand_randomness.as_deref(),
    );

    let cp = Checkpoint {
        kind: "holograph-checkpoint/1".to_string(),
        seq,
        parent: parent_sha,
        ts_ms,
        ts_utc,
        text_sha256,
        char_count,
        delta_added,
        delta_removed,
        chain_hash,
        drand_round,
        drand_randomness,
        rfc3161_tsr_b64,
    };
    let sha = hash_object_write(repo, &serde_json::to_vec(&cp)?)?;
    run_git(&["update-ref", &ref_name, &sha], repo, None)?;
    Ok(Some((sha, cp)))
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
    let round = v["round"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing drand round"))?;
    let randomness = v["randomness"]
        .as_str()
        .ok_or_else(|| anyhow!("missing drand randomness"))?
        .to_string();
    Ok(DrandPulse { round, randomness })
}

pub fn verify_drand_round_online(round: u64, expected_randomness: &str) -> Result<bool> {
    let url = format!("https://api.drand.sh/public/{round}");
    let out = Command::new("curl")
        .args(["-sf", "--max-time", "6", &url])
        .output()
        .context("failed to run curl for drand round verification")?;
    if !out.status.success() || out.stdout.is_empty() {
        bail!("drand round {round} fetch failed");
    }
    let v: Value = serde_json::from_slice(&out.stdout)?;
    Ok(v["round"].as_u64() == Some(round)
        && v["randomness"].as_str() == Some(expected_randomness))
}

pub fn fetch_rfc3161_timestamp(digest_32: &[u8], tsa_url: &str) -> Result<String> {
    if digest_32.len() != 32 {
        bail!("expected 32-byte SHA-256 digest");
    }
    let mut req = Vec::with_capacity(59);
    req.extend_from_slice(&[
        0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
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
    if out.stdout.len() < 200 {
        bail!("RFC 3161 TSA returned rejection ({} bytes)", out.stdout.len());
    }
    Ok(B64.encode(&out.stdout))
}

fn skip_der_tag_len(der: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos + 2 > der.len() {
        return None;
    }
    let b = der[pos + 1];
    if b < 0x80 {
        Some((pos + 2, b as usize))
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > der.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | (der[pos + 2 + i] as usize);
        }
        Some((pos + 2 + n, len))
    }
}

fn extract_der_gen_time(der: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 17 <= der.len() {
        if der[i] == 0x18 {
            let len = der[i + 1] as usize;
            if (15..=24).contains(&len) && i + 2 + len <= der.len() {
                let slice = &der[i + 2..i + 2 + len];
                if slice.ends_with(b"Z") && slice.starts_with(b"20") {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        if s.len() >= 15 && s[..14].bytes().all(|c| c.is_ascii_digit()) {
                            return Some(format!(
                                "{}-{}-{}T{}:{}:{}Z",
                                &s[0..4], &s[4..6], &s[6..8], &s[8..10], &s[10..12], &s[12..14]
                            ));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn verify_rfc3161_cms_openssl(der: &[u8], expected_digest_32: &[u8]) -> Option<bool> {
    // Runs 100% offline against bundled FreeTSA Root CA + TSA cert via system openssl
    let pid = std::process::id();
    let ts = now_ms();
    let tmp = std::env::temp_dir().join(format!("holograph-tsa-{pid}-{ts}"));
    if fs::create_dir_all(&tmp).is_err() {
        return None;
    }
    let tsr_path = tmp.join("resp.tsr");
    let ca_path = tmp.join("ca.pem");
    let tsa_path = tmp.join("tsa.pem");
    let ok = (|| -> Option<bool> {
        fs::write(&tsr_path, der).ok()?;
        fs::write(&ca_path, FREETSA_CA_PEM).ok()?;
        fs::write(&tsa_path, FREETSA_TSA_PEM).ok()?;
        let digest_hex = hex::encode(expected_digest_32);
        let out = Command::new("openssl")
            .args([
                "ts",
                "-verify",
                "-digest",
                &digest_hex,
                "-in",
            ])
            .arg(&tsr_path)
            .arg("-CAfile")
            .arg(&ca_path)
            .arg("-untrusted")
            .arg(&tsa_path)
            .output()
            .ok()?;
        Some(out.status.success())
    })();
    let _ = fs::remove_dir_all(&tmp);
    ok
}

pub fn verify_rfc3161_token(tsa_b64: &str, expected_digest_32: &[u8]) -> Result<TsaVerification> {
    if expected_digest_32.len() != 32 {
        bail!("expected 32-byte SHA-256 digest");
    }
    let der = B64.decode(tsa_b64).context("invalid TSA token base64")?;
    if der.len() < 200 || der[0] != 0x30 {
        return Ok(TsaVerification {
            valid: false,
            status_granted: false,
            imprint_matched: false,
            cms_verified: Some(false),
            gen_time: None,
            size_bytes: der.len(),
        });
    }
    let status_granted = (|| -> Option<bool> {
        let (inner, _) = skip_der_tag_len(&der, 0)?;
        if der.get(inner) != Some(&0x30) {
            return Some(false);
        }
        let (st_inner, _) = skip_der_tag_len(&der, inner)?;
        if der.get(st_inner) == Some(&0x02) && der.get(st_inner + 1) == Some(&0x01) {
            let st_val = *der.get(st_inner + 2)?;
            return Some(st_val == 0 || st_val == 1);
        }
        Some(false)
    })()
    .unwrap_or(false);

    let mut pat_null = Vec::with_capacity(17 + 32);
    pat_null.extend_from_slice(&[
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
        0x04, 0x20,
    ]);
    pat_null.extend_from_slice(expected_digest_32);

    let mut pat_nonull = Vec::with_capacity(15 + 32);
    pat_nonull.extend_from_slice(&[
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20,
    ]);
    pat_nonull.extend_from_slice(expected_digest_32);

    let imprint_matched = der.windows(pat_null.len()).any(|w| w == pat_null.as_slice())
        || der.windows(pat_nonull.len()).any(|w| w == pat_nonull.as_slice());

    let cms_verified = if status_granted && imprint_matched {
        verify_rfc3161_cms_openssl(&der, expected_digest_32)
    } else {
        Some(false)
    };
    let gen_time = extract_der_gen_time(&der);
    let valid = status_granted && imprint_matched && cms_verified.unwrap_or(true);
    Ok(TsaVerification {
        valid,
        status_granted,
        imprint_matched,
        cms_verified,
        gen_time,
        size_bytes: der.len(),
    })
}

pub fn tsa_map_ref_for_file(rel_path: &str) -> String {
    let clean = rel_path.trim_matches('/').replace('\\', "/");
    format!("refs/compose-tsa/{clean}")
}

pub fn load_tsa_map(repo: &Path, rel_path: &str) -> BTreeMap<String, String> {
    match get_ref(repo, &tsa_map_ref_for_file(rel_path)) {
        Some(sha) => run_git(&["cat-file", "-p", &sha], repo, None)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, String>>(&b).ok())
            .unwrap_or_default(),
        None => BTreeMap::new(),
    }
}

pub fn save_tsa_for_chain_hash(
    repo: &Path,
    rel_path: &str,
    chain_hash: &str,
    tsr_b64: &str,
) -> Result<()> {
    let mut map = load_tsa_map(repo, rel_path);
    map.insert(chain_hash.to_string(), tsr_b64.to_string());
    let sha = hash_object_write(repo, &serde_json::to_vec(&map)?)?;
    run_git(&["update-ref", &tsa_map_ref_for_file(rel_path), &sha], repo, None)?;
    Ok(())
}

pub fn clear_tsa_map(repo: &Path, rel_path: &str) {
    let _ = run_git(&["update-ref", "-d", &tsa_map_ref_for_file(rel_path)], repo, None);
}

pub fn seal_file(
    repo: &Path,
    rel_path: &str,
    message: &str,
    author: &str,
    tsa_url: Option<&str>,
) -> Result<HolographProof> {
    let raw = fs::read(repo.join(rel_path))?;
    let text_utf8 = String::from_utf8_lossy(&raw).to_string();
    let raw_sha256 = hex::encode(Sha256::digest(&raw));
    let digest = norm::digest_markdown(&text_utf8);

    // Ensure current file state is captured as the final checkpoint (100% offline)
    record_checkpoint(repo, rel_path, None, None)?;
    let ref_name = ref_name_for_file(rel_path);
    let head_sha =
        get_ref(repo, &ref_name).ok_or_else(|| anyhow!("no compose chain for {rel_path}"))?;
    let mut chain = load_chain(repo, &head_sha)?;
    if chain.is_empty() {
        bail!("empty compose chain for {rel_path}");
    }

    // Merge any non-blocking background RFC 3161 TSA tokens recorded during `watch`
    let tsa_map = load_tsa_map(repo, rel_path);
    for (_, cp) in &mut chain {
        if cp.rfc3161_tsr_b64.is_none() {
            if let Some(tok) = tsa_map.get(&cp.chain_hash) {
                cp.rfc3161_tsr_b64 = Some(tok.clone());
            }
        }
    }

    // Optional RFC 3161 TSA anchor on final chain_hash (only when --timestamp is set)
    if let Some(url) = tsa_url {
        let final_hash = chain.last().unwrap().1.chain_hash.clone();
        let d = Sha256::digest(final_hash.as_bytes());
        let tsr_b64 = fetch_rfc3161_timestamp(&d, url)?;
        if let Some(last) = chain.last_mut() {
            last.1.rfc3161_tsr_b64 = Some(tsr_b64);
        }
    }

    let first_cp = &chain.first().unwrap().1;
    let last_cp = &chain.last().unwrap().1;
    let started_utc = first_cp.ts_utc.clone();
    let sealed_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let elapsed_secs = ((last_cp.ts_ms - first_cp.ts_ms).max(0)) / 1000;

    let mut drand_first: Option<u64> = None;
    let mut drand_last: Option<u64> = None;
    let mut checkpoints = Vec::with_capacity(chain.len());
    for (_, cp) in &chain {
        if let Some(r) = cp.drand_round {
            if let Some(prev) = drand_last {
                if r < prev {
                    bail!("non-monotonic drand round in chain: {r} < {prev}");
                }
            }
            if drand_first.is_none() {
                drand_first = Some(r);
            }
            drand_last = Some(r);
        }
        checkpoints.push(ProofCheckpoint {
            seq: cp.seq,
            chain_hash: cp.chain_hash.clone(),
            ts_utc: Some(cp.ts_utc.clone()),
            delta_added: Some(cp.delta_added),
            delta_removed: Some(cp.delta_removed),
            drand_round: cp.drand_round,
            drand_randomness: cp.drand_randomness.clone(),
            rfc3161_tsr_b64: cp.rfc3161_tsr_b64.clone(),
        });
    }

    let block_count = digest.block_hashes.len();
    let preimage = norm::signing_preimage(
        &raw_sha256,
        &digest.canonical_sha256,
        &digest.merkle_root,
        block_count,
        &last_cp.chain_hash,
        drand_first,
        drand_last,
        &sealed_utc,
    );
    let sk = load_signing_key(repo)?;
    let vk = sk.verifying_key();
    let sig: Signature = sk.sign(preimage.as_bytes());
    let sig_b64 = B64.encode(sig.to_bytes());
    let pk_bytes = vk.to_bytes();

    let cfg = load_compose_config(repo);
    let proof = HolographProof {
        spec: SPEC_VERSION.to_string(),
        author: ProofAuthor {
            name: author.to_string(),
            domain: cfg.domain,
            pubkey_id: pubkey_id_from_bytes(&pk_bytes),
            pubkey_ed25519: B64.encode(pk_bytes),
        },
        content: ProofContent {
            norm_version: norm::NORM_VERSION.to_string(),
            raw_sha256: raw_sha256.clone(),
            canonical_sha256: digest.canonical_sha256,
            merkle_root: digest.merkle_root,
            block_count,
            block_hashes: digest.block_hashes,
        },
        process: ProofProcess {
            started_utc,
            sealed_utc: sealed_utc.clone(),
            elapsed_secs,
            checkpoints,
        },
        signature: ProofSignature {
            alg: "Ed25519".to_string(),
            signed_preimage_version: norm::SIGN_PREIMAGE_VERSION.to_string(),
            sig_b64: sig_b64.clone(),
        },
    };

    let proof_sha = hash_object_write(repo, &serde_json::to_vec(&proof)?)?;
    run_git(&["add", rel_path], repo, None)?;
    let commit_msg = format!(
        "{message}\n\n\
        Holograph-Spec: {SPEC_VERSION}\n\
        Holograph-File: {rel_path}\n\
        Holograph-Chain-Root: {head_sha}\n\
        Holograph-Proof-Blob: {proof_sha}\n\
        Holograph-Raw-SHA256: {raw_sha256}\n\
        Holograph-Signature: {sig_b64}\n"
    );
    run_git(&["commit", "--allow-empty", "-m", &commit_msg], repo, None)?;
    // Preserve sealed chain under refs/compose-sealed/<commit> (safe from git gc) and reset working ref
    if let Ok(csha_bytes) = run_git(&["rev-parse", "HEAD"], repo, None) {
        let csha = String::from_utf8_lossy(&csha_bytes).trim().to_string();
        if !csha.is_empty() {
            let _ = run_git(
                &["update-ref", &format!("refs/compose-sealed/{csha}"), &head_sha],
                repo,
                None,
            );
        }
    }
    let _ = run_git(&["update-ref", "-d", &ref_name], repo, None);
    clear_tsa_map(repo, rel_path);
    Ok(proof)
}

pub fn parse_trailers(msg: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in msg.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            if k.starts_with("Holograph-") {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

pub fn verify_proof_struct(proof: &HolographProof, text_bytes: Option<&[u8]>) -> Result<Value> {
    let computed_id = pubkey_id_from_b64(&proof.author.pubkey_ed25519)?;
    let pubkey_id_ok = computed_id == proof.author.pubkey_id;

    let pk_raw = B64.decode(&proof.author.pubkey_ed25519)?;
    let pk_arr: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 pubkey length"))?;
    let vk = VerifyingKey::from_bytes(&pk_arr)?;

    let sig_raw = B64.decode(&proof.signature.sig_b64)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);

    // Recompute RFC 6962 Merkle root from declared block_hashes
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(proof.content.block_hashes.len());
    let mut hashes_well_formed = proof.content.block_count == proof.content.block_hashes.len();
    for h_hex in &proof.content.block_hashes {
        match hex::decode(h_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        {
            Some(arr) => leaves.push(arr),
            None => hashes_well_formed = false,
        }
    }
    let recomputed_merkle = hex::encode(norm::merkle_tree_hash(&leaves));
    let merkle_ok = hashes_well_formed && recomputed_merkle == proof.content.merkle_root;

    let last_chain = proof
        .process
        .checkpoints
        .last()
        .map(|c| c.chain_hash.as_str())
        .unwrap_or("");
    let mut drand_first: Option<u64> = None;
    let mut drand_last: Option<u64> = None;
    let mut drand_monotonic = true;
    let mut checkpoints_ordered = true;
    let mut prev_seq: Option<usize> = None;
    let mut prev_ts: Option<chrono::DateTime<chrono::FixedOffset>> = None;
    let sealed_dt = chrono::DateTime::parse_from_rfc3339(&proof.process.sealed_utc).ok();
    let mut tsa_ok = true;
    let mut tsa_times: Vec<String> = Vec::new();
    let mut anchored_checkpoints = 0usize;
    for cp in &proof.process.checkpoints {
        if let Some(ps) = prev_seq {
            if cp.seq <= ps {
                checkpoints_ordered = false;
            }
        }
        prev_seq = Some(cp.seq);
        if let Some(ts_str) = &cp.ts_utc {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts_str) {
                if let Some(pdt) = prev_ts {
                    if dt < pdt {
                        checkpoints_ordered = false;
                    }
                }
                if let Some(sdt) = sealed_dt {
                    if dt > sdt + chrono::Duration::seconds(5) {
                        checkpoints_ordered = false;
                    }
                }
                prev_ts = Some(dt);
            }
        }
        let mut has_anchor = false;
        if let Some(r) = cp.drand_round {
            has_anchor = true;
            if let Some(prev) = drand_last {
                if r < prev {
                    drand_monotonic = false;
                }
            }
            if drand_first.is_none() {
                drand_first = Some(r);
            }
            drand_last = Some(r);
        }
        if let Some(tsr) = &cp.rfc3161_tsr_b64 {
            has_anchor = true;
            let h = Sha256::digest(cp.chain_hash.as_bytes());
            match verify_rfc3161_token(tsr, &h) {
                Ok(r) if r.valid => {
                    if let Some(gt) = r.gen_time {
                        tsa_times.push(gt);
                    }
                }
                _ => tsa_ok = false,
            }
        }
        if has_anchor {
            anchored_checkpoints += 1;
        }
    }

    let preimage = norm::signing_preimage(
        &proof.content.raw_sha256,
        &proof.content.canonical_sha256,
        &proof.content.merkle_root,
        proof.content.block_count,
        last_chain,
        drand_first,
        drand_last,
        &proof.process.sealed_utc,
    );
    let sig_ok = vk.verify(preimage.as_bytes(), &sig).is_ok();

    let (match_level, raw_ok, canonical_ok, matched_blocks, total_blocks) = match text_bytes {
        Some(b) => {
            let raw_ok = hex::encode(Sha256::digest(b)) == proof.content.raw_sha256;
            let text_str = String::from_utf8_lossy(b);
            let doc_digest = norm::digest_markdown(&text_str);
            let canonical_ok = doc_digest.canonical_sha256 == proof.content.canonical_sha256;
            let doc_set: HashSet<&str> = doc_digest.block_hashes.iter().map(String::as_str).collect();
            let matched = proof
                .content
                .block_hashes
                .iter()
                .filter(|h| doc_set.contains(h.as_str()))
                .count();
            let total = proof.content.block_count;
            let level = if raw_ok {
                "exact"
            } else if canonical_ok {
                "canonical"
            } else if matched > 0 {
                "partial"
            } else {
                "mismatch"
            };
            (level, raw_ok, canonical_ok, matched, total)
        }
        None => ("proof_only", true, true, proof.content.block_count, proof.content.block_count),
    };

    let content_ok = matches!(match_level, "exact" | "canonical" | "proof_only");
    let total_checkpoints = proof.process.checkpoints.len();
    let has_offline_gap = anchored_checkpoints > 0 && anchored_checkpoints < total_checkpoints;
    let tsa_span_secs = match (tsa_times.first(), tsa_times.last()) {
        (Some(a), Some(b)) if a != b => {
            let pa = chrono::DateTime::parse_from_rfc3339(a).ok();
            let pb = chrono::DateTime::parse_from_rfc3339(b).ok();
            match (pa, pb) {
                (Some(ta), Some(tb)) => Some((tb - ta).num_seconds().max(0)),
                _ => None,
            }
        }
        _ => None,
    };
    // Verified drand span uses signed drand_first/drand_last (30s period on api.drand.sh default chain)
    let drand_span_secs = match (drand_first, drand_last) {
        (Some(a), Some(b)) if b >= a => Some(((b - a) as i64) * 30),
        _ => None,
    };
    let anchored_span_secs = match (tsa_span_secs, drand_span_secs) {
        (Some(t), Some(d)) => Some(t.max(d)),
        (Some(t), None) => Some(t),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };
    // For offline seals, derive elapsed from checkpoint timestamps (clamped to sealed_utc) rather than trusting raw elapsed_secs
    let derived_offline_elapsed = match (
        proof
            .process
            .checkpoints
            .first()
            .and_then(|c| c.ts_utc.as_deref())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()),
        proof
            .process
            .checkpoints
            .last()
            .and_then(|c| c.ts_utc.as_deref())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .or(sealed_dt),
    ) {
        (Some(a), Some(b)) => (b - a).num_seconds().max(0),
        _ => proof.process.elapsed_secs.max(0),
    };
    let effective_elapsed = anchored_span_secs.unwrap_or(derived_offline_elapsed);
    let single_shot = total_checkpoints <= 1
        || (total_checkpoints <= 2 && effective_elapsed < 10 && anchored_checkpoints == 0);
    let total_added: usize = proof
        .process
        .checkpoints
        .iter()
        .map(|c| c.delta_added.unwrap_or(0))
        .sum();
    let max_later_add: usize = proof
        .process
        .checkpoints
        .iter()
        .skip(1)
        .map(|c| c.delta_added.unwrap_or(0))
        .max()
        .unwrap_or(0);
    let bulk_insert = !single_shot && total_added >= 200 && max_later_add * 10 > total_added * 6;

    let fmt_span = |s: i64| -> String {
        if s >= 3600 {
            format!("{}h {}m", s / 3600, (s % 3600) / 60)
        } else if s >= 60 {
            format!("{}m", s / 60)
        } else {
            format!("{}s", s)
        }
    };

    let time_label = if single_shot {
        format!("Single-shot · {}", fmt_span(effective_elapsed))
    } else if anchored_checkpoints == 0 {
        format!(
            "Offline · {} ({} saves{})",
            fmt_span(effective_elapsed),
            total_checkpoints,
            if bulk_insert { ", bulk insert" } else { "" }
        )
    } else {
        let mut notes = vec![format!("{} saves", total_checkpoints)];
        if has_offline_gap {
            notes.push("offline gap".to_string());
        }
        if bulk_insert {
            notes.push("bulk insert".to_string());
        }
        format!(
            "UTC Sandwich · {} ({})",
            fmt_span(anchored_span_secs.unwrap_or(0)),
            notes.join(", ")
        )
    };

    Ok(serde_json::json!({
        "has_proof": true,
        "verified": sig_ok && merkle_ok && content_ok && pubkey_id_ok && drand_monotonic && checkpoints_ordered && tsa_ok,
        "match_level": match_level,
        "sig_ok": sig_ok,
        "merkle_ok": merkle_ok,
        "raw_ok": raw_ok,
        "canonical_ok": canonical_ok,
        "matched_blocks": matched_blocks,
        "total_blocks": total_blocks,
        "pubkey_id_ok": pubkey_id_ok,
        "computed_pubkey_id": computed_id,
        "drand_monotonic": drand_monotonic,
        "checkpoints_ordered": checkpoints_ordered,
        "drand_first": drand_first,
        "drand_last": drand_last,
        "tsa_ok": tsa_ok,
        "tsa_times": tsa_times,
        "time_summary": {
            "label": time_label,
            "elapsed_secs": effective_elapsed,
            "single_shot": single_shot,
            "bulk_insert": bulk_insert,
            "anchored_checkpoints": anchored_checkpoints,
            "total_checkpoints": total_checkpoints,
            "anchored_span_secs": anchored_span_secs,
            "has_offline_gap": has_offline_gap,
        },
        "proof": proof,
    }))
}

pub fn verify_commit(repo: &Path, commit_ref: &str) -> Result<Value> {
    let commit_sha = String::from_utf8_lossy(&run_git(&["rev-parse", commit_ref], repo, None)?)
        .trim()
        .to_string();
    let msg =
        String::from_utf8_lossy(&run_git(&["log", "-1", "--format=%B", &commit_sha], repo, None)?)
            .to_string();
    let t = parse_trailers(&msg);
    let rel_path = t
        .get("Holograph-File")
        .ok_or_else(|| anyhow!("missing Holograph-File trailer"))?;
    let blob_sha = t
        .get("Holograph-Proof-Blob")
        .ok_or_else(|| anyhow!("missing Holograph-Proof-Blob trailer"))?;
    let committed_bytes = run_git(&["show", &format!("{commit_sha}:{rel_path}")], repo, None)?;
    let proof_bytes = run_git(&["cat-file", "-p", blob_sha], repo, None)?;
    let proof: HolographProof = serde_json::from_slice(&proof_bytes)?;
    verify_proof_struct(&proof, Some(&committed_bytes))
}

pub fn export_proof_md(repo: &Path, commit_ref: &str) -> Result<String> {
    let commit_sha = String::from_utf8_lossy(&run_git(&["rev-parse", commit_ref], repo, None)?)
        .trim()
        .to_string();
    let msg =
        String::from_utf8_lossy(&run_git(&["log", "-1", "--format=%B", &commit_sha], repo, None)?)
            .to_string();
    let t = parse_trailers(&msg);
    let rel_path = t
        .get("Holograph-File")
        .ok_or_else(|| anyhow!("missing Holograph-File trailer"))?;
    let blob_sha = t
        .get("Holograph-Proof-Blob")
        .ok_or_else(|| anyhow!("missing Holograph-Proof-Blob trailer"))?;
    let committed_text =
        String::from_utf8(run_git(&["show", &format!("{commit_sha}:{rel_path}")], repo, None)?)?;
    let proof_bytes = run_git(&["cat-file", "-p", blob_sha], repo, None)?;
    let proof: HolographProof = serde_json::from_slice(&proof_bytes)?;
    let res = verify_proof_struct(&proof, Some(committed_text.as_bytes()))?;
    if res["verified"] != Value::Bool(true) {
        bail!("commit failed verification prior to export");
    }
    let json_pretty = serde_json::to_string_pretty(&proof)?;
    Ok(format!(
        "{committed_text}\n\n---\n<!-- {SPEC_VERSION}\n{json_pretty}\n-->\n"
    ))
}

pub fn verify_proof_md_content(content: &str) -> Result<Value> {
    let lf_marker = format!("\n\n---\n<!-- {SPEC_VERSION}\n");
    let crlf_marker = format!("\r\n\r\n---\r\n<!-- {SPEC_VERSION}\r\n");
    let (text_part, rest) = if let Some(pair) = content.split_once(&lf_marker) {
        pair
    } else if let Some(pair) = content.split_once(&crlf_marker) {
        pair
    } else {
        return Ok(serde_json::json!({ "has_proof": false }));
    };
    let json_str = rest
        .split("\r\n-->")
        .next()
        .unwrap_or("")
        .split("\n-->")
        .next()
        .unwrap_or("")
        .trim();
    let proof: HolographProof = serde_json::from_str(json_str)?;
    verify_proof_struct(&proof, Some(text_part.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_seal_export_and_verify() {
        let dir = std::env::temp_dir().join(format!("holograph-p1-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        init_repo(&dir, "alice", "alice@local").unwrap();
        run_git(&["config", "commit.gpgsign", "false"], &dir, None).unwrap();
        fs::write(dir.join("essay.md"), "First paragraph.\n").unwrap();
        record_checkpoint(&dir, "essay.md", None, None).unwrap();
        fs::write(dir.join("essay.md"), "First paragraph.\n\nSecond paragraph.\n").unwrap();
        let proof = seal_file(&dir, "essay.md", "Seal essay", "alice", None).unwrap();
        assert_eq!(proof.spec, SPEC_VERSION);
        assert_eq!(proof.signature.alg, "Ed25519");
        assert_eq!(proof.process.checkpoints.len(), 2);

        let v = verify_commit(&dir, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));

        let md = export_proof_md(&dir, "HEAD").unwrap();
        let v2 = verify_proof_md_content(&md).unwrap();
        assert_eq!(v2["verified"], Value::Bool(true));

        let spoofed = md.replace(&proof.author.pubkey_id, "sha256:0000");
        let v3 = verify_proof_md_content(&spoofed).unwrap();
        assert_eq!(v3["verified"], Value::Bool(false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_offline_gap_and_background_tsa_merge() {
        let dir = std::env::temp_dir().join(format!("holograph-p3-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        init_repo(&dir, "bob", "bob@local").unwrap();
        run_git(&["config", "commit.gpgsign", "false"], &dir, None).unwrap();

        // Checkpoint 0: anchored with drand
        fs::write(dir.join("draft.md"), "Opening line.\n").unwrap();
        let (_, cp0) = record_checkpoint(
            &dir,
            "draft.md",
            Some(DrandPulse {
                round: 5000,
                randomness: "aa".repeat(32),
            }),
            None,
        )
        .unwrap()
        .unwrap();

        // Confirm forged/unsigned DER TSA blob is rejected by offline FreeTSA CA verification
        let d0 = Sha256::digest(cp0.chain_hash.as_bytes());
        let mut fake_der = Vec::new();
        fake_der.extend_from_slice(&[0x30, 0x82, 0x01, 0x00]);
        fake_der.extend_from_slice(&[0x30, 0x03, 0x02, 0x01, 0x00]);
        fake_der.extend_from_slice(&[
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
            0x00, 0x04, 0x20,
        ]);
        fake_der.extend_from_slice(&d0);
        fake_der.extend_from_slice(&[0x18, 0x0f]);
        fake_der.extend_from_slice(b"20261223100000Z");
        fake_der.resize(260, 0x00);
        let forged_check = verify_rfc3161_token(&B64.encode(&fake_der), &d0).unwrap();
        assert_eq!(forged_check.cms_verified, Some(false));
        assert!(!forged_check.valid, "forged unsigned TSA blob must be rejected");

        // Checkpoint 1: offline save (simulates flight / flaky Wi-Fi)
        fs::write(dir.join("draft.md"), "Opening line.\n\nOffline middle paragraph.\n").unwrap();
        record_checkpoint(&dir, "draft.md", None, None).unwrap();

        // Checkpoint 2: back online with newer drand round
        fs::write(
            dir.join("draft.md"),
            "Opening line.\n\nOffline middle paragraph.\n\nClosing line.\n",
        )
        .unwrap();
        record_checkpoint(
            &dir,
            "draft.md",
            Some(DrandPulse {
                round: 5010,
                randomness: "bb".repeat(32),
            }),
            None,
        )
        .unwrap();

        // 100% offline seal succeeds cleanly across offline gap
        let proof = seal_file(&dir, "draft.md", "Seal with offline gap", "bob", None).unwrap();
        assert_eq!(proof.process.checkpoints.len(), 3);

        let v = verify_commit(&dir, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));
        assert_eq!(v["tsa_ok"], Value::Bool(true));
        assert_eq!(v["time_summary"]["has_offline_gap"], Value::Bool(true));
        assert_eq!(v["time_summary"]["anchored_checkpoints"], 2);
        assert_eq!(v["time_summary"]["total_checkpoints"], 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_openssh_ed25519_key_reuse_and_domain() {
        let dir = std::env::temp_dir().join(format!("holograph-ssh-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("test_id_ed25519");
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("ssh-keygen available");
        assert!(status.success());

        let pub_line = fs::read_to_string(dir.join("test_id_ed25519.pub")).unwrap();
        let pk_from_pub = parse_openssh_ed25519_pubkey(&pub_line).unwrap();

        let repo = dir.join("repo");
        let id = init_repo_with_options(
            &repo,
            "tom",
            "tom@sav.phd",
            Some(&key_path),
            Some("sav.phd"),
        )
        .unwrap();
        assert_eq!(id["domain"], "sav.phd");
        assert_eq!(id["pubkey_ed25519"], B64.encode(pk_from_pub));
        assert!(!repo.join(".git/compose/author.ed25519.sk").exists());

        run_git(&["config", "commit.gpgsign", "false"], &repo, None).unwrap();
        fs::write(repo.join("post.md"), "Signed with SSH Ed25519.\n").unwrap();
        let proof = seal_file(&repo, "post.md", "SSH seal", "tom", None).unwrap();
        assert_eq!(proof.author.domain.as_deref(), Some("sav.phd"));
        assert_eq!(proof.author.pubkey_ed25519, B64.encode(pk_from_pub));

        let v = verify_commit(&repo, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));

        // Bug 6 regression: sealing resets working ref so reusing filename starts fresh at seq=0
        fs::write(repo.join("post.md"), "Brand new essay.\n").unwrap();
        let (_, fresh_cp) = record_checkpoint(&repo, "post.md", None, None).unwrap().unwrap();
        assert_eq!(fresh_cp.seq, 0);

        // Bug 5 regression: Windows CRLF .proof.md still parses and verifies as Canonical Match
        let proof_lf = export_proof_md(&repo, "HEAD").unwrap();
        let proof_crlf = proof_lf.replace('\n', "\r\n");
        let v_crlf = verify_proof_md_content(&proof_crlf).unwrap();
        assert_eq!(v_crlf["has_proof"], Value::Bool(true));
        assert_eq!(v_crlf["verified"], Value::Bool(true));
        assert_eq!(v_crlf["match_level"], "canonical");

        let _ = fs::remove_dir_all(&dir);
    }
}
