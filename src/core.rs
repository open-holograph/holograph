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
            "passphrase-protected SSH key (cipher={}) is not supported directly; use an unencrypted Ed25519 SSH key or run `holograph init` without --ssh",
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
    }
    let has_name = Command::new("git")
        .args(["config", "user.name"])
        .current_dir(repo)
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    if !has_name {
        run_git(&["config", "user.name", author_name], repo, None)?;
    }
    let has_email = Command::new("git")
        .args(["config", "user.email"])
        .current_dir(repo)
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    if !has_email {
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

pub fn ensure_empty_tree(repo: &Path) -> Result<String> {
    let out = run_git(&["hash-object", "-t", "tree", "-w", "--stdin"], repo, Some(b""))?;
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

pub fn create_proof_tree(repo: &Path, proof_blob_sha: &str) -> Result<String> {
    let entry = format!("100644 blob {proof_blob_sha}\tproof.json\n");
    let out = run_git(&["mktree"], repo, Some(entry.as_bytes()))?;
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

pub fn commit_tree(
    repo: &Path,
    tree_sha: &str,
    parent_sha: Option<&str>,
    ts_utc: &str,
    author: &str,
    email: &str,
    message: &str,
) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("commit-tree").arg(tree_sha);
    if let Some(p) = parent_sha {
        cmd.arg("-p").arg(p);
    }
    cmd.current_dir(repo)
        .env("GIT_AUTHOR_NAME", author)
        .env("GIT_AUTHOR_EMAIL", email)
        .env("GIT_AUTHOR_DATE", ts_utc)
        .env("GIT_COMMITTER_NAME", author)
        .env("GIT_COMMITTER_EMAIL", email)
        .env("GIT_COMMITTER_DATE", ts_utc)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("failed to spawn git commit-tree")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(message.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "git commit-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn parse_checkpoint_object(obj_type: &str, bytes: &[u8]) -> Result<Checkpoint> {
    if obj_type == "blob" {
        return Ok(serde_json::from_slice(bytes)?);
    }
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        if let Some(json_str) = line.strip_prefix("Holograph-Checkpoint: ") {
            return Ok(serde_json::from_str(json_str.trim())?);
        }
    }
    bail!("commit object missing Holograph-Checkpoint trailer")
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
        let obj_type = parts[1].to_string();
        let size: usize = parts[2]
            .parse()
            .with_context(|| format!("invalid object size for {sha}"))?;
        let mut bytes = vec![0u8; size];
        reader.read_exact(&mut bytes)?;
        let mut nl = [0u8; 1];
        let _ = reader.read_exact(&mut nl);

        match parse_checkpoint_object(&obj_type, &bytes) {
            Ok(cp) => {
                cur = cp.parent.clone();
                chain.push((sha, cp));
            }
            Err(_) if !chain.is_empty() => {
                // Gracefully stop if an older legacy v0.1 blob sits beneath v1 checkpoints
                break;
            }
            Err(e) => return Err(e),
        }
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
    // O(1): inspect only the single HEAD checkpoint object (supports both commit and legacy blob)
    let (prev_cp, parent_is_commit) = match &parent_sha {
        Some(sha) => {
            let t = run_git(&["cat-file", "-t", sha], repo, None)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_default();
            let cp = run_git(&["cat-file", &t, sha], repo, None)
                .ok()
                .and_then(|b| parse_checkpoint_object(&t, &b).ok());
            (cp, t == "commit")
        }
        None => (None, false),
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

    let valid_parent_sha = if prev_cp.is_some() {
        parent_sha.clone()
    } else {
        None
    };

    let cp = Checkpoint {
        kind: "holograph-checkpoint/1".to_string(),
        seq,
        parent: valid_parent_sha.clone(),
        ts_ms,
        ts_utc: ts_utc.clone(),
        text_sha256,
        char_count,
        delta_added,
        delta_removed,
        chain_hash,
        drand_round,
        drand_randomness,
        rfc3161_tsr_b64,
    };

    // Write as an empty-tree Git commit (zero deleted draft text; native git log / GitHub graph support)
    let empty_tree = ensure_empty_tree(repo)?;
    let anchor_tag = match (cp.drand_round, cp.rfc3161_tsr_b64.is_some()) {
        (Some(r), true) => format!("  [drand#{r} · RFC 3161]"),
        (Some(r), false) => format!("  [drand#{r}]"),
        (None, true) => "  [RFC 3161]".to_string(),
        (None, false) => String::new(),
    };
    let cp_json = serde_json::to_string(&cp)?;
    let msg = format!(
        "#{seq}  +{delta_added} -{delta_removed} chars{anchor_tag}\n\n\
        Holograph-Checkpoint: {cp_json}\n"
    );
    let author = default_author(repo);
    let email = default_email(repo);
    let git_parent = if prev_cp.is_some() && parent_is_commit {
        valid_parent_sha.as_deref()
    } else {
        None
    };
    let sha = commit_tree(repo, &empty_tree, git_parent, &ts_utc, &author, &email, &msg)?;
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

    let proof_sha = hash_object_write(repo, &serde_json::to_vec_pretty(&proof)?)?;
    let proof_tree = create_proof_tree(repo, &proof_sha)?;
    let archive_msg = format!(
        "Seal {rel_path}  ({} saves · {}s{})\n\n\
        Holograph-File: {rel_path}\n\
        Holograph-Spec: {SPEC_VERSION}\n\
        Holograph-Raw-SHA256: {raw_sha256}\n",
        proof.process.checkpoints.len(),
        proof.process.elapsed_secs,
        if tsa_url.is_some() { " · RFC 3161" } else { "" }
    );
    let email = default_email(repo);
    let head_is_commit = run_git(&["cat-file", "-t", &head_sha], repo, None)
        .map(|b| String::from_utf8_lossy(&b).trim() == "commit")
        .unwrap_or(false);
    let archive_commit = commit_tree(
        repo,
        &proof_tree,
        if head_is_commit { Some(head_sha.as_str()) } else { None },
        &sealed_utc,
        author,
        &email,
        &archive_msg,
    )?;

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
    // Store archive commit (carrying proof.json + full checkpoint commit parent chain) under refs/compose-sealed/<commit>
    if let Ok(csha_bytes) = run_git(&["rev-parse", "HEAD"], repo, None) {
        let csha = String::from_utf8_lossy(&csha_bytes).trim().to_string();
        if !csha.is_empty() {
            let _ = run_git(
                &["update-ref", &format!("refs/compose-sealed/{csha}"), &archive_commit],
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

fn load_proof_for_commit(repo: &Path, commit_sha: &str, trailers: &BTreeMap<String, String>) -> Result<HolographProof> {
    // 1. Prefer refs/compose-sealed/<commit>:proof.json (works on fresh clones pushed to GitHub!)
    let sealed_spec = format!("refs/compose-sealed/{commit_sha}:proof.json");
    if let Ok(bytes) = run_git(&["show", &sealed_spec], repo, None) {
        if let Ok(p) = serde_json::from_slice::<HolographProof>(&bytes) {
            return Ok(p);
        }
    }
    // 2. Fallback to loose Holograph-Proof-Blob for legacy local commits
    let blob_sha = trailers
        .get("Holograph-Proof-Blob")
        .ok_or_else(|| anyhow!("missing Holograph-Proof-Blob trailer and refs/compose-sealed/{commit_sha}:proof.json"))?;
    let proof_bytes = run_git(&["cat-file", "-p", blob_sha], repo, None)?;
    Ok(serde_json::from_slice(&proof_bytes)?)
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
    let committed_bytes = run_git(&["show", &format!("{commit_sha}:{rel_path}")], repo, None)?;
    let proof = load_proof_for_commit(repo, &commit_sha, &t)?;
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
    let committed_text =
        String::from_utf8(run_git(&["show", &format!("{commit_sha}:{rel_path}")], repo, None)?)?;
    let proof = load_proof_for_commit(repo, &commit_sha, &t)?;
    let res = verify_proof_struct(&proof, Some(committed_text.as_bytes()))?;
    if res["verified"] != Value::Bool(true) {
        bail!("commit failed verification prior to export");
    }
    let json_pretty = serde_json::to_string_pretty(&proof)?;
    Ok(format!(
        "{committed_text}\n\n---\n<!-- {SPEC_VERSION}\n{json_pretty}\n-->\n"
    ))
}

fn render_sparkline(deltas: &[usize]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = deltas.iter().copied().max().unwrap_or(1).max(1);
    deltas
        .iter()
        .map(|&v| {
            let idx = ((v as f64 / max as f64) * 7.0).round() as usize;
            BARS[idx.min(7)]
        })
        .collect()
}

pub fn format_cadence_log(repo: &Path, target: &str) -> Result<String> {
    // 1. Check active drafting chain refs/compose/<target>
    let active_ref = ref_name_for_file(target);
    let (label, git_ref_display, head_sha) = if let Some(sha) = get_ref(repo, &active_ref) {
        (format!("{target} (drafting)"), active_ref, sha)
    } else {
        // 2. Otherwise resolve commit ref (e.g. HEAD) and inspect its sealed chain
        let commit_sha = String::from_utf8_lossy(&run_git(&["rev-parse", target], repo, None)?)
            .trim()
            .to_string();
        let sealed_ref = format!("refs/compose-sealed/{commit_sha}");
        let msg = String::from_utf8_lossy(&run_git(
            &["log", "-1", "--format=%B", &commit_sha],
            repo,
            None,
        )?)
        .to_string();
        let t = parse_trailers(&msg);
        let file = t
            .get("Holograph-File")
            .cloned()
            .unwrap_or_else(|| target.to_string());
        let chain_head = if let Some(arch_sha) = get_ref(repo, &sealed_ref) {
            // Archive commit's first parent is the final checkpoint commit
            run_git(&["rev-parse", "--verify", "--quiet", &format!("{arch_sha}^")], repo, None)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(arch_sha)
        } else {
            t.get("Holograph-Chain-Root")
                .cloned()
                .ok_or_else(|| anyhow!("no compose chain found for {target}"))?
        };
        (format!("{file} ({})", &commit_sha[..8]), sealed_ref, chain_head)
    };

    let chain = load_chain(repo, &head_sha)?;
    if chain.is_empty() {
        bail!("empty compose chain");
    }
    let elapsed_secs = ((chain.last().unwrap().1.ts_ms - chain.first().unwrap().1.ts_ms).max(0)) / 1000;
    let deltas: Vec<usize> = chain
        .iter()
        .map(|(_, c)| c.delta_added + c.delta_removed)
        .collect();
    let spark = render_sparkline(&deltas);

    let mut out = String::new();
    out.push_str(&format!(
        "{label} · {} checkpoints · {}s · cadence {spark}\n",
        chain.len(),
        elapsed_secs
    ));
    out.push_str(&format!("git log --graph --oneline {git_ref_display}\n\n"));
    for (sha, cp) in &chain {
        let mut tags = Vec::new();
        if let Some(r) = cp.drand_round {
            tags.push(format!("drand#{r}"));
        }
        if cp.rfc3161_tsr_b64.is_some() {
            tags.push("RFC 3161".to_string());
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!("  [{}]", tags.join(" · "))
        };
        out.push_str(&format!(
            "  {}  {}  #{:<3} +{} -{} chars{}\n",
            &sha[..8],
            cp.ts_utc,
            cp.seq,
            cp.delta_added,
            cp.delta_removed,
            tag_str
        ));
    }
    Ok(out)
}

pub fn parse_github_owner_repo(remote_url: &str) -> Option<(String, String)> {
    let u = remote_url.trim().trim_end_matches(".git");
    if let Some(rest) = u.strip_prefix("git@github.com:") {
        let (owner, repo) = rest.split_once('/')?;
        return Some((owner.to_string(), repo.to_string()));
    }
    if let Some(rest) = u
        .strip_prefix("https://github.com/")
        .or_else(|| u.strip_prefix("http://github.com/"))
        .or_else(|| u.strip_prefix("ssh://git@github.com/"))
    {
        let (owner, repo) = rest.split_once('/')?;
        return Some((owner.to_string(), repo.trim_end_matches('/').to_string()));
    }
    None
}

pub fn push_with_proofs(repo: &Path, remote: &str, set_url: Option<&str>) -> Result<Value> {
    if let Some(url) = set_url {
        let exists = Command::new("git")
            .args(["remote", "get-url", remote])
            .current_dir(repo)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            run_git(&["remote", "set-url", remote, url], repo, None)?;
        } else {
            run_git(&["remote", "add", remote, url], repo, None)?;
        }
    }

    let remote_url = String::from_utf8_lossy(&run_git(&["remote", "get-url", remote], repo, None)?)
        .trim()
        .to_string();
    let head_sha = String::from_utf8_lossy(&run_git(&["rev-parse", "HEAD"], repo, None)?)
        .trim()
        .to_string();
    let branch = String::from_utf8_lossy(&run_git(&["rev-parse", "--abbrev-ref", "HEAD"], repo, None)?)
        .trim()
        .to_string();

    // Push current branch
    run_git(&["push", remote, &branch], repo, None)?;

    // Push all refs/compose-sealed/* if any exist
    let sealed_refs = String::from_utf8_lossy(&run_git(
        &["for-each-ref", "--format=%(refname)", "refs/compose-sealed/"],
        repo,
        None,
    )?)
    .trim()
    .to_string();
    let pushed_sealed = if !sealed_refs.is_empty() {
        run_git(
            &["push", remote, "refs/compose-sealed/*:refs/compose-sealed/*"],
            repo,
            None,
        )?;
        true
    } else {
        false
    };

    let mut out = serde_json::json!({
        "remote": remote,
        "remote_url": remote_url,
        "branch": branch,
        "commit": head_sha,
        "pushed_sealed_refs": pushed_sealed,
    });

    if let Some((owner, rname)) = parse_github_owner_repo(&remote_url) {
        if get_ref(repo, &format!("refs/compose-sealed/{head_sha}")).is_some() {
            let graph_url = format!(
                "https://github.com/{owner}/{rname}/commits/refs/compose-sealed/{head_sha}"
            );
            let raw_proof_url = format!(
                "https://raw.githubusercontent.com/{owner}/{rname}/refs/compose-sealed/{head_sha}/proof.json"
            );
            let verifier_url = format!(
                "https://open-holograph.github.io/verify/#proof={}",
                raw_proof_url.replace(':', "%3A").replace('/', "%2F")
            );
            out["github_graph_url"] = Value::String(graph_url);
            out["raw_proof_url"] = Value::String(raw_proof_url);
            out["verifier_url"] = Value::String(verifier_url);
        }
    }
    Ok(out)
}

const HOOK_MARKER: &str = "# holograph-managed-hook";
const LEGACY_HOOK_MARKER: &str = "# git-holograph-managed-hook";

pub fn install_hooks(repo: &Path, force: bool) -> Result<()> {
    let hooks_dir = git_dir(repo)?.join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let prep = hooks_dir.join("prepare-commit-msg");
    let post = hooks_dir.join("post-commit");

    for p in [&prep, &post] {
        if p.exists() && !force {
            let cur = fs::read_to_string(p).unwrap_or_default();
            if !cur.contains(HOOK_MARKER) && !cur.contains(LEGACY_HOOK_MARKER) {
                bail!(
                    "existing non-holograph hook at {}; re-run with --force to replace",
                    p.display()
                );
            }
        }
    }

    let fallback_bin = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/").replace('\'', "'\\''"))
        .unwrap_or_default();
    let resolve_bin = if fallback_bin.is_empty() {
        "BIN=\"$(command -v holograph 2>/dev/null || true)\"".to_string()
    } else {
        format!(
            "BIN=\"$(command -v holograph 2>/dev/null || true)\"\n\
             if [ -z \"$BIN\" ] && [ -x '{fallback_bin}' ]; then BIN='{fallback_bin}'; fi"
        )
    };
    let prep_script = format!(
        "#!/bin/sh\n{HOOK_MARKER}\n\
         {resolve_bin}\n\
         if [ -n \"$BIN\" ]; then\n\
           \"$BIN\" _hook-prepare \"$1\" \"${{2:-}}\" || exit 1\n\
         fi\n"
    );
    let post_script = format!(
        "#!/bin/sh\n{HOOK_MARKER}\n\
         {resolve_bin}\n\
         if [ -n \"$BIN\" ]; then\n\
           \"$BIN\" _hook-post || true\n\
         fi\n"
    );
    fs::write(&prep, prep_script)?;
    fs::write(&post, post_script)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&prep, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&post, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

pub fn uninstall_hooks(repo: &Path) -> Result<()> {
    let hooks_dir = git_dir(repo)?.join("hooks");
    for name in ["prepare-commit-msg", "post-commit"] {
        let p = hooks_dir.join(name);
        if p.exists() {
            let cur = fs::read_to_string(&p).unwrap_or_default();
            if cur.contains(HOOK_MARKER) || cur.contains(LEGACY_HOOK_MARKER) {
                fs::remove_file(&p)?;
            }
        }
    }
    Ok(())
}

/// Called by `.git/hooks/prepare-commit-msg`: if a staged `.md` file has an active
/// `refs/compose/<file>` chain and the commit message does not already contain
/// `Holograph-Spec:`, sign the staged file, write the archive commit to
/// `refs/compose-pending/<file>`, and append `Holograph-*` trailers.
pub fn hook_prepare_commit_msg(repo: &Path, msg_file: &Path) -> Result<()> {
    let existing_msg = fs::read_to_string(msg_file).unwrap_or_default();
    if existing_msg.contains("Holograph-Spec:") {
        return Ok(());
    }
    let staged_out = run_git(&["diff", "--cached", "--name-only", "--diff-filter=ACM"], repo, None)?;
    let staged_files: Vec<String> = String::from_utf8_lossy(&staged_out)
        .lines()
        .map(str::trim)
        .filter(|l| l.ends_with(".md"))
        .map(String::from)
        .collect();

    // Seal the first staged .md file that has an active compose chain
    for rel_path in staged_files {
        let ref_name = ref_name_for_file(&rel_path);
        if get_ref(repo, &ref_name).is_none() {
            continue;
        }
        let raw = run_git(&["show", &format!(":{rel_path}")], repo, None)?;
        let text_utf8 = String::from_utf8_lossy(&raw).to_string();
        let raw_sha256 = hex::encode(Sha256::digest(&raw));
        let digest = norm::digest_markdown(&text_utf8);

        // Capture final staged state if working file matches staged content
        let _ = record_checkpoint(repo, &rel_path, None, None);
        let Some(head_sha) = get_ref(repo, &ref_name) else {
            continue;
        };
        let mut chain = load_chain(repo, &head_sha)?;
        if chain.is_empty() {
            continue;
        }
        let tsa_map = load_tsa_map(repo, &rel_path);
        for (_, cp) in &mut chain {
            if cp.rfc3161_tsr_b64.is_none() {
                if let Some(tok) = tsa_map.get(&cp.chain_hash) {
                    cp.rfc3161_tsr_b64 = Some(tok.clone());
                }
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
        let pk_bytes = sk.verifying_key().to_bytes();
        let sig_b64 = B64.encode(sk.sign(preimage.as_bytes()).to_bytes());
        let author = default_author(repo);
        let email = default_email(repo);
        let cfg = load_compose_config(repo);

        let proof = HolographProof {
            spec: SPEC_VERSION.to_string(),
            author: ProofAuthor {
                name: author.clone(),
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

        let proof_sha = hash_object_write(repo, &serde_json::to_vec_pretty(&proof)?)?;
        let proof_tree = create_proof_tree(repo, &proof_sha)?;
        let archive_msg = format!(
            "Seal {rel_path}  ({} saves · {}s)\n\n\
            Holograph-File: {rel_path}\n\
            Holograph-Spec: {SPEC_VERSION}\n\
            Holograph-Raw-SHA256: {raw_sha256}\n",
            proof.process.checkpoints.len(),
            proof.process.elapsed_secs
        );
        let head_is_commit = run_git(&["cat-file", "-t", &head_sha], repo, None)
            .map(|b| String::from_utf8_lossy(&b).trim() == "commit")
            .unwrap_or(false);
        let archive_commit = commit_tree(
            repo,
            &proof_tree,
            if head_is_commit { Some(head_sha.as_str()) } else { None },
            &sealed_utc,
            &author,
            &email,
            &archive_msg,
        )?;
        let pending_ref = format!("refs/compose-pending/{}", rel_path.trim_matches('/'));
        run_git(&["update-ref", &pending_ref, &archive_commit], repo, None)?;

        let trailers = format!(
            "Holograph-Spec: {SPEC_VERSION}\n\
            Holograph-File: {rel_path}\n\
            Holograph-Chain-Root: {head_sha}\n\
            Holograph-Proof-Blob: {proof_sha}\n\
            Holograph-Raw-SHA256: {raw_sha256}\n\
            Holograph-Signature: {sig_b64}\n"
        );
        // Insert trailers before any Git `#` comment lines so interactive `git commit` preserves them
        let mut body_lines: Vec<&str> = Vec::new();
        let mut comment_lines: Vec<&str> = Vec::new();
        let mut in_comments = false;
        for line in existing_msg.lines() {
            if !in_comments && line.starts_with('#') {
                in_comments = true;
            }
            if in_comments {
                comment_lines.push(line);
            } else {
                body_lines.push(line);
            }
        }
        let body = body_lines.join("\n");
        let body_trimmed = body.trim_end();
        let updated = if comment_lines.is_empty() {
            if body_trimmed.is_empty() {
                format!("\n{trailers}")
            } else {
                format!("{body_trimmed}\n\n{trailers}")
            }
        } else if body_trimmed.is_empty() {
            format!("\n{trailers}\n{}\n", comment_lines.join("\n"))
        } else {
            format!("{body_trimmed}\n\n{trailers}\n{}\n", comment_lines.join("\n"))
        };
        fs::write(msg_file, updated)?;
        break;
    }
    Ok(())
}

/// Called by `.git/hooks/post-commit`: moves `refs/compose-pending/<file>` to
/// `refs/compose-sealed/<HEAD>` when HEAD's `Holograph-File` matches, and cleans up.
pub fn hook_post_commit(repo: &Path) -> Result<()> {
    let out = run_git(
        &["for-each-ref", "--format=%(refname) %(objectname)", "refs/compose-pending/"],
        repo,
        None,
    )?;
    let lines: Vec<String> = String::from_utf8_lossy(&out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    if lines.is_empty() {
        return Ok(());
    }
    let head_sha = String::from_utf8_lossy(&run_git(&["rev-parse", "HEAD"], repo, None)?)
        .trim()
        .to_string();
    let head_msg =
        String::from_utf8_lossy(&run_git(&["log", "-1", "--format=%B", &head_sha], repo, None)?)
            .to_string();
    let head_file = parse_trailers(&head_msg).get("Holograph-File").cloned();
    for line in lines {
        if let Some((pending_ref, archive_sha)) = line.split_once(' ') {
            if let Some(rel_path) = pending_ref.strip_prefix("refs/compose-pending/") {
                if head_file.as_deref() == Some(rel_path) {
                    run_git(
                        &["update-ref", &format!("refs/compose-sealed/{head_sha}"), archive_sha],
                        repo,
                        None,
                    )?;
                    let _ = run_git(&["update-ref", "-d", &ref_name_for_file(rel_path)], repo, None);
                    clear_tsa_map(repo, rel_path);
                }
            }
            let _ = run_git(&["update-ref", "-d", pending_ref], repo, None);
        }
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn render_badge_svg(res: &Value, dark: bool) -> Result<String> {
    if res["has_proof"] != Value::Bool(true) {
        bail!("no holograph-proof-v1 block found");
    }
    let proof: HolographProof = serde_json::from_value(res["proof"].clone())?;
    let verified = res["verified"] == Value::Bool(true);
    let match_level = res["match_level"].as_str().unwrap_or("proof_only");
    let content_pill = if !verified {
        "Verification Failed"
    } else {
        match match_level {
            "exact" => "Exact Bytes",
            "canonical" => "Canonical Match",
            "partial" => "Partial Match",
            _ => "Verified Proof",
        }
    };
    let time_pill = res["time_summary"]["label"]
        .as_str()
        .unwrap_or("Offline Seal");
    let identity_pill = if let Some(dom) = proof.author.domain.as_deref().filter(|d| !d.is_empty()) {
        dom.to_string()
    } else {
        "Ed25519 Key".to_string()
    };

    let (bg, surface, border, ink, muted) = if dark {
        ("#111111", "#181818", "#333333", "#eeeeee", "#888888")
    } else {
        ("#f5f5f5", "#ffffff", "#d4d4d4", "#111111", "#666666")
    };

    let short_id = res["computed_pubkey_id"]
        .as_str()
        .unwrap_or(&proof.author.pubkey_id)
        .trim_start_matches("sha256:");
    let short_id = &short_id[..short_id.len().min(16)];
    let cps = &proof.process.checkpoints;
    let drand_first = res["drand_first"].as_u64();
    let drand_last = res["drand_last"].as_u64();
    let drand_str = match (drand_first, drand_last) {
        (Some(a), Some(b)) if b != a => format!("drand#{a}..{b} · "),
        (Some(a), _) => format!("drand#{a} · "),
        _ => String::new(),
    };

    // Build cadence seismograph bars (x: 16..504, y: 46..92, baseline y=88)
    let plot_x: f64 = 16.0;
    let plot_w: f64 = 488.0;
    let base_y: f64 = 88.0;
    let max_h: f64 = 32.0;
    let mut bars_svg = String::new();
    bars_svg.push_str(&format!(
        r#"  <rect x="16" y="46" width="488" height="48" fill="{bg}" stroke="{border}" stroke-width="1"/>"#
    ));
    bars_svg.push('\n');
    bars_svg.push_str(&format!(
        r#"  <line x1="22" y1="88" x2="498" y2="88" stroke="{border}" stroke-width="1"/>"#
    ));
    bars_svg.push('\n');

    if !cps.is_empty() {
        let view_start = cps.len().saturating_sub(48);
        let slice = &cps[view_start..];
        let deltas: Vec<usize> = slice
            .iter()
            .map(|c| (c.delta_added.unwrap_or(0) + c.delta_removed.unwrap_or(0)).max(1))
            .collect();
        let max_d = deltas.iter().copied().max().unwrap_or(1).max(1) as f64;
        let inner_x = plot_x + 8.0;
        let inner_w = plot_w - 16.0;
        let slot = inner_w / (slice.len() as f64);
        let bar_w = (slot * 0.65).clamp(3.0, 12.0);

        for (i, cp) in slice.iter().enumerate() {
            let h = ((deltas[i] as f64 / max_d) * max_h).max(4.0);
            let x = inner_x + (i as f64) * slot + (slot - bar_w) / 2.0;
            let y = base_y - h;
            let anchored = cp.drand_round.is_some() || cp.rfc3161_tsr_b64.is_some();
            let opacity = if anchored { "1" } else { "0.8" };
            bars_svg.push_str(&format!(
                r#"  <rect x="{x:.1}" y="{y:.1}" width="{bar_w:.1}" height="{h:.1}" fill="{ink}" opacity="{opacity}"/>"#
            ));
            bars_svg.push('\n');
            if anchored {
                let px = x + bar_w / 2.0 - 1.5;
                let py = (y - 6.0).max(49.0);
                bars_svg.push_str(&format!(
                    r#"  <rect x="{px:.1}" y="{py:.1}" width="3" height="3" fill="{ink}"/>"#
                ));
                bars_svg.push('\n');
            }
        }
    }

    let save_unit = if cps.len() == 1 { "save" } else { "saves" };
    let para_unit = if proof.content.block_count == 1 { "paragraph" } else { "paragraphs" };
    let left_meta = format!(
        "{} · {} · {} {} · {} {}",
        proof.author.name,
        short_id,
        cps.len(),
        save_unit,
        proof.content.block_count,
        para_unit
    );
    let right_meta = format!("{}{}", drand_str, proof.process.sealed_utc);
    let top_summary = format!("{}  ·  {}  ·  {}", content_pill, time_pill, identity_pill);

    Ok(format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="520" height="128" viewBox="0 0 520 128" role="img" aria-label="Holograph verification card for {author}">
  <rect x="0.5" y="0.5" width="519" height="127" fill="{surface}" stroke="{border}" stroke-width="1"/>
  <rect x="16" y="18" width="8" height="8" fill="{ink}"/>
  <text x="32" y="26" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="11.5" font-weight="600" fill="{ink}">{top_summary}</text>
  <text x="504" y="26" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" fill="{muted}">holograph-proof-v1</text>
{bars_svg}  <text x="16" y="114" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="10.5" fill="{muted}">{left_meta}</text>
  <text x="504" y="114" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" fill="{muted}">{right_meta}</text>
</svg>
"#,
        author = xml_escape(&proof.author.name),
        top_summary = xml_escape(&top_summary),
        left_meta = xml_escape(&left_meta),
        right_meta = xml_escape(&right_meta),
    ))
}

pub fn render_badge_svg_from_commit(repo: &Path, commit_ref: &str, dark: bool) -> Result<String> {
    let res = verify_commit(repo, commit_ref)?;
    render_badge_svg(&res, dark)
}

pub fn render_badge_svg_from_file(content: &str, dark: bool) -> Result<String> {
    let res = if content.trim_start().starts_with('{') {
        let proof: HolographProof = serde_json::from_str(content)?;
        verify_proof_struct(&proof, None)?
    } else {
        verify_proof_md_content(content)?
    };
    render_badge_svg(&res, dark)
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

    #[test]
    fn test_git_native_commits_log_fsck_and_remote_clone_verify() {
        let base = std::env::temp_dir().join(format!("holograph-v12-git-{}", now_ms()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("author");
        let bare = base.join("remote.git");
        let clone = base.join("reader");
        fs::create_dir_all(&bare).unwrap();

        run_git(&["init", "--bare"], &bare, None).unwrap();
        init_repo(&repo, "tom", "tom@sav.phd").unwrap();
        run_git(&["config", "commit.gpgsign", "false"], &repo, None).unwrap();

        // Draft across 3 checkpoints
        fs::write(repo.join("essay.md"), "First paragraph.\n").unwrap();
        record_checkpoint(&repo, "essay.md", None, None).unwrap();

        // Active drafting log works before seal
        let draft_log = format_cadence_log(&repo, "essay.md").unwrap();
        assert!(draft_log.contains("essay.md (drafting)"));
        assert!(draft_log.contains("#0"));

        fs::write(repo.join("essay.md"), "First paragraph.\n\nSecond paragraph.\n").unwrap();
        record_checkpoint(
            &repo,
            "essay.md",
            Some(DrandPulse {
                round: 7001,
                randomness: "cc".repeat(32),
            }),
            None,
        )
        .unwrap();

        fs::write(
            repo.join("essay.md"),
            "First paragraph.\n\nSecond paragraph.\n\nThird paragraph.\n",
        )
        .unwrap();
        seal_file(&repo, "essay.md", "Publish essay", "tom", None).unwrap();

        let head_sha = String::from_utf8_lossy(&run_git(&["rev-parse", "HEAD"], &repo, None).unwrap())
            .trim()
            .to_string();

        // Native `git log --oneline refs/compose-sealed/<HEAD>` shows Seal + #2, #1, #0
        let git_log = String::from_utf8_lossy(
            &run_git(
                &["log", "--oneline", &format!("refs/compose-sealed/{head_sha}")],
                &repo,
                None,
            )
            .unwrap(),
        )
        .to_string();
        assert!(git_log.contains("Seal essay.md"), "git log missing Seal commit: {git_log}");
        assert!(git_log.contains("#2"), "git log missing #2: {git_log}");
        assert!(git_log.contains("#1"), "git log missing #1: {git_log}");
        assert!(git_log.contains("drand#7001"), "git log missing drand#7001: {git_log}");
        assert!(git_log.contains("#0"), "git log missing #0: {git_log}");

        // `git fsck --full` passes cleanly with zero broken objects
        run_git(&["fsck", "--full"], &repo, None).unwrap();

        // Push branch + refs/compose-sealed/* to bare remote via push_with_proofs
        let bare_str = bare.to_string_lossy().to_string();
        let push_res = push_with_proofs(&repo, "origin", Some(&bare_str)).unwrap();
        assert_eq!(push_res["pushed_sealed_refs"], Value::Bool(true));

        // Clone fresh into reader/ and fetch refs/compose-sealed/*
        run_git(&["clone", &bare_str, &clone.to_string_lossy()], &base, None).unwrap();
        run_git(
            &["fetch", "origin", "refs/compose-sealed/*:refs/compose-sealed/*"],
            &clone,
            None,
        )
        .unwrap();

        // Verify HEAD + cadence log on fresh clone (no local .git/compose/ keys needed!)
        let v = verify_commit(&clone, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));
        assert_eq!(v["match_level"], "exact");

        let sealed_log = format_cadence_log(&clone, "HEAD").unwrap();
        assert!(sealed_log.contains("3 checkpoints"));
        assert!(sealed_log.contains("drand#7001"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parse_github_owner_repo() {
        assert_eq!(
            parse_github_owner_repo("git@github.com:open-holograph/holograph.git"),
            Some(("open-holograph".to_string(), "holograph".to_string()))
        );
        assert_eq!(
            parse_github_owner_repo("https://github.com/trsav/blog"),
            Some(("trsav".to_string(), "blog".to_string()))
        );
        assert_eq!(
            parse_github_owner_repo("https://gitlab.com/user/repo.git"),
            None
        );
    }

    #[test]
    fn test_hooks_auto_seal_and_uninstall() {
        let dir = std::env::temp_dir().join(format!("holograph-v12-hooks-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        init_repo(&dir, "tom", "tom@sav.phd").unwrap();
        run_git(&["config", "commit.gpgsign", "false"], &dir, None).unwrap();

        install_hooks(&dir, false).unwrap();
        assert!(dir.join(".git/hooks/prepare-commit-msg").exists());
        assert!(dir.join(".git/hooks/post-commit").exists());

        // Draft a watched file and stage it
        fs::write(dir.join("note.md"), "Paragraph one.\n").unwrap();
        record_checkpoint(&dir, "note.md", None, None).unwrap();
        fs::write(dir.join("note.md"), "Paragraph one.\n\nParagraph two.\n").unwrap();
        run_git(&["add", "note.md"], &dir, None).unwrap();

        // Simulate prepare-commit-msg with interactive `#` comments
        let msg_file = dir.join(".git/COMMIT_EDITMSG");
        fs::write(&msg_file, "Write note\n# Please enter the commit message\n").unwrap();
        hook_prepare_commit_msg(&dir, &msg_file).unwrap();

        let prepared = fs::read_to_string(&msg_file).unwrap();
        let trailer_pos = prepared.find("Holograph-Spec:").expect("trailer appended");
        let comment_pos = prepared.find("# Please enter").expect("comment preserved");
        assert!(trailer_pos < comment_pos, "trailers must appear before git comments");

        // Commit using prepared message (strip comments like git does) and run post-commit
        let clean_msg: String = prepared
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        run_git(&["-c", "core.hooksPath=/dev/null", "commit", "-m", &clean_msg], &dir, None).unwrap();
        hook_post_commit(&dir).unwrap();

        let head_sha = String::from_utf8_lossy(&run_git(&["rev-parse", "HEAD"], &dir, None).unwrap())
            .trim()
            .to_string();
        assert!(get_ref(&dir, &format!("refs/compose-sealed/{head_sha}")).is_some());
        assert!(get_ref(&dir, &ref_name_for_file("note.md")).is_none());

        let v = verify_commit(&dir, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));

        uninstall_hooks(&dir).unwrap();
        assert!(!dir.join(".git/hooks/prepare-commit-msg").exists());
        assert!(!dir.join(".git/hooks/post-commit").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_v01_blob_does_not_break_v1_checkpoint_or_seal() {
        let dir = std::env::temp_dir().join(format!("holograph-legacy-v01-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        init_repo(&dir, "tom", "tom@sav.phd").unwrap();
        run_git(&["config", "commit.gpgsign", "false"], &dir, None).unwrap();

        // Plant a legacy v0.1 compose-chunk blob at refs/compose/essay.md
        let legacy_blob = hash_object_write(
            &dir,
            br#"{"events":[],"parent":null,"server_ts_ms":1700000000000,"type":"compose-chunk/0.1"}"#,
        )
        .unwrap();
        run_git(&["update-ref", "refs/compose/essay.md", &legacy_blob], &dir, None).unwrap();

        fs::write(dir.join("essay.md"), "Fresh draft over legacy ref.\n").unwrap();
        let (_, cp) = record_checkpoint(&dir, "essay.md", None, None).unwrap().unwrap();
        assert_eq!(cp.seq, 0);
        assert!(cp.parent.is_none(), "must not chain onto legacy v0.1 blob");

        let proof = seal_file(&dir, "essay.md", "Seal cleanly", "tom", None).unwrap();
        assert_eq!(proof.process.checkpoints.len(), 1);
        let v = verify_commit(&dir, "HEAD").unwrap();
        assert_eq!(v["verified"], Value::Bool(true));

        // Verify static SVG card renders cleanly in light and dark modes
        let svg_light = render_badge_svg_from_commit(&dir, "HEAD", false).unwrap();
        assert!(svg_light.starts_with("<svg "));
        assert!(svg_light.contains("Exact Bytes"));
        assert!(svg_light.contains("holograph-proof-v1"));
        assert!(svg_light.contains("1 save"));
        let svg_dark = render_badge_svg_from_commit(&dir, "HEAD", true).unwrap();
        assert!(svg_dark.contains("#111111"));

        let _ = fs::remove_dir_all(&dir);
    }
}
