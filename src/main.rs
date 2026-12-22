mod core;
mod server;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::env;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "git-holograph", about = "Local software & hardware verification of written text via git")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize git-holograph keys in the current repository
    Init {
        #[arg(long)]
        author: Option<String>,
    },
    /// Seal a file and commit with hybrid post-quantum proof trailers
    Seal {
        file: String,
        #[arg(short, long, default_value = "Sealed draft")]
        message: String,
        #[arg(long)]
        author: Option<String>,
        /// Anchor seal hash to an external RFC 3161 Time Stamping Authority (opt-in)
        #[arg(long, default_value_t = false)]
        timestamp: bool,
        #[arg(long, default_value = "https://freetsa.org/tsr")]
        tsa_url: String,
        /// Optional JSON file containing an OS platform attestation (Apple App Attest / Android Play Integrity)
        #[arg(long)]
        platform_attest: Option<PathBuf>,
    },
    /// Verify a sealed Git commit or standalone .proof.md file
    Verify {
        /// Git commit ref (e.g. HEAD) or path to a .proof.md file
        #[arg(default_value = "HEAD")]
        target: String,
        /// Optional author public key .json bundle to verify exact key identity
        #[arg(long)]
        key: Option<PathBuf>,
        /// Optional expected author fingerprint (e.g. 71b2-c021-6f5b-2f88)
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Export a self-contained .proof.md file
    Export {
        #[arg(default_value = "HEAD")]
        commit: String,
        /// Include full keystroke replay (exposes deleted drafts)
        #[arg(long, default_value_t = false)]
        include_replay: bool,
    },
    /// Export author public key bundle JSON (for .well-known)
    Pubkey {
        #[arg(long)]
        author: Option<String>,
    },
    /// Record an honest external-edit checkpoint into the chain
    Checkpoint {
        file: String,
        /// Embed a live League of Entropy drand randomness pulse into this chunk (opt-in)
        #[arg(long, default_value_t = false)]
        drand: bool,
    },
    /// Watch a file on disk so you can write in Vim, VS Code, Obsidian, or any editor
    Watch {
        file: String,
        /// Polling interval in milliseconds
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Anchor intermediate chain roots to an RFC 3161 TSA every N seconds (0 = offline)
        #[arg(long, default_value_t = 0)]
        anchor_secs: u64,
        #[arg(long, default_value = "https://freetsa.org/tsr")]
        tsa_url: String,
    },
    /// Run the local writing editor
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8000)]
        port: u16,
        #[arg(long)]
        repo: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cwd = env::current_dir()?;

    match cli.command {
        Commands::Init { author } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let email = core::default_email(&cwd);
            let v = core::init_repo(&cwd, &name, &email)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Seal { file, message, author, timestamp, tsa_url, platform_attest } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let tsa = if timestamp { Some(tsa_url.as_str()) } else { None };
            let pa = match platform_attest {
                Some(p) => Some(serde_json::from_str::<core::PlatformAttestation>(&std::fs::read_to_string(p)?)?),
                None => None,
            };
            let (colophon, _) = core::seal_file(&cwd, &file, &message, &name, tsa, None, pa)?;
            println!("{}", serde_json::to_string_pretty(&colophon)?);
        }
        Commands::Verify { target, key, fingerprint } => {
            let target_path = PathBuf::from(&target);
            if target_path.is_file() {
                let content = std::fs::read_to_string(&target_path)?;
                let mut res = core::verify_proof_md_content(&content)?;
                if res["has_proof"] != serde_json::Value::Bool(true) {
                    anyhow::bail!("no git-holograph proof block found in {}", target);
                }
                let computed_fp = res["computed_fingerprint"].as_str().unwrap_or("").to_string();
                let mut identity_ok = true;
                if let Some(key_path) = key {
                    let key_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&key_path)?)?;
                    let pk_match = key_json["pubkey"].as_str().map(str::trim)
                        == res["colophon"]["pubkey"].as_str().map(str::trim);
                    let pq_match = key_json["pq_pubkey"].as_str() == res["colophon"]["pq_pubkey"].as_str();
                    let fp_match = key_json["fingerprint"].as_str() == Some(computed_fp.as_str());
                    identity_ok = pk_match && pq_match && fp_match;
                    res["identity_ok"] = serde_json::Value::Bool(identity_ok);
                } else if let Some(exp_fp) = fingerprint {
                    let clean = exp_fp.trim().trim_start_matches("fp:");
                    identity_ok = computed_fp == clean;
                    res["identity_ok"] = serde_json::Value::Bool(identity_ok);
                }
                let overall_ok = res["verified"] == serde_json::Value::Bool(true) && identity_ok;
                println!("{}", serde_json::to_string_pretty(&res)?);
                if !overall_ok {
                    anyhow::bail!("verification failed for {}", target);
                }
            } else {
                let (colophon, _) = core::verify_commit(&cwd, &target)?;
                if let Some(exp_fp) = fingerprint {
                    let clean = exp_fp.trim().trim_start_matches("fp:");
                    if colophon.fingerprint != clean {
                        anyhow::bail!("fingerprint mismatch: commit signed by {}, expected {}", colophon.fingerprint, clean);
                    }
                }
                println!("{}", serde_json::to_string_pretty(&colophon)?);
            }
        }
        Commands::Export { commit, include_replay } => {
            print!("{}", core::export_proof_md(&cwd, &commit, include_replay)?);
        }
        Commands::Pubkey { author } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let v = core::export_identity_json(&cwd, &name)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Checkpoint { file, drand } => {
            let sha = core::checkpoint_external(&cwd, &file, drand)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "checkpoint": sha,
                    "drand": drand,
                    "status": if sha.is_some() { "recorded" } else { "no_changes" }
                }))?
            );
        }
        Commands::Watch { file, interval_ms, anchor_secs, tsa_url } => {
            let name = core::default_author(&cwd);
            let email = core::default_email(&cwd);
            core::init_repo(&cwd, &name, &email)?;
            println!("git-holograph watching {} (edit in any editor; Ctrl+C to stop)", file);
            let mut last_anchor = std::time::Instant::now();
            let mut anchored_first = false;
            loop {
                if cwd.join(&file).exists() {
                    let due_anchor = anchor_secs > 0 && (!anchored_first || last_anchor.elapsed().as_secs() >= anchor_secs);
                    if let Ok(Some(sha)) = core::checkpoint_external(&cwd, &file, due_anchor) {
                        println!("  recorded chunk {}{}", &sha[..8], if due_anchor { " (+drand)" } else { "" });
                        if due_anchor {
                            match core::append_tsa_anchor(&cwd, &file, &sha, &tsa_url) {
                                Ok(_) => {
                                    println!("  anchored UTC timestamp via {} (chunk {})", tsa_url, &sha[..8]);
                                    anchored_first = true;
                                    last_anchor = std::time::Instant::now();
                                }
                                Err(e) => eprintln!("  TSA anchor skipped: {e}"),
                            }
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
            }
        }
        Commands::Serve { host, port, repo } => {
            let repo_dir = repo
                .or_else(|| env::var("REPO_DIR").ok().map(PathBuf::from))
                .unwrap_or(cwd);
            server::serve(repo_dir, &host, port).await?;
        }
    }
    Ok(())
}
