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
        #[arg(long, default_value = "tom")]
        author: String,
    },
    /// Seal a file and commit with hybrid post-quantum proof trailers
    Seal {
        file: String,
        #[arg(short, long, default_value = "Sealed draft")]
        message: String,
        #[arg(long, default_value = "tom")]
        author: String,
        /// Anchor seal hash to an external RFC 3161 Time Stamping Authority (opt-in)
        #[arg(long, default_value_t = false)]
        timestamp: bool,
        #[arg(long, default_value = "https://freetsa.org/tsr")]
        tsa_url: String,
        /// Optional JSON file containing an OS platform attestation (Apple App Attest / Android Play Integrity)
        #[arg(long)]
        platform_attest: Option<PathBuf>,
    },
    /// Verify a sealed Git commit
    Verify {
        #[arg(default_value = "HEAD")]
        commit: String,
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
        #[arg(long, default_value = "tom")]
        author: String,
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
            let v = core::init_repo(&cwd, &author, &format!("{author}@local"))?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Seal { file, message, author, timestamp, tsa_url, platform_attest } => {
            let tsa = if timestamp { Some(tsa_url.as_str()) } else { None };
            let pa = match platform_attest {
                Some(p) => Some(serde_json::from_str::<core::PlatformAttestation>(&std::fs::read_to_string(p)?)?),
                None => None,
            };
            let (colophon, _) = core::seal_file(&cwd, &file, &message, &author, tsa, None, pa)?;
            println!("{}", serde_json::to_string_pretty(&colophon)?);
        }
        Commands::Verify { commit } => {
            let (colophon, _) = core::verify_commit(&cwd, &commit)?;
            println!("{}", serde_json::to_string_pretty(&colophon)?);
        }
        Commands::Export { commit, include_replay } => {
            print!("{}", core::export_proof_md(&cwd, &commit, include_replay)?);
        }
        Commands::Pubkey { author } => {
            let v = core::export_identity_json(&cwd, &author)?;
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
            core::init_repo(&cwd, "tom", "tom@local")?;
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
