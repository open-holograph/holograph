mod core;
mod norm;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sha2::Digest;
use std::env;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "git-holograph",
    about = "Lean voluntary proof-of-composition colophon for human-authored prose"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize git-holograph Ed25519 keys in the current repository
    Init {
        #[arg(long)]
        author: Option<String>,
        /// Reuse an existing OpenSSH Ed25519 private key (defaults to ~/.ssh/id_ed25519)
        #[arg(long, num_args = 0..=1, default_missing_value = "~/.ssh/id_ed25519")]
        ssh: Option<String>,
        /// Bind author identity to a domain serving /.well-known/holograph.json
        #[arg(long)]
        domain: Option<String>,
    },
    /// Watch a Markdown file on disk from Vim, VS Code, Obsidian, or any editor
    Watch {
        file: String,
        /// Polling interval in milliseconds
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Anchor periodic checkpoints to drand + RFC 3161 TSA every N seconds (0 = offline)
        #[arg(long, default_value_t = 0)]
        anchor_secs: u64,
        #[arg(long, default_value = "https://freetsa.org/tsr")]
        tsa_url: String,
    },
    /// Seal a file and commit with a signed holograph-proof-v1 blob
    Seal {
        file: String,
        #[arg(short, long, default_value = "Sealed draft")]
        message: String,
        #[arg(long)]
        author: Option<String>,
        /// Anchor seal checkpoint to an external RFC 3161 TSA (opt-in)
        #[arg(long, default_value_t = false)]
        timestamp: bool,
        #[arg(long, default_value = "https://freetsa.org/tsr")]
        tsa_url: String,
    },
    /// Verify a sealed Git commit or standalone .proof.md file
    Verify {
        /// Git commit ref (e.g. HEAD) or path to a .proof.md file
        #[arg(default_value = "HEAD")]
        target: String,
        /// Optional author identity .json bundle to verify exact Ed25519 key match
        #[arg(long)]
        key: Option<PathBuf>,
        /// Verify author.domain against https://<domain>/.well-known/holograph.json (opt-in online)
        #[arg(long, default_value_t = false)]
        check_domain: bool,
        /// Verify Ed25519 signing key against https://github.com/<user>.keys (opt-in online)
        #[arg(long)]
        github: Option<String>,
        /// Verify drand beacon rounds against https://api.drand.sh/public/<round> (opt-in online)
        #[arg(long, default_value_t = false)]
        check_time: bool,
    },
    /// Export a self-contained .proof.md file
    Export {
        #[arg(default_value = "HEAD")]
        commit: String,
    },
    /// Render a static monochrome SVG colophon card (for Substack, Medium, GitHub READMEs)
    Badge {
        /// Git commit ref (e.g. HEAD) or path to a .proof.md / .json file
        #[arg(default_value = "HEAD")]
        target: String,
        /// Color theme: light (default) or dark
        #[arg(long, default_value = "light")]
        theme: String,
    },
    /// Export author Ed25519 public key bundle JSON
    Pubkey {
        #[arg(long)]
        author: Option<String>,
    },
    /// Record a single save-diff checkpoint into the chain
    Checkpoint {
        file: String,
        /// Embed a live League of Entropy drand randomness pulse (opt-in)
        #[arg(long, default_value_t = false)]
        drand: bool,
    },
    /// Show the drafting cadence timeline and Unicode sparkline for a file or sealed commit
    Log {
        /// Git commit ref (e.g. HEAD) or currently watched file path
        #[arg(default_value = "HEAD")]
        target: String,
    },
    /// Push the current branch and refs/compose-sealed/* to a Git remote (e.g. GitHub)
    Push {
        /// Remote name (defaults to origin)
        #[arg(default_value = "origin")]
        remote: String,
        /// Add or update the remote URL before pushing (e.g. git@github.com:user/repo.git)
        #[arg(long)]
        set_url: Option<String>,
    },
    /// Install or remove Git hooks that auto-seal watched Markdown files on `git commit`
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    #[command(name = "_hook-prepare", hide = true)]
    HookPrepare {
        msg_file: PathBuf,
        source: Option<String>,
    },
    #[command(name = "_hook-post", hide = true)]
    HookPost,
}

#[derive(Subcommand)]
enum HookAction {
    /// Install prepare-commit-msg and post-commit hooks in .git/hooks/
    Install {
        /// Overwrite existing non-holograph hooks
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Remove git-holograph managed hooks from .git/hooks/
    Uninstall,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cwd = env::current_dir()?;

    match cli.command {
        Commands::Init { author, ssh, domain } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let email = core::default_email(&cwd);
            let ssh_path = ssh.map(|p| {
                if let Some(rest) = p.strip_prefix("~/") {
                    let home = env::var("HOME")
                        .or_else(|_| env::var("USERPROFILE"))
                        .unwrap_or_else(|_| ".".to_string());
                    PathBuf::from(home).join(rest)
                } else {
                    PathBuf::from(p)
                }
            });
            let v = core::init_repo_with_options(
                &cwd,
                &name,
                &email,
                ssh_path.as_deref(),
                domain.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Watch {
            file,
            interval_ms,
            anchor_secs,
            tsa_url,
        } => {
            let name = core::default_author(&cwd);
            let email = core::default_email(&cwd);
            core::init_repo(&cwd, &name, &email)?;
            println!(
                "git-holograph watching {} (non-blocking local recording{}; Ctrl+C to stop)",
                file,
                if anchor_secs > 0 {
                    format!(", async drand/RFC 3161 anchor every {}s", anchor_secs)
                } else {
                    ", 100% offline".to_string()
                }
            );

            let git_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
            let anchor_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let last_anchor_ms = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));

            loop {
                if cwd.join(&file).exists() {
                    let recorded = {
                        let _guard = git_lock.lock().await;
                        core::record_checkpoint(&cwd, &file, None, None)
                    };
                    if let Ok(Some((sha, cp))) = recorded {
                        println!(
                            "  [{}] checkpoint #{} {} (+{} -{} chars)",
                            cp.ts_utc,
                            cp.seq,
                            &sha[..8],
                            cp.delta_added,
                            cp.delta_removed
                        );

                        // Trigger non-blocking background UTC anchoring if interval elapsed
                        let now = core::now_ms();
                        let prev_ms = last_anchor_ms.load(std::sync::atomic::Ordering::Relaxed);
                        let due = anchor_secs > 0
                            && (prev_ms == 0 || (now - prev_ms) >= (anchor_secs as i64) * 1000);
                        if due
                            && !anchor_in_flight.swap(true, std::sync::atomic::Ordering::SeqCst)
                        {
                            let repo_bg = cwd.clone();
                            let file_bg = file.clone();
                            let tsa_bg = tsa_url.clone();
                            let lock_bg = git_lock.clone();
                            let inflight_bg = anchor_in_flight.clone();
                            let last_ms_bg = last_anchor_ms.clone();

                            tokio::spawn(async move {
                                // 1. Fetch drand off the main loop (non-fatal on offline/timeout)
                                let drand_res =
                                    tokio::task::spawn_blocking(core::fetch_drand_latest).await;
                                let pulse = match drand_res {
                                    Ok(Ok(p)) => Some(p),
                                    Ok(Err(e)) => {
                                        eprintln!("  warn: drand unreachable ({e}); continuing offline");
                                        None
                                    }
                                    Err(e) => {
                                        eprintln!("  warn: drand task error ({e}); continuing offline");
                                        None
                                    }
                                };

                                // 2. Record drand-bound checkpoint under brief local lock
                                let target_chain_hash = if let Some(p) = pulse {
                                    let round = p.round;
                                    let _guard = lock_bg.lock().await;
                                    match core::record_checkpoint(&repo_bg, &file_bg, Some(p), None)
                                    {
                                        Ok(Some((asha, acp))) => {
                                            println!(
                                                "  [anchor] drand#{} bound into checkpoint #{} ({})",
                                                round,
                                                acp.seq,
                                                &asha[..8]
                                            );
                                            Some(acp.chain_hash)
                                        }
                                        _ => None,
                                    }
                                } else {
                                    // Even if drand failed, still attempt TSA on latest local chain_hash
                                    let _guard = lock_bg.lock().await;
                                    let rname = core::ref_name_for_file(&file_bg);
                                    core::get_ref(&repo_bg, &rname)
                                        .and_then(|h| core::load_chain(&repo_bg, &h).ok())
                                        .and_then(|c| c.into_iter().last().map(|(_, cp)| cp.chain_hash))
                                };

                                // 3. Fetch RFC 3161 TSA off the main loop (non-fatal on offline/timeout)
                                let mut anchored_any = false;
                                if let Some(ch) = target_chain_hash {
                                    let digest = sha2::Sha256::digest(ch.as_bytes()).to_vec();
                                    let url_clone = tsa_bg.clone();
                                    let tsa_res = tokio::task::spawn_blocking(move || {
                                        core::fetch_rfc3161_timestamp(&digest, &url_clone)
                                    })
                                    .await;
                                    match tsa_res {
                                        Ok(Ok(tsr_b64)) => {
                                            let _guard = lock_bg.lock().await;
                                            if core::save_tsa_for_chain_hash(
                                                &repo_bg, &file_bg, &ch, &tsr_b64,
                                            )
                                            .is_ok()
                                            {
                                                println!(
                                                    "  [anchor] RFC 3161 UTC timestamp recorded for {}",
                                                    &ch[..8]
                                                );
                                                anchored_any = true;
                                            }
                                        }
                                        Ok(Err(e)) => {
                                            eprintln!("  warn: RFC 3161 TSA unreachable ({e}); continuing offline");
                                        }
                                        Err(e) => {
                                            eprintln!("  warn: TSA task error ({e}); continuing offline");
                                        }
                                    }
                                }

                                // Always space out retries by anchor_secs so offline sessions never hammer the network
                                last_ms_bg.store(core::now_ms(), std::sync::atomic::Ordering::Relaxed);
                                let _ = anchored_any;
                                inflight_bg.store(false, std::sync::atomic::Ordering::SeqCst);
                            });
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
            }
        }
        Commands::Seal {
            file,
            message,
            author,
            timestamp,
            tsa_url,
        } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let tsa = if timestamp {
                Some(tsa_url.as_str())
            } else {
                None
            };
            let proof = core::seal_file(&cwd, &file, &message, &name, tsa)?;
            println!("{}", serde_json::to_string_pretty(&proof)?);
        }
        Commands::Verify {
            target,
            key,
            check_domain,
            github,
            check_time,
        } => {
            let target_path = PathBuf::from(&target);
            let mut res = if target_path.is_file() {
                let content = std::fs::read_to_string(&target_path)?;
                core::verify_proof_md_content(&content)?
            } else {
                core::verify_commit(&cwd, &target)?
            };
            if res["has_proof"] != serde_json::Value::Bool(true) {
                anyhow::bail!("no holograph-proof-v1 block found in {}", target);
            }
            let pk_b64 = res["proof"]["author"]["pubkey_ed25519"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let comp_id = res["computed_pubkey_id"].as_str().unwrap_or("").to_string();

            let mut identity_ok = true;
            if let Some(key_path) = key {
                let key_json: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&key_path)?)?;
                let pk_match = key_json["pubkey_ed25519"].as_str() == Some(pk_b64.as_str());
                let id_match = key_json["pubkey_id"].as_str() == Some(comp_id.as_str());
                identity_ok &= pk_match && id_match;
                res["identity_ok"] = serde_json::Value::Bool(pk_match && id_match);
            }
            if check_domain {
                if let Some(dom) = res["proof"]["author"]["domain"].as_str().map(str::to_string) {
                    let dom_ok = core::verify_domain_well_known(&dom, &pk_b64, &comp_id)?;
                    identity_ok &= dom_ok;
                    res["domain_verified"] = serde_json::Value::Bool(dom_ok);
                    res["verified_domain"] = serde_json::Value::String(dom);
                } else {
                    anyhow::bail!("--check-domain requested, but proof has no author.domain");
                }
            }
            if let Some(gh_user) = github {
                let gh_ok = core::verify_github_ssh_key(&gh_user, &pk_b64)?;
                identity_ok &= gh_ok;
                res["github_verified"] = serde_json::Value::Bool(gh_ok);
                res["github_user"] = serde_json::Value::String(gh_user);
            }
            let mut drand_online_ok = true;
            if check_time {
                if let Some(cps) = res["proof"]["process"]["checkpoints"].as_array() {
                    let drand_cps: Vec<(u64, String)> = cps
                        .iter()
                        .filter_map(|c| {
                            Some((
                                c["drand_round"].as_u64()?,
                                c["drand_randomness"].as_str()?.to_string(),
                            ))
                        })
                        .collect();
                    let mut checked = Vec::new();
                    if let Some((r, rand)) = drand_cps.first() {
                        let ok = core::verify_drand_round_online(*r, rand)?;
                        drand_online_ok &= ok;
                        checked.push(*r);
                    }
                    if let Some((r, rand)) = drand_cps.last() {
                        if !checked.contains(r) {
                            let ok = core::verify_drand_round_online(*r, rand)?;
                            drand_online_ok &= ok;
                        }
                    }
                    res["drand_online_verified"] = serde_json::Value::Bool(drand_online_ok);
                }
            }
            let overall =
                res["verified"] == serde_json::Value::Bool(true) && identity_ok && drand_online_ok;
            println!("{}", serde_json::to_string_pretty(&res)?);
            if !overall {
                anyhow::bail!("verification failed for {}", target);
            }
        }
        Commands::Export { commit } => {
            print!("{}", core::export_proof_md(&cwd, &commit)?);
        }
        Commands::Badge { target, theme } => {
            let target_path = PathBuf::from(&target);
            let dark = theme.eq_ignore_ascii_case("dark");
            let svg = if target_path.is_file() {
                let content = std::fs::read_to_string(&target_path)?;
                core::render_badge_svg_from_file(&content, dark)?
            } else {
                core::render_badge_svg_from_commit(&cwd, &target, dark)?
            };
            print!("{svg}");
        }
        Commands::Pubkey { author } => {
            let name = author.unwrap_or_else(|| core::default_author(&cwd));
            let v = core::export_identity_json(&cwd, &name)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Checkpoint { file, drand } => {
            let pulse = if drand {
                core::fetch_drand_latest().ok()
            } else {
                None
            };
            let rec = core::record_checkpoint(&cwd, &file, pulse, None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "checkpoint": rec.as_ref().map(|(s, _)| s),
                    "status": if rec.is_some() { "recorded" } else { "no_changes" }
                }))?
            );
        }
        Commands::Log { target } => {
            print!("{}", core::format_cadence_log(&cwd, &target)?);
        }
        Commands::Push { remote, set_url } => {
            let v = core::push_with_proofs(&cwd, &remote, set_url.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Commands::Hook { action } => match action {
            HookAction::Install { force } => {
                core::install_hooks(&cwd, force)?;
                println!("Installed git-holograph hooks (prepare-commit-msg, post-commit).");
            }
            HookAction::Uninstall => {
                core::uninstall_hooks(&cwd)?;
                println!("Removed git-holograph hooks.");
            }
        },
        Commands::HookPrepare { msg_file, source } => {
            if !matches!(source.as_deref(), Some("merge") | Some("squash")) {
                core::hook_prepare_commit_msg(&cwd, &msg_file)?;
            }
        }
        Commands::HookPost => {
            core::hook_post_commit(&cwd)?;
        }
    }
    Ok(())
}
