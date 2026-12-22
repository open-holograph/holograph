use crate::core;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path as AxumPath, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Digest;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("../static/index.html");

#[derive(Clone)]
struct AppState {
    repo: PathBuf,
}

fn safe_filename(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    clean = clean.trim_matches('.').to_string();
    if clean.is_empty() {
        clean = "untitled.md".to_string();
    }
    if !clean.ends_with(".md") {
        clean.push_str(".md");
    }
    clean
}

fn get_author(headers: &HeaderMap, repo: &std::path::Path) -> String {
    headers
        .get("x-forwarded-preferred-username")
        .or_else(|| headers.get("x-forwarded-user"))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| core::default_author(repo))
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn get_config(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let has_auth = headers.contains_key("x-forwarded-preferred-username")
        || headers.contains_key("x-forwarded-user");
    let fp = core::key_fingerprint(&st.repo).unwrap_or_default();
    Json(json!({
        "auth_enabled": has_auth,
        "author": get_author(&headers, &st.repo),
        "fingerprint": fp,
    }))
}

async fn get_pubkey(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match core::export_identity_json(&st.repo, &get_author(&headers, &st.repo)) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

async fn list_docs(State(st): State<Arc<AppState>>) -> Json<Value> {
    let mut files: Vec<String> = fs::read_dir(&st.repo)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string())
            } else {
                None
            }
        })
        .collect();
    files.sort();
    Json(json!({ "files": files }))
}

async fn get_doc(State(st): State<Arc<AppState>>, AxumPath(filename): AxumPath<String>) -> Json<Value> {
    let fname = safe_filename(&filename);
    let fpath = st.repo.join(&fname);
    let abs_path = fs::canonicalize(&st.repo)
        .unwrap_or_else(|_| st.repo.clone())
        .join(&fname)
        .display()
        .to_string();
    let text = fs::read_to_string(&fpath).unwrap_or_default();
    let ref_name = core::ref_name_for_file(&fname);
    let head = core::get_ref(&st.repo, &ref_name);
    // Check if latest commit for this file has a valid seal
    let latest_seal = core::run_git(&["log", "-n", "1", "--format=%H", "--", &fname], &st.repo, None)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|sha| core::verify_commit(&st.repo, &sha).ok())
        .map(|(colophon, _)| {
            let matches_current = colophon.text_sha256 == hex::encode(sha2::Sha256::digest(text.as_bytes()));
            json!({
                "commit": colophon.commit,
                "matches_current": matches_current,
                "stats": colophon.stats,
                "fingerprint": colophon.fingerprint,
                "attestation": colophon.attestation,
            })
        });
    Json(json!({
        "file": fname,
        "abs_path": abs_path,
        "text": text,
        "chain_root": head,
        "latest_seal": latest_seal,
    }))
}

async fn ws_compose(
    ws: WebSocketUpgrade,
    State(st): State<Arc<AppState>>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    let fname = safe_filename(&filename);
    ws.on_upgrade(move |socket| handle_ws(socket, st, fname))
}

#[derive(Deserialize)]
struct WsMsg {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<core::Event>,
    #[serde(default)]
    drand: bool,
}

async fn handle_ws(mut socket: WebSocket, st: Arc<AppState>, fname: String) {
    let fpath = st.repo.join(&fname);
    if !fpath.exists() {
        let _ = fs::write(&fpath, "");
    }
    // Load initial buffer once on connect so incoming keystrokes apply in O(1) without replaying the entire chain
    let ref_name = core::ref_name_for_file(&fname);
    let mut live_buf = match core::get_ref(&st.repo, &ref_name) {
        Some(head) => core::load_chain(&st.repo, &head)
            .and_then(|c| core::replay_chain(&c))
            .map(|r| r.text)
            .unwrap_or_else(|_| fs::read_to_string(&fpath).unwrap_or_default()),
        None => fs::read_to_string(&fpath).unwrap_or_default(),
    };
    let mut last_drand: Option<std::time::Instant> = None;
    while let Some(Ok(msg)) = socket.recv().await {
        if let Message::Text(txt) = msg {
            if let Ok(parsed) = serde_json::from_str::<WsMsg>(&txt) {
                if parsed.kind == "chunk" && !parsed.events.is_empty() {
                    let should_fetch_drand = parsed.drand
                        && last_drand
                            .map(|t| t.elapsed().as_secs() >= 35)
                            .unwrap_or(true);
                    let pulse = if should_fetch_drand {
                        let p = tokio::task::spawn_blocking(core::fetch_drand_latest)
                            .await
                            .ok()
                            .and_then(|r| r.ok());
                        if p.is_some() {
                            last_drand = Some(std::time::Instant::now());
                        }
                        p
                    } else {
                        None
                    };
                    let drand_round = pulse.as_ref().map(|p| p.round);
                    core::apply_events(&mut live_buf, &parsed.events);
                    if let Ok(sha) = core::append_chunk(&st.repo, &fname, parsed.events, None, pulse) {
                        let _ = fs::write(&fpath, &live_buf);
                        let _ = socket
                            .send(Message::Text(
                                json!({"type": "ack", "chunk": sha, "drand_round": drand_round}).to_string(),
                            ))
                            .await;
                    }
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct SessionStartReq {
    #[serde(default)]
    use_drand: bool,
    webauthn_start: Option<core::WebAuthnProof>,
}

async fn start_session(
    State(st): State<Arc<AppState>>,
    AxumPath(filename): AxumPath<String>,
    Json(body): Json<SessionStartReq>,
) -> Response {
    let fname = safe_filename(&filename);
    let drand = if body.use_drand {
        core::fetch_drand_latest().ok()
    } else {
        None
    };
    let ss = core::SessionStart {
        drand: drand.clone(),
        webauthn_start: body.webauthn_start,
    };
    match core::save_session_start(&st.repo, &fname, &ss) {
        Ok(sha) => Json(json!({ "start_sha": sha, "drand": drand })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

async fn get_drand() -> Response {
    match core::fetch_drand_latest() {
        Ok(p) => Json(p).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct SealReq {
    message: Option<String>,
    #[serde(default)]
    timestamp: bool,
    webauthn: Option<core::WebAuthnProof>,
    platform_attest: Option<core::PlatformAttestation>,
}

async fn seal_doc(
    State(st): State<Arc<AppState>>,
    AxumPath(filename): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<SealReq>,
) -> Response {
    let fname = safe_filename(&filename);
    let msg = body.message.unwrap_or_else(|| format!("Seal {fname}"));
    let author = get_author(&headers, &st.repo);
    let tsa = if body.timestamp { Some("https://freetsa.org/tsr") } else { None };
    match core::seal_file(&st.repo, &fname, &msg, &author, tsa, body.webauthn, body.platform_attest) {
        Ok((colophon, replayed)) => Json(json!({
            "colophon": colophon,
            "seismograph_raw": replayed.seismograph_raw,
            "events": replayed.events,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ExportQuery {
    #[serde(default)]
    include_replay: bool,
}

async fn reset_to_sealed(
    State(st): State<Arc<AppState>>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    let fname = safe_filename(&filename);
    let sha = match core::run_git(&["log", "-n", "1", "--format=%H", "--", &fname], &st.repo, None) {
        Ok(b) => String::from_utf8_lossy(&b).trim().to_string(),
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    };
    if sha.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"detail": "No sealed commit found for this file"}))).into_response();
    }
    match core::verify_commit(&st.repo, &sha) {
        Ok((colophon, replayed)) => {
            let _ = fs::write(st.repo.join(&fname), &replayed.text);
            let ref_name = core::ref_name_for_file(&fname);
            let _ = core::run_git(&["update-ref", &ref_name, &colophon.chain_root], &st.repo, None);
            core::clear_session_refs(&st.repo, &fname);
            Json(json!({
                "file": fname,
                "text": replayed.text,
                "commit": colophon.commit,
                "chain_root": colophon.chain_root,
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

async fn export_seal(
    State(st): State<Arc<AppState>>,
    AxumPath(commit_sha): AxumPath<String>,
    Query(q): Query<ExportQuery>,
) -> Response {
    match core::export_proof_md(&st.repo, &commit_sha, q.include_replay) {
        Ok(md) => {
            let short = &commit_sha[..commit_sha.len().min(8)];
            (
                [
                    (header::CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{short}.proof.md\""),
                    ),
                ],
                md,
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct VerifyFileReq {
    content: String,
}

#[derive(Deserialize)]
struct UploadReq {
    content: String,
}

async fn upload_doc(
    State(st): State<Arc<AppState>>,
    AxumPath(filename): AxumPath<String>,
    Json(body): Json<UploadReq>,
) -> Response {
    let fname = safe_filename(&filename);
    let marker = format!("\n\n---\n<!-- {}\n", core::SPEC_VERSION);
    let clean_text = body.content.split(&marker).next().unwrap_or(&body.content);
    let fpath = st.repo.join(&fname);
    if let Err(e) = fs::write(&fpath, clean_text) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"detail": e.to_string()}))).into_response();
    }
    let _ = core::checkpoint_external(&st.repo, &fname, false);
    let abs_path = fs::canonicalize(&st.repo)
        .unwrap_or_else(|_| st.repo.clone())
        .join(&fname)
        .display()
        .to_string();
    Json(json!({ "file": fname, "abs_path": abs_path, "text": clean_text })).into_response()
}

async fn verify_uploaded_file(Json(body): Json<VerifyFileReq>) -> Response {
    match core::verify_proof_md_content(&body.content) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"detail": e.to_string()}))).into_response(),
    }
}

pub async fn serve(repo: PathBuf, host: &str, port: u16) -> anyhow::Result<()> {
    let author = core::default_author(&repo);
    let email = core::default_email(&repo);
    core::init_repo(&repo, &author, &email)?;
    let st = Arc::new(AppState { repo });

    let app = Router::new()
        .route("/", get(index))
        .route("/api/config", get(get_config))
        .route("/api/pubkey", get(get_pubkey))
        .route("/api/drand", get(get_drand))
        .route("/api/docs", get(list_docs))
        .route("/api/doc/:filename", get(get_doc))
        .route("/ws/compose/:filename", get(ws_compose))
        .route("/api/session-start/:filename", post(start_session))
        .route("/api/seal/:filename", post(seal_doc))
        .route("/api/reset/:filename", post(reset_to_sealed))
        .route("/api/export/:commit_sha", get(export_seal))
        .route("/api/upload/:filename", post(upload_doc))
        .route("/api/verify-file", post(verify_uploaded_file))
        .with_state(st);

    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let url = format!("http://{addr}");
    println!("git-holograph listening on {url}");
    if host == "127.0.0.1" || host == "localhost" {
        let _ = open::that(&url);
    }
    axum::serve(listener, app).await?;
    Ok(())
}
