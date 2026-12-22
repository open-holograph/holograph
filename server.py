import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

import git_compose as gc

REPO_DIR = Path(os.environ.get("REPO_DIR", "/data/repo"))
app = FastAPI(title="git-compose")

gc.init_repo(REPO_DIR, author_name="tom", author_email="tom@tom")


def get_author(request: Request) -> str:
    return (
        request.headers.get("x-forwarded-preferred-username")
        or request.headers.get("x-forwarded-user")
        or "tom"
    )


def safe_filename(name: str) -> str:
    clean = "".join(c for c in name if c.isalnum() or c in ("-", "_", ".")).strip(".")
    if not clean:
        clean = "untitled.md"
    if not clean.endswith(".md"):
        clean += ".md"
    return clean


@app.get("/api/config")
def get_config(request: Request):
    has_auth = bool(
        request.headers.get("x-forwarded-preferred-username")
        or request.headers.get("x-forwarded-user")
    )
    return {
        "auth_enabled": has_auth,
        "author": get_author(request),
        "fingerprint": gc.key_fingerprint(REPO_DIR),
    }


@app.get("/api/pubkey")
def get_pubkey(request: Request):
    return gc.export_identity_json(REPO_DIR, author=get_author(request))


@app.get("/api/docs")
def list_docs():
    files = sorted(p.name for p in REPO_DIR.glob("*.md") if p.is_file())
    return {"files": files}


@app.get("/api/doc/{filename}")
def get_doc(filename: str):
    fname = safe_filename(filename)
    fpath = REPO_DIR / fname
    text = fpath.read_text(encoding="utf-8") if fpath.exists() else ""
    ref = gc.ref_name_for_file(fname)
    head_sha = gc.get_ref(REPO_DIR, ref)
    return {"file": fname, "text": text, "chain_root": head_sha}


@app.websocket("/ws/compose/{filename}")
async def ws_compose(websocket: WebSocket, filename: str):
    await websocket.accept()
    fname = safe_filename(filename)
    fpath = REPO_DIR / fname
    if not fpath.exists():
        fpath.write_text("", encoding="utf-8")

    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            if msg.get("type") == "chunk":
                events = msg.get("events", [])
                if events:
                    server_ts_ms = int(time.time() * 1000)
                    sha = gc.append_chunk(REPO_DIR, fname, events, server_ts_ms=server_ts_ms)
                    # Keep working file in sync with replayed chain
                    chain = gc.load_chain(REPO_DIR, sha)
                    replayed = gc.replay_chain(chain)
                    fpath.write_text(replayed["text"], encoding="utf-8")
                    await websocket.send_text(json.dumps({"type": "ack", "chunk": sha}))
    except WebSocketDisconnect:
        pass


@app.post("/api/seal/{filename}")
async def seal_doc(filename: str, request: Request):
    fname = safe_filename(filename)
    body = await request.json()
    message = body.get("message") or f"Seal {fname}"
    author = get_author(request)
    try:
        colophon = gc.seal_file(REPO_DIR, fname, message=message, author=author)
        chain = gc.load_chain(REPO_DIR, colophon["chain_root"])
        replayed = gc.replay_chain(chain)
        return {
            "colophon": colophon,
            "seismograph_raw": replayed["seismograph_raw"],
            "events": replayed["events"],
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/seals")
def list_seals():
    try:
        out = gc.run_git(["log", "-n", "20", "--format=%H%x1f%s%x1f%cI"], REPO_DIR).decode("utf-8")
    except Exception:
        return {"seals": []}
    seals = []
    for line in out.strip().splitlines():
        if not line:
            continue
        sha, subj, dt = line.split("\x1f", 2)
        try:
            v = gc.verify_commit(REPO_DIR, sha)
            v["subject"] = subj
            seals.append(v)
        except Exception:
            continue
    return {"seals": seals}


@app.get("/api/verify/{commit_sha}")
def verify_seal(commit_sha: str):
    try:
        v = gc.verify_commit(REPO_DIR, commit_sha)
        chain = gc.load_chain(REPO_DIR, v["chain_root"])
        replayed = gc.replay_chain(chain)
        return {
            "verified": v,
            "seismograph_raw": replayed["seismograph_raw"],
            "events": replayed["events"],
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/export/{commit_sha}")
def export_seal(commit_sha: str):
    try:
        md = gc.export_proof_md(REPO_DIR, commit_sha)
        return PlainTextResponse(
            md,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{commit_sha[:8]}.proof.md"'},
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/verify-file")
async def verify_uploaded_file(request: Request):
    import base64, hashlib, zlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    body = await request.json()
    content = body.get("content", "")
    marker = f"\n---\n<!-- {gc.SPEC_VERSION}\n"
    if marker not in content:
        return {"has_proof": False, "text": content}

    text_part, rest = content.split(marker, 1)
    json_str = rest.split("\n-->", 1)[0].strip()
    colophon = json.loads(json_str)

    actual_sha = hashlib.sha256(text_part.encode("utf-8")).hexdigest()
    text_ok = actual_sha == colophon.get("text_sha256")

    payload = {
        "version": colophon["version"],
        "file": colophon["file"],
        "author": colophon["author"],
        "attestation": colophon["attestation"],
        "created_at": colophon["created_at"],
        "stats": colophon["stats"],
        "seismograph": colophon["seismograph"],
        "text_sha256": colophon["text_sha256"],
        "chain_root": colophon["chain_root"],
    }
    sig_ok = False
    pq_ok = True
    payload_bytes = gc.canonical_json(payload)
    try:
        pub = serialization.load_pem_public_key(colophon["pubkey"].encode("utf-8"))
        pub.verify(
            base64.b64decode(colophon["signature"]),
            payload_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
        sig_ok = True
    except Exception:
        sig_ok = False

    if colophon.get("pq_signature") and colophon.get("pq_pubkey"):
        try:
            pq_pk_b64 = colophon["pq_pubkey"].split(":", 1)[-1]
            pq_pk = base64.b64decode(pq_pk_b64)
            pq_sig = base64.b64decode(colophon["pq_signature"])
            pq_ok = gc.ML_DSA_65.verify(pq_pk, payload_bytes, pq_sig)
        except Exception:
            pq_ok = False

    seismo_raw = []
    try:
        seismo_raw = json.loads(zlib.decompress(base64.b64decode(colophon["seismograph"])).decode("utf-8"))
    except Exception:
        pass

    events = []
    if colophon.get("events_gz"):
        try:
            events = json.loads(zlib.decompress(base64.b64decode(colophon["events_gz"])).decode("utf-8"))
        except Exception:
            pass

    return {
        "has_proof": True,
        "verified": text_ok and sig_ok and pq_ok,
        "text_ok": text_ok,
        "sig_ok": sig_ok,
        "pq_ok": pq_ok,
        "text": text_part,
        "colophon": colophon,
        "seismograph_raw": seismo_raw,
        "events": events,
    }


app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def index():
    return FileResponse("static/index.html")
