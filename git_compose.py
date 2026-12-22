#!/usr/bin/env python3
"""
git-compose: Proof-of-Composition Git extension.
Stores hash-chained keystroke chunks inside .git/objects/ under refs/compose/*,
seals drafts into Git commits with ECDSA signatures, and verifies composition offline.
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dilithium_py.ml_dsa import ML_DSA_65


SPEC_VERSION = "proof-of-composition/0.2-pq"


def run_git(args: List[str], cwd: Path, input_bytes: Optional[bytes] = None) -> bytes:
    proc = subprocess.run(
        ["git"] + args,
        cwd=str(cwd),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def git_dir(repo: Path) -> Path:
    out = run_git(["rev-parse", "--git-dir"], repo).decode().strip()
    p = Path(out)
    return p if p.is_absolute() else (repo / p).resolve()


def ref_name_for_file(rel_path: str) -> str:
    clean = rel_path.strip("/").replace("\\", "/")
    return f"refs/compose/{clean}"


def get_ref(repo: Path, ref: str) -> Optional[str]:
    proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", ref],
        cwd=str(repo),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.decode().strip()


def hash_object_write(repo: Path, data: bytes) -> str:
    return run_git(["hash-object", "-w", "--stdin"], repo, input_bytes=data).decode().strip()


def cat_object(repo: Path, sha: str) -> bytes:
    return run_git(["cat-file", "-p", sha], repo)


def ensure_keys(repo: Path) -> Tuple[Path, Path, Path, Path]:
    gdir = git_dir(repo)
    cdir = gdir / "compose"
    cdir.mkdir(parents=True, exist_ok=True)
    priv_path = cdir / "author.pem"
    pub_path = cdir / "author.pub.pem"
    pq_priv_path = cdir / "author.mldsa65.sk"
    pq_pub_path = cdir / "author.mldsa65.pk"

    if not priv_path.exists():
        priv = ec.generate_private_key(ec.SECP256R1())
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_path.write_bytes(priv_bytes)
        os.chmod(priv_path, 0o600)
        pub_path.write_bytes(pub_bytes)

    if not pq_priv_path.exists():
        pk, sk = ML_DSA_65.keygen()
        pq_priv_path.write_bytes(sk)
        os.chmod(pq_priv_path, 0o600)
        pq_pub_path.write_bytes(pk)

    return priv_path, pub_path, pq_priv_path, pq_pub_path


def load_private_key(repo: Path):
    priv_path, _, _, _ = ensure_keys(repo)
    return serialization.load_pem_private_key(priv_path.read_bytes(), password=None)


def load_public_key_pem(repo: Path) -> str:
    _, pub_path, _, _ = ensure_keys(repo)
    return pub_path.read_text().strip()


def load_pq_keys(repo: Path) -> Tuple[bytes, bytes]:
    _, _, pq_priv_path, pq_pub_path = ensure_keys(repo)
    return pq_priv_path.read_bytes(), pq_pub_path.read_bytes()


def key_fingerprint(repo: Path) -> str:
    pub_pem = load_public_key_pem(repo).encode("utf-8")
    _, pq_pk = load_pq_keys(repo)
    h = hashlib.sha256(pub_pem + pq_pk).hexdigest()[:16]
    return "-".join(h[i : i + 4] for i in range(0, 16, 4))


def export_identity_json(repo: Path, author: str = "tom") -> Dict[str, Any]:
    _, pq_pk = load_pq_keys(repo)
    return {
        "spec": SPEC_VERSION,
        "author": author,
        "fingerprint": key_fingerprint(repo),
        "pubkey": load_public_key_pem(repo),
        "pq_pubkey": f"ml-dsa-65:{base64.b64encode(pq_pk).decode('ascii')}",
    }


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def init_repo(repo: Path, author_name: str = "tom", author_email: str = "tom@tom") -> Dict[str, Any]:
    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        run_git(["init"], repo)
        run_git(["config", "user.name", author_name], repo)
        run_git(["config", "user.email", author_email], repo)
    ensure_keys(repo)
    return {"status": "initialized", "repo": str(repo), "pubkey": load_public_key_pem(repo)}


def append_chunk(repo: Path, rel_path: str, events: List[Dict[str, Any]], server_ts_ms: Optional[int] = None) -> str:
    ref = ref_name_for_file(rel_path)
    parent = get_ref(repo, ref)
    chunk = {
        "type": "compose-chunk/0.1",
        "parent": parent,
        "server_ts_ms": server_ts_ms if server_ts_ms is not None else int(time.time() * 1000),
        "events": events,
    }
    sha = hash_object_write(repo, canonical_json(chunk))
    run_git(["update-ref", ref, sha], repo)
    return sha


def load_chain(repo: Path, head_sha: str) -> List[Tuple[str, Dict[str, Any]]]:
    chain: List[Tuple[str, Dict[str, Any]]] = []
    cur: Optional[str] = head_sha
    seen = set()
    while cur:
        if cur in seen:
            raise ValueError(f"Cycle detected in compose chain at {cur}")
        seen.add(cur)
        obj = json.loads(cat_object(repo, cur).decode("utf-8"))
        if obj.get("type") != "compose-chunk/0.1":
            raise ValueError(f"Unexpected object type in chain: {obj.get('type')}")
        chain.append((cur, obj))
        cur = obj.get("parent")
    chain.reverse()
    return chain


def replay_chain(chain: List[Tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    buf = ""
    keystrokes = 0
    deletions = 0
    pastes = 0
    external_edits = 0
    dwell_times: List[int] = []
    first_ts: Optional[int] = None
    last_ts: Optional[int] = None
    # Seismograph: list of [dt_ms, op_code, dwell_ms] where op_code: 1=ins, -1=del, 2=paste, 3=ext
    seismograph: List[List[int]] = []
    all_events: List[Dict[str, Any]] = []

    for _, chunk in chain:
        cts = chunk.get("server_ts_ms", 0)
        if first_ts is None:
            first_ts = cts
        last_ts = cts
        for ev in chunk.get("events", []):
            op = ev.get("op")
            pos = int(ev.get("pos", len(buf)))
            dt = int(ev.get("dt_ms", 0))
            dwell = int(ev.get("dwell_ms", 0))
            if dwell > 0:
                dwell_times.append(dwell)
            if op == "ins":
                text = ev.get("text", "")
                buf = buf[:pos] + text + buf[pos:]
                keystrokes += len(text)
                seismograph.append([dt, 1, dwell])
            elif op == "paste":
                text = ev.get("text", "")
                buf = buf[:pos] + text + buf[pos:]
                pastes += 1
                seismograph.append([dt, 2, dwell])
            elif op == "ext":
                del_len = int(ev.get("del_len", 0))
                text = ev.get("text", "")
                buf = buf[:pos] + text + buf[pos + del_len :]
                external_edits += 1
                seismograph.append([dt, 3, 0])
            elif op == "del":
                length = int(ev.get("len", 1))
                buf = buf[:pos] + buf[pos + length :]
                deletions += length
                seismograph.append([dt, -1, dwell])
            all_events.append(ev)

    duration_ms = max(0, (last_ts - first_ts)) if (first_ts is not None and last_ts is not None) else 0
    sum_dt = sum(x[0] for x in seismograph)
    if sum_dt > duration_ms:
        duration_ms = sum_dt

    median_dwell_ms = sorted(dwell_times)[len(dwell_times) // 2] if dwell_times else 0
    seismo_b64 = base64.b64encode(zlib.compress(canonical_json(seismograph))).decode("ascii")
    return {
        "text": buf,
        "stats": {
            "keystrokes": keystrokes,
            "deletions": deletions,
            "pastes": pastes,
            "external_edits": external_edits,
            "median_dwell_ms": median_dwell_ms,
            "duration_ms": duration_ms,
        },
        "seismograph": seismo_b64,
        "seismograph_raw": seismograph,
        "events": all_events,
    }


def checkpoint_external(repo: Path, rel_path: str) -> Optional[str]:
    """Record an honest 'ext' diff checkpoint if file was edited outside git-compose."""
    file_path = repo / rel_path
    if not file_path.exists():
        raise FileNotFoundError(f"{file_path} does not exist")
    actual_text = file_path.read_text(encoding="utf-8")
    ref = ref_name_for_file(rel_path)
    head_sha = get_ref(repo, ref)
    prev_text = replay_chain(load_chain(repo, head_sha))["text"] if head_sha else ""
    if prev_text == actual_text:
        return None
    start = 0
    while start < len(prev_text) and start < len(actual_text) and prev_text[start] == actual_text[start]:
        start += 1
    end_prev, end_cur = len(prev_text), len(actual_text)
    while end_prev > start and end_cur > start and prev_text[end_prev - 1] == actual_text[end_cur - 1]:
        end_prev -= 1
        end_cur -= 1
    ev = {
        "op": "ext",
        "pos": start,
        "del_len": end_prev - start,
        "text": actual_text[start:end_cur],
        "dt_ms": 0,
    }
    return append_chunk(repo, rel_path, [ev])


def seal_file(
    repo: Path,
    rel_path: str,
    message: str,
    author: str = "tom",
    attestation: str = "local:ecdsa-p256+ml-dsa-65",
) -> Dict[str, Any]:
    file_path = repo / rel_path
    if not file_path.exists():
        raise FileNotFoundError(f"{file_path} does not exist")

    ref = ref_name_for_file(rel_path)
    head_sha = get_ref(repo, ref)
    if not head_sha:
        raise ValueError(f"No compose chain found for {rel_path}")

    chain = load_chain(repo, head_sha)
    replayed = replay_chain(chain)
    actual_text = file_path.read_text(encoding="utf-8")

    if replayed["text"] != actual_text:
        raise ValueError(
            f"Chain replay mismatch! Replayed {len(replayed['text'])} chars vs file {len(actual_text)} chars."
        )

    text_sha256 = hashlib.sha256(actual_text.encode("utf-8")).hexdigest()
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    payload = {
        "version": SPEC_VERSION,
        "file": rel_path,
        "author": author,
        "attestation": attestation,
        "created_at": created_at,
        "stats": replayed["stats"],
        "seismograph": replayed["seismograph"],
        "text_sha256": text_sha256,
        "chain_root": head_sha,
    }

    payload_bytes = canonical_json(payload)
    priv = load_private_key(repo)
    sig_bytes = priv.sign(payload_bytes, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    pq_sk, pq_pk = load_pq_keys(repo)
    pq_sig_bytes = ML_DSA_65.sign(pq_sk, payload_bytes)
    pq_sig_b64 = base64.b64encode(pq_sig_bytes).decode("ascii")
    pq_pk_b64 = base64.b64encode(pq_pk).decode("ascii")

    colophon = dict(payload)
    colophon["fingerprint"] = key_fingerprint(repo)
    colophon["pubkey"] = load_public_key_pem(repo)
    colophon["pq_pubkey"] = f"ml-dsa-65:{pq_pk_b64}"
    colophon["signature"] = sig_b64
    colophon["pq_signature"] = pq_sig_b64

    # Stage file and commit with structured Git trailers
    run_git(["add", rel_path], repo)
    stats = replayed["stats"]
    commit_msg = (
        f"{message}\n\n"
        f"Compose-Spec: {SPEC_VERSION}\n"
        f"Compose-File: {rel_path}\n"
        f"Compose-Author: {author}\n"
        f"Compose-Attestation: {attestation}\n"
        f"Compose-Chain-Root: {head_sha}\n"
        f"Compose-Text-SHA256: {text_sha256}\n"
        f"Compose-Stats: keystrokes={stats['keystrokes']} deletions={stats['deletions']} "
        f"pastes={stats['pastes']} duration_ms={stats['duration_ms']}\n"
        f"Compose-Created-At: {created_at}\n"
        f"Compose-Seismograph: {replayed['seismograph']}\n"
        f"Compose-Signature: {sig_b64}\n"
        f"Compose-PQ-Signature: {pq_sig_b64}\n"
    )
    run_git(["commit", "--allow-empty", "-m", commit_msg], repo)
    commit_sha = run_git(["rev-parse", "HEAD"], repo).decode().strip()
    colophon["commit"] = commit_sha
    return colophon


def parse_trailers(commit_msg: str) -> Dict[str, str]:
    trailers: Dict[str, str] = {}
    for line in commit_msg.splitlines():
        if line.startswith("Compose-") and ": " in line:
            k, v = line.split(": ", 1)
            trailers[k.strip()] = v.strip()
    return trailers


def verify_commit(repo: Path, commit_ref: str = "HEAD") -> Dict[str, Any]:
    commit_sha = run_git(["rev-parse", commit_ref], repo).decode().strip()
    commit_msg = run_git(["log", "-1", "--format=%B", commit_sha], repo).decode("utf-8")
    t = parse_trailers(commit_msg)
    if "Compose-Chain-Root" not in t:
        raise ValueError(f"Commit {commit_sha} has no Compose-Chain-Root trailer")

    rel_path = t["Compose-File"]
    committed_text = run_git(["show", f"{commit_sha}:{rel_path}"], repo).decode("utf-8")
    actual_sha256 = hashlib.sha256(committed_text.encode("utf-8")).hexdigest()
    if actual_sha256 != t["Compose-Text-SHA256"]:
        raise ValueError("Committed file SHA-256 does not match Compose-Text-SHA256")

    chain = load_chain(repo, t["Compose-Chain-Root"])
    replayed = replay_chain(chain)
    if replayed["text"] != committed_text:
        raise ValueError("Replayed keystroke chain does not match committed file")

    stats = replayed["stats"]
    payload = {
        "version": t["Compose-Spec"],
        "file": rel_path,
        "author": t["Compose-Author"],
        "attestation": t["Compose-Attestation"],
        "created_at": t["Compose-Created-At"],
        "stats": stats,
        "seismograph": t["Compose-Seismograph"],
        "text_sha256": t["Compose-Text-SHA256"],
        "chain_root": t["Compose-Chain-Root"],
    }

    payload_bytes = canonical_json(payload)
    pub_pem = load_public_key_pem(repo).encode("utf-8")
    pub = serialization.load_pem_public_key(pub_pem)
    sig_bytes = base64.b64decode(t["Compose-Signature"])
    pub.verify(sig_bytes, payload_bytes, ec.ECDSA(hashes.SHA256()))

    if "Compose-PQ-Signature" in t:
        _, pq_pk = load_pq_keys(repo)
        pq_sig = base64.b64decode(t["Compose-PQ-Signature"])
        if not ML_DSA_65.verify(pq_pk, payload_bytes, pq_sig):
            raise ValueError("Post-quantum ML-DSA-65 signature verification failed")

    return {
        "verified": True,
        "commit": commit_sha,
        "file": rel_path,
        "author": t["Compose-Author"],
        "attestation": t["Compose-Attestation"],
        "created_at": t["Compose-Created-At"],
        "stats": stats,
        "chain_root": t["Compose-Chain-Root"],
        "text_sha256": t["Compose-Text-SHA256"],
    }


def export_proof_md(repo: Path, commit_ref: str = "HEAD") -> str:
    v = verify_commit(repo, commit_ref)
    commit_msg = run_git(["log", "-1", "--format=%B", v["commit"]], repo).decode("utf-8")
    t = parse_trailers(commit_msg)
    committed_text = run_git(["show", f"{v['commit']}:{v['file']}"], repo).decode("utf-8")

    _, pq_pk = load_pq_keys(repo)
    chain = load_chain(repo, v["chain_root"])
    replayed = replay_chain(chain)
    events_gz = base64.b64encode(zlib.compress(canonical_json(replayed["events"]))).decode("ascii")
    colophon = {
        "version": t["Compose-Spec"],
        "commit": v["commit"],
        "file": v["file"],
        "author": v["author"],
        "fingerprint": key_fingerprint(repo),
        "attestation": v["attestation"],
        "pubkey": load_public_key_pem(repo),
        "pq_pubkey": f"ml-dsa-65:{base64.b64encode(pq_pk).decode('ascii')}",
        "created_at": v["created_at"],
        "stats": v["stats"],
        "seismograph": t["Compose-Seismograph"],
        "events_gz": events_gz,
        "text_sha256": v["text_sha256"],
        "chain_root": v["chain_root"],
        "signature": t["Compose-Signature"],
        "pq_signature": t.get("Compose-PQ-Signature", ""),
    }
    return f"{committed_text.rstrip()}\n\n---\n<!-- {SPEC_VERSION}\n{json.dumps(colophon, indent=2)}\n-->\n"


def main():
    parser = argparse.ArgumentParser(prog="git compose", description="Proof-of-Composition Git extension")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize git-compose keys in repo")
    p_init.add_argument("--author", default="tom")

    p_seal = sub.add_parser("seal", help="Seal file and commit with proof trailers")
    p_seal.add_argument("file")
    p_seal.add_argument("-m", "--message", default="Sealed draft")
    p_seal.add_argument("--author", default="tom")

    p_ver = sub.add_parser("verify", help="Verify a sealed commit")
    p_ver.add_argument("commit", nargs="?", default="HEAD")

    p_exp = sub.add_parser("export", help="Export cleartext-signed .proof.md")
    p_exp.add_argument("commit", nargs="?", default="HEAD")

    p_pub = sub.add_parser("pubkey", help="Export public key identity JSON (for .well-known)")
    p_pub.add_argument("--author", default="tom")

    p_chk = sub.add_parser("checkpoint", help="Record an honest external-edit checkpoint")
    p_chk.add_argument("file")

    p_srv = sub.add_parser("serve", help="Run the local writing editor")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args()
    repo = Path.cwd()

    if args.cmd == "init":
        print(json.dumps(init_repo(repo, author_name=args.author), indent=2))
    elif args.cmd == "seal":
        print(json.dumps(seal_file(repo, args.file, args.message, author=args.author), indent=2))
    elif args.cmd == "verify":
        print(json.dumps(verify_commit(repo, args.commit), indent=2))
    elif args.cmd == "export":
        print(export_proof_md(repo, args.commit))
    elif args.cmd == "pubkey":
        print(json.dumps(export_identity_json(repo, author=args.author), indent=2))
    elif args.cmd == "checkpoint":
        sha = checkpoint_external(repo, args.file)
        print(json.dumps({"checkpoint": sha, "status": "recorded" if sha else "no_changes"}, indent=2))
    elif args.cmd == "serve":
        import uvicorn
        os.environ["REPO_DIR"] = str(repo)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        uvicorn.run("server:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
