# git-compose

A minimal, Braun/Vitsœ-inspired **Proof-of-Composition** writing editor and Git extension.

Instead of relying on unreliable post-hoc AI text detectors, `git-compose` records the real-time keystroke trajectory of a piece of writing as an immutable hash chain inside `.git/objects/` (`refs/compose/*`), seals drafts into normal Git commits with **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports self-contained `.proof.md` files that anyone can verify offline.

---

## Quickstart

### Option 1: Docker (Recommended)
```bash
docker build -t git-compose .
docker run -p 8000:8000 -v $(pwd)/repo-data:/data/repo git-compose
```
Open `http://localhost:8000`.

### Option 2: Local Python
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
REPO_DIR=./my-writings uvicorn server:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`.

---

## How It Works

1. **Keystroke Ledger (`.git/objects/`)**: As you type, keystroke deltas (`ins`, `del`, `paste`) and millisecond timings (`dt_ms`) stream over WebSocket to the server, which timestamps each chunk and writes it as a content-addressed Git blob under `refs/compose/<file>`.
2. **Cryptographic Seal (`git compose seal`)**: Replays the entire hash chain from genesis to confirm it reproduces the file byte-for-byte, computes composition stats and a cadence seismograph, signs the canonical colophon with **ECDSA-P256 + ML-DSA-65**, and creates a normal Git commit with `Compose-*` trailers.
3. **Portable `.proof.md` Format (`proof-of-composition/0.2-pq`)**: Exporting produces a plain Markdown file with an embedded JSON colophon (`<!-- proof-of-composition/0.2-pq ... -->`) containing the stats, compressed seismograph, compressed replay events, public keys, and hybrid signatures. Upload any `.proof.md` back into the app to verify it and scrub through the keystroke replay.

---

## CLI Usage

```bash
# Install git-compose onto your PATH
chmod +x git_compose.py
sudo ln -sf "$(pwd)/git_compose.py" /usr/local/bin/git-compose

# Use as a native Git subcommand
git compose init --author tom
git compose verify HEAD
git compose export HEAD > essay.proof.md
```

---

## Threat Model & Hardware Attestation

- **Software / WebSocket mode (included)**: Server-side timestamps prove real wall-clock time was spent and make copy-pasting immediately visible, while the hash chain + hybrid signatures make the revision history tamper-evident.
- **Hardware mode (extensible)**: The attestation field (`server-ws:ecdsa-p256+ml-dsa-65`) is designed to be swapped for an inline USB hardware keystroke notary (e.g., RP2040 + ATECC608B) without changing the `.git` storage format or `.proof.md` spec.
