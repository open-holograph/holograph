# git-compose

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* — Walter Benjamin

A lightweight, local-first **Proof-of-Composition** writing instrument and Git extension.

Instead of relying on unreliable post-hoc AI text detectors, `git-compose` records the real-time trajectory of your writing as immutable, hash-chained blobs inside `.git/objects/` (`refs/compose/*`), seals drafts into normal Git commits with **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports self-contained `.proof.md` files that anyone can verify offline.

No database, no external services, no build step—just Git, Python, and a single HTML file.

---

## Local Installation

Requires **Git** and **Python 3.10+**.

```bash
git clone <your-repo-url> git-compose
cd git-compose
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Run the Local Editor
```bash
./git_compose.py serve
```
Open `http://127.0.0.1:8000` in your browser. All drafts, keystroke chunks, and keys stay inside your local `.git/` directory—no Docker, no Kubernetes, no external server required.

### Optional: Install the `git compose` CLI
```bash
chmod +x git_compose.py
sudo ln -sf "$(pwd)/git_compose.py" /usr/local/bin/git-compose

# Use as a native Git subcommand inside any repo
cd my-writings
git compose verify HEAD
git compose export HEAD > essay.proof.md
```

---

## How It Works

1. **Git as the Database**: As you type, keystroke deltas (`ins`, `del`, `paste`) and millisecond timings (`dt_ms`) are written locally as content-addressed Git blobs (`git hash-object -w`) under `refs/compose/<file>`.
2. **Cryptographic Seal (`git compose seal`)**: Replays the entire hash chain from genesis to confirm it reproduces your file byte-for-byte, computes composition stats and a cadence seismograph, signs the canonical colophon with **ECDSA-P256 + ML-DSA-65**, and creates a normal Git commit with `Compose-*` trailers.
3. **Portable `.proof.md` Format (`proof-of-composition/0.2-pq`)**: Exporting produces a plain Markdown file with an embedded JSON colophon (`<!-- proof-of-composition/0.2-pq ... -->`) containing the stats, compressed seismograph, compressed replay events, public keys, and hybrid signatures. Upload any `.proof.md` back into the editor to verify it and scrub through the keystroke replay.

---

## Optional: Run with Docker

```bash
docker build -t git-compose .
docker run -p 8000:8000 -v $(pwd)/my-writings:/data/repo git-compose
```

---

## Hardware Attestation (Future-Ready)

The attestation field (`local:ecdsa-p256+ml-dsa-65`) is designed to be swapped for an inline USB hardware keystroke notary (e.g., RP2040 + ATECC608B) without changing the `.git` storage format or `.proof.md` spec.
