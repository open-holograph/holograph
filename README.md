# git-holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* — Walter Benjamin

Local software & hardware verification of written text via git.

In law and literature, a **holograph** is a document written entirely in the hand of its author. Instead of relying on unreliable post-hoc AI text detectors, `git-holograph` records the real-time keystroke trajectory of your writing as immutable, hash-chained blobs inside `.git/objects/` (`refs/compose/*`), seals drafts into normal Git commits with **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports self-contained `.proof.md` files that anyone can verify offline.

Single 1.6 MB Rust binary. No database, no external services, no build step—just Git and `git-holograph`.

---

## Local Installation

### Pre-Built Binaries (macOS & Linux)
Download the latest binary from **GitHub Releases**, make it executable, and place it on your `PATH`:

```bash
chmod +x git-holograph-*
sudo mv git-holograph-* /usr/local/bin/git-holograph
```

### From Source (Rust)
Requires **Git** and **Rust (`cargo`)**:

```bash
git clone https://github.com/trsav/git-holograph
cd git-holograph
cargo install --path .
```

### Run the Local Editor
```bash
git holograph serve
```
Automatically opens `http://127.0.0.1:8000` in your browser. All drafts, keystroke chunks, and keys stay inside your local `.git/` directory.

### CLI Usage
```bash
git holograph init --author tom
git holograph seal essay.md -m "First draft"
git holograph verify HEAD
git holograph export HEAD > essay.proof.md
git holograph pubkey > git-holograph.json
git holograph checkpoint essay.md
```

---

## Drop-In Web Widget

Include `widget/git-holograph-widget.js` on any webpage to render a client-side verified colophon, cadence seismograph, and keystroke replay scrubber:

```html
<div data-git-holograph="./essay.proof.md"></div>
<script src="./widget/git-holograph-widget.js"></script>
```

---

## Optional: Run with Docker

```bash
docker build -t git-holograph .
docker run -p 8000:8000 -v $(pwd)/my-writings:/data/repo git-holograph
```

---

## Threat Model

- **Software mode** proves wall-clock time spent, revision continuity, and post-seal integrity—defeating copy-paste and post-hoc tampering—but cannot stop OS/browser automation (e.g. Playwright, `xdotool`) from scripting synthetic keystrokes.
- **Hardware attestation** (e.g. an inline RP2040 + ATECC608B USB dongle) signs physical switch closures in silicon before they reach the OS, eliminating software spoofing and leaving only the analog hole.
