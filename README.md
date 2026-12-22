# git-holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* — Walter Benjamin

Local software & hardware verification of written text via git.

In law and literature, a **holograph** is a document written entirely in the hand of its author. Instead of relying on unreliable post-hoc AI text detectors, `git-holograph` records the real-time keystroke trajectory of your writing as immutable, hash-chained blobs inside `.git/objects/` (`refs/compose/*`), seals drafts into normal Git commits with **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports self-contained `.proof.md` files that anyone can verify offline.

Single 1.6 MB Rust binary. No database, no external services, no build step—just Git and `git-holograph`.

---

## Local Installation

Requires **Git** and **Rust (cargo)**.

```bash
git clone <your-repo-url> git-holograph
cd git-holograph
cargo install --path .
```

### Run the Local Editor
```bash
git holograph serve
```
Open `http://127.0.0.1:8000` in your browser. All drafts, keystroke chunks, and keys stay inside your local `.git/` directory.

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

## Threat Model & Hardware Attestation

- **Software mode**: Proves wall-clock time spent, revision continuity, and post-seal integrity, but cannot stop an automated tool with OS/browser access (e.g. Playwright or `xdotool`) from scripting synthetic keystrokes.
- **Hardware attestation**: An inline USB device (e.g., RP2040 with USB-A Host + ATECC608B secure element) placed between keyboard and computer signs physical switch closures in silicon before they reach the OS—removing software spoofing entirely, leaving only the analog hole.
