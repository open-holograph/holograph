# git-holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* - Walter Benjamin

A voluntary colophon and proof-of-composition standard for human-authored prose.

In law and literature, a **holograph** is a document written entirely in the hand of its author. `git-holograph` watches your Markdown files while you write in Vim, Neovim, VS Code, Obsidian, or any editor, logs privacy-preserving save checkpoints inside `.git/objects/` (`refs/compose/*`), signs them with **Ed25519**, and exports a self-contained `.proof.md` verifiable in any browser with zero dependencies.

Because publishing platforms rewrite smart quotes, dashes, and HTML, `holograph-proof-v1` binds both raw bytes and a canonical **RFC 6962 paragraph Merkle tree** (`Holograph-Norm-v1`). Typographic reformatting verifies as **Canonical Match**, and a post-publish typo fix degrades cleanly to **Partial Match (X/Y paragraphs)** while highlighting the exact modified paragraph.

---

## Install

### One-Line Install (macOS & Linux)
```bash
curl -fsSL https://raw.githubusercontent.com/trsav/git-holograph/main/install.sh | sh
```

### From Source (Rust)
```bash
git clone https://github.com/trsav/git-holograph
cd git-holograph
cargo install --path .
```

---

## 5-Command Workflow

```bash
git holograph init                                       # generate local Ed25519 author key
git holograph watch essay.md --anchor-secs 300           # write in Vim, VS Code, Obsidian (non-blocking UTC anchors)
git holograph seal essay.md -m "First draft"             # 100% offline seal (add --timestamp for RFC 3161 TSA)
git holograph verify essay.proof.md --key author.json    # verify a Git commit (HEAD) or standalone .proof.md
git holograph export HEAD > essay.proof.md               # export portable .proof.md
```

Additional utilities:
- `git holograph pubkey > author.json` exports your Ed25519 identity bundle (`pubkey_id` + `pubkey_ed25519`).
- `git holograph checkpoint essay.md --drand` records a single save checkpoint bound to the latest League of Entropy `drand` round.

`watch` mode never blocks local saving on network I/O. If you write on a flight or flaky Wi-Fi, local checkpoints continue recording into `.git/objects/` and `drand` + RFC 3161 anchoring resumes automatically once online.

---

## Zero-Dependency Web Widget

Drop [`widget/git-holograph-widget.js`](widget/git-holograph-widget.js) onto any webpage to verify proofs natively using WebCrypto (`SHA-256` + `Ed25519`):

```html
<!-- 1. Explicit host -->
<div data-git-holograph="./essay.proof.md"></div>
<script src="./widget/git-holograph-widget.js"></script>

<!-- 2. Or auto-discovery via <link> (verifies <article> DOM) -->
<link rel="holograph-proof" href="./essay.proof.md">
<script src="./widget/git-holograph-widget.js"></script>
```

For script-stripping platforms (Substack, Medium, Ghost), link readers to any static verifier page using the URL hash pattern:

```text
https://sav.phd/verify/#article=<encoded-article-url>&proof=<encoded-proof-url>
```

Verification displays clear status pills (**Exact Bytes** / **Canonical Match** / **Partial Match (X/Y paragraphs)**, **Offline Seal** / **UTC Sandwich**, and **Ed25519 Author Key**) alongside a save-cadence seismograph.

---

## Specification & Interactive Playground

- **[`SPEC.md`](SPEC.md):** Tool-agnostic `holograph-proof-v1` specification (`Holograph-Norm-v1`, `Holograph-Merkle-v1`, `Holograph-Sign-v1`, and optional UTC anchoring). Any developer can build a compliant verifier in under 200 lines of code.
- **[`playground/index.html`](playground/index.html):** Zero-install static demo. Draft paragraphs, watch live RFC 6962 paragraph Merkle hashes and the save-cadence seismograph update, seal with an ephemeral browser Ed25519 key, and edit the Published HTML pane to see `Canonical Match` and `Partial Match` in real time.
- **Cross-language tests:** Shared edge-case fixtures in [`tests/vectors/vectors.json`](tests/vectors/vectors.json) are verified byte-identically by `cargo test` and `node tests/test_vectors.mjs`.

---

## Threat Model & Limits

`git-holograph` is a **voluntary colophon and high-craft social signal**, not adversarial anti-cheat.

| Layer / Limit | What It Protects Against | What It Cannot Stop |
| :--- | :--- | :--- |
| **Software + UTC Sandwich (`drand` + RFC 3161)** | Casual copy-paste, post-seal tampering, pre-computed bulk drafts, and backdated timestamps. Periodic `drand` rounds and RFC 3161 timestamps prove writing spanned real wall-clock time between unpredictable public rounds. | Automated scripts generating and saving text live in real time, or local clock manipulation during 100% offline sessions. |
| **Privacy** | Never logs or exports deleted draft text or per-keystroke biometric dwell times. Checkpoints store only scalar change counts (`delta_added`, `delta_removed`) and hashes. | Save-interval cadence is visible in the published seismograph. |
| **The Analog Hole** | Raises the cost of casual forgery to real drafting time across anchored intervals. | A human manually re-typing or transcribing AI-generated text across a real session. |

---

## Experimental Hardware Offshoot

An early embedded Rust prototype for inline USB keyboard signing on a Waveshare RP2350-USB-A board is archived in [`archive/git-holograph-hw/`](archive/git-holograph-hw/) so it can be developed independently without complicating the pure-software v1 core.
