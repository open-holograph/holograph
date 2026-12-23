# holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* - Walter Benjamin

An open, voluntary colophon and proof-of-composition standard for human-authored prose.

**Try it in 10 seconds (no install):** **[sav.phd/seal](https://sav.phd/seal/)** · **[sav.phd/verify](https://sav.phd/verify/)** · **[VS Code Extension](https://marketplace.visualstudio.com/items?itemName=TomSavage.holograph)** · **[SPEC.md](SPEC.md)**

![How holograph works: Write, Timestamp, Seal, Verify](diagram.svg)

**Watermarks are a fragile negative signal ("this might be AI"). A holograph is a durable positive signal ("a human actually spent 45 minutes drafting this").** Even invisible AI text watermarks note that the absence of a watermark does not prove human authorship, and light editing strips them. `holograph` records the composition process instead.

In law and literature, a **holograph** is a document written entirely in the hand of its author. `holograph` watches your Markdown files while you write in VS Code, Vim, Neovim, Obsidian, or any editor, logs privacy-preserving save checkpoints inside `.git/objects/` (`refs/compose/*`), signs them with **Ed25519**, and exports a self-contained `.proof.md` verifiable in any browser with zero dependencies.

Because publishing platforms rewrite smart quotes, dashes, and HTML, `holograph-proof-v1` binds both raw bytes and a canonical **RFC 6962 paragraph Merkle tree** (`Holograph-Norm-v1`). Typographic reformatting verifies as **Canonical Match**, and a post-publish typo fix degrades cleanly to **Partial Match (X/Y paragraphs)** while highlighting the exact modified paragraph.

---

## Install

### VS Code Extension (Zero Terminal Setup)
Install **[Holograph](https://marketplace.visualstudio.com/items?itemName=TomSavage.holograph)** from the VS Code Marketplace (bundles the `holograph` binary for macOS, Linux, and Windows):
```bash
code --install-extension TomSavage.holograph
```

### CLI (macOS & Linux)
```bash
curl -fsSL https://raw.githubusercontent.com/open-holograph/holograph/main/install.sh | sh
```

### From Source (Rust)
```bash
git clone https://github.com/open-holograph/holograph
cd holograph
cargo install --path .
```

---

## 5-Command Workflow

```bash
holograph init --ssh --domain yourdomain.com         # reuse ~/.ssh/id_ed25519 (zero new keys) or omit --ssh
holograph watch essay.md --anchor-secs 300           # write in any editor (non-blocking UTC anchors)
holograph seal essay.md -m "First draft"             # 100% offline seal (add --timestamp for RFC 3161 TSA)
holograph export HEAD > essay.proof.md               # export portable .proof.md
holograph verify essay.proof.md --check-domain       # verify commit (HEAD) or .proof.md (+ optional --github <user>)
```

**SSH key reuse:** Reusing an Ed25519 SSH key is cryptographically safe because every `Holograph-Sign-v1` signature is strictly domain-separated with the `holograph-sign-v1\n` prefix and cannot be replayed as an SSH login handshake or `SSHSIG` commit signature. Currently `--ssh` reads unencrypted OpenSSH Ed25519 keys; if `~/.ssh/id_ed25519` is passphrase-protected, either run plain `holograph init` for a dedicated repo key or pass `--ssh ~/.ssh/holograph_ed25519`.

**Additional commands:**
- `holograph badge [HEAD | essay.proof.md] [--theme dark]` renders a static monochrome SVG colophon card (cadence seismograph + verification pills) that works in GitHub READMEs, Substack, Medium, and social posts with zero JavaScript.
- `holograph log [HEAD | essay.md]` prints the drafting timeline and cadence sparkline in your terminal.
- `holograph push [origin] [--set-url git@github.com:user/repo.git]` pushes your branch and `refs/compose-sealed/*`. On GitHub, it prints a browsable drafting-graph URL, a CORS-enabled `raw.githubusercontent.com/.../proof.json` link, and a shareable `sav.phd/verify/#proof=...` link.
- `holograph hook install` installs `prepare-commit-msg` and `post-commit` hooks so normal `git commit` auto-seals watched `.md` files (`holograph hook uninstall` removes them).
- `holograph pubkey > .well-known/holograph.json` publishes your domain-bound Ed25519 identity so verifiers display **`Signed by yourdomain.com`**.
- `holograph verify essay.proof.md --github <user>` checks the signing key against `https://github.com/<user>.keys`.
- `holograph checkpoint essay.md --drand` records a single save checkpoint bound to the latest League of Entropy `drand` round.

`watch` mode never blocks local saving on network I/O. On a flight or flaky Wi-Fi, local checkpoints keep recording into `.git/objects/` and `drand` + RFC 3161 anchoring resumes automatically once online.

---

## Native Git Visualization & GitHub Integration

Every save checkpoint is stored as a standard empty-tree Git commit (carrying only scalar change counts, timestamps, and hashes, never deleted draft text), and each sealed commit stores its `proof.json` inside `refs/compose-sealed/<commit>`.

Because checkpoints are native Git commits, every standard Git tool works out of the box:

```bash
git log --graph --oneline refs/compose-sealed/$(git rev-parse HEAD)
holograph log HEAD
holograph push origin --set-url git@github.com:you/writing.git
```

`tig`, `lazygit`, `gitk`, VS Code Git Graph, `git fsck`, and `git bundle` all inspect, verify, and transport drafting histories natively. Pushing to GitHub turns a repository into a free, browsable proof archive and CORS-enabled verifier host.

### GitHub Actions PR Verification

Verify sealed essays automatically on pull requests against the PR author's GitHub SSH key and live `drand` beacons:

```yaml
name: Verify Holograph
on: [pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: git fetch "${{ github.event.pull_request.head.repo.clone_url }}" 'refs/compose-sealed/*:refs/compose-sealed/*'
      - run: curl -fsSL https://raw.githubusercontent.com/open-holograph/holograph/main/install.sh | sh
      - run: holograph verify HEAD --github ${{ github.event.pull_request.user.login }} --check-time
```

---

## Zero-Dependency Web Widget

Drop [`widget/holograph-widget.js`](widget/holograph-widget.js) onto any webpage to verify proofs natively using WebCrypto (`SHA-256` + `Ed25519`):

```html
<!-- 1. Explicit host -->
<div data-holograph="./essay.proof.md"></div>
<script src="./widget/holograph-widget.js"></script>

<!-- 2. Or auto-discovery via <link> (verifies <article> DOM) -->
<link rel="holograph-proof" href="./essay.proof.md">
<script src="./widget/holograph-widget.js"></script>
```

For script-stripping platforms (Substack, Medium, Ghost), link readers to any static verifier page using the URL hash pattern:

```text
https://sav.phd/verify/#article=<encoded-article-url>&proof=<encoded-proof-url>
```

If an article host blocks browser CORS, the verifier still validates the proof and offers an inline paste box to check paragraphs against it. Verification displays clear status pills (**Exact Bytes** / **Canonical Match** / **Partial Match (X/Y paragraphs)**, **Offline Seal** / **UTC Sandwich**, and **Ed25519 Author Key**) alongside a save-cadence seismograph.

---

## Specification, Extensions & Live Tools

- **[`SPEC.md`](SPEC.md):** Tool-agnostic `holograph-proof-v1` specification (`Holograph-Norm-v1`, `Holograph-Merkle-v1`, `Holograph-Sign-v1`, domain-bound identity, RSS/Atom embedding, and C2PA 2.4/2.5 custom assertion mapping). Any developer can build a compliant verifier in under 200 lines of code.
- **[VS Code Extension](https://marketplace.visualstudio.com/items?itemName=TomSavage.holograph)** ([`vscode-extension/`](vscode-extension/README.md)): Zero-dependency VS Code extension with live cadence seismograph sidebar, one-click sealing, static SVG colophon export, and bundled binaries.
- **[`extension/`](extension/README.md):** Zero-dependency Manifest V3 Chrome/Firefox extension that detects `<link rel="holograph-proof">` passively on any page, lights up a toolbar badge, and verifies the live DOM independently of the host website.
- **[`sav.phd/seal`](https://sav.phd/seal/)** & **[`sav.phd/verify`](https://sav.phd/verify/):** Zero-install browser tools to draft, seal, and verify proofs client-side with WebCrypto (local mirror in [`playground/index.html`](playground/index.html)).
- **Cross-language tests:** Shared edge-case fixtures in [`tests/vectors/vectors.json`](tests/vectors/vectors.json) are verified byte-identically by `cargo test` and `node tests/test_vectors.mjs`.

---

## Threat Model & Limits

`holograph` is a **voluntary colophon and high-craft social signal**, not adversarial anti-cheat.

| Layer / Limit | What It Protects Against | What It Cannot Stop |
| :--- | :--- | :--- |
| **Software + UTC Sandwich (`drand` + RFC 3161)** | Casual copy-paste, post-seal tampering, pre-computed bulk drafts, and backdated timestamps. Periodic `drand` rounds and RFC 3161 timestamps prove writing spanned real wall-clock time between unpredictable public rounds. | Automated scripts generating and saving text live in real time, or local clock manipulation during 100% offline sessions. |
| **Privacy** | Never logs or exports deleted draft text or per-keystroke biometric dwell times. Checkpoints store only scalar change counts (`delta_added`, `delta_removed`) and hashes. | Save-interval cadence is visible in the published seismograph. |
| **The Analog Hole** | Raises the cost of casual forgery to real drafting time across anchored intervals. | A human manually re-typing or transcribing AI-generated text across a real session. |

---

## Experimental Hardware Offshoot

An early embedded Rust prototype for inline USB keyboard signing on a Waveshare RP2350-USB-A board is archived in [`archive/git-holograph-hw/`](archive/git-holograph-hw/) so it can be developed independently without complicating the pure-software v1 core.
