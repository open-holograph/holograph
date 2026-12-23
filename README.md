# holograph

An open proof-of-composition standard for human-authored text.

[Try in browser](https://open-holograph.github.io/seal/) · [Verify](https://open-holograph.github.io/verify/) · [VS Code](https://marketplace.visualstudio.com/items?itemName=OpenHolograph.holograph) · [SPEC.md](SPEC.md)

![How holograph works: Write, Timestamp, Seal, Verify](diagram.svg)

Watermarks are a fragile negative signal ("this might be AI"). A holograph is a durable positive signal ("a human spent 45 minutes drafting this"). In law and literature, a holograph is a document written entirely in the hand of its author.

`holograph` records save checkpoints in `.git/objects/` (`refs/compose/*`) as you write in VS Code, Vim, Neovim, Obsidian, or any editor. Deleted words and keystroke timings are never stored. Checkpoints are signed with Ed25519 and optionally anchored to public League of Entropy `drand` rounds and RFC 3161 timestamps.

Because publishing platforms rewrite smart quotes, dashes, and HTML, `holograph-proof-v1` binds both raw bytes and a canonical RFC 6962 paragraph Merkle tree (`Holograph-Norm-v1`). Typographic reformatting verifies as Canonical Match; a post-publish edit degrades to Partial Match and highlights the changed paragraph.

## Install

VS Code (bundles `holograph` for macOS, Linux, and Windows):

```bash
code --install-extension OpenHolograph.holograph
```

CLI (macOS & Linux):

```bash
curl -fsSL https://raw.githubusercontent.com/open-holograph/holograph/main/install.sh | sh
```

From source (Rust):

```bash
git clone https://github.com/open-holograph/holograph
cd holograph
cargo install --path .
```

## Usage

```bash
holograph init --ssh --domain yourdomain.com    # reuse ~/.ssh/id_ed25519 or omit --ssh
holograph watch essay.md --anchor-secs 300      # non-blocking local saves + periodic UTC anchors
holograph seal essay.md -m "First draft"        # offline by default; add --timestamp for RFC 3161
holograph export HEAD > essay.proof.md          # portable self-contained proof
holograph verify essay.proof.md --check-domain  # verify commit or .proof.md (+ optional --github <user>)
```

Additional commands:

```bash
holograph log HEAD                              # terminal drafting timeline and cadence sparkline
holograph badge HEAD > essay.holograph.svg      # static monochrome SVG card (--theme dark optional)
holograph push origin --set-url <remote-url>    # push branch + refs/compose-sealed/* (prints verifier URL on GitHub)
holograph hook install                          # auto-seal watched .md files on git commit
holograph pubkey > .well-known/holograph.json   # publish domain-bound identity
```

Reusing an Ed25519 SSH key is domain-separated: every `Holograph-Sign-v1` signature begins with `holograph-sign-v1\n` and cannot be replayed as an SSH handshake or `SSHSIG` commit signature. Currently `--ssh` reads unencrypted OpenSSH Ed25519 keys; for passphrase-protected keys, run `holograph init` without `--ssh` or use a dedicated key.

`watch` never blocks local saving on network I/O. Offline gaps are recorded cleanly and anchoring resumes automatically once online.

## Git & GitHub

Save checkpoints are standard empty-tree Git commits carrying only scalar change counts, timestamps, and hashes. Sealed commits store `proof.json` under `refs/compose-sealed/<commit>`, so `git log --graph`, `tig`, `lazygit`, `gitk`, `git fsck`, and `git bundle` work natively:

```bash
git log --graph --oneline refs/compose-sealed/$(git rev-parse HEAD)
```

Verify pull requests in GitHub Actions against the author's GitHub SSH key and live `drand` rounds:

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

## Web Widget

Verify proofs client-side with zero dependencies using [`widget/holograph-widget.js`](widget/holograph-widget.js):

```html
<div data-holograph="./essay.proof.md"></div>
<script src="./widget/holograph-widget.js"></script>
```

Or auto-discover via `<link rel="holograph-proof" href="./essay.proof.md">`. For platforms that strip scripts (Substack, Medium, Ghost), link readers to:

```text
https://open-holograph.github.io/verify/#article=<encoded-article-url>&proof=<encoded-proof-url>
```

If an article host blocks browser CORS, the verifier still validates the proof and displays a paste box to check paragraphs against it.

## Specification & Tools

- [`SPEC.md`](SPEC.md): Tool-agnostic `holograph-proof-v1` standard, domain identity, RSS/Atom embedding, and C2PA 2.4/2.5 assertion mapping.
- [`vscode-extension/`](vscode-extension/README.md): VS Code extension with live cadence sidebar, one-click sealing, SVG card export, and bundled binaries.
- [`extension/`](extension/README.md): Manifest V3 Chrome/Firefox extension for independent page verification.
- [`tests/vectors/`](tests/vectors/vectors.json): Shared cross-language test vectors verified by `cargo test` and `node tests/test_vectors.mjs`.
- [`playground/index.html`](playground/index.html): Static local mirror of [open-holograph.github.io/seal](https://open-holograph.github.io/seal/).

## Threat Model

`holograph` is a voluntary seal and social signal, not adversarial anti-cheat.

| Layer | Protects against | Cannot stop |
| :--- | :--- | :--- |
| UTC sandwich (`drand` + RFC 3161) | Casual copy-paste, post-seal tampering, pre-computed bulk drafts, backdated clocks. | Automated scripts typing live over real wall-clock time, or offline clock manipulation. |
| Privacy | Never stores deleted draft text or keystroke timings; checkpoints record only scalar counts and hashes. | Save-interval cadence is visible in the proof. |
| Analog hole | Raises casual forgery cost to real drafting time across anchored intervals. | Manually re-typing AI output across a real writing session. |

## Archive

An early embedded Rust prototype for inline USB keyboard signing on an RP2350 board is archived in [`archive/git-holograph-hw/`](archive/git-holograph-hw/).
