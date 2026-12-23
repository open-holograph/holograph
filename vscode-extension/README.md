# Git Holograph for VS Code

One-click proof-of-composition for Markdown inside VS Code. Zero runtime npm dependencies. The `git-holograph` binary is bundled for macOS (Apple Silicon & Intel), Linux, and Windows.

## Install

Install **[Git Holograph](https://marketplace.visualstudio.com/items?itemName=TomSavage.git-holograph)** from the VS Code Marketplace:

```bash
code --install-extension TomSavage.git-holograph
```

Only `git` is required on your machine. No separate CLI install needed.

## How It Works

1. Open any Markdown file (`.md`, `.markdown`, `.qmd`) inside a Git repository.
2. Click **`Holograph: Init`** in the bottom-right status bar once to configure an Ed25519 signing key (repo-local or `~/.ssh/id_ed25519`).
3. Write normally. Every save quietly logs a privacy-preserving checkpoint into `.git/objects/` (`refs/compose/*`) and attaches a public `drand` randomness pulse at your configured interval (default 5 minutes; degrades cleanly offline). Deleted draft text is never stored.
4. Click **`Holograph: N saves`** in the status bar when finished to seal, inspect the cadence sparkline, export `.proof.md`, or push sealed proofs to GitHub.

## Commands

| Command | Action |
| :--- | :--- |
| `Git Holograph: Initialize Repository` | Generate a repo-local Ed25519 key or reuse `~/.ssh/id_ed25519` (+ optional domain). |
| `Git Holograph: Seal Current File` | Commit and sign the active Markdown file (offline or with RFC 3161 UTC timestamp). |
| `Git Holograph: Show Drafting Cadence Log` | Display the save timeline and Unicode cadence sparkline in the Output panel. |
| `Git Holograph: Push Sealed Proofs to Remote` | Push branch + `refs/compose-sealed/*` and open or copy the `sav.phd/verify` link. |
| `Git Holograph: Export .proof.md` | Write a self-contained `.proof.md` alongside the file. |
| `Git Holograph: Verify Current File / HEAD` | Verify the Ed25519 signature, paragraph Merkle tree, and time anchors. |
| `Git Holograph: Install Auto-Seal Git Hooks` | Auto-seal watched Markdown files on normal terminal `git commit`. |

## Settings

- `gitHolograph.binaryPath`: Optional custom path to `git-holograph` (leave empty to use the bundled binary).
- `gitHolograph.autoCheckpointOnSave`: Automatically record checkpoints on Markdown save (default `true`).
- `gitHolograph.anchorIntervalSecs`: Minimum seconds between `drand` anchors while saving (default `300`; set `0` for 100% offline).
- `gitHolograph.tsaUrl`: RFC 3161 TSA URL used when sealing with a UTC timestamp (default `"https://freetsa.org/tsr"`).

## Local Development

```bash
ln -s "$(pwd)/vscode-extension" ~/.vscode/extensions/TomSavage.git-holograph-1.2.1
```
Reload VS Code (`Developer: Reload Window`).
