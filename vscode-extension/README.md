# Git Holograph for VS Code

Zero-friction proof-of-composition for Markdown inside VS Code. Zero runtime npm dependencies.

## What it does

- **Automatic background checkpoints:** Every time you save a Markdown file (`.md`, `.markdown`, `.qmd`) in an initialized Git repository, the extension quietly records a save checkpoint into `.git/objects/` (`refs/compose/*`) and attaches a public `drand` round at your configured interval (default 5 minutes; degrades cleanly offline).
- **Minimal status bar:** Displays `Holograph: N saves` in the bottom right. Click it to seal, inspect the cadence sparkline, export `.proof.md`, or push sealed proofs to GitHub.
- **One-click GitHub sharing:** `Git Holograph: Push Sealed Proofs to Remote` pushes your branch plus `refs/compose-sealed/*` and lets you open or copy the `sav.phd/verify/#proof=...` link immediately.

## Prerequisites

Install the `git-holograph` CLI binary first:

```bash
curl -fsSL https://raw.githubusercontent.com/trsav/git-holograph/main/install.sh | sh
```

## Install Locally in VS Code

### Option 1: Symlink into `~/.vscode/extensions/` (fastest)
```bash
ln -s "$(pwd)/vscode-extension" ~/.vscode/extensions/TomSavage.git-holograph-1.2.0
```
Reload VS Code (`Developer: Reload Window`).

### Option 2: Package as `.vsix`
```bash
cd vscode-extension
npx @vscode/vsce package
code --install-extension git-holograph-1.2.0.vsix
```

## Settings

- `gitHolograph.binaryPath`: Path to `git-holograph` (default `"git-holograph"`).
- `gitHolograph.autoCheckpointOnSave`: Automatically log checkpoints on Markdown save (default `true`).
- `gitHolograph.anchorIntervalSecs`: Minimum seconds between `drand` anchors while saving (default `300`; set `0` for 100% offline).
- `gitHolograph.tsaUrl`: RFC 3161 TSA URL used when sealing with a UTC timestamp (default `"https://freetsa.org/tsr"`).
