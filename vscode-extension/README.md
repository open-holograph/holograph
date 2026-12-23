# Git Holograph for VS Code

One-click proof-of-composition for Markdown inside VS Code. Zero runtime npm dependencies. The `git-holograph` binary is bundled for macOS (Apple Silicon & Intel), Linux, and Windows.

## Install

Install **[Git Holograph](https://marketplace.visualstudio.com/items?itemName=TomSavage.git-holograph)** from the VS Code Marketplace:

```bash
code --install-extension TomSavage.git-holograph
```

Only `git` is required on your machine. No separate CLI install needed.

## How It Works

1. Open any Markdown file (`.md`, `.markdown`, `.qmd`).
2. Click **`Start Recording`** in the Git Holograph sidebar (or **`Holograph: Start`** in the bottom-right status bar). One click initializes Git and an Ed25519 key with zero popups.
3. Write normally. Every save quietly logs a privacy-preserving checkpoint into `.git/objects/` (`refs/compose/*`) and updates the live **Save Cadence** seismograph in both the sidebar and the status bar (`Holograph ▂▅▃█ · 4 saves`). Deleted draft text is never stored.
4. Click **`Seal Draft`** (in the sidebar or the top-right editor toolbar) when finished. One click saves, seals with an RFC 3161 UTC timestamp (falling back cleanly offline if unreachable), and lets you export `.proof.md` or push to GitHub.

## Settings

- `gitHolograph.binaryPath`: Optional custom path to `git-holograph` (leave empty to use the bundled binary).
- `gitHolograph.autoCheckpointOnSave`: Automatically record checkpoints on Markdown save (default `true`).
- `gitHolograph.autoTimestampOnSeal`: Automatically attach an RFC 3161 UTC timestamp when sealing, with offline fallback (default `true`).
- `gitHolograph.autoExportOnSeal`: Automatically export `<file>.proof.md` on every seal (default `false`).
- `gitHolograph.anchorIntervalSecs`: Minimum seconds between `drand` anchors while saving (default `300`; set `0` for 100% offline).
- `gitHolograph.domain`: Optional domain serving `/.well-known/holograph.json`, applied automatically on Init.
- `gitHolograph.tsaUrl`: RFC 3161 TSA URL (default `"https://freetsa.org/tsr"`).
