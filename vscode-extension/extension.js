"use strict";

const { execFile } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const SPARK_BARS = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];

function isDraftMarkdown(filePath) {
  if (!filePath) return false;
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".proof.md")) return false;
  return lower.endsWith(".md") || lower.endsWith(".markdown") || lower.endsWith(".qmd");
}

function findGitRoot(filePath) {
  let dir = fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()
    ? filePath
    : path.dirname(filePath);
  while (true) {
    if (fs.existsSync(path.join(dir, ".git"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

function resolveGitDir(repoRoot) {
  const dotGit = path.join(repoRoot, ".git");
  try {
    const st = fs.statSync(dotGit);
    if (st.isDirectory()) return dotGit;
    const txt = fs.readFileSync(dotGit, "utf8").trim();
    const m = txt.match(/^gitdir:\s*(.+)$/i);
    if (m) return path.resolve(repoRoot, m[1].trim());
  } catch {}
  return dotGit;
}

function isHolographInitialized(repoRoot) {
  const gitDir = resolveGitDir(repoRoot);
  return (
    fs.existsSync(path.join(gitDir, "compose", "config.json")) ||
    fs.existsSync(path.join(gitDir, "compose", "author.ed25519.sk"))
  );
}

function readIdentitySummary(repoRoot) {
  const gitDir = resolveGitDir(repoRoot);
  let domain = "";
  let sshKeyPath = "";
  let pubkeyId = "";
  try {
    const cfgPath = path.join(gitDir, "compose", "config.json");
    if (fs.existsSync(cfgPath)) {
      const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
      domain = cfg.domain || "";
      sshKeyPath = cfg.ssh_key_path || "";
    }
  } catch {}
  try {
    const pkPath = path.join(gitDir, "compose", "author.ed25519.pk");
    if (fs.existsSync(pkPath)) {
      const pkBytes = fs.readFileSync(pkPath);
      pubkeyId = "sha256:" + crypto.createHash("sha256").update(pkBytes).digest("hex");
    }
  } catch {}
  const hooksInstalled = fs.existsSync(path.join(gitDir, "hooks", "prepare-commit-msg")) &&
    fs.readFileSync(path.join(gitDir, "hooks", "prepare-commit-msg"), "utf8").includes("git-holograph-managed-hook");
  return { domain, sshKeyPath, pubkeyId, hooksInstalled };
}

function toPosixRel(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join("/");
}

function renderSparkline(deltas) {
  if (!deltas || deltas.length === 0) return "";
  const slice = deltas.slice(-12);
  const max = Math.max(1, ...slice);
  return slice.map((v) => SPARK_BARS[Math.min(7, Math.round((v / max) * 7))]).join("");
}

function formatDuration(secs) {
  const s = Math.max(0, Math.round(secs || 0));
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  if (s >= 60) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${s}s`;
}

function execAsync(bin, args, cwd) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { cwd, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const msg = (stderr || stdout || err.message || "").trim();
        const e = new Error(msg);
        e.code = err.code;
        reject(e);
      } else {
        resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
      }
    });
  });
}

function resolveBinary(configuredPath) {
  const trimmed = String(configuredPath || "").trim();
  if (trimmed && trimmed !== "git-holograph") {
    return trimmed;
  }
  const exeName = process.platform === "win32" ? "git-holograph.exe" : "git-holograph";
  const bundled = path.join(__dirname, "bin", exeName);
  if (fs.existsSync(bundled)) {
    if (process.platform !== "win32") {
      try { fs.chmodSync(bundled, 0o755); } catch {}
    }
    return bundled;
  }
  return trimmed || "git-holograph";
}

async function loadActiveCheckpoints(repoRoot, relPath) {
  const ref = `refs/compose/${relPath.replace(/^\/+|\/+$/g, "")}`;
  try {
    const { stdout } = await execAsync(
      "git",
      ["log", "--reverse", "--format=%B%x1e", ref],
      repoRoot
    );
    const cps = [];
    for (const block of stdout.split("\x1e")) {
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith("Holograph-Checkpoint: ")) {
          try {
            const cp = JSON.parse(line.slice("Holograph-Checkpoint: ".length).trim());
            if (typeof cp.seq === "number") cps.push(cp);
          } catch {}
        }
      }
    }
    return cps;
  } catch {
    return [];
  }
}

async function loadSealedHeadForFile(repoRoot, relPath) {
  try {
    const { stdout: headShaOut } = await execAsync("git", ["rev-parse", "HEAD"], repoRoot);
    const headSha = headShaOut.trim();
    if (!headSha) return null;
    const { stdout: msg } = await execAsync("git", ["log", "-1", "--format=%B", headSha], repoRoot);
    const fileMatch = msg.match(/^Holograph-File:\s*(.+)$/m);
    if (!fileMatch || fileMatch[1].trim() !== relPath) return null;
    let proof = null;
    try {
      const { stdout: proofTxt } = await execAsync(
        "git",
        ["show", `refs/compose-sealed/${headSha}:proof.json`],
        repoRoot
      );
      proof = JSON.parse(proofTxt);
    } catch {}
    return { headSha, proof };
  } catch {
    return null;
  }
}

function buildWebviewHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<style>
  * { box-sizing: border-box; border-radius: 0; }
  body {
    margin: 0;
    padding: 12px;
    font-family: var(--vscode-font-family);
    font-size: 12px;
    line-height: 1.45;
    color: var(--vscode-foreground);
    background: var(--vscode-sideBar-background);
  }
  .stack { display: flex; flex-direction: column; gap: 10px; }
  .box {
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
    background: var(--vscode-editor-background);
  }
  .bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    border-bottom: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
    font-size: 11px;
  }
  .file {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pill {
    padding: 1px 6px;
    border: 1px solid currentColor;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    flex-shrink: 0;
  }
  .pill.solid {
    background: var(--vscode-foreground);
    color: var(--vscode-editor-background);
    border-color: var(--vscode-foreground);
    font-weight: 600;
  }
  .body { padding: 10px; display: flex; flex-direction: column; gap: 10px; }
  .seismo-wrap { display: flex; flex-direction: column; gap: 4px; }
  .seismo-head {
    display: flex;
    justify-content: space-between;
    font-size: 10px;
    opacity: 0.7;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  svg.seismo {
    width: 100%;
    height: 54px;
    display: block;
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
    background: var(--vscode-sideBar-background);
  }
  .metrics {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
  }
  .metric {
    padding: 6px 8px;
    border-right: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
  }
  .metric:last-child { border-right: none; }
  .m-label { font-size: 9px; opacity: 0.65; text-transform: uppercase; letter-spacing: 0.05em; }
  .m-val { font-size: 12px; font-weight: 600; font-variant-numeric: tabular-nums; margin-top: 2px; }
  .actions { display: flex; flex-direction: column; gap: 6px; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
  button {
    font-family: inherit;
    font-size: 11px;
    padding: 7px 10px;
    cursor: pointer;
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.4));
    background: transparent;
    color: var(--vscode-foreground);
    text-align: center;
  }
  button:hover:not(:disabled) {
    border-color: var(--vscode-foreground);
  }
  button.primary {
    background: var(--vscode-button-background);
    color: var(--vscode-button-foreground);
    border-color: var(--vscode-button-background);
    font-weight: 600;
  }
  button.primary:hover:not(:disabled) {
    background: var(--vscode-button-hoverBackground);
  }
  button:disabled { opacity: 0.45; cursor: default; }
  .notice {
    padding: 7px 9px;
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.35));
    font-size: 11px;
    word-break: break-word;
  }
  .notice.err { border-color: var(--vscode-errorForeground, #f14c4c); color: var(--vscode-errorForeground, #f14c4c); }
  .list {
    max-height: 170px;
    overflow-y: auto;
    font-family: var(--vscode-editor-font-family, monospace);
    font-size: 10.5px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .cp-row {
    display: flex;
    justify-content: space-between;
    gap: 6px;
    padding: 3px 0;
    border-bottom: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.16));
  }
  .cp-row:last-child { border-bottom: none; }
  .muted { opacity: 0.65; }
  details {
    border: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
    background: var(--vscode-editor-background);
  }
  summary {
    padding: 6px 10px;
    cursor: pointer;
    font-size: 11px;
    font-weight: 500;
    user-select: none;
  }
  .details-body {
    padding: 8px 10px 10px 10px;
    border-top: 1px solid var(--vscode-panel-border, rgba(128,128,128,0.28));
    display: flex;
    flex-direction: column;
    gap: 8px;
    font-size: 11px;
  }
  .mono { font-family: var(--vscode-editor-font-family, monospace); font-size: 10.5px; word-break: break-all; }
  .empty {
    padding: 14px 10px;
    opacity: 0.75;
    line-height: 1.5;
  }
</style>
</head>
<body>
  <div id="root" class="stack">
    <div class="box"><div class="empty">Open any Markdown file (.md) to start recording composition cadence.</div></div>
  </div>
<script>
  const vscode = acquireVsCodeApi();
  const root = document.getElementById("root");

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderSeismograph(cps) {
    const W = 240, H = 54, baseY = 46;
    if (!cps || cps.length === 0) {
      return '<svg class="seismo" viewBox="0 0 240 54"><line x1="8" y1="46" x2="232" y2="46" stroke="currentColor" stroke-opacity="0.3" stroke-width="1"/><text x="120" y="28" text-anchor="middle" fill="currentColor" opacity="0.45" font-size="10">Press Ctrl+S / Cmd+S to log first save</text></svg>';
    }
    const view = cps.slice(-28);
    const deltas = view.map(c => Math.max(1, (c.delta_added || 0) + (c.delta_removed || 0)));
    const maxD = Math.max(1, ...deltas);
    const padX = 8;
    const innerW = W - padX * 2;
    const slot = innerW / view.length;
    const barW = Math.max(3, Math.min(12, Math.floor(slot * 0.68)));
    let bars = '<line x1="8" y1="' + baseY + '" x2="232" y2="' + baseY + '" stroke="currentColor" stroke-opacity="0.35" stroke-width="1"/>';
    view.forEach((c, i) => {
      const h = Math.max(4, Math.round((deltas[i] / maxD) * 32));
      const x = Math.round(padX + i * slot + (slot - barW) / 2);
      const y = baseY - h;
      const anchored = !!(c.drand_round || c.rfc3161_tsr_b64);
      bars += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + h + '" fill="currentColor" opacity="' + (anchored ? '1' : '0.78') + '"/>';
      if (anchored) {
        const dotX = Math.round(x + barW / 2 - 1.5);
        bars += '<rect x="' + dotX + '" y="' + Math.max(3, y - 6) + '" width="3" height="3" fill="currentColor"/>';
      }
    });
    return '<svg class="seismo" viewBox="0 0 ' + W + ' ' + H + '">' + bars + '</svg>';
  }

  function render(st) {
    if (!st || st.kind === "none") {
      root.innerHTML = '<div class="box"><div class="empty">Open a Markdown file (<code>.md</code>) to record your drafting process and seal it with Ed25519.</div></div>';
      return;
    }

    if (st.kind === "proof") {
      root.innerHTML =
        '<div class="box">' +
          '<div class="bar"><span class="file">' + esc(st.fileName) + '</span><span class="pill solid">Proof</span></div>' +
          '<div class="body">' +
            '<button class="primary" data-act="verify">Verify .proof.md</button>' +
            (st.notice ? '<div class="notice ' + (st.noticeErr ? 'err' : '') + '">' + esc(st.notice) + '</div>' : '') +
          '</div>' +
        '</div>';
      bind();
      return;
    }

    if (!st.initialized) {
      root.innerHTML =
        '<div class="box">' +
          '<div class="bar"><span class="file">' + esc(st.fileName) + '</span><span class="pill">Off</span></div>' +
          '<div class="body">' +
            '<div class="muted">One click enables silent save checkpoints in <code>.git/objects/</code>. Deleted words are never stored.</div>' +
            '<button class="primary" data-act="init"' + (st.busy ? ' disabled' : '') + '>' + (st.busy ? 'Initializing...' : 'Start Recording') + '</button>' +
            '<button data-act="initSsh"' + (st.busy ? ' disabled' : '') + '>Start with ~/.ssh/id_ed25519</button>' +
            (st.notice ? '<div class="notice ' + (st.noticeErr ? 'err' : '') + '">' + esc(st.notice) + '</div>' : '') +
          '</div>' +
        '</div>';
      bind();
      return;
    }

    const cps = st.checkpoints || [];
    const pillClass = st.sealed ? 'pill solid' : 'pill';
    const pillLabel = st.busy ? 'Working' : (st.sealed ? 'Sealed' : 'Recording');
    const cpRows = cps.slice().reverse().slice(0, 12).map(c => {
      const t = (c.ts_utc || '').slice(11, 19);
      const tag = c.drand_round ? 'drand' : (c.rfc3161_tsr_b64 ? 'TSA' : '');
      return '<div class="cp-row">' +
        '<span>#' + c.seq + ' +' + (c.delta_added || 0) + ' -' + (c.delta_removed || 0) + '</span>' +
        '<span class="muted">' + esc(t) + (tag ? ' · ' + tag : '') + '</span>' +
      '</div>';
    }).join("");

    let pushLinks = "";
    if (st.lastPush && st.lastPush.verifier_url) {
      pushLinks =
        '<div class="row">' +
          '<button data-act="openVerifier">Open Verifier</button>' +
          '<button data-act="copyVerifier">Copy Link</button>' +
        '</div>';
    }

    const shortKey = st.identity && st.identity.pubkeyId
      ? st.identity.pubkeyId.replace("sha256:", "").slice(0, 16)
      : "local Ed25519";

    root.innerHTML =
      '<div class="box">' +
        '<div class="bar">' +
          '<span class="file" title="' + esc(st.relPath) + '">' + esc(st.fileName) + '</span>' +
          '<span class="' + pillClass + '">' + esc(pillLabel) + '</span>' +
        '</div>' +
        '<div class="body">' +
          '<div class="seismo-wrap">' +
            '<div class="seismo-head"><span>Save Cadence</span><span>' + esc(st.anchorLabel) + '</span></div>' +
            renderSeismograph(cps) +
          '</div>' +
          '<div class="metrics">' +
            '<div class="metric"><div class="m-label">Saves</div><div class="m-val">' + cps.length + '</div></div>' +
            '<div class="metric"><div class="m-label">Span</div><div class="m-val">' + esc(st.spanLabel) + '</div></div>' +
            '<div class="metric"><div class="m-label">Status</div><div class="m-val">' + (st.sealed ? 'Sealed' : 'Draft') + '</div></div>' +
          '</div>' +
          '<div class="actions">' +
            '<button class="primary" data-act="seal"' + (st.busy ? ' disabled' : '') + '>' + (st.busy ? 'Sealing...' : 'Seal Draft') + '</button>' +
            '<div class="row">' +
              '<button data-act="export"' + (st.busy ? ' disabled' : '') + '>Export .proof.md</button>' +
              '<button data-act="exportBadge"' + (st.busy ? ' disabled' : '') + '>Export SVG Card</button>' +
            '</div>' +
            '<button data-act="push"' + (st.busy ? ' disabled' : '') + '>Push to GitHub</button>' +
            pushLinks +
          '</div>' +
          (st.notice ? '<div class="notice ' + (st.noticeErr ? 'err' : '') + '">' + esc(st.notice) + '</div>' : '') +
        '</div>' +
      '</div>' +
      (cps.length > 0
        ? '<details open><summary>Checkpoints (' + cps.length + ')</summary><div class="details-body"><div class="list">' + cpRows + '</div></div></details>'
        : '') +
      '<details><summary>Identity &amp; Git</summary><div class="details-body">' +
        '<div><span class="muted">Key:</span> <span class="mono">' + esc(shortKey) + '</span></div>' +
        (st.identity && st.identity.domain ? '<div><span class="muted">Domain:</span> ' + esc(st.identity.domain) + '</div>' : '') +
        '<div class="row">' +
          '<button data-act="verify">Verify HEAD</button>' +
          '<button data-act="hooks">' + (st.identity && st.identity.hooksInstalled ? 'Hooks Active' : 'Install Hooks') + '</button>' +
        '</div>' +
      '</div></details>';
    bind();
  }

  function bind() {
    root.querySelectorAll("button[data-act]").forEach(btn => {
      btn.addEventListener("click", () => {
        vscode.postMessage({ type: btn.getAttribute("data-act") });
      });
    });
  }

  window.addEventListener("message", (e) => {
    if (e.data && e.data.type === "state") render(e.data.state);
  });
  vscode.postMessage({ type: "ready" });
</script>
</body>
</html>`;
}

function createExtension(vscode) {
  const output = vscode.window.createOutputChannel("Git Holograph");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  const lastDrandMs = new Map();
  const saveQueues = new Map();
  let warnedMissingBin = false;
  let webviewView = null;
  let currentBusy = false;
  let lastNotice = "";
  let lastNoticeErr = false;
  let lastPushResult = null;
  let lastComputedState = { kind: "none" };

  function cfg() {
    const c = vscode.workspace.getConfiguration("gitHolograph");
    return {
      bin: resolveBinary(c.get("binaryPath", "")),
      autoCheckpointOnSave: c.get("autoCheckpointOnSave", true),
      autoTimestampOnSeal: c.get("autoTimestampOnSeal", true),
      autoExportOnSeal: c.get("autoExportOnSeal", false),
      anchorIntervalSecs: Number(c.get("anchorIntervalSecs", 300)) || 0,
      domain: String(c.get("domain", "") || "").trim(),
      tsaUrl: c.get("tsaUrl", "https://freetsa.org/tsr") || "https://freetsa.org/tsr"
    };
  }

  function setNotice(msg, isErr = false) {
    lastNotice = msg;
    lastNoticeErr = isErr;
  }

  async function runHolograph(args, cwd) {
    const { bin } = cfg();
    try {
      return await execAsync(bin, args, cwd);
    } catch (e) {
      if (e.code === "ENOENT" && !warnedMissingBin) {
        warnedMissingBin = true;
        vscode.window.showWarningMessage(
          `git-holograph binary not found ("${bin}"). Install it or set gitHolograph.binaryPath in Settings.`
        );
      }
      throw e;
    }
  }

  function activeContext() {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.uri.scheme !== "file") return null;
    const filePath = editor.document.uri.fsPath;
    const repoRoot = findGitRoot(filePath);
    if (!repoRoot) return null;
    return {
      editor,
      filePath,
      repoRoot,
      relPath: toPosixRel(repoRoot, filePath),
      initialized: isHolographInitialized(repoRoot)
    };
  }

  function postState(state) {
    lastComputedState = state;
    if (webviewView && webviewView.webview) {
      webviewView.webview.postMessage({ type: "state", state });
    }
  }

  async function refreshStatusBar() {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.uri.scheme !== "file") {
      statusBar.hide();
      postState({ kind: "none" });
      return;
    }
    const filePath = editor.document.uri.fsPath;
    const fileName = path.basename(filePath);
    if (!isDraftMarkdown(filePath) && !filePath.toLowerCase().endsWith(".proof.md")) {
      statusBar.hide();
      postState({ kind: "none" });
      return;
    }
    if (filePath.toLowerCase().endsWith(".proof.md")) {
      statusBar.text = "$(verified) Holograph: Verify";
      statusBar.tooltip = "Click to verify this .proof.md file";
      statusBar.command = "gitHolograph.verify";
      statusBar.show();
      postState({ kind: "proof", fileName, notice: lastNotice, noticeErr: lastNoticeErr });
      return;
    }

    const ctx = activeContext();
    if (!ctx || !ctx.initialized) {
      statusBar.text = "$(circle-outline) Holograph: Start";
      statusBar.tooltip = "Click to start recording composition checkpoints for this Markdown file";
      statusBar.command = "gitHolograph.init";
      statusBar.show();
      postState({
        kind: "draft",
        initialized: false,
        fileName,
        busy: currentBusy,
        notice: lastNotice,
        noticeErr: lastNoticeErr
      });
      return;
    }

    const activeCps = await loadActiveCheckpoints(ctx.repoRoot, ctx.relPath);
    let sealed = false;
    let checkpoints = activeCps;
    if (activeCps.length === 0) {
      const headSealed = await loadSealedHeadForFile(ctx.repoRoot, ctx.relPath);
      if (headSealed && headSealed.proof && headSealed.proof.process) {
        sealed = true;
        checkpoints = headSealed.proof.process.checkpoints || [];
      }
    }

    const deltas = checkpoints.map((c) => (c.delta_added || 0) + (c.delta_removed || 0));
    const spark = renderSparkline(deltas);
    let spanSecs = 0;
    if (checkpoints.length >= 2) {
      const firstT = checkpoints[0].ts_ms || Date.parse(checkpoints[0].ts_utc || "");
      const lastT = checkpoints[checkpoints.length - 1].ts_ms || Date.parse(checkpoints[checkpoints.length - 1].ts_utc || "");
      if (Number.isFinite(firstT) && Number.isFinite(lastT) && lastT >= firstT) {
        spanSecs = Math.round((lastT - firstT) / 1000);
      }
    }
    const hasDrand = checkpoints.some((c) => c.drand_round);
    const hasTsa = checkpoints.some((c) => c.rfc3161_tsr_b64);
    const anchorLabel = hasDrand && hasTsa
      ? "UTC Sandwich"
      : hasDrand
        ? "drand"
        : hasTsa
          ? "RFC 3161"
          : "Offline";

    if (sealed) {
      statusBar.text = `$(pass-filled) Holograph: Sealed (${checkpoints.length})`;
      statusBar.tooltip = `${ctx.relPath} sealed (${checkpoints.length} saves · ${anchorLabel}). Click to open Git Holograph panel.`;
    } else if (checkpoints.length > 0) {
      const unit = checkpoints.length === 1 ? "save" : "saves";
      statusBar.text = `$(pulse) Holograph ${spark} · ${checkpoints.length} ${unit}`;
      statusBar.tooltip = `Recording ${ctx.relPath} (${checkpoints.length} ${unit} · ${formatDuration(spanSecs)}). Click to open Git Holograph panel.`;
    } else {
      statusBar.text = "$(pulse) Holograph: Ready";
      statusBar.tooltip = `Watching ${ctx.relPath}. Press Save to record checkpoint #0.`;
    }
    statusBar.command = "gitHolograph.openPanel";
    statusBar.show();

    postState({
      kind: "draft",
      initialized: true,
      sealed,
      busy: currentBusy,
      fileName,
      relPath: ctx.relPath,
      checkpoints,
      spanLabel: formatDuration(spanSecs),
      anchorLabel,
      identity: readIdentitySummary(ctx.repoRoot),
      lastPush: lastPushResult,
      notice: lastNotice,
      noticeErr: lastNoticeErr
    });
  }

  async function handleSave(doc) {
    if (!doc || doc.uri.scheme !== "file") return;
    const settings = cfg();
    if (!settings.autoCheckpointOnSave) return;
    const filePath = doc.uri.fsPath;
    if (!isDraftMarkdown(filePath)) return;
    const repoRoot = findGitRoot(filePath);
    if (!repoRoot || !isHolographInitialized(repoRoot)) return;

    const relPath = toPosixRel(repoRoot, filePath);
    const key = `${repoRoot}::${relPath}`;
    const prevTask = saveQueues.get(key) || Promise.resolve();
    const task = prevTask.then(async () => {
      const now = Date.now();
      const prev = lastDrandMs.get(key) || 0;
      const useDrand = settings.anchorIntervalSecs > 0 && (prev === 0 || now - prev >= settings.anchorIntervalSecs * 1000);

      const args = ["checkpoint", relPath];
      if (useDrand) {
        args.push("--drand");
        lastDrandMs.set(key, now);
      }

      try {
        await runHolograph(args, repoRoot);
        setNotice("", false);
        await refreshStatusBar();
      } catch (e) {
        output.appendLine(`[checkpoint] ${relPath}: ${e.message}`);
        setNotice(`Checkpoint note: ${e.message}`, true);
        await refreshStatusBar();
      }
    });
    saveQueues.set(key, task);
    return task;
  }

  async function initRepoFlow(useSsh = false) {
    const ctx = activeContext();
    const editor = vscode.window.activeTextEditor;
    const folder = ctx
      ? ctx.repoRoot
      : vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0]
        ? vscode.workspace.workspaceFolders[0].uri.fsPath
        : editor && editor.document.uri.scheme === "file"
          ? path.dirname(editor.document.uri.fsPath)
          : null;
    if (!folder) {
      vscode.window.showErrorMessage("Open a Markdown file or folder first.");
      return;
    }

    const settings = cfg();
    const args = ["init"];
    if (useSsh) args.push("--ssh");
    if (settings.domain) args.push("--domain", settings.domain);

    currentBusy = true;
    await refreshStatusBar();
    try {
      const { stdout } = await runHolograph(args, folder);
      output.appendLine("=== git holograph init ===");
      output.appendLine(stdout.trim());
      // Record initial checkpoint immediately for active Markdown file so the seismograph lights up right away
      if (editor && editor.document.uri.scheme === "file" && isDraftMarkdown(editor.document.uri.fsPath)) {
        const rel = toPosixRel(folder, editor.document.uri.fsPath);
        try {
          const cpArgs = ["checkpoint", rel];
          if (settings.anchorIntervalSecs > 0) {
            cpArgs.push("--drand");
            lastDrandMs.set(`${folder}::${rel}`, Date.now());
          }
          await runHolograph(cpArgs, folder);
        } catch {}
      }
      setNotice("Recording active. Every save updates the seismograph.", false);
      vscode.window.showInformationMessage("Git Holograph is recording saves for this workspace.");
    } catch (e) {
      setNotice(`Init failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`git-holograph init failed: ${e.message}`);
    } finally {
      currentBusy = false;
      await refreshStatusBar();
    }
  }

  async function cmdInit() {
    await initRepoFlow(false);
    try { await vscode.commands.executeCommand("gitHolograph.panel.focus"); } catch {}
  }

  async function cmdSeal() {
    let ctx = activeContext();
    if (!ctx) {
      const editor = vscode.window.activeTextEditor;
      if (!editor || !isDraftMarkdown(editor.document.uri.fsPath)) {
        vscode.window.showErrorMessage("Open a Markdown file to seal.");
        return;
      }
      await initRepoFlow(false);
      ctx = activeContext();
      if (!ctx) return;
    }
    if (!isDraftMarkdown(ctx.filePath)) {
      vscode.window.showErrorMessage("Open a Markdown file to seal.");
      return;
    }
    if (!ctx.initialized) {
      await initRepoFlow(false);
      ctx = activeContext();
      if (!ctx || !ctx.initialized) return;
    }
    if (ctx.editor.document.isDirty) {
      await ctx.editor.document.save();
    }

    const settings = cfg();
    const message = `Seal ${path.basename(ctx.filePath)}`;
    currentBusy = true;
    setNotice(settings.autoTimestampOnSeal ? "Sealing with UTC timestamp..." : "Sealing offline...", false);
    await refreshStatusBar();

    try {
      let stdout;
      let tsaFallback = false;
      if (settings.autoTimestampOnSeal) {
        try {
          ({ stdout } = await runHolograph(
            ["seal", ctx.relPath, "-m", message, "--timestamp", "--tsa-url", settings.tsaUrl],
            ctx.repoRoot
          ));
        } catch (tsaErr) {
          output.appendLine(`[seal] TSA unreachable (${tsaErr.message}); sealing offline`);
          tsaFallback = true;
          ({ stdout } = await runHolograph(["seal", ctx.relPath, "-m", message], ctx.repoRoot));
        }
      } else {
        ({ stdout } = await runHolograph(["seal", ctx.relPath, "-m", message], ctx.repoRoot));
      }

      const proof = JSON.parse(stdout);
      const saves = proof.process && proof.process.checkpoints ? proof.process.checkpoints.length : 0;
      output.appendLine(`=== Sealed ${ctx.relPath} (${saves} checkpoints) ===`);
      output.appendLine(stdout.trim());

      if (settings.autoExportOnSeal) {
        await cmdExport(true);
      }

      const note = tsaFallback
        ? `Sealed offline (${saves} saves; TSA unreachable).`
        : settings.autoTimestampOnSeal
          ? `Sealed with RFC 3161 UTC timestamp (${saves} saves).`
          : `Sealed offline (${saves} saves).`;
      setNotice(note, false);
      vscode.window.showInformationMessage(`Git Holograph: ${note}`);
    } catch (e) {
      setNotice(`Seal failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`Seal failed: ${e.message}`);
    } finally {
      currentBusy = false;
      await refreshStatusBar();
    }
  }

  async function cmdLog() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      const activeCps = isDraftMarkdown(ctx.filePath)
        ? await loadActiveCheckpoints(ctx.repoRoot, ctx.relPath)
        : [];
      const target = activeCps.length > 0 ? ctx.relPath : "HEAD";
      const { stdout } = await runHolograph(["log", target], ctx.repoRoot);
      output.clear();
      output.appendLine(stdout.trimEnd());
      output.show(true);
    } catch (e) {
      vscode.window.showErrorMessage(`Unable to read cadence log: ${e.message}`);
    }
  }

  async function cmdExport(silent = false) {
    const ctx = activeContext();
    if (!ctx) {
      if (!silent) vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      const { stdout } = await runHolograph(["export", "HEAD"], ctx.repoRoot);
      const base = ctx.filePath.replace(/\.(md|markdown|qmd)$/i, "");
      const outPath = `${base}.proof.md`;
      fs.writeFileSync(outPath, stdout, "utf8");
      setNotice(`Exported ${path.basename(outPath)}`, false);
      if (!silent) {
        const doc = await vscode.workspace.openTextDocument(outPath);
        await vscode.window.showTextDocument(doc, { preview: false });
        vscode.window.showInformationMessage(`Exported ${path.basename(outPath)}`);
      }
      await refreshStatusBar();
    } catch (e) {
      setNotice(`Export failed: ${e.message}`, true);
      if (!silent) vscode.window.showErrorMessage(`Export failed: ${e.message}`);
      await refreshStatusBar();
    }
  }

  async function cmdExportBadge() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      const target = ctx.filePath.toLowerCase().endsWith(".proof.md") ? ctx.filePath : "HEAD";
      const { stdout } = await runHolograph(["badge", target], ctx.repoRoot);
      const base = ctx.filePath.replace(/(\.proof)?\.(md|markdown|qmd)$/i, "");
      const outPath = `${base}.holograph.svg`;
      fs.writeFileSync(outPath, stdout, "utf8");
      setNotice(`Exported ${path.basename(outPath)}`, false);
      const doc = await vscode.workspace.openTextDocument(outPath);
      await vscode.window.showTextDocument(doc, { preview: false });
      vscode.window.showInformationMessage(`Exported ${path.basename(outPath)}`);
      await refreshStatusBar();
    } catch (e) {
      setNotice(`Badge export failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`Badge export failed: ${e.message}`);
      await refreshStatusBar();
    }
  }

  async function cmdPush() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    const remote = "origin";
    let setUrl = "";
    try {
      await execAsync("git", ["remote", "get-url", remote], ctx.repoRoot);
    } catch {
      const entered = await vscode.window.showInputBox({
        prompt: "Enter Git remote URL (e.g. git@github.com:user/repo.git)",
        placeHolder: "git@github.com:user/repo.git"
      });
      if (!entered) return;
      setUrl = entered.trim();
    }

    const args = ["push", remote];
    if (setUrl) args.push("--set-url", setUrl);

    currentBusy = true;
    setNotice("Pushing branch and sealed proofs...", false);
    await refreshStatusBar();
    try {
      const { stdout } = await runHolograph(args, ctx.repoRoot);
      const res = JSON.parse(stdout);
      lastPushResult = res;
      output.appendLine("=== git holograph push ===");
      output.appendLine(stdout.trim());
      setNotice(`Pushed ${res.branch} + sealed proofs to ${res.remote}.`, false);

      const buttons = [];
      if (res.verifier_url) buttons.push("Open Verifier", "Copy Link");
      if (res.github_graph_url) buttons.push("GitHub Graph");
      const pick = await vscode.window.showInformationMessage(
        `Pushed ${res.branch} + sealed proofs to ${res.remote}.`,
        ...buttons
      );
      if (pick === "Open Verifier" && res.verifier_url) {
        vscode.env.openExternal(vscode.Uri.parse(res.verifier_url));
      } else if (pick === "Copy Link" && res.verifier_url) {
        await vscode.env.clipboard.writeText(res.verifier_url);
      } else if (pick === "GitHub Graph" && res.github_graph_url) {
        vscode.env.openExternal(vscode.Uri.parse(res.github_graph_url));
      }
    } catch (e) {
      setNotice(`Push failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`Push failed: ${e.message}`);
    } finally {
      currentBusy = false;
      await refreshStatusBar();
    }
  }

  async function cmdVerify() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    const target = ctx.filePath.toLowerCase().endsWith(".proof.md") ? ctx.filePath : "HEAD";
    try {
      const { stdout } = await runHolograph(["verify", target], ctx.repoRoot);
      const res = JSON.parse(stdout);
      const label = (res.time_summary && res.time_summary.label) || "Verified";
      output.clear();
      output.appendLine(stdout.trim());
      setNotice(`Verified (${res.match_level} · ${label})`, false);
      vscode.window.showInformationMessage(`Holograph verified (${res.match_level} · ${label}).`);
      await refreshStatusBar();
    } catch (e) {
      setNotice(`Verification failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`Verification failed: ${e.message}`);
      await refreshStatusBar();
    }
  }

  async function cmdInstallHooks() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      const { stdout } = await runHolograph(["hook", "install"], ctx.repoRoot);
      setNotice("Auto-seal Git hooks installed.", false);
      vscode.window.showInformationMessage(stdout.trim() || "Installed git-holograph Git hooks.");
      await refreshStatusBar();
    } catch (e) {
      setNotice(`Hook install failed: ${e.message}`, true);
      vscode.window.showErrorMessage(`Hook install failed: ${e.message}`);
      await refreshStatusBar();
    }
  }

  async function cmdOpenPanel() {
    try {
      await vscode.commands.executeCommand("gitHolograph.panel.focus");
    } catch {
      await cmdLog();
    }
  }

  const webviewProvider = {
    resolveWebviewView(view) {
      webviewView = view;
      view.webview.options = { enableScripts: true };
      view.webview.html = buildWebviewHtml();
      view.onDidDispose(() => {
        if (webviewView === view) webviewView = null;
      });
      view.webview.onDidReceiveMessage(async (msg) => {
        if (!msg || !msg.type) return;
        switch (msg.type) {
          case "ready": await refreshStatusBar(); break;
          case "init": await initRepoFlow(false); break;
          case "initSsh": await initRepoFlow(true); break;
          case "seal": await cmdSeal(); break;
          case "export": await cmdExport(false); break;
          case "exportBadge": await cmdExportBadge(); break;
          case "push": await cmdPush(); break;
          case "verify": await cmdVerify(); break;
          case "hooks": await cmdInstallHooks(); break;
          case "openVerifier":
            if (lastPushResult && lastPushResult.verifier_url) {
              vscode.env.openExternal(vscode.Uri.parse(lastPushResult.verifier_url));
            }
            break;
          case "copyVerifier":
            if (lastPushResult && lastPushResult.verifier_url) {
              await vscode.env.clipboard.writeText(lastPushResult.verifier_url);
              setNotice("Copied sav.phd verifier URL to clipboard.", false);
              await refreshStatusBar();
            }
            break;
        }
      });
    }
  };

  return {
    statusBar,
    output,
    webviewProvider,
    getLastState: () => lastComputedState,
    handleSave,
    refreshStatusBar,
    commands: {
      "gitHolograph.openPanel": cmdOpenPanel,
      "gitHolograph.init": cmdInit,
      "gitHolograph.seal": cmdSeal,
      "gitHolograph.log": cmdLog,
      "gitHolograph.push": cmdPush,
      "gitHolograph.export": cmdExport,
      "gitHolograph.exportBadge": cmdExportBadge,
      "gitHolograph.verify": cmdVerify,
      "gitHolograph.installHooks": cmdInstallHooks
    }
  };
}

function activate(context) {
  const vscode = require("vscode");
  const ext = createExtension(vscode);

  context.subscriptions.push(
    ext.statusBar,
    ext.output,
    vscode.window.registerWebviewViewProvider("gitHolograph.panel", ext.webviewProvider)
  );
  for (const [id, fn] of Object.entries(ext.commands)) {
    context.subscriptions.push(vscode.commands.registerCommand(id, fn));
  }
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => ext.handleSave(doc)),
    vscode.window.onDidChangeActiveTextEditor(() => ext.refreshStatusBar())
  );

  ext.refreshStatusBar();
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  createExtension,
  resolveBinary,
  renderSparkline,
  isDraftMarkdown,
  findGitRoot,
  isHolographInitialized
};
