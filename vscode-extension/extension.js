"use strict";

const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");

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

function toPosixRel(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join("/");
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

async function countActiveCheckpoints(repoRoot, relPath) {
  const ref = `refs/compose/${relPath.replace(/^\/+|\/+$/g, "")}`;
  try {
    const { stdout } = await execAsync("git", ["rev-list", "--count", ref], repoRoot);
    const n = parseInt(stdout.trim(), 10);
    return Number.isFinite(n) ? n : 0;
  } catch {
    return 0;
  }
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

function createExtension(vscode) {
  const output = vscode.window.createOutputChannel("Git Holograph");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  const lastDrandMs = new Map();
  const saveQueues = new Map();
  let warnedMissingBin = false;

  function cfg() {
    const c = vscode.workspace.getConfiguration("gitHolograph");
    return {
      bin: resolveBinary(c.get("binaryPath", "")),
      autoCheckpointOnSave: c.get("autoCheckpointOnSave", true),
      anchorIntervalSecs: Number(c.get("anchorIntervalSecs", 300)) || 0,
      tsaUrl: c.get("tsaUrl", "https://freetsa.org/tsr") || "https://freetsa.org/tsr"
    };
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

  async function refreshStatusBar() {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.uri.scheme !== "file") {
      statusBar.hide();
      return;
    }
    const filePath = editor.document.uri.fsPath;
    if (!isDraftMarkdown(filePath) && !filePath.toLowerCase().endsWith(".proof.md")) {
      statusBar.hide();
      return;
    }
    if (filePath.toLowerCase().endsWith(".proof.md")) {
      statusBar.text = "$(verified) Holograph: Verify";
      statusBar.tooltip = "Click to verify this .proof.md file";
      statusBar.command = "gitHolograph.verify";
      statusBar.show();
      return;
    }
    const ctx = activeContext();
    if (!ctx || !ctx.initialized) {
      statusBar.text = "$(circle-outline) Holograph: Init";
      statusBar.tooltip = ctx
        ? "Initialize git-holograph in this repository"
        : "Initialize Git + git-holograph in this folder";
      statusBar.command = "gitHolograph.init";
      statusBar.show();
      return;
    }
    const count = await countActiveCheckpoints(ctx.repoRoot, ctx.relPath);
    statusBar.text = count === 1
      ? "$(edit) Holograph: 1 save"
      : `$(edit) Holograph: ${count} saves`;
    statusBar.tooltip = `git-holograph watching ${ctx.relPath} (click for menu)`;
    statusBar.command = "gitHolograph.menu";
    statusBar.show();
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
        await refreshStatusBar();
      } catch (e) {
        output.appendLine(`[checkpoint] ${relPath}: ${e.message}`);
      }
    });
    saveQueues.set(key, task);
    return task;
  }

  async function cmdInit() {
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
      vscode.window.showErrorMessage("Open a folder or Markdown file first.");
      return;
    }

    const mode = await vscode.window.showQuickPick(
      [
        { label: "Generate repo-local Ed25519 key", value: "local", detail: "Works offline with zero SSH setup" },
        { label: "Reuse ~/.ssh/id_ed25519", value: "ssh", detail: "Matches github.com/<user>.keys (unencrypted Ed25519 key)" }
      ],
      { placeHolder: "Select Ed25519 signing key for git-holograph" }
    );
    if (!mode) return;

    const domain = await vscode.window.showInputBox({
      prompt: "Optional domain serving /.well-known/holograph.json (leave blank to skip)",
      placeHolder: "yourdomain.com"
    });
    if (domain === undefined) return;

    const args = ["init"];
    if (mode.value === "ssh") args.push("--ssh");
    if (domain.trim()) args.push("--domain", domain.trim());

    try {
      const { stdout } = await runHolograph(args, folder);
      output.appendLine("=== git holograph init ===");
      output.appendLine(stdout.trim());
      vscode.window.showInformationMessage("git-holograph initialized. Markdown saves are now recorded automatically.");
      await refreshStatusBar();
    } catch (e) {
      vscode.window.showErrorMessage(`git-holograph init failed: ${e.message}`);
    }
  }

  async function cmdSeal() {
    const ctx = activeContext();
    if (!ctx || !isDraftMarkdown(ctx.filePath)) {
      vscode.window.showErrorMessage("Open a Markdown file inside a Git repository to seal.");
      return;
    }
    if (!ctx.initialized) {
      await cmdInit();
      if (!isHolographInitialized(ctx.repoRoot)) return;
    }
    if (ctx.editor.document.isDirty) {
      await ctx.editor.document.save();
    }

    const message = await vscode.window.showInputBox({
      prompt: `Commit message for sealing ${ctx.relPath}`,
      value: `Seal ${path.basename(ctx.relPath)}`
    });
    if (!message) return;

    const tsMode = await vscode.window.showQuickPick(
      [
        { label: "Seal offline (instant)", value: "offline" },
        { label: "Seal with RFC 3161 UTC timestamp", value: "tsa", detail: cfg().tsaUrl }
      ],
      { placeHolder: "Timestamping option" }
    );
    if (!tsMode) return;

    const args = ["seal", ctx.relPath, "-m", message];
    if (tsMode.value === "tsa") {
      args.push("--timestamp", "--tsa-url", cfg().tsaUrl);
    }

    try {
      const { stdout } = await runHolograph(args, ctx.repoRoot);
      const proof = JSON.parse(stdout);
      const saves = proof.process && proof.process.checkpoints ? proof.process.checkpoints.length : 0;
      output.appendLine(`=== Sealed ${ctx.relPath} (${saves} checkpoints) ===`);
      output.appendLine(stdout.trim());
      await refreshStatusBar();

      const action = await vscode.window.showInformationMessage(
        `Sealed ${ctx.relPath} (${saves} saves).`,
        "Export .proof.md",
        "Push to Remote",
        "Show Log"
      );
      if (action === "Export .proof.md") await cmdExport();
      else if (action === "Push to Remote") await cmdPush();
      else if (action === "Show Log") await cmdLog();
    } catch (e) {
      vscode.window.showErrorMessage(`Seal failed: ${e.message}`);
    }
  }

  async function cmdLog() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      let out;
      const activeCount = isDraftMarkdown(ctx.filePath)
        ? await countActiveCheckpoints(ctx.repoRoot, ctx.relPath)
        : 0;
      const target = activeCount > 0 ? ctx.relPath : "HEAD";
      out = (await runHolograph(["log", target], ctx.repoRoot)).stdout;
      output.clear();
      output.appendLine(out.trimEnd());
      output.show(true);
    } catch (e) {
      vscode.window.showErrorMessage(`Unable to read cadence log: ${e.message}`);
    }
  }

  async function cmdExport() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    try {
      const { stdout } = await runHolograph(["export", "HEAD"], ctx.repoRoot);
      const base = ctx.filePath.replace(/\.(md|markdown|qmd)$/i, "");
      const outPath = `${base}.proof.md`;
      fs.writeFileSync(outPath, stdout, "utf8");
      const doc = await vscode.workspace.openTextDocument(outPath);
      await vscode.window.showTextDocument(doc, { preview: false });
      vscode.window.showInformationMessage(`Exported ${path.basename(outPath)}`);
    } catch (e) {
      vscode.window.showErrorMessage(`Export failed: ${e.message}`);
    }
  }

  async function cmdPush() {
    const ctx = activeContext();
    if (!ctx) {
      vscode.window.showErrorMessage("Open a file inside a Git repository first.");
      return;
    }
    const remote = await vscode.window.showInputBox({
      prompt: "Git remote name",
      value: "origin"
    });
    if (!remote) return;

    let setUrl = "";
    try {
      await execAsync("git", ["remote", "get-url", remote], ctx.repoRoot);
    } catch {
      const entered = await vscode.window.showInputBox({
        prompt: `Remote "${remote}" not configured. Enter remote URL (e.g. git@github.com:user/repo.git)`,
        placeHolder: "git@github.com:user/repo.git"
      });
      if (!entered) return;
      setUrl = entered.trim();
    }

    const args = ["push", remote];
    if (setUrl) args.push("--set-url", setUrl);

    try {
      const { stdout } = await runHolograph(args, ctx.repoRoot);
      const res = JSON.parse(stdout);
      output.appendLine("=== git holograph push ===");
      output.appendLine(stdout.trim());

      const buttons = [];
      if (res.verifier_url) buttons.push("Open Verifier", "Copy Verifier Link");
      if (res.github_graph_url) buttons.push("Open GitHub Graph");

      const pick = await vscode.window.showInformationMessage(
        `Pushed ${res.branch} + sealed proofs to ${res.remote}.`,
        ...buttons
      );
      if (pick === "Open Verifier" && res.verifier_url) {
        vscode.env.openExternal(vscode.Uri.parse(res.verifier_url));
      } else if (pick === "Copy Verifier Link" && res.verifier_url) {
        await vscode.env.clipboard.writeText(res.verifier_url);
        vscode.window.showInformationMessage("Copied sav.phd verifier URL to clipboard.");
      } else if (pick === "Open GitHub Graph" && res.github_graph_url) {
        vscode.env.openExternal(vscode.Uri.parse(res.github_graph_url));
      }
    } catch (e) {
      vscode.window.showErrorMessage(`Push failed: ${e.message}`);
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
      output.show(true);
      vscode.window.showInformationMessage(
        `Holograph verified (${res.match_level} · ${label}).`
      );
    } catch (e) {
      vscode.window.showErrorMessage(`Verification failed: ${e.message}`);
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
      vscode.window.showInformationMessage(stdout.trim() || "Installed git-holograph Git hooks.");
    } catch (e) {
      vscode.window.showErrorMessage(`Hook install failed: ${e.message}`);
    }
  }

  async function cmdMenu() {
    const pick = await vscode.window.showQuickPick(
      [
        { label: "Seal Current File", cmd: "gitHolograph.seal" },
        { label: "Show Drafting Cadence Log", cmd: "gitHolograph.log" },
        { label: "Push Sealed Proofs to Remote", cmd: "gitHolograph.push" },
        { label: "Export .proof.md", cmd: "gitHolograph.export" },
        { label: "Verify Current File / HEAD", cmd: "gitHolograph.verify" },
        { label: "Install Auto-Seal Git Hooks", cmd: "gitHolograph.installHooks" }
      ],
      { placeHolder: "Git Holograph" }
    );
    if (pick) await vscode.commands.executeCommand(pick.cmd);
  }

  return {
    statusBar,
    output,
    handleSave,
    refreshStatusBar,
    commands: {
      "gitHolograph.menu": cmdMenu,
      "gitHolograph.init": cmdInit,
      "gitHolograph.seal": cmdSeal,
      "gitHolograph.log": cmdLog,
      "gitHolograph.push": cmdPush,
      "gitHolograph.export": cmdExport,
      "gitHolograph.verify": cmdVerify,
      "gitHolograph.installHooks": cmdInstallHooks
    }
  };
}

function activate(context) {
  const vscode = require("vscode");
  const ext = createExtension(vscode);

  context.subscriptions.push(ext.statusBar, ext.output);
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
  isDraftMarkdown,
  findGitRoot,
  isHolographInitialized
};
