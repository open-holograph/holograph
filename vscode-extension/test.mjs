import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { createExtension, resolveBinary, renderSparkline } = require("./extension.js");

// 0. Verify bundled binary preference and sparkline rendering
const exeName = process.platform === "win32" ? "git-holograph.exe" : "git-holograph";
const bundledPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "bin", exeName);
if (fs.existsSync(bundledPath)) {
  assert.equal(resolveBinary(""), bundledPath, "empty config should resolve bundled binary");
  assert.equal(resolveBinary("git-holograph"), bundledPath, "default config should resolve bundled binary");
} else {
  assert.equal(resolveBinary(""), "git-holograph", "should fall back to PATH when bin/ is absent");
}
assert.equal(resolveBinary("/custom/path/git-holograph"), "/custom/path/git-holograph", "explicit override wins");
assert.equal(renderSparkline([10, 50, 100]).length, 3);

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "holograph-vscode-test-"));
const repoDir = path.join(tmpBase, "blog");
const bareDir = path.join(tmpBase, "remote.git");
fs.mkdirSync(repoDir);
fs.mkdirSync(bareDir);
execFileSync("git", ["init", "--bare"], { cwd: bareDir });
execFileSync("git", ["init"], { cwd: repoDir });
execFileSync("git", ["config", "user.name", "Tom"], { cwd: repoDir });
execFileSync("git", ["config", "user.email", "tom@sav.phd"], { cwd: repoDir });
execFileSync("git", ["config", "commit.gpgsign", "false"], { cwd: repoDir });

const essayPath = path.join(repoDir, "essay.md");
fs.writeFileSync(essayPath, "Opening paragraph.\n", "utf8");

const outputLines = [];
const infoMessages = [];
const inputQueue = [];
const postedStates = [];

const mockVscode = {
  StatusBarAlignment: { Right: 2 },
  Uri: { parse: (s) => ({ toString: () => s }) },
  env: {
    openExternal: () => {},
    clipboard: { writeText: async () => {} }
  },
  workspace: {
    workspaceFolders: [{ uri: { fsPath: repoDir } }],
    getConfiguration: () => ({
      get: (k, def) => {
        if (k === "anchorIntervalSecs") return 0;
        if (k === "autoTimestampOnSeal") return false;
        return def;
      }
    }),
    openTextDocument: async (p) => ({ uri: { scheme: "file", fsPath: p } })
  },
  window: {
    activeTextEditor: {
      document: { uri: { scheme: "file", fsPath: essayPath }, isDirty: false, save: async () => true }
    },
    createOutputChannel: () => ({
      appendLine: (s) => outputLines.push(s),
      clear: () => { outputLines.length = 0; },
      show: () => {},
      dispose: () => {}
    }),
    createStatusBarItem: () => ({
      text: "",
      tooltip: "",
      command: "",
      visible: false,
      show() { this.visible = true; },
      hide() { this.visible = false; },
      dispose() {}
    }),
    showQuickPick: async () => { throw new Error("1-click flow should not require QuickPick"); },
    showInputBox: async (opts) => {
      const next = inputQueue.shift();
      return next !== undefined ? next : (opts.value ?? "");
    },
    showInformationMessage: async (msg) => {
      infoMessages.push(msg);
      return undefined;
    },
    showWarningMessage: async (msg) => { throw new Error(`Unexpected warning: ${msg}`); },
    showErrorMessage: async (msg) => { throw new Error(`Unexpected error: ${msg}`); },
    showTextDocument: async () => {}
  },
  commands: {
    executeCommand: async () => {}
  }
};

const ext = createExtension(mockVscode);
ext.webviewProvider.resolveWebviewView({
  webview: {
    options: {},
    html: "",
    postMessage: (m) => { if (m.type === "state") postedStates.push(m.state); },
    onDidReceiveMessage: () => {}
  },
  onDidDispose: () => {}
});

// 1. Plain non-Git folder still shows Start Recording in status bar & sidebar
const plainDir = path.join(tmpBase, "plain-notes");
fs.mkdirSync(plainDir);
const plainFile = path.join(plainDir, "notes.md");
fs.writeFileSync(plainFile, "Plain markdown.\n", "utf8");
mockVscode.window.activeTextEditor.document.uri.fsPath = plainFile;
await ext.refreshStatusBar();
assert.equal(ext.statusBar.visible, true);
assert.equal(ext.statusBar.text, "$(circle-outline) Holograph: Start");
assert.equal(ext.getLastState().initialized, false);

// Switch back to repoDir essay.md
mockVscode.window.activeTextEditor.document.uri.fsPath = essayPath;
await ext.refreshStatusBar();
assert.equal(ext.statusBar.text, "$(circle-outline) Holograph: Start");

// 2. One-click Init (zero prompts!) initializes repo AND records initial checkpoint #0
await ext.commands["gitHolograph.init"]();
assert.equal(ext.getLastState().initialized, true);
assert.equal(ext.getLastState().checkpoints.length, 1);
assert.ok(ext.statusBar.text.includes("1 save"), `expected 1 save in status bar: ${ext.statusBar.text}`);

// 3. Save twice more and confirm live sparkline + checkpoint count updates
fs.writeFileSync(essayPath, "Opening paragraph.\n\nSecond paragraph.\n", "utf8");
await ext.handleSave({ uri: { scheme: "file", fsPath: essayPath } });
assert.equal(ext.getLastState().checkpoints.length, 2);
assert.ok(ext.statusBar.text.includes("2 saves"), `expected 2 saves: ${ext.statusBar.text}`);

fs.writeFileSync(essayPath, "Opening paragraph.\n\nSecond paragraph.\n\nThird paragraph.\n", "utf8");
await ext.handleSave({ uri: { scheme: "file", fsPath: essayPath } });
assert.equal(ext.getLastState().checkpoints.length, 3);
assert.ok(ext.statusBar.text.includes("3 saves"), `expected 3 saves: ${ext.statusBar.text}`);

// 4. One-click Seal (zero prompts!) transitions sidebar and status bar to Sealed
await ext.commands["gitHolograph.seal"]();
assert.equal(ext.getLastState().sealed, true);
assert.equal(ext.getLastState().checkpoints.length, 3);
assert.equal(ext.statusBar.text, "$(pass-filled) Holograph: Sealed (3)");

// 5. Export .proof.md and static monochrome SVG colophon card
await ext.commands["gitHolograph.export"]();
const proofPath = path.join(repoDir, "essay.proof.md");
assert.ok(fs.existsSync(proofPath), "essay.proof.md should be exported");

await ext.commands["gitHolograph.exportBadge"]();
const badgePath = path.join(repoDir, "essay.holograph.svg");
assert.ok(fs.existsSync(badgePath), "essay.holograph.svg should be exported");
assert.ok(fs.readFileSync(badgePath, "utf8").includes("<svg "), "badge should be valid SVG");

// 6. Verify HEAD
await ext.commands["gitHolograph.verify"]();
assert.ok(infoMessages.some((m) => m.includes("Holograph verified (exact")), "verify should confirm exact match");

// 7. Push to bare remote (only prompts for URL because origin isn't set yet)
inputQueue.push(bareDir);
await ext.commands["gitHolograph.push"]();
assert.ok(infoMessages.some((m) => m.includes("Pushed")), "push should succeed");

assert.ok(postedStates.length >= 6, "webview should receive live state updates");
fs.rmSync(tmpBase, { recursive: true, force: true });
console.log("PASS VS Code extension visual & 1-click E2E test");
