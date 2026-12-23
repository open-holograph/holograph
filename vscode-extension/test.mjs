import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { createExtension, resolveBinary } = require("./extension.js");

// 0. Verify bundled binary preference when vscode-extension/bin/git-holograph exists
const exeName = process.platform === "win32" ? "git-holograph.exe" : "git-holograph";
const bundledPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "bin", exeName);
if (fs.existsSync(bundledPath)) {
  assert.equal(resolveBinary(""), bundledPath, "empty config should resolve bundled binary");
  assert.equal(resolveBinary("git-holograph"), bundledPath, "default config should resolve bundled binary");
} else {
  assert.equal(resolveBinary(""), "git-holograph", "should fall back to PATH when bin/ is absent");
}
assert.equal(resolveBinary("/custom/path/git-holograph"), "/custom/path/git-holograph", "explicit override wins");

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
const quickPickQueue = [];
const inputQueue = [];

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
      get: (k, def) => (k === "anchorIntervalSecs" ? 0 : def)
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
    showQuickPick: async (items) => {
      const idx = quickPickQueue.shift() ?? 0;
      return items[idx];
    },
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

// 1. Even in a brand-new plain folder (no .git yet), status bar still shows Holograph: Init
const plainDir = path.join(tmpBase, "plain-notes");
fs.mkdirSync(plainDir);
const plainFile = path.join(plainDir, "notes.md");
fs.writeFileSync(plainFile, "Plain markdown.\n", "utf8");
mockVscode.window.activeTextEditor.document.uri.fsPath = plainFile;
await ext.refreshStatusBar();
assert.equal(ext.statusBar.visible, true);
assert.equal(ext.statusBar.text, "$(circle-outline) Holograph: Init");

// Switch back to repoDir essay.md
mockVscode.window.activeTextEditor.document.uri.fsPath = essayPath;
await ext.refreshStatusBar();
assert.equal(ext.statusBar.visible, true);
assert.equal(ext.statusBar.text, "$(circle-outline) Holograph: Init");

// 2. Run Init (local key, no domain)
quickPickQueue.push(0);
inputQueue.push("");
await ext.commands["gitHolograph.init"]();
assert.equal(ext.statusBar.text, "$(edit) Holograph: 0 saves");

// 3. Save 3 times and confirm status bar increments automatically
await ext.handleSave({ uri: { scheme: "file", fsPath: essayPath } });
assert.equal(ext.statusBar.text, "$(edit) Holograph: 1 save");

fs.writeFileSync(essayPath, "Opening paragraph.\n\nSecond paragraph.\n", "utf8");
await ext.handleSave({ uri: { scheme: "file", fsPath: essayPath } });
assert.equal(ext.statusBar.text, "$(edit) Holograph: 2 saves");

fs.writeFileSync(essayPath, "Opening paragraph.\n\nSecond paragraph.\n\nThird paragraph.\n", "utf8");
await ext.handleSave({ uri: { scheme: "file", fsPath: essayPath } });
assert.equal(ext.statusBar.text, "$(edit) Holograph: 3 saves");

// 4. Show cadence log while drafting
await ext.commands["gitHolograph.log"]();
assert.ok(outputLines.join("\n").includes("3 checkpoints"), "log should show 3 checkpoints");

// 5. Seal offline
inputQueue.push("Publish essay from VS Code");
quickPickQueue.push(0);
await ext.commands["gitHolograph.seal"]();
assert.equal(ext.statusBar.text, "$(edit) Holograph: 0 saves");

// 6. Export .proof.md
await ext.commands["gitHolograph.export"]();
const proofPath = path.join(repoDir, "essay.proof.md");
assert.ok(fs.existsSync(proofPath), "essay.proof.md should be exported");

// 7. Verify HEAD
await ext.commands["gitHolograph.verify"]();
assert.ok(infoMessages.some((m) => m.includes("Holograph verified (exact")), "verify should confirm exact match");

// 8. Push to bare remote via extension
inputQueue.push("origin", bareDir);
await ext.commands["gitHolograph.push"]();
assert.ok(infoMessages.some((m) => m.includes("Pushed")), "push should succeed");

fs.rmSync(tmpBase, { recursive: true, force: true });
console.log("PASS VS Code extension E2E test (init -> 3 saves -> log -> seal -> export -> verify -> push)");
