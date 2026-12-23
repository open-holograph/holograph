(async function () {
  "use strict";

  const bodyEl = document.getElementById("body");
  const Core = window.HolographCore;

  async function run(highlight) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || tab.id == null) {
      bodyEl.textContent = "No active tab.";
      return;
    }
    chrome.tabs.sendMessage(tab.id, { type: "holograph-verify", highlight }, (res) => {
      if (chrome.runtime.lastError || !res) {
        bodyEl.textContent = "No holograph-proof-v1 signal found on this page.";
        return;
      }
      if (!res.found) {
        bodyEl.textContent = "No holograph-proof-v1 proof link or comment found on this page.";
        return;
      }
      if (res.error) {
        bodyEl.textContent = "Verification error: " + res.error;
        return;
      }

      const esc = Core.escapeHtml;
      bodyEl.innerHTML = `
        <div class="pills" style="margin-bottom:8px;">
          <span class="pill strong">${esc(res.content_pill)}</span>
          <span class="pill">${esc(res.time_pill)}</span>
          <span class="pill">${esc(res.identity_pill)}</span>
        </div>
        <canvas id="seismo" width="312" height="40" style="margin-bottom:8px;"></canvas>
        <div class="meta">
          <span><strong>${esc(res.author_name)}</strong> · ${esc(res.short_id)} · ${res.checkpoints.length} checkpoints</span>
          <span>Sealed ${esc(res.sealed_utc)}</span>
        </div>
        ${res.modified_count > 0 ? `<button id="hlBtn" style="margin-top:8px;">Highlight ${res.modified_count} modified paragraph${res.modified_count === 1 ? "" : "s"}</button>` : ""}
      `;
      const canvas = document.getElementById("seismo");
      if (canvas && Core) {
        Core.drawCheckpointSeismograph(canvas, document.documentElement, res.checkpoints);
      }
      const hlBtn = document.getElementById("hlBtn");
      if (hlBtn) {
        hlBtn.addEventListener("click", () => run(true));
      }
    });
  }

  run(false);
})();
