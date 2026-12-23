(function () {
  "use strict";

  const Core = window.HolographCore;
  if (!Core) return;

  function findProofSource() {
    const linkEl = document.querySelector('link[rel="holograph-proof"][href]');
    if (linkEl) return { kind: "url", href: linkEl.href };

    const hostEl = document.querySelector("[data-holograph], [data-git-holograph]");
    if (hostEl) {
      const src = hostEl.getAttribute("data-holograph") || hostEl.getAttribute("data-git-holograph");
      if (src) return { kind: "url", href: new URL(src, location.href).href };
    }

    const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
    let node;
    while ((node = walker.nextNode())) {
      const val = (node.nodeValue || "").trim();
      if (val.startsWith(Core.SPEC)) {
        return { kind: "comment", json: val.slice(Core.SPEC.length).trim() };
      }
    }
    return null;
  }

  // Passive detection on page load (zero network requests)
  const detected = findProofSource();
  try {
    chrome.runtime.sendMessage({ type: "holograph-detected", hasProof: !!detected });
  } catch {}

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || msg.type !== "holograph-verify") return;
    (async () => {
      const src = findProofSource();
      if (!src) {
        sendResponse({ found: false });
        return;
      }
      try {
        let proof = null;
        if (src.kind === "url") {
          const txt = await fetch(src.href).then((r) => {
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            return r.text();
          });
          proof = Core.parseProofText(txt).proof;
        } else {
          proof = JSON.parse(src.json);
        }
        if (!proof) {
          sendResponse({ found: false, error: "Invalid holograph-proof-v1 payload" });
          return;
        }

        const domRoot = document.querySelector("article") || document.querySelector("main") || document.body;
        // Reset previous extension highlights before re-verifying
        domRoot.querySelectorAll("[data-holograph-modified]").forEach((el) => {
          el.removeAttribute("data-holograph-modified");
          el.style.borderLeft = "";
          el.style.paddingLeft = "";
          el.style.opacity = "";
        });

        const res = await Core.verifyDocument(proof, {
          domRoot,
          highlightModified: !!msg.highlight
        });

        sendResponse({
          found: true,
          source: src.kind === "url" ? src.href : "embedded comment",
          ok: res.ok,
          crypto_ok: res.crypto_ok,
          content_level: res.content_level,
          content_pill: res.content_pill,
          time_pill: res.time_pill,
          identity_pill: res.identity_pill,
          verified_domain: res.verified_domain,
          matched_blocks: res.matched_blocks,
          total_blocks: res.total_blocks,
          modified_count: res.modified_indices.length,
          author_name: (proof.author && proof.author.name) || "author",
          short_id: (res.crypto.computed_pubkey_id || "").replace("sha256:", "").slice(0, 16),
          sealed_utc: proof.process ? proof.process.sealed_utc : "",
          checkpoints: (proof.process && proof.process.checkpoints) || []
        });
      } catch (e) {
        sendResponse({ found: true, error: e.message || String(e) });
      }
    })();
    return true;
  });
})();
