# git-holograph Browser Extension (Manifest V3)

Zero-dependency, independent browser verifier for `holograph-proof-v1`.

Readers do not need to trust a website's own embedded widget. Whenever a page publishes `<link rel="holograph-proof" href="...">` or an embedded `<!-- holograph-proof-v1 ... -->` comment, the toolbar icon lights up with an **`H`** badge. Clicking it verifies the live page DOM independently using native WebCrypto (`SHA-256` + `Ed25519`), checks `author.domain` against `/.well-known/holograph.json`, and highlights any modified paragraphs.

## Load Unpacked (Chrome / Brave / Edge)
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select this `extension/` directory.

## Load Temporary Add-on (Firefox)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `extension/manifest.json`.
