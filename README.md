# git-holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* - Walter Benjamin

Local software and hardware verification of written text via git.

In law and literature, a **holograph** is a document written entirely in the hand of its author. `git-holograph` logs composition events (keystrokes, pauses, deletions, dwell times) natively inside `.git/objects/` (`refs/compose/*`), signs them into normal Git commits with **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports a self-contained `.proof.md` file verifiable offline.

Rather than relying on post-hoc AI detectors, it records the composition process itself. This produces a verifiable artifact that is costly to fake in software, and prepares the ground for **DIY hardware signing** via an inline USB dongle (Waveshare RP2350-USB-A) that signs physical keypresses in silicon before they reach the OS.

---

## Local Installation

### One-Line Install (macOS & Linux)
```bash
curl -fsSL https://raw.githubusercontent.com/trsav/git-holograph/main/install.sh | sh
```

### From Source (Rust)
Requires **Git** and **Rust (`cargo`)**:

```bash
git clone https://github.com/trsav/git-holograph
cd git-holograph
cargo install --path .
```

### Two Ways to Write
- **Built-in editor** (`git holograph serve`): Opens `http://127.0.0.1:8000` with full keystroke, dwell-time, and nonlinear revision (`cursor_jumps`) capture, verified **Passkey / Touch ID Secure Enclave signing** (`□ Passkey`), optional live **UTC sandwich** (continuous `drand` pulses + RFC 3161 TSA), and a **Verify** tab.
- **Any editor** (`git holograph watch essay.md --anchor-secs 300`): Keep using Vim, Neovim, VS Code, Obsidian, or any other editor. Every save is diffed into `.git/objects/`. When `--anchor-secs` is set, periodic chunks embed a live League of Entropy `drand` pulse alongside an RFC 3161 UTC timestamp, proving writing happened in real time between unpredictable public rounds.

### CLI Usage
```bash
git holograph init                                       # defaults to git config user.name
git holograph watch essay.md --anchor-secs 300           # edit in Vim, VS Code, Obsidian + live drand & UTC anchors
git holograph seal essay.md -m "First draft"             # 100% offline
git holograph seal essay.md --timestamp                  # opt-in RFC 3161 UTC timestamp (FreeTSA)
git holograph seal essay.md --platform-attest attest.json # optional OS Secure Enclave attestation (App Attest / Play Integrity)
git holograph verify HEAD                                # verify a sealed Git commit
git holograph verify essay.proof.md --key author.json    # verify any standalone .proof.md file offline
git holograph export HEAD > essay.proof.md               # privacy-first (no deleted drafts)
git holograph export HEAD --include-replay > essay.proof.md
git holograph pubkey > git-holograph.json
git holograph checkpoint essay.md --drand                # record a single external edit bound to the latest drand round
```

---

## Drop-In Web Widget

Include `widget/git-holograph-widget.js` on any webpage to render a client-side verified colophon and cadence seismograph (plus an interactive keystroke replay scrubber when exported with `--include-replay` / **Include replay**):

```html
<div data-git-holograph="./essay.proof.md"></div>
<script src="./widget/git-holograph-widget.js"></script>
```

---

## Optional: Run with Docker

```bash
docker build -t git-holograph .
docker run -p 8000:8000 -v $(pwd)/my-writings:/data/repo git-holograph
```

---

## Threat Model & Limits

`git-holograph` is a **voluntary colophon and high-craft social signal**, not adversarial-grade anti-cheat proof. Every layer has clear, honest boundaries:

| Layer / Limit | What It Protects Against | What It Cannot Stop |
| :--- | :--- | :--- |
| **Software mode + Continuous `drand` & RFC 3161** | Casual copy-paste, post-seal tampering, pre-computed drafts, and backdated timestamps. Periodic `drand` pulses are verified for monotonic round progression across the Git object chain and paired with RFC 3161 UTC anchors. | OS/browser automation (`Playwright`, `xdotool`) running live in real time, or local clock manipulation when offline. |
| **Passkey / Secure Enclave (WebAuthn) & OS Platform Attestation** | Uses factory-locked silicon (Touch ID, Face ID, Windows Hello, YubiKey). `git holograph verify` cryptographically checks `clientDataJSON` challenge binding, `authenticatorData` `UP`/`UV` biometric flags, hardware `sign_count`, and the P-256 SPKI assertion signature. Also supports a `platform_attest` schema (`--platform-attest`) for native Apple App Attest / Android Play Integrity clients. | WebAuthn attests start and seal checkpoints rather than every OS keystroke. Full root-CA chain validation for native Apple App Attest / Play Integrity requires an iOS/Android client and platform root verifier. |
| **DIY Hardware (RP2350-USB-A)** | PC-side software spoofing and key extraction once locked in OTP. | A dishonest owner flashing custom firmware (requires factory-locked Secure Boot + CA attestation) or plugging a second microcontroller into the USB-A port to emulate a keyboard (requires embedding inside the switch matrix). |
| **Privacy** | Full keystroke replay (`events_gz`) is **off by default** so deleted drafts never leak. | Keystroke cadence (`seismograph`) can still act as a coarse behavioral fingerprint. |
| **The Analog Hole** | Raises the cost of forgery from 0.5 seconds to real typing time. | A human manually re-typing AI output from another screen. |

### Platform Attestation Schema (`--platform-attest`)
Native mobile or desktop clients using Apple App Attest or Android Play Integrity can attach OS-attested kernel-input proofs to any seal via `git holograph seal --platform-attest attest.json`:
```json
{
  "platform": "apple-app-attest",
  "app_id": "TEAMID.phd.sav.holograph",
  "nonce_sha256": "<text_sha256 or chain_root>",
  "attestation_b64": "<base64 CBOR/DER attestation object>",
  "leaf_pubkey_spki": "<optional base64 DER SPKI P-256 key>",
  "authenticator_data": "<optional base64 authenticatorData>",
  "assertion_signature": "<optional base64 DER ECDSA-P256 signature>"
}
```

### Hardware Setup (~£10, Zero Soldering)
1. **Buy**: **Waveshare RP2350-USB-A** (mini RP2350A board with onboard USB-C Device, USB-A PIO-USB Host, hardware SHA-256, and OTP key storage) + a USB-C data cable. *(Add a USB-C Female → USB-A Male adapter if your keyboard is USB-C.)*
2. **Build & Flash**:
   ```bash
   rustup target add thumbv8m.main-none-eabihf
   cargo install picotool
   cd firmware && cargo build --release --target thumbv8m.main-none-eabihf
   picotool uf2 convert target/thumbv8m.main-none-eabihf/release/holograph-notary holograph-notary.uf2
   # Hold BOOT while plugging USB-C into your PC, then copy the .uf2 onto the RP2350 drive:
   cp holograph-notary.uf2 /media/$USER/RP2350/
   ```
3. **Use**: Plug your keyboard into the dongle's USB-A port and the dongle's USB-C port into your PC. In `git holograph serve`, click **HW** in the toolbar to pair via WebHID - seals will automatically attest with your dongle's silicon key. See [`firmware/README.md`](firmware/README.md) for the 64-byte Raw HID protocol spec.
