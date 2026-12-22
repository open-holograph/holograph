# git-holograph

> *"That which withers in the age of mechanical reproduction is the aura of the work of art."* — Walter Benjamin

Local software & hardware verification of written text via git.

In law and literature, a **holograph** is a document written entirely in the hand of its author. `git-holograph` logs composition events (keystrokes, pauses, deletions, and dwell times) natively inside `.git/objects/` (`refs/compose/*`) as you write, signs them into normal Git commits using **hybrid post-quantum signatures (`ECDSA-P256 + ML-DSA-65`, NIST FIPS 204)**, and exports a self-contained `.proof.md` file that anyone can verify offline.

Rather than relying on brittle post-hoc AI detectors, it captures the composition process itself—producing a verifiable artifact that would be costly to fake in software, and enabling the ultimate goal: **hardware-attested signing** via an inline USB dongle (Waveshare RP2350-USB-A) that signs physical keypresses in silicon before they reach the OS.

Single 1.6 MB Rust binary. No database, no external services, no build step—just Git and `git-holograph`.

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

### Run the Local Editor
```bash
git holograph serve
```
Automatically opens `http://127.0.0.1:8000` in your browser. All drafts, keystroke chunks, and keys stay inside your local `.git/` directory.

### CLI Usage
```bash
git holograph init --author tom
git holograph seal essay.md -m "First draft"
git holograph verify HEAD
git holograph export HEAD > essay.proof.md
git holograph pubkey > git-holograph.json
git holograph checkpoint essay.md
```

---

## Drop-In Web Widget

Include `widget/git-holograph-widget.js` on any webpage to render a client-side verified colophon, cadence seismograph, and keystroke replay scrubber:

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

## Threat Model & Hardware Notary

- **Software mode** proves wall-clock time spent, revision continuity, and post-seal integrity—defeating copy-paste and post-hoc tampering—but cannot stop OS/browser automation (e.g. Playwright, `xdotool`) from scripting synthetic keystrokes.
- **Hardware mode** closes that gap by placing a tiny inline USB dongle between your keyboard and computer. Every physical keypress is hash-chained and signed in silicon *before* it reaches the OS—leaving only the analog hole (manually re-typing text from another screen).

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
3. **Use**: Plug your keyboard into the dongle's USB-A port and the dongle's USB-C port into your PC. In `git holograph serve`, click **HW** in the toolbar to pair via WebHID — seals will automatically attest with your dongle's silicon key. See [`firmware/README.md`](firmware/README.md) for the 64-byte Raw HID protocol spec.
