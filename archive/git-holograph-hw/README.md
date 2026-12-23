# holograph-notary (Waveshare RP2350-USB-A Firmware)

Inline USB-A → USB-C hardware keystroke notary for `git-holograph`.

- **Board**: Waveshare RP2350-USB-A (RP2350A, USB-C Device + onboard USB-A PIO-USB Host on `GPIO 12` D+ / `GPIO 13` D-)
- **Interface 0**: Transparent USB HID Keyboard pass-through (<1 ms latency)
- **Interface 1**: 64-byte Raw HID signing channel (`VID 0x2E8A`, `PID 0x484F`)

---

## Protocol (64-byte Raw HID Reports)

| Command | Byte 0 | Request Payload | Response |
| :--- | :--- | :--- | :--- |
| `GET_PUBKEY` | `0x01` | — | `0x01` + 64-byte uncompressed P-256 pubkey (`X \|\| Y`) |
| `RESET_CHAIN` | `0x02` | — | `0x02` + `0x00` (OK) |
| `SEAL` | `0x03` | 32-byte server/local nonce | Packet 1: `0x03 0x01` + `chain_root[32]` + `count[4]` + `elapsed_ms[8]`<br>Packet 2: `0x03 0x02` + `sig_r[32]` + `sig_s[32]` |

---

## Build & Flash (When the Board Arrives)

```bash
# 1. Install ARM Cortex-M33 target & UF2 converter (one-time)
rustup target add thumbv8m.main-none-eabihf
cargo install picotool

# 2. Build firmware
cd firmware
cargo build --release --target thumbv8m.main-none-eabihf
picotool uf2 convert target/thumbv8m.main-none-eabihf/release/holograph-notary holograph-notary.uf2

# 3. Flash via BOOTSEL
# Hold BOOT on the Waveshare RP2350-USB-A while plugging USB-C into your PC, then:
cp holograph-notary.uf2 /media/$USER/RP2350/
```

The board will flash in ~1 second and reboot as your inline hardware notary.
