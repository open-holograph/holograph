//! Waveshare RP2350-USB-A Hardware Notary entry point.
//!
//! Pinout (Waveshare RP2350-USB-A):
//!   - USB-C (Device -> PC): Native RP2350 USB controller
//!   - USB-A (Host <- Keyboard): PIO-USB on GPIO 12 (D+) and GPIO 13 (D-)
//!
//! Once the board arrives, we'll wire `embassy-rp` + `embassy-usb` + `pio-usb`
//! directly into `protocol::NotaryState` and flash via BOOTSEL (.uf2).

pub mod protocol;

fn main() {
    // Host-side sanity check of the no_std notary state machine
    let mut notary = protocol::NotaryState::new([0x42u8; 32]);
    let sample_hid = [0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]; // 'a'
    notary.record_hid_report(&sample_hid, 1_000_000);
    notary.record_hid_report(&sample_hid, 1_120_000);
    let receipt = notary.seal(&[0x11u8; 32]);
    assert_eq!(receipt.keystroke_count, 2);
    assert_eq!(receipt.elapsed_ms, 120);
}
