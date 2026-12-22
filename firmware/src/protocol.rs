#![no_std]

use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const CMD_GET_PUBKEY: u8 = 0x01;
pub const CMD_RESET_CHAIN: u8 = 0x02;
pub const CMD_SEAL: u8 = 0x03;

/// On-chip keystroke hash-chain & ECDSA P-256 notary state (no_std).
pub struct NotaryState {
    signing_key: SigningKey,
    chain_root: [u8; 32],
    keystroke_count: u32,
    first_ts_us: Option<u64>,
    last_ts_us: u64,
}

pub struct SealReceipt {
    pub chain_root: [u8; 32],
    pub keystroke_count: u32,
    pub elapsed_ms: u64,
    pub signature: [u8; 64], // IEEE P1363 (r || s)
}

impl NotaryState {
    pub fn new(secret_bytes: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret_bytes.into())
            .expect("valid P-256 scalar");
        Self {
            signing_key,
            chain_root: [0u8; 32],
            keystroke_count: 0,
            first_ts_us: None,
            last_ts_us: 0,
        }
    }

    pub fn public_key_uncompressed(&self) -> [u8; 64] {
        let vk = VerifyingKey::from(&self.signing_key);
        let pt = vk.to_encoded_point(false);
        let mut out = [0u8; 64];
        out.copy_from_slice(&pt.as_bytes()[1..65]);
        out
    }

    pub fn reset(&mut self) {
        self.chain_root = [0u8; 32];
        self.keystroke_count = 0;
        self.first_ts_us = None;
        self.last_ts_us = 0;
    }

    /// Record a physical USB HID keyboard report arriving on the USB-A Host port.
    pub fn record_hid_report(&mut self, hid_report: &[u8; 8], now_us: u64) {
        if self.first_ts_us.is_none() {
            self.first_ts_us = Some(now_us);
        }
        let dt_us = now_us.saturating_sub(self.last_ts_us);
        self.last_ts_us = now_us;

        // H_n = SHA256(H_{n-1} || hid_report[8] || dt_us_le[8])
        let mut hasher = Sha256::new();
        hasher.update(self.chain_root);
        hasher.update(hid_report);
        hasher.update(dt_us.to_le_bytes());
        self.chain_root = hasher.finalize().into();

        // Count non-zero keycode slots (bytes 2..8 in boot HID report)
        for &kc in &hid_report[2..8] {
            if kc != 0 {
                self.keystroke_count = self.keystroke_count.saturating_add(1);
            }
        }
    }

    /// Sign (chain_root || nonce || keystroke_count || elapsed_ms) using the on-chip P-256 key.
    pub fn seal(&self, nonce: &[u8; 32]) -> SealReceipt {
        let elapsed_ms = match self.first_ts_us {
            Some(t0) => self.last_ts_us.saturating_sub(t0) / 1000,
            None => 0,
        };
        let mut msg = Sha256::new();
        msg.update(b"git-holograph/hw-v1");
        msg.update(self.chain_root);
        msg.update(nonce);
        msg.update(self.keystroke_count.to_le_bytes());
        msg.update(elapsed_ms.to_le_bytes());
        let digest: [u8; 32] = msg.finalize().into();

        let sig: Signature = self.signing_key.sign(&digest);
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.to_bytes());

        SealReceipt {
            chain_root: self.chain_root,
            keystroke_count: self.keystroke_count,
            elapsed_ms,
            signature: sig_bytes,
        }
    }
}
