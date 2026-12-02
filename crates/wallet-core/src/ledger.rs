//! Ledger Hardware Cold-Storage USB HID driver, Solana APDU codec, and guardrail wrapper.
//!
//! Verified against `LedgerHQ/app-solana` APDU specs (`VERIFICATION_LOG.md` Step 1A):
//! - USB Vendor ID: `0x2C97` (Ledger SAS)
//! - HID framing: 64-byte packets, Channel `0x0101`, Tag `0x05`, big-endian sequence counter
//!   (with leading `0x00` report ID on Windows `hidapi` writes).
//! - Solana APDU CLA `0xE0`:
//!   - `0x04`: `INS_GET_APP_CONFIGURATION`
//!   - `0x05`: `INS_GET_PUBKEY` (`P1 = 0x00` silent / `0x01` confirm on device)
//!   - `0x06`: `INS_SIGN_MESSAGE` (multi-chunk `P2_INIT = 0x00`, `P2_EXTEND = 0x01`, `P2_MORE = 0x02`)
//!   - `0x07`: `INS_SIGN_OFFCHAIN_MESSAGE`
//! - Guardrails: ALL cold-storage anti-mix, clean-round-chunk, re-shield-before-spend, and
//!   SIMD-0385 `v1` tx wire rejections delegate directly to `crate::policy`.

use crate::error::WalletError;
use crate::policy::{
    apply_ledger_cold_inflow, check_ledger_cold_outflow, check_ledger_tx_version,
    ColdAccountProvenance, InflowSource, LedgerColdPolicyState, OutflowDestination, TxWireVersion,
};
use crate::signer::{SignerKind, WalletSigner};
use crate::types::{SolanaDerivationPath, SolanaPubkey, SolanaSignature};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use uuid::Uuid;

/// Ledger SAS USB Vendor ID.
pub const LEDGER_VENDOR_ID: u16 = 0x2C97;

/// Ledger HID channel ID (`0x0101`).
pub const LEDGER_HID_CHANNEL: u16 = 0x0101;

/// Ledger HID APDU tag (`0x05`).
pub const LEDGER_HID_TAG_APDU: u8 = 0x05;

/// Standard Ledger USB HID packet size (64 bytes).
pub const LEDGER_HID_PACKET_SIZE: usize = 64;

/// Ledger Solana app ISO-7816 instruction class.
pub const LEDGER_SOLANA_CLA: u8 = 0xE0;

pub const INS_GET_APP_CONFIGURATION: u8 = 0x04;
pub const INS_GET_PUBKEY: u8 = 0x05;
pub const INS_SIGN_MESSAGE: u8 = 0x06;
pub const INS_SIGN_OFFCHAIN_MESSAGE: u8 = 0x07;

pub const P1_NON_CONFIRM: u8 = 0x00;
pub const P1_CONFIRM: u8 = 0x01;

pub const P2_INIT: u8 = 0x00;
pub const P2_EXTEND: u8 = 0x01;
pub const P2_MORE: u8 = 0x02;

/// Maximum APDU payload bytes per Solana app chunk (255 bytes max Lc).
pub const MAX_APDU_CHUNK_LEN: usize = 255;

/// Decoded Ledger Solana application configuration (`INS 0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAppConfig {
    pub blind_signing_enabled: bool,
    pub pubkey_display_mode: u8,
    pub version_major: u8,
    pub version_minor: u8,
    pub version_patch: u8,
}

/// Discovered USB HID Ledger hardware device descriptor (safe for UI display).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerDeviceInfo {
    pub path: String,
    pub product_name: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub interface_number: i32,
}

/// Registered fresh hardened Ledger Cold-Storage Solana account (`m/44'/501'/i'/0'`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerColdAccount {
    pub id: Uuid,
    pub label: String,
    pub derivation_path: SolanaDerivationPath,
    pub pubkey: SolanaPubkey,
    pub provenance: ColdAccountProvenance,
    pub total_private_inflow_lamports: u64,
    #[serde(default)]
    pub total_reshielded_lamports: u64,
    pub created_at_unix: i64,
}

impl LedgerColdAccount {
    pub fn new_fresh(
        label: String,
        derivation_path: SolanaDerivationPath,
        pubkey: SolanaPubkey,
    ) -> Self {
        let clean_label = if label.trim().is_empty() {
            format!("Ledger Cold #{}", derivation_path.account_index())
        } else {
            label.trim().to_string()
        };
        Self {
            id: Uuid::new_v4(),
            label: clean_label,
            derivation_path,
            pubkey,
            provenance: ColdAccountProvenance::FreshPrivateCold,
            total_private_inflow_lamports: 0,
            total_reshielded_lamports: 0,
            created_at_unix: Utc::now().timestamp(),
        }
    }

    /// Net locally tracked cold SOL balance (`total_private_inflow_lamports - total_reshielded_lamports`),
    /// preventing double-counting in unified portfolio totals after re-shielding back to Privacy Cash.
    pub fn net_tracked_lamports(&self) -> u64 {
        self.total_private_inflow_lamports
            .saturating_sub(self.total_reshielded_lamports)
    }

    pub fn policy_state(&self) -> LedgerColdPolicyState {
        LedgerColdPolicyState {
            account_index: self.derivation_path.account_index(),
            provenance: self.provenance,
            total_private_inflow_lamports: self.total_private_inflow_lamports,
        }
    }
}

/// Convenience facade delegating every Ledger guardrail check to `crate::policy`.
pub struct ColdStorageGuardrails;

impl ColdStorageGuardrails {
    pub fn check_inflow(
        account: &LedgerColdAccount,
        source: InflowSource,
        amount_lamports: u64,
    ) -> Result<LedgerColdPolicyState, WalletError> {
        Ok(apply_ledger_cold_inflow(
            account.policy_state(),
            source,
            amount_lamports,
        )?)
    }

    pub fn check_outflow(
        account: &LedgerColdAccount,
        destination: OutflowDestination,
        amount_lamports: u64,
    ) -> Result<(), WalletError> {
        Ok(check_ledger_cold_outflow(
            account.policy_state(),
            destination,
            amount_lamports,
        )?)
    }

    pub fn check_tx_version(version: TxWireVersion) -> Result<(), WalletError> {
        Ok(check_ledger_tx_version(version)?)
    }
}

/// Raw APDU command structure (`CLA | INS | P1 | P2 | Lc | Data`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApduCommand {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
}

impl ApduCommand {
    pub fn serialize(&self) -> Result<Vec<u8>, WalletError> {
        let lc = u8::try_from(self.data.len()).map_err(|_| {
            WalletError::LedgerTransport(format!(
                "APDU payload length {} exceeds 255-byte Lc limit",
                self.data.len()
            ))
        })?;
        let mut out = Vec::with_capacity(5 + self.data.len());
        out.push(self.cla);
        out.push(self.ins);
        out.push(self.p1);
        out.push(self.p2);
        out.push(lc);
        out.extend_from_slice(&self.data);
        Ok(out)
    }
}

/// Decoded APDU response (`data` + ISO-7816 `SW1 SW2` status word).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApduResponse {
    pub data: Vec<u8>,
    pub status_word: u16,
}

impl ApduResponse {
    pub fn ensure_ok(self) -> Result<Vec<u8>, WalletError> {
        match self.status_word {
            0x9000 => Ok(self.data),
            0x6985 => Err(WalletError::LedgerApduStatus {
                code: 0x6985,
                message: "user rejected request on Ledger device",
            }),
            0x6808 => Err(WalletError::LedgerApduStatus {
                code: 0x6808,
                message: "blind signing is disabled in the Ledger Solana app settings",
            }),
            0x6A81 => Err(WalletError::LedgerApduStatus {
                code: 0x6A81,
                message: "malformed payload or unsupported instruction parameters",
            }),
            0x6E00 | 0x6D00 => Err(WalletError::LedgerApduStatus {
                code: self.status_word,
                message: "Solana app is not open on the Ledger device",
            }),
            0x5515 => Err(WalletError::LedgerApduStatus {
                code: 0x5515,
                message: "Ledger device is locked (enter PIN to unlock)",
            }),
            other => Err(WalletError::LedgerApduStatus {
                code: other,
                message: "Ledger returned non-success APDU status word",
            }),
        }
    }
}

/// Encodes a raw APDU command into a sequence of 64-byte Ledger HID frames (`0x0101` / `0x05`).
pub fn encode_hid_apdu_frames(apdu: &[u8]) -> Result<Vec<[u8; LEDGER_HID_PACKET_SIZE]>, WalletError> {
    let apdu_len = u16::try_from(apdu.len())
        .map_err(|_| WalletError::LedgerTransport("APDU exceeds u16 length".to_string()))?;

    let mut payload = Vec::with_capacity(2 + apdu.len());
    payload.extend_from_slice(&apdu_len.to_be_bytes());
    payload.extend_from_slice(apdu);

    let mut frames = Vec::new();
    let mut offset = 0usize;
    let mut seq: u16 = 0;

    while offset < payload.len() {
        let mut frame = [0u8; LEDGER_HID_PACKET_SIZE];
        frame[0..2].copy_from_slice(&LEDGER_HID_CHANNEL.to_be_bytes());
        frame[2] = LEDGER_HID_TAG_APDU;
        frame[3..5].copy_from_slice(&seq.to_be_bytes());

        let chunk_len = (payload.len() - offset).min(LEDGER_HID_PACKET_SIZE - 5);
        frame[5..5 + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);
        frames.push(frame);

        offset += chunk_len;
        seq = seq
            .checked_add(1)
            .ok_or_else(|| WalletError::LedgerTransport("HID sequence overflow".to_string()))?;
    }

    Ok(frames)
}

/// Decodes reassembled Ledger HID response frames into an `ApduResponse`.
pub fn decode_hid_apdu_frames(
    frames: &[[u8; LEDGER_HID_PACKET_SIZE]],
) -> Result<ApduResponse, WalletError> {
    if frames.is_empty() {
        return Err(WalletError::LedgerTransport(
            "empty HID response from Ledger".to_string(),
        ));
    }

    let mut raw = Vec::new();
    let mut expected_len: Option<usize> = None;

    for (idx, frame) in frames.iter().enumerate() {
        let channel = u16::from_be_bytes([frame[0], frame[1]]);
        if channel != LEDGER_HID_CHANNEL {
            return Err(WalletError::LedgerTransport(format!(
                "unexpected HID channel 0x{channel:04X}"
            )));
        }
        if frame[2] != LEDGER_HID_TAG_APDU {
            return Err(WalletError::LedgerTransport(format!(
                "unexpected HID tag 0x{:02X}",
                frame[2]
            )));
        }
        let seq = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        if seq != idx {
            return Err(WalletError::LedgerTransport(format!(
                "out-of-order HID sequence: expected {idx}, got {seq}"
            )));
        }

        if idx == 0 {
            let total = u16::from_be_bytes([frame[5], frame[6]]) as usize;
            expected_len = Some(total);
            let avail = total.min(LEDGER_HID_PACKET_SIZE - 7);
            raw.extend_from_slice(&frame[7..7 + avail]);
        } else if let Some(total) = expected_len {
            let remaining = total.saturating_sub(raw.len());
            let take = remaining.min(LEDGER_HID_PACKET_SIZE - 5);
            raw.extend_from_slice(&frame[5..5 + take]);
        }
    }

    let total = expected_len.unwrap_or(0);
    if raw.len() < total || total < 2 {
        return Err(WalletError::LedgerTransport(format!(
            "truncated Ledger APDU response: got {} of {} bytes",
            raw.len(),
            total
        )));
    }
    raw.truncate(total);
    let sw_start = raw.len() - 2;
    let status_word = u16::from_be_bytes([raw[sw_start], raw[sw_start + 1]]);
    raw.truncate(sw_start);

    Ok(ApduResponse {
        data: raw,
        status_word,
    })
}

/// Abstract transport exchanging raw APDUs with a Ledger device (real USB HID or deterministic test mock).
pub trait LedgerTransport: Send + Sync {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError>;
}

/// Real USB HID transport communicating with a connected Ledger hardware wallet via `hidapi`.
pub struct HidLedgerTransport {
    device: Mutex<hidapi::HidDevice>,
}

impl HidLedgerTransport {
    /// Enumerates connected USB HID Ledger devices (`VID = 0x2C97`) without opening them.
    pub fn enumerate_devices() -> Result<Vec<LedgerDeviceInfo>, WalletError> {
        let api = hidapi::HidApi::new()
            .map_err(|e| WalletError::LedgerTransport(format!("hidapi init failed: {e}")))?;

        let mut devices = Vec::new();
        for dev in api.device_list() {
            if dev.vendor_id() == LEDGER_VENDOR_ID {
                // On Windows, Ledger exposes multiple HID interfaces; usage_page 0xFFA0 is the APDU channel.
                if dev.usage_page() == 0xFFA0 || dev.interface_number() == 0 {
                    devices.push(LedgerDeviceInfo {
                        path: dev.path().to_string_lossy().into_owned(),
                        product_name: dev
                            .product_string()
                            .unwrap_or("Ledger Hardware Wallet")
                            .to_string(),
                        vendor_id: dev.vendor_id(),
                        product_id: dev.product_id(),
                        interface_number: dev.interface_number(),
                    });
                }
            }
        }
        Ok(devices)
    }

    /// Opens the first available Ledger USB HID APDU interface.
    pub fn open_first() -> Result<Self, WalletError> {
        let api = hidapi::HidApi::new()
            .map_err(|e| WalletError::LedgerTransport(format!("hidapi init failed: {e}")))?;

        let target = api
            .device_list()
            .find(|d| {
                d.vendor_id() == LEDGER_VENDOR_ID
                    && (d.usage_page() == 0xFFA0 || d.interface_number() == 0)
            })
            .ok_or_else(|| {
                WalletError::LedgerTransport(
                    "no Ledger hardware wallet detected over USB HID".to_string(),
                )
            })?;

        let device = target
            .open_device(&api)
            .map_err(|e| WalletError::LedgerTransport(format!("failed to open Ledger HID: {e}")))?;

        Ok(Self {
            device: Mutex::new(device),
        })
    }
}

impl LedgerTransport for HidLedgerTransport {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError> {
        let serialized = command.serialize()?;
        let frames = encode_hid_apdu_frames(&serialized)?;
        let device = self
            .device
            .lock()
            .map_err(|_| WalletError::LedgerTransport("HID device mutex poisoned".to_string()))?;

        for frame in &frames {
            // hidapi requires a leading 0x00 report ID byte on Windows.
            let mut report = [0u8; LEDGER_HID_PACKET_SIZE + 1];
            report[0] = 0x00;
            report[1..].copy_from_slice(frame);
            device.write(&report).map_err(|e| {
                WalletError::LedgerTransport(format!("HID write to Ledger failed: {e}"))
            })?;
        }

        let mut response_frames = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut accumulated = 0usize;

        loop {
            let mut buf = [0u8; LEDGER_HID_PACKET_SIZE];
            let n = device.read_timeout(&mut buf, 30_000).map_err(|e| {
                WalletError::LedgerTransport(format!("HID read from Ledger failed: {e}"))
            })?;
            if n == 0 {
                return Err(WalletError::LedgerTransport(
                    "timed out waiting for Ledger device response".to_string(),
                ));
            }
            if response_frames.is_empty() {
                let total = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                expected_total = Some(total);
                accumulated += total.min(LEDGER_HID_PACKET_SIZE - 7);
            } else if let Some(total) = expected_total {
                let remaining = total.saturating_sub(accumulated);
                accumulated += remaining.min(LEDGER_HID_PACKET_SIZE - 5);
            }
            response_frames.push(buf);

            if let Some(total) = expected_total {
                if accumulated >= total {
                    break;
                }
            }
        }

        decode_hid_apdu_frames(&response_frames)
    }
}

/// High-level Ledger Solana app protocol client built on `LedgerTransport`.
pub struct LedgerSolanaClient<T: LedgerTransport> {
    transport: T,
}

impl<T: LedgerTransport> LedgerSolanaClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Queries the Ledger Solana app configuration (`INS 0x04`).
    pub fn get_app_config(&self) -> Result<LedgerAppConfig, WalletError> {
        let cmd = ApduCommand {
            cla: LEDGER_SOLANA_CLA,
            ins: INS_GET_APP_CONFIGURATION,
            p1: P1_NON_CONFIRM,
            p2: P2_INIT,
            data: Vec::new(),
        };
        let resp = self.transport.exchange(&cmd)?.ensure_ok()?;
        if resp.len() < 5 {
            return Err(WalletError::LedgerTransport(format!(
                "expected >= 5 bytes for app config, got {}",
                resp.len()
            )));
        }
        Ok(LedgerAppConfig {
            blind_signing_enabled: resp[0] != 0,
            pubkey_display_mode: resp[1],
            version_major: resp[2],
            version_minor: resp[3],
            version_patch: resp[4],
        })
    }

    /// Derives a hardened Solana public key at `m/44'/501'/i'/0'` (`INS 0x05`).
    pub fn get_public_key(
        &self,
        path: SolanaDerivationPath,
        confirm_on_device: bool,
    ) -> Result<SolanaPubkey, WalletError> {
        let cmd = ApduCommand {
            cla: LEDGER_SOLANA_CLA,
            ins: INS_GET_PUBKEY,
            p1: if confirm_on_device {
                P1_CONFIRM
            } else {
                P1_NON_CONFIRM
            },
            p2: P2_INIT,
            data: path.to_ledger_apdu_bytes().to_vec(),
        };
        let resp = self.transport.exchange(&cmd)?.ensure_ok()?;
        let bytes: [u8; 32] = resp.try_into().map_err(|v: Vec<u8>| {
            WalletError::LedgerTransport(format!(
                "expected 32-byte pubkey from Ledger, got {}",
                v.len()
            ))
        })?;
        // Validate canonical Ed25519 key returned by hardware.
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| {
            WalletError::InvalidPublicKey(format!("Ledger returned invalid Ed25519 key: {e}"))
        })?;
        Ok(SolanaPubkey::new(bytes))
    }

    /// Signs a serialized Solana transaction message via multi-chunk APDU streaming (`INS 0x06`).
    ///
    /// Strictly rejects SIMD-0385 Transaction v1 wire format via `crate::policy::check_ledger_tx_version`.
    pub fn sign_transaction_message(
        &self,
        path: SolanaDerivationPath,
        message: &[u8],
        tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError> {
        check_ledger_tx_version(tx_version)?;

        let path_bytes = path.to_ledger_apdu_bytes();
        // Solana app INS 0x06 payload: `[num_signers = 1] || path_bytes || message_bytes`.
        let mut full_payload = Vec::with_capacity(1 + path_bytes.len() + message.len());
        full_payload.push(1u8);
        full_payload.extend_from_slice(&path_bytes);
        full_payload.extend_from_slice(message);

        let chunks: Vec<&[u8]> = full_payload.chunks(MAX_APDU_CHUNK_LEN).collect();
        let mut last_resp = Vec::new();

        for (i, chunk) in chunks.iter().enumerate() {
            let mut p2 = P2_INIT;
            if i > 0 {
                p2 |= P2_EXTEND;
            }
            if i + 1 < chunks.len() {
                p2 |= P2_MORE;
            }
            let cmd = ApduCommand {
                cla: LEDGER_SOLANA_CLA,
                ins: INS_SIGN_MESSAGE,
                p1: P1_CONFIRM,
                p2,
                data: chunk.to_vec(),
            };
            last_resp = self.transport.exchange(&cmd)?.ensure_ok()?;
        }

        let sig_bytes: [u8; 64] = last_resp.try_into().map_err(|v: Vec<u8>| {
            WalletError::LedgerTransport(format!(
                "expected 64-byte signature from Ledger, got {}",
                v.len()
            ))
        })?;
        Ok(SolanaSignature::new(sig_bytes))
    }
}

/// `WalletSigner` implementation backed by a Ledger hardware device at a hardened cold path.
pub struct LedgerSolanaSigner<T: LedgerTransport> {
    client: LedgerSolanaClient<T>,
    path: SolanaDerivationPath,
    pubkey: SolanaPubkey,
}

impl<T: LedgerTransport> LedgerSolanaSigner<T> {
    pub fn connect(
        client: LedgerSolanaClient<T>,
        path: SolanaDerivationPath,
        confirm_on_device: bool,
    ) -> Result<Self, WalletError> {
        let pubkey = client.get_public_key(path, confirm_on_device)?;
        Ok(Self {
            client,
            path,
            pubkey,
        })
    }

    pub const fn derivation_path(&self) -> SolanaDerivationPath {
        self.path
    }
}

impl<T: LedgerTransport> WalletSigner for LedgerSolanaSigner<T> {
    fn pubkey(&self) -> SolanaPubkey {
        self.pubkey
    }

    fn kind(&self) -> SignerKind {
        SignerKind::LedgerHardwareCold
    }

    fn sign_transaction_message(
        &self,
        message: &[u8],
        tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError> {
        self.client
            .sign_transaction_message(self.path, message, tx_version)
    }
}
