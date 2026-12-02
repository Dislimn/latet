//! Isolated Ghost Compartment manager.
//!
//! Security guarantees:
//! - Every Ghost Compartment uses an independent random Ed25519 keypair generated directly
//!   from `OsRng` — ZERO derivation link to the Master Mnemonic, Shielded Keys, Ledger, or
//!   other Ghost Compartments.
//! - Every guardrail (funding cap, retirement lock, terminal warning ack, per-origin binding,
//!   Master Vault non-export) delegates directly to the pure verification core `crate::policy`.
//! - Retiring a Ghost Compartment transitions its lifecycle permanently to `Retired` and
//!   cryptographically wipes & deletes its secret key from vault memory/storage.

use crate::error::WalletError;
use crate::policy::{
    apply_ghost_funding, check_ghost_sign, check_key_export_policy, check_origin_binding,
    check_origin_not_bound_elsewhere, new_active_ghost_policy, retire_ghost_policy,
    GhostLifecycle, GhostPolicyState, KeyScope,
};
use crate::types::{SolanaPubkey, SolanaSignature};
use chrono::Utc;
use ed25519_dalek::{Signer as _, SigningKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Mandatory off-chain linking warning displayed before exporting any disposable Ghost key
/// to an embedded-key trading terminal (Axiom, Padre/Terminal, Photon, Trojan).
pub const TERMINAL_SAME_ACCOUNT_WARNING: &str =
    "WARNING: Never import multiple Ghost Wallets into the same logged-in trading terminal account \
     (Axiom, Padre/Terminal, Photon, Trojan). Even with zero on-chain link, importing two Ghosts \
     into one terminal login links them off-chain in the terminal's backend database. Export ONLY \
     this disposable Ghost key, never exceed its funding cap, and retire/clean-sweep after use.";

/// Public lifecycle status of a Ghost Compartment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GhostStatus {
    Active,
    Retired {
        retired_at_unix: i64,
        reason: String,
    },
}

/// Export audit state of a Ghost Compartment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExportState {
    NeverExported,
    Exported {
        first_exported_at_unix: i64,
        last_exported_at_unix: i64,
        export_count: u32,
        acknowledged_terminal_warning: bool,
    },
}

/// Visual risk badge surfaced in the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GhostRiskBadge {
    /// Key has never left the encrypted desktop vault.
    Isolated,
    /// Disposable key was exported to an external terminal; elevated clipboard/phishing risk.
    ExportedHighRisk,
    /// Permanently retired and secret key destroyed; read-only archive record.
    RetiredLocked,
}

/// Public metadata for an isolated Ghost Compartment (contains zero secret key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostCompartment {
    pub id: Uuid,
    pub label: String,
    pub pubkey: SolanaPubkey,
    /// Normalized canonical origin (`scheme://host[:port]`) for strict Chrome Bridge isolation.
    pub bound_origin: Option<String>,
    /// SHA-256 hash of `bound_origin` for constant-size verification in `crate::policy`.
    pub bound_origin_hash: Option<[u8; 32]>,
    /// Maximum cumulative funding allowed (in lamports).
    pub funding_cap_lamports: u64,
    /// Cumulative lamports funded into this compartment.
    pub total_funded_lamports: u64,
    pub status: GhostStatus,
    pub export_state: ExportState,
    /// True if this Ghost Compartment was pre-warmed via opt-in background pre-warming.
    #[serde(default)]
    pub prewarmed: bool,
    pub created_at_unix: i64,
}

impl GhostCompartment {
    /// Converts this compartment into the pure `GhostPolicyState` consumed by `crate::policy`.
    pub fn policy_state(&self) -> GhostPolicyState {
        GhostPolicyState {
            lifecycle: match self.status {
                GhostStatus::Active => GhostLifecycle::Active,
                GhostStatus::Retired { .. } => GhostLifecycle::Retired,
            },
            funding_cap_lamports: self.funding_cap_lamports,
            total_funded_lamports: self.total_funded_lamports,
            key_exported: matches!(self.export_state, ExportState::Exported { .. }),
            bound_origin_hash: self.bound_origin_hash,
        }
    }

    /// Computes the UI risk badge deterministically from lifecycle and export state.
    pub fn risk_badge(&self) -> GhostRiskBadge {
        match (&self.status, &self.export_state) {
            (GhostStatus::Retired { .. }, _) => GhostRiskBadge::RetiredLocked,
            (GhostStatus::Active, ExportState::Exported { .. }) => GhostRiskBadge::ExportedHighRisk,
            (GhostStatus::Active, ExportState::NeverExported) => GhostRiskBadge::Isolated,
        }
    }

    /// Validates whether this Ghost Compartment can fulfill a Chrome Bridge request from `origin`.
    pub fn authorize_origin(&self, origin: &str) -> Result<(), WalletError> {
        let (_, hash) = canonicalize_origin(origin)?;
        check_origin_binding(self.policy_state(), hash)?;
        Ok(())
    }

    /// Applies a validated funding increment via the pure policy core.
    pub fn record_funding(&mut self, additional_lamports: u64) -> Result<(), WalletError> {
        let next = apply_ghost_funding(self.policy_state(), additional_lamports)?;
        self.total_funded_lamports = next.total_funded_lamports;
        Ok(())
    }
}

/// Encrypted-at-rest secret seed for one active Ghost Compartment (always zeroized & redacted).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GhostSecretKey {
    seed: [u8; 32],
}

impl fmt::Debug for GhostSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GhostSecretKey([REDACTED])")
    }
}

impl GhostSecretKey {
    /// Generates a completely independent Ed25519 keypair straight from OS CSPRNG (`OsRng`).
    ///
    /// ZERO link to the Master Mnemonic, Shielded Vault keys, Ledger, or any other Ghost.
    pub fn generate_independent() -> (Self, SolanaPubkey) {
        let signing = SigningKey::generate(&mut OsRng);
        let pubkey = SolanaPubkey::new(signing.verifying_key().to_bytes());
        let seed = signing.to_bytes();
        (Self { seed }, pubkey)
    }

    /// Signs a message if and only if the associated compartment policy allows signing.
    pub fn sign_message(
        &self,
        compartment: &GhostCompartment,
        message: &[u8],
    ) -> Result<SolanaSignature, WalletError> {
        check_ghost_sign(compartment.policy_state())?;
        let signing = SigningKey::from_bytes(&self.seed);
        let sig = signing.sign(message);
        Ok(SolanaSignature::new(sig.to_bytes()))
    }

    /// Returns a zeroize-on-drop `SigningKey` strictly for in-memory Clean Sweep transaction
    /// signing while the compartment is `Active`.
    pub fn to_signing_key_for_sweep(
        &self,
        compartment: &GhostCompartment,
    ) -> Result<SigningKey, WalletError> {
        check_ghost_sign(compartment.policy_state())?;
        Ok(SigningKey::from_bytes(&self.seed))
    }

    /// Exports the standard 64-byte Solana base58 private keypair (`[seed || pubkey]`)
    /// wrapped in `Zeroizing<String>`, strictly gated by `crate::policy::check_key_export_policy`.
    pub fn export_solana_base58(
        &self,
        compartment: &mut GhostCompartment,
        req: GhostExportRequest,
    ) -> Result<Zeroizing<String>, WalletError> {
        let _updated = check_key_export_policy(
            KeyScope::GhostCompartment,
            Some(compartment.policy_state()),
            req.acknowledged_same_account_warning,
        )?;

        let signing = SigningKey::from_bytes(&self.seed);
        let mut keypair_bytes = Zeroizing::new([0u8; 64]);
        keypair_bytes[..32].copy_from_slice(&self.seed);
        keypair_bytes[32..].copy_from_slice(signing.verifying_key().as_bytes());
        let encoded = Zeroizing::new(bs58::encode(&keypair_bytes[..]).into_string());

        let now = Utc::now().timestamp();
        compartment.export_state = match compartment.export_state {
            ExportState::NeverExported => ExportState::Exported {
                first_exported_at_unix: now,
                last_exported_at_unix: now,
                export_count: 1,
                acknowledged_terminal_warning: true,
            },
            ExportState::Exported {
                first_exported_at_unix,
                export_count,
                ..
            } => ExportState::Exported {
                first_exported_at_unix,
                last_exported_at_unix: now,
                export_count: export_count.saturating_add(1),
                acknowledged_terminal_warning: true,
            },
        };

        Ok(encoded)
    }
}

/// Request payload for exporting a disposable Ghost Compartment key to a trading terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostExportRequest {
    /// Must be `true` — user explicitly acknowledged `TERMINAL_SAME_ACCOUNT_WARNING`.
    pub acknowledged_same_account_warning: bool,
}

/// Canonicalizes an origin string (`https://jup.ag` or `http://localhost:3000`) and hashes it.
///
/// Matches WHATWG `URL.origin` normalization (lowercases scheme & host, strips default `:443`
/// for `https` and `:80` for `http`) while strictly rejecting paths, backslashes, query strings,
/// fragments, credentials, non-numeric/out-of-range ports, or invalid schemes so per-origin
/// Chrome Bridge bindings cannot be bypassed or desynchronized with Chrome's `sender.origin`.
pub fn canonicalize_origin(raw: &str) -> Result<(String, [u8; 32]), WalletError> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        WalletError::InvalidOrigin("origin must use scheme://host[:port] format".to_string())
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "https" && scheme_lower != "http" {
        return Err(WalletError::InvalidOrigin(
            "origin scheme must be https or http".to_string(),
        ));
    }
    if rest.contains('\\')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(WalletError::InvalidOrigin(
            "origin must contain only scheme://host[:port] with no path, query, backslash, or userinfo"
                .to_string(),
        ));
    }
    // Permit at most a single trailing slash (e.g. `https://jup.ag/`), rejecting any path.
    let host_port = rest.strip_suffix('/').unwrap_or(rest);
    if host_port.is_empty() || host_port.contains('/') {
        return Err(WalletError::InvalidOrigin(
            "origin must contain only scheme://host[:port] with no path".to_string(),
        ));
    }

    let (host_raw, port_raw): (&str, Option<&str>) = if host_port.starts_with('[') {
        let Some(end_bracket) = host_port.find(']') else {
            return Err(WalletError::InvalidOrigin(
                "unterminated IPv6 host bracket in origin".to_string(),
            ));
        };
        let host_part = &host_port[..=end_bracket];
        let inner = &host_port[1..end_bracket];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(WalletError::InvalidOrigin(
                "invalid IPv6 literal in origin".to_string(),
            ));
        }
        let after = &host_port[end_bracket + 1..];
        if after.is_empty() {
            (host_part, None)
        } else if let Some(p) = after.strip_prefix(':') {
            (host_part, Some(p))
        } else {
            return Err(WalletError::InvalidOrigin(
                "unexpected characters after IPv6 literal in origin".to_string(),
            ));
        }
    } else if let Some((h, p)) = host_port.split_once(':') {
        if p.contains(':') {
            return Err(WalletError::InvalidOrigin(
                "multiple colons in non-IPv6 origin host".to_string(),
            ));
        }
        (h, Some(p))
    } else {
        (host_port, None)
    };

    let host_lower = host_raw.to_ascii_lowercase();
    if !host_lower.starts_with('[')
        && (host_lower.is_empty()
            || host_lower.starts_with('.')
            || host_lower.ends_with('.')
            || host_lower.contains("..")
            || !host_lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return Err(WalletError::InvalidOrigin(
            "invalid hostname in origin".to_string(),
        ));
    }

    let normalized_port: Option<u16> = match port_raw {
        None => None,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WalletError::InvalidOrigin(
                    "origin port must be numeric".to_string(),
                ));
            }
            let parsed = p.parse::<u16>().map_err(|_| {
                WalletError::InvalidOrigin("origin port out of valid u16 range".to_string())
            })?;
            if parsed == 0 {
                return Err(WalletError::InvalidOrigin(
                    "origin port 0 is invalid".to_string(),
                ));
            }
            let default_port = if scheme_lower == "https" { 443 } else { 80 };
            if parsed == default_port {
                None
            } else {
                Some(parsed)
            }
        }
    };

    let canonical = match normalized_port {
        Some(port) => format!("{scheme_lower}://{host_lower}:{port}"),
        None => format!("{scheme_lower}://{host_lower}"),
    };
    let mut hasher = Sha256::new();
    hasher.update(b"zk-wallet/v1/origin/");
    hasher.update(canonical.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((canonical, digest))
}

/// Constructs a brand-new isolated Ghost Compartment + independent secret key,
/// validating policy invariants (cap > 0, unique active origin binding).
pub fn create_isolated_ghost(
    existing: &[GhostCompartment],
    label: String,
    funding_cap_lamports: u64,
    bound_origin: Option<String>,
) -> Result<(GhostCompartment, GhostSecretKey), WalletError> {
    let clean_label = label.trim().to_string();
    if clean_label.is_empty() {
        return Err(WalletError::InvalidOrigin(
            "ghost compartment label cannot be empty".to_string(),
        ));
    }

    let (canonical_origin, origin_hash) = match bound_origin {
        Some(ref raw) if !raw.trim().is_empty() => {
            let (canon, hash) = canonicalize_origin(raw)?;
            let existing_states: Vec<GhostPolicyState> =
                existing.iter().map(GhostCompartment::policy_state).collect();
            check_origin_not_bound_elsewhere(&existing_states, hash)?;
            (Some(canon), Some(hash))
        }
        _ => (None, None),
    };

    let policy = new_active_ghost_policy(funding_cap_lamports, origin_hash)?;
    let (secret, pubkey) = GhostSecretKey::generate_independent();

    let compartment = GhostCompartment {
        id: Uuid::new_v4(),
        label: clean_label,
        pubkey,
        bound_origin: canonical_origin,
        bound_origin_hash: policy.bound_origin_hash,
        funding_cap_lamports: policy.funding_cap_lamports,
        total_funded_lamports: policy.total_funded_lamports,
        status: GhostStatus::Active,
        export_state: ExportState::NeverExported,
        prewarmed: false,
        created_at_unix: Utc::now().timestamp(),
    };

    Ok((compartment, secret))
}

/// Permanently retires a Ghost Compartment via `crate::policy::retire_ghost_policy`.
pub fn mark_ghost_retired(compartment: &mut GhostCompartment, reason: String) {
    let _retired_policy = retire_ghost_policy(compartment.policy_state());
    if !matches!(compartment.status, GhostStatus::Retired { .. }) {
        compartment.status = GhostStatus::Retired {
            retired_at_unix: Utc::now().timestamp(),
            reason: if reason.trim().is_empty() {
                "User retired compartment".to_string()
            } else {
                reason.trim().to_string()
            },
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_origin_matches_whatwg_default_ports_and_rejects_malformed() {
        let (c1, h1) = canonicalize_origin("https://JUP.AG:443/").expect("default https port");
        let (c2, h2) = canonicalize_origin("https://jup.ag").expect("plain https");
        assert_eq!(c1, "https://jup.ag");
        assert_eq!(c1, c2);
        assert_eq!(h1, h2);

        let (c3, _) = canonicalize_origin("http://localhost:80").expect("default http port");
        assert_eq!(c3, "http://localhost");
        let (c4, _) = canonicalize_origin("http://localhost:3000").expect("custom port");
        assert_eq!(c4, "http://localhost:3000");
        let (c5, _) = canonicalize_origin("https://jup.ag:8443").expect("custom https port");
        assert_eq!(c5, "https://jup.ag:8443");

        for bad in [
            "https://jup.ag\\evil",
            "https://jup.ag//",
            "https://jup.ag:abc",
            "https://jup.ag:0",
            "https://jup.ag:99999",
            "https://jup.ag:",
            "https://.jup.ag",
            "https://jup.ag.",
            "https://jup..ag",
            "https://user@jup.ag",
            "https://jup.ag/path",
            "file:///C:/evil.html",
        ] {
            assert!(
                canonicalize_origin(bad).is_err(),
                "expected malformed origin '{bad}' to be rejected"
            );
        }
    }
}
