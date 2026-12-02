//! Seamless In-App Mullvad VPN module (`gotatun` + DAITA + Multihop + `smoltcp` userspace
//! networking + `tor_rtcompat::CompoundRuntime` Arti Tor bridge + Tor-only Mullvad REST API
//! + Stateless Private Top-Up + Optional Windows `Wintun` System-Wide toggle).
//!
//! Architecture & Non-Negotiable Security Guarantees (Milestone 2.4):
//! 1. **Zero Drivers / Zero Admin Default:** Wallet traffic routes strictly through pure-Rust
//!    `gotatun` (Noise_IKpsk2 WireGuard + `maybenot` DAITA shaping) bridged directly into an
//!    in-memory `smoltcp` TCP/UDP/IPv4 stack over bounded Tokio channels — ZERO Windows kernel
//!    drivers, ZERO UAC elevation, and ZERO localhost TCP ports.
//! 2. **Zero OS Clearnet DNS Leaks:** Internal hostname resolution sends RFC 1035 DNS queries
//!    strictly to Mullvad's in-tunnel DNS resolver (`10.64.0.1:53`) inside the WireGuard tunnel.
//! 3. **Strict Fail-Closed Kill-Switch:** When Mullvad VPN is enabled and disconnected, expired,
//!    or failed, `MullvadUserspaceTunnel`, `MullvadHttpTransport`, and `MullvadNetStreamProvider`
//!    immediately return an error — NEVER falling back to direct clearnet OS sockets.
//! 4. **Zero-VPS `Mullvad -> Arti Tor` Composability:** `MullvadNetStreamProvider` implements
//!    `tor_rtcompat::NetStreamProvider<SocketAddr>` inside `tor_rtcompat::CompoundRuntime` so
//!    embedded `ArtiTorTransport` dials every Tor Guard strictly inside Mullvad (+DAITA).
//! 5. **100% Solana L1 Private Top-Up:** Never stores Monero seeds/keys or syncs a Monero wallet.
//!    Validates Mullvad's one-time XMR invoice address (Base58-Monero + Keccak-256 checksum) and
//!    executes fixed-rate exact-output `SOL` / `USDC (Solana)` -> `XMR` quotes strictly over
//!    ephemeral one-shot `ArtiTorTransport` circuits with refund pinned to a disposable burner Ghost.

pub mod api;
pub mod arti_bridge;
pub mod topup;
pub mod tunnel;
pub mod wintun_adapter;

use crate::NetPrivacyError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

pub use api::{
    CreatedMullvadAccount, MullvadAccountInfo, MullvadApiClient, MullvadDeviceInfo,
    MullvadRelayDirectory, MullvadRelayRecord, MullvadVoucherRedeemResult,
};
pub use arti_bridge::{
    build_mullvad_tor_runtime, MullvadNetStreamProvider, MullvadTorRuntime, MullvadTunnelSlot,
};
pub use topup::{
    compute_clean_round_funding_units, validate_monero_mainnet_address, MoneroAddressKind,
    PrivateTopUpQuote, PrivateTopUpQuoteRequest, PrivateTopUpStatus, PrivateTopUpSwapClient,
    PrivateTopUpTrade, PrivateTopUpTradeRequest, SwapProviderKind, TopUpSourceAsset,
    EXOLIX_API_BASE_URL, TROCADOR_API_BASE_URL,
};
pub use tunnel::{
    MullvadDaitaMetrics, MullvadDaitaShaper, MullvadHttpTransport, MullvadTcpStream,
    MullvadUserspaceTunnel,
};
pub use wintun_adapter::{
    inspect_wintun_availability, validate_wintun_dll_path, WintunAvailabilityStatus,
    WintunSystemWideAdapter,
};

/// Mullvad's official v3 Tor hidden-service URL for anonymous account creation & XMR invoices.
pub const MULLVAD_OFFICIAL_ONION_URL: &str =
    "http://o54hon2e2vj6c7m3aqqu6uyece65by3vgoxxhlqlsvkmacw6a7m7kiad.onion";

/// Mullvad's official REST API base URL (ALWAYS routed strictly over `ArtiTorTransport`).
pub const MULLVAD_API_BASE_URL: &str = "https://api.mullvad.net";

/// Mullvad's internal WireGuard gateway & DNS resolver IP (`10.64.0.1`).
pub const MULLVAD_INTERNAL_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);

/// Default WireGuard / DAITA tunnel MTU (1280 bytes — Mullvad DAITA constant-size packet MTU).
pub const DEFAULT_WIREGUARD_MTU: usize = 1280;

/// Default Mullvad WireGuard UDP listen port.
pub const DEFAULT_WIREGUARD_PORT: u16 = 51820;

/// Selected Mullvad WireGuard relay endpoint (entry or exit hop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadRelayEndpoint {
    pub hostname: String,
    pub ipv4_addr: Ipv4Addr,
    pub port: u16,
    /// Relay's 32-byte X25519 public key (Base64 encoded).
    pub public_key_b64: String,
    pub daita_capable: bool,
    pub country: String,
    pub city: String,
}

impl MullvadRelayEndpoint {
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(self.ipv4_addr), self.port)
    }

    pub fn parse_public_key(&self) -> Result<[u8; 32], NetPrivacyError> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.public_key_b64.trim())
            .map_err(|e| {
                NetPrivacyError::InvalidConfig(format!("invalid WireGuard relay public key: {e}"))
            })?;
        bytes.try_into().map_err(|_| {
            NetPrivacyError::InvalidConfig(
                "WireGuard relay public key must decode to exactly 32 bytes".to_string(),
            )
        })
    }
}

/// Complete configuration for establishing a userspace `gotatun` + `smoltcp` Mullvad tunnel.
///
/// Redacts `wg_private_key` in `Debug` and zeroizes it on drop.
pub struct MullvadTunnelConfig {
    /// Local client X25519 WireGuard static private key (zeroized on drop).
    pub wg_private_key: Zeroizing<[u8; 32]>,
    /// Assigned Mullvad internal tunnel IPv4 address (e.g. `10.66.x.y`).
    pub assigned_ipv4: Ipv4Addr,
    /// Primary WireGuard entry relay.
    pub entry_relay: MullvadRelayEndpoint,
    /// Optional secondary exit relay for nested WireGuard-in-WireGuard Multihop.
    pub exit_relay: Option<MullvadRelayEndpoint>,
    /// Enable Mullvad DAITA (`maybenot` constant-size padding + decoy packet framing).
    pub daita_enabled: bool,
    /// Tunnel MTU (default `1280`).
    pub mtu: usize,
    /// Internal tunnel DNS server IPv4 (default `10.64.0.1`).
    pub dns_server: Ipv4Addr,
    /// WireGuard persistent keepalive interval in seconds (default `25`).
    pub persistent_keepalive_secs: u16,
    /// Maximum time to wait for initial WireGuard Noise_IKpsk2 handshake completion.
    pub handshake_timeout: Duration,
    /// Optional account expiry unix timestamp; if expired, tunnel fails closed immediately.
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for MullvadTunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MullvadTunnelConfig")
            .field("wg_private_key", &"[REDACTED]")
            .field("assigned_ipv4", &self.assigned_ipv4)
            .field("entry_relay", &self.entry_relay.hostname)
            .field(
                "exit_relay",
                &self.exit_relay.as_ref().map(|r| r.hostname.as_str()),
            )
            .field("daita_enabled", &self.daita_enabled)
            .field("mtu", &self.mtu)
            .field("dns_server", &self.dns_server)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl Drop for MullvadTunnelConfig {
    fn drop(&mut self) {
        self.wg_private_key.zeroize();
    }
}

impl MullvadTunnelConfig {
    pub fn validate(&self) -> Result<(), NetPrivacyError> {
        if self.wg_private_key.iter().all(|&b| b == 0) {
            return Err(NetPrivacyError::InvalidConfig(
                "WireGuard private key must not be all-zero".to_string(),
            ));
        }
        if self.mtu < 576 || self.mtu > 1500 {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "invalid WireGuard tunnel MTU {} (expected 576..=1500)",
                self.mtu
            )));
        }
        if self.entry_relay.port == 0 {
            return Err(NetPrivacyError::InvalidConfig(
                "entry relay port must be non-zero".to_string(),
            ));
        }
        self.entry_relay.parse_public_key()?;
        if let Some(ref exit) = self.exit_relay {
            if exit.port == 0 {
                return Err(NetPrivacyError::InvalidConfig(
                    "exit relay port must be non-zero".to_string(),
                ));
            }
            if exit.hostname == self.entry_relay.hostname {
                return Err(NetPrivacyError::InvalidConfig(
                    "Multihop entry and exit relays must be distinct servers".to_string(),
                ));
            }
            exit.parse_public_key()?;
        }
        if let Some(exp) = self.expires_at_unix {
            let now = chrono::Utc::now().timestamp();
            if exp <= now {
                return Err(NetPrivacyError::FailClosedUnavailable {
                    mode: crate::TransportMode::ZeroVpsMullvadTor,
                    reason: "Mullvad account subscription has expired; kill-switch active (fail-closed)"
                        .to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Parses an assigned Mullvad IPv4 CIDR string (e.g. `"10.66.12.34/32"` or `"10.66.12.34"`).
pub fn parse_mullvad_ipv4(raw: &str) -> Result<Ipv4Addr, NetPrivacyError> {
    let ip_part = raw.trim().split('/').next().unwrap_or_default();
    ip_part.parse::<Ipv4Addr>().map_err(|e| {
        NetPrivacyError::InvalidConfig(format!("invalid Mullvad assigned IPv4 '{raw}': {e}"))
    })
}

/// Live connection state of the userspace Mullvad tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MullvadConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Failed { reason: String },
}

/// Safe public status telemetry for the in-app Mullvad VPN tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadTunnelStatus {
    pub connection: MullvadConnectionState,
    pub kill_switch_armed: bool,
    pub daita_active: bool,
    pub multihop_active: bool,
    pub entry_relay_hostname: Option<String>,
    pub exit_relay_hostname: Option<String>,
    pub assigned_ipv4: Option<String>,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub daita_tx_padded_bytes: u64,
    pub daita_tx_decoy_packets: u64,
    pub daita_rx_decoy_packets: u64,
}

impl Default for MullvadTunnelStatus {
    fn default() -> Self {
        Self {
            connection: MullvadConnectionState::Disconnected,
            kill_switch_armed: false,
            daita_active: false,
            multihop_active: false,
            entry_relay_hostname: None,
            exit_relay_hostname: None,
            assigned_ipv4: None,
            tx_packets: 0,
            rx_packets: 0,
            daita_tx_padded_bytes: 0,
            daita_tx_decoy_packets: 0,
            daita_rx_decoy_packets: 0,
        }
    }
}
