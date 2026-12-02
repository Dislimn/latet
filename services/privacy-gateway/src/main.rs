//! Standalone deployable stateless RFC 9458 OHTTP + Tor v3 `.onion` Gateway binary.
//!
//! Zero PII logging: NEVER logs client IP addresses, peer sockets, inner URLs, bodies, or keys.
//! Configure via environment variables:
//! - `ZK_GATEWAY_BIND` (default: `127.0.0.1:8080`, paired with Tor `HiddenServicePort 80 127.0.0.1:8080`)
//! - `ZK_GATEWAY_ALLOWED_HOSTS` (comma-separated explicit HTTPS upstream allowlist, e.g.
//!   `api.mainnet-beta.solana.com,api.devnet.solana.com,api3.privacycash.org`)
//! - `ZK_GATEWAY_PADDING_BUCKET_BYTES` (`4096` or `8192`, default `4096`)
//! - `ZK_GATEWAY_ROTATION_SECS` (automatic X25519 key rotation interval in seconds, default `86400`)

use std::net::SocketAddr;
use std::time::Duration;
use zk_net_privacy::DEFAULT_BHTTP_PADDING_BUCKET_BYTES;
use zk_privacy_gateway::{
    parse_allowed_hosts_csv, spawn_privacy_gateway, PrivacyGatewayConfig,
    DEFAULT_KEY_ROTATION_INTERVAL,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = PrivacyGatewayConfig::default();

    if let Ok(bind_raw) = std::env::var("ZK_GATEWAY_BIND") {
        cfg.bind_addr = bind_raw.trim().parse::<SocketAddr>()?;
    }
    if let Ok(hosts_csv) = std::env::var("ZK_GATEWAY_ALLOWED_HOSTS") {
        cfg.allowed_upstream_hosts = parse_allowed_hosts_csv(&hosts_csv);
    }
    if let Ok(pad_raw) = std::env::var("ZK_GATEWAY_PADDING_BUCKET_BYTES") {
        cfg.padding_bucket_bytes = pad_raw.trim().parse::<usize>()?;
    } else {
        cfg.padding_bucket_bytes = DEFAULT_BHTTP_PADDING_BUCKET_BYTES;
    }
    if let Ok(rot_raw) = std::env::var("ZK_GATEWAY_ROTATION_SECS") {
        let secs = rot_raw.trim().parse::<u64>()?;
        cfg.key_rotation_interval = Duration::from_secs(secs);
    } else {
        cfg.key_rotation_interval = DEFAULT_KEY_ROTATION_INTERVAL;
    }
    // Production binary ALWAYS enforces HTTPS-only & DNS-rebinding anti-SSRF!
    cfg.allow_loopback_for_tests = false;

    let running = spawn_privacy_gateway(cfg.clone()).await?;
    eprintln!(
        "zk-privacy-gateway listening on {} (padding={}B, allowed_hosts={}, zero-PII logging active)",
        running.local_addr(),
        cfg.padding_bucket_bytes,
        cfg.allowed_upstream_hosts.len(),
    );

    tokio::signal::ctrl_c().await?;
    eprintln!("zk-privacy-gateway shutting down cleanly");
    running.shutdown().await;
    Ok(())
}
