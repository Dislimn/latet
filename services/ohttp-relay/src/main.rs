//! Standalone deployable independent stateless RFC 9458 OHTTP Relay binary (`zk-ohttp-relay`).
//!
//! Zero PII logging: NEVER logs client IPs, headers, or request metadata.
//! Configure via environment variables:
//! - `ZK_RELAY_BIND` (default: `127.0.0.1:8081`)
//! - `ZK_RELAY_UPSTREAM_GATEWAY_URL` (required HTTPS URL, e.g. `https://gateway.operator-b.example/ohttp-relay`)
//! - `ZK_RELAY_UPSTREAM_KEY_CONFIG_URL` (optional HTTPS URL; defaults to `<gateway_origin>/ohttp-keys`)
//! - `ZK_RELAY_KEY_CACHE_TTL_SECS` (default: `300`)

use std::net::SocketAddr;
use std::time::Duration;
use url::Url;
use zk_net_privacy::{MAX_OHTTP_REQUEST_BYTES, MAX_OHTTP_RESPONSE_BYTES};
use zk_ohttp_relay::{
    spawn_ohttp_relay, OhttpRelayConfig, DEFAULT_KEY_CACHE_TTL, DEFAULT_KEY_INVALIDATION_COOLDOWN,
    DEFAULT_MAX_CONCURRENT_CONNECTIONS,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = std::env::var("ZK_RELAY_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8081".to_string())
        .trim()
        .parse()?;

    let upstream_gateway_url = std::env::var("ZK_RELAY_UPSTREAM_GATEWAY_URL")
        .map_err(|_| "ZK_RELAY_UPSTREAM_GATEWAY_URL environment variable is required")?
        .trim()
        .to_string();

    let upstream_key_config_url = match std::env::var("ZK_RELAY_UPSTREAM_KEY_CONFIG_URL") {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().to_string(),
        _ => {
            let parsed = Url::parse(&upstream_gateway_url)?;
            let mut keys_url = parsed.clone();
            keys_url.set_path("/ohttp-keys");
            keys_url.set_query(None);
            keys_url.set_fragment(None);
            keys_url.to_string()
        }
    };

    let key_cache_ttl = match std::env::var("ZK_RELAY_KEY_CACHE_TTL_SECS") {
        Ok(raw) => Duration::from_secs(raw.trim().parse::<u64>()?),
        Err(_) => DEFAULT_KEY_CACHE_TTL,
    };

    let cfg = OhttpRelayConfig {
        bind_addr,
        upstream_gateway_url,
        upstream_key_config_url,
        key_cache_ttl,
        key_invalidation_cooldown: DEFAULT_KEY_INVALIDATION_COOLDOWN,
        upstream_timeout: Duration::from_secs(30),
        max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
        max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
        max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        // Production binary ALWAYS enforces HTTPS-only!
        allow_loopback_http: false,
    };

    let running = spawn_ohttp_relay(cfg).await?;
    eprintln!(
        "zk-ohttp-relay listening on {} (header stripping & zero-PII logging active)",
        running.local_addr(),
    );

    tokio::signal::ctrl_c().await?;
    eprintln!("zk-ohttp-relay shutting down cleanly");
    running.shutdown().await;
    Ok(())
}
