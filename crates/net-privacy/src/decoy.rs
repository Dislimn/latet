//! CSPRNG jittered decoy polling mitigating passive ISP/network timing correlation
//! (*"Time Tells All"*, Wang et al.).
//!
//! Security guarantees:
//! - Draws every sleep interval from `OsRng` uniformly over `[min_interval_ms, max_interval_ms]`.
//! - Sends strictly benign, non-identifying public Solana RPC queries (`getSlot`, `getHealth`,
//!   `getBlockHeight`, `getEpochInfo`) bounded strictly by `MAX_DECOY_PAYLOAD_BYTES`.
//! - Routes exclusively through `Arc<dyn PrivacyTransport>` under `PublicSyncStream` isolation —
//!   NEVER falls back to direct clearnet HTTP.

use crate::{
    validate_privacy_url, CompartmentIsolationKey, DecoyPollingConfig, NetPrivacyError,
    PrivacyTransport, TransportMode,
};
use rand::rngs::OsRng;
use rand::Rng;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Minimum safe decoy polling interval (500ms) to prevent accidental RPC flooding.
pub const MIN_DECOY_INTERVAL_MS: u64 = 500;

/// Strict upper bound on any decoy request body size (4 KiB).
pub const MAX_DECOY_PAYLOAD_BYTES: usize = 4 * 1024;

/// Strictly public, non-identifying Solana JSON-RPC decoy request payloads.
const PUBLIC_SOLANA_DECOY_METHODS: &[&str] = &[
    "getSlot",
    "getHealth",
    "getBlockHeight",
    "getEpochInfo",
];

/// Bounded decoy request template generated for each jittered decoy tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyRequestTemplate {
    pub rpc_method: &'static str,
    pub body: Vec<u8>,
}

/// Samples a CSPRNG jittered delay in `[min_ms, max_ms]`.
pub fn sample_jittered_delay(config: DecoyPollingConfig) -> Result<Duration, NetPrivacyError> {
    if config.min_interval_ms > config.max_interval_ms {
        return Err(NetPrivacyError::InvalidDecoyInterval {
            min_ms: config.min_interval_ms,
            max_ms: config.max_interval_ms,
        });
    }
    if config.min_interval_ms < MIN_DECOY_INTERVAL_MS {
        return Err(NetPrivacyError::DecoyIntervalTooSmall {
            min_ms: config.min_interval_ms,
            floor_ms: MIN_DECOY_INTERVAL_MS,
        });
    }
    let ms = if config.min_interval_ms == config.max_interval_ms {
        config.min_interval_ms
    } else {
        OsRng.gen_range(config.min_interval_ms..=config.max_interval_ms)
    };
    Ok(Duration::from_millis(ms))
}

/// Generates a bounded, non-identifying Solana JSON-RPC decoy request using `OsRng`.
pub fn next_bounded_decoy_request() -> Result<DecoyRequestTemplate, NetPrivacyError> {
    let idx = OsRng.gen_range(0..PUBLIC_SOLANA_DECOY_METHODS.len());
    let method = PUBLIC_SOLANA_DECOY_METHODS[idx];
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": []
    })
    .to_string()
    .into_bytes();

    if body.len() > MAX_DECOY_PAYLOAD_BYTES {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: body.len(),
            limit: MAX_DECOY_PAYLOAD_BYTES,
        });
    }

    Ok(DecoyRequestTemplate {
        rpc_method: method,
        body,
    })
}

/// Non-secret telemetry snapshot of background decoy polling activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecoyPollerStats {
    pub decoys_sent: u64,
    pub decoys_failed: u64,
}

/// Handle controlling a running background CSPRNG decoy polling task.
pub struct DecoyPollerHandle {
    stop_tx: watch::Sender<bool>,
    sent: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    task: Option<JoinHandle<()>>,
}

impl DecoyPollerHandle {
    /// Spawns a randomized jittered decoy poller routing strictly over `transport`.
    ///
    /// If `config.enabled == false`, returns an inert handle without spawning any network task.
    pub fn spawn(
        config: DecoyPollingConfig,
        target_rpc_url: impl Into<String>,
        transport: Arc<dyn PrivacyTransport>,
        allow_loopback_http: bool,
    ) -> Result<Self, NetPrivacyError> {
        let target_url = target_rpc_url.into();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let sent = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));

        if !config.enabled {
            return Ok(Self {
                stop_tx,
                sent,
                failed,
                task: None,
            });
        }

        // Validate config & URL upfront before spawning (allow .onion ONLY over EmbeddedArtiTor).
        let _ = sample_jittered_delay(config)?;
        let allow_onion = matches!(transport.mode(), TransportMode::EmbeddedArtiTor);
        validate_privacy_url(&target_url, allow_loopback_http, allow_onion)?;

        let sent_bg = Arc::clone(&sent);
        let failed_bg = Arc::clone(&failed);

        let task = tokio::spawn(async move {
            while let Ok(delay) = sample_jittered_delay(config) {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }
                if let Ok(req) = next_bounded_decoy_request() {
                    match transport
                        .post_json(
                            CompartmentIsolationKey::PublicSyncStream,
                            &target_url,
                            &req.body,
                        )
                        .await
                    {
                        Ok(_) => {
                            sent_bg.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => {
                            // Fail-closed: record failed decoy; NEVER fall back to clearnet.
                            failed_bg.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
        });

        Ok(Self {
            stop_tx,
            sent,
            failed,
            task: Some(task),
        })
    }

    /// Returns live decoy polling telemetry counters.
    pub fn stats(&self) -> DecoyPollerStats {
        DecoyPollerStats {
            decoys_sent: self.sent.load(Ordering::SeqCst),
            decoys_failed: self.failed.load(Ordering::SeqCst),
        }
    }

    /// Gracefully stops the background decoy polling task.
    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for DecoyPollerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PrivacyHttpRequest, PrivacyHttpResponse, TransportMode};
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct CountingTransport {
        seen_isolations: Mutex<Vec<CompartmentIsolationKey>>,
        seen_payload_lens: Mutex<Vec<usize>>,
        fail_always: bool,
    }

    #[async_trait]
    impl PrivacyTransport for CountingTransport {
        fn mode(&self) -> TransportMode {
            TransportMode::HybridOhttpDefault
        }

        async fn send_request(
            &self,
            isolation: CompartmentIsolationKey,
            request: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            self.seen_isolations.lock().expect("lock").push(isolation);
            self.seen_payload_lens
                .lock()
                .expect("lock")
                .push(request.body.len());
            if self.fail_always {
                return Err(NetPrivacyError::RequestFailed("simulated failure".to_string()));
            }
            Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: br#"{"jsonrpc":"2.0","result":"ok","id":1}"#.to_vec(),
            })
        }
    }

    #[test]
    fn jitter_and_decoy_payloads_obey_bounds() {
        let cfg = DecoyPollingConfig {
            enabled: true,
            min_interval_ms: 500,
            max_interval_ms: 1_500,
        };
        for _ in 0..50 {
            let d = sample_jittered_delay(cfg).expect("valid");
            assert!(d >= Duration::from_millis(500) && d <= Duration::from_millis(1_500));
            let tpl = next_bounded_decoy_request().expect("tpl");
            assert!(tpl.body.len() <= MAX_DECOY_PAYLOAD_BYTES);
            assert!(PUBLIC_SOLANA_DECOY_METHODS.contains(&tpl.rpc_method));
        }

        assert!(matches!(
            sample_jittered_delay(DecoyPollingConfig {
                enabled: true,
                min_interval_ms: 100,
                max_interval_ms: 1_000,
            }),
            Err(NetPrivacyError::DecoyIntervalTooSmall { .. })
        ));
    }

    #[tokio::test]
    async fn decoy_poller_emits_bounded_public_requests_and_stops_cleanly() {
        let transport = Arc::new(CountingTransport {
            seen_isolations: Mutex::new(Vec::new()),
            seen_payload_lens: Mutex::new(Vec::new()),
            fail_always: false,
        });
        let cfg = DecoyPollingConfig {
            enabled: true,
            min_interval_ms: 500,
            max_interval_ms: 550,
        };
        let handle = DecoyPollerHandle::spawn(
            cfg,
            "https://api.devnet.solana.com/",
            Arc::clone(&transport) as _,
            false,
        )
        .expect("spawn poller");

        tokio::time::sleep(Duration::from_millis(700)).await;
        let stats = handle.stats();
        handle.stop().await;

        assert!(stats.decoys_sent >= 1, "expected at least 1 decoy sent");
        assert_eq!(stats.decoys_failed, 0);
        let isos = transport.seen_isolations.lock().expect("lock");
        assert!(isos
            .iter()
            .all(|&iso| iso == CompartmentIsolationKey::PublicSyncStream));
        let lens = transport.seen_payload_lens.lock().expect("lock");
        assert!(lens.iter().all(|&n| n > 0 && n <= MAX_DECOY_PAYLOAD_BYTES));
    }
}
