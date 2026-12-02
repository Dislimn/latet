//! Zero-Key Chrome Native Messaging Host & Local OS Named Pipe / Unix Socket IPC Server.
//!
//! Architecture:
//! `Chrome MV3 Extension (zero keys)`
//!   `-- chrome.runtime.connectNative("org.zkwallet.bridge") [4B LE JSON stdin/stdout] -->`
//! `zk-native-host binary (zero keys, zero TCP ports)`
//!   `-- Windows Owner-only DACL Named Pipe (PIPE_REJECT_REMOTE_CLIENTS) / Unix 0600 Socket -->`
//! `ZK Desktop Wallet OS (DesktopBridgeService + zk_wallet_core::policy::check_origin_binding)`

pub mod bridge_service;
pub mod framing;
pub mod ipc;
pub mod manifest;
pub mod protocol;
pub mod tx_signer;

use crate::bridge_service::DesktopBridgeService;
use crate::framing::{
    read_frame_async, read_frame_sync, write_frame_async, write_frame_sync, FramingError,
    CHROME_MAX_HOST_TO_EXT_BYTES, MAX_IPC_FRAME_BYTES,
};
use crate::ipc::{
    exchange_framed_on_stream, IpcEndpoint, IpcError, SecureIpcListener, IPC_IO_TIMEOUT,
};
use crate::protocol::{
    BridgeErrorCode, BridgeRequestEnvelope, BridgeResponseEnvelope, NATIVE_HOST_NAME,
};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

/// Strict cap on concurrent local IPC clients (`< MAX_NAMED_PIPE_INSTANCES = 16` so Windows
/// never exhausts kernel named pipe instances and Unix sockets stay bounded).
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 12;

/// Strict per-frame IPC write timeout preventing a slow/stalled client from pinning a pipe slot.
pub const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handle to the running local Desktop IPC Server (Windows Named Pipe / Unix Domain Socket).
///
/// Opens ZERO TCP, HTTP, or WebSocket ports.
pub struct BridgeIpcServerHandle {
    endpoint: IpcEndpoint,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl BridgeIpcServerHandle {
    /// Binds the hardened OS IPC listener (`CreateNamedPipeW` + `PIPE_REJECT_REMOTE_CLIENTS` +
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE` + Owner-only DACL on Windows; `0600` Unix socket on Unix)
    /// and spawns the bounded-concurrency async accept loop dispatching requests to `service`.
    pub fn spawn(
        endpoint: IpcEndpoint,
        service: Arc<DesktopBridgeService>,
    ) -> Result<Self, IpcError> {
        let mut listener = SecureIpcListener::bind(endpoint.clone())?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));

        let task = tokio::spawn(async move {
            loop {
                // Acquire a concurrency slot BEFORE accepting so Windows pipe instances never saturate.
                let permit = tokio::select! {
                    p = Arc::clone(&conn_semaphore).acquire_owned() => match p {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                };

                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok(mut stream) => {
                                let svc = Arc::clone(&service);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    // Handle persistent or single-request framed exchanges cleanly.
                                    loop {
                                        let read_res = tokio::time::timeout(
                                            IPC_IO_TIMEOUT,
                                            read_frame_async(&mut stream, MAX_IPC_FRAME_BYTES),
                                        )
                                        .await;
                                        let raw_req = match read_res {
                                            Ok(Ok(bytes)) => bytes,
                                            Ok(Err(FramingError::Eof)) => break,
                                            Ok(Err(_)) | Err(_) => break,
                                        };
                                        let resp = match serde_json::from_slice::<BridgeRequestEnvelope>(&raw_req) {
                                            Ok(env) => svc.handle_request(env).await,
                                            Err(_) => BridgeResponseEnvelope::err(
                                                "unknown",
                                                BridgeErrorCode::InvalidRequest,
                                                "malformed bridge request JSON",
                                            ),
                                        };
                                        let Ok(resp_bytes) = serde_json::to_vec(&resp) else {
                                            break;
                                        };
                                        let write_res = tokio::time::timeout(
                                            IPC_WRITE_TIMEOUT,
                                            write_frame_async(&mut stream, &resp_bytes, MAX_IPC_FRAME_BYTES),
                                        )
                                        .await;
                                        if !matches!(write_res, Ok(Ok(()))) {
                                            break;
                                        }
                                    }
                                });
                            }
                            Err(_) => {
                                drop(permit);
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                    changed = stop_rx.changed() => {
                        drop(permit);
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            endpoint,
            stop_tx,
            task: Some(task),
        })
    }

    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    pub fn host_name(&self) -> &'static str {
        NATIVE_HOST_NAME
    }

    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(h) = self.task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for BridgeIpcServerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(h) = self.task.take() {
            h.abort();
        }
    }
}

/// Runs the Chrome Native Messaging stdio bridge loop with bounded concurrent dispatch so an
/// in-flight 120-second Desktop approval prompt on one tab NEVER head-of-line blocks other tabs
/// or the extension popup.
///
/// Forwards each 4-byte LE JSON frame from `stdin` over the hardened local OS Named Pipe / Unix
/// Socket to the Desktop App and writes bounded 4-byte LE JSON responses back to `stdout`.
///
/// Holds ZERO private keys and opens ZERO TCP sockets.
pub fn run_native_stdio_bridge<R: Read + Send, W: Write + Send>(
    mut stdin: R,
    mut stdout: W,
    endpoint: &IpcEndpoint,
) -> Result<(), FramingError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(FramingError::Io)?;

    let (req_tx, mut req_rx) = mpsc::channel::<Vec<u8>>(MAX_CONCURRENT_IPC_CLIENTS);
    let (resp_tx, mut resp_rx) = mpsc::channel::<Vec<u8>>(MAX_CONCURRENT_IPC_CLIENTS * 2);
    let stdout_cap = MAX_IPC_FRAME_BYTES.min(CHROME_MAX_HOST_TO_EXT_BYTES);

    std::thread::scope(|scope| {
        // 1. Scoped synchronous stdin reader thread feeding bounded request channel.
        let reader_handle = scope.spawn(move || -> Result<(), FramingError> {
            loop {
                match read_frame_sync(&mut stdin, MAX_IPC_FRAME_BYTES) {
                    Ok(bytes) => {
                        if req_tx.blocking_send(bytes).is_err() {
                            return Ok(());
                        }
                    }
                    Err(FramingError::Eof) => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
        });

        // 2. Scoped synchronous stdout writer thread serializing responses cleanly.
        let writer_handle = scope.spawn(move || -> Result<(), FramingError> {
            while let Some(resp_bytes) = resp_rx.blocking_recv() {
                if !resp_bytes.is_empty() {
                    write_frame_sync(&mut stdout, &resp_bytes, stdout_cap)?;
                }
            }
            Ok(())
        });

        // 3. Concurrent async dispatcher inside local Tokio runtime (bounded by semaphore).
        rt.block_on(async move {
            let inflight_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
            let mut tasks = JoinSet::new();
            while let Some(raw_req) = req_rx.recv().await {
                let Ok(permit) = Arc::clone(&inflight_sem).acquire_owned().await else {
                    break;
                };
                let ep = endpoint.clone();
                let out_tx = resp_tx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let req_id = serde_json::from_slice::<serde_json::Value>(&raw_req)
                        .ok()
                        .and_then(|v| {
                            v.get("id")
                                .and_then(|i| i.as_str())
                                .map(ToString::to_string)
                        })
                        .unwrap_or_else(|| "unknown".to_string());

                    let resp_bytes = match ipc::connect_client(&ep).await {
                        Ok(mut stream) => {
                            match exchange_framed_on_stream(&mut stream, &raw_req, MAX_IPC_FRAME_BYTES)
                                .await
                            {
                                Ok(resp) => resp,
                                Err(err) => serde_json::to_vec(&BridgeResponseEnvelope::err(
                                    req_id,
                                    BridgeErrorCode::DesktopUnavailable,
                                    format!("ZK Desktop IPC exchange failed: {err}"),
                                ))
                                .unwrap_or_default(),
                            }
                        }
                        Err(err) => serde_json::to_vec(&BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::DesktopUnavailable,
                            format!(
                                "ZK Desktop Wallet OS local IPC unavailable: {err}"
                            ),
                        ))
                        .unwrap_or_default(),
                    };
                    let _ = out_tx.send(resp_bytes).await;
                });
            }
            // Wait for all in-flight concurrent requests to finish before closing stdout.
            while tasks.join_next().await.is_some() {}
            drop(resp_tx);
        });

        let read_res = reader_handle.join().unwrap_or(Ok(()));
        let write_res = writer_handle.join().unwrap_or(Ok(()));
        read_res?;
        write_res?;
        Ok(())
    })
}
