//! Tiny Zero-Key Chrome Native Messaging Host binary (`org.zkwallet.bridge`).
//!
//! Spawned directly by Chrome via `chrome.runtime.connectNative("org.zkwallet.bridge")`.
//! Communicates strictly via 4-byte LE framed JSON on `stdin`/`stdout` and forwards requests
//! exclusively over the current user's Owner-only Windows Named Pipe (`\\.\pipe\zk-wallet-os-...`)
//! or `0600` Unix Domain Socket to the running ZK Desktop Wallet OS.
//!
//! Holds ZERO private keys, ZERO secrets, and opens ZERO localhost TCP ports.

use std::io;
use std::process::ExitCode;
use zk_native_host::ipc::IpcEndpoint;
use zk_native_host::run_native_stdio_bridge;

fn main() -> ExitCode {
    let endpoint = match std::env::var("ZK_WALLET_IPC_ENDPOINT") {
        Ok(custom) if !custom.trim().is_empty() => match IpcEndpoint::custom(custom) {
            Ok(ep) => ep,
            Err(_) => return ExitCode::FAILURE,
        },
        _ => match IpcEndpoint::default_for_current_user() {
            Ok(ep) => ep,
            Err(_) => return ExitCode::FAILURE,
        },
    };

    match run_native_stdio_bridge(io::stdin(), io::stdout(), &endpoint) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
