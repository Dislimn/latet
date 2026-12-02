//! `tor_rtcompat::CompoundRuntime` bridge composing embedded `arti-client` (Tor) strictly
//! INSIDE the userspace `MullvadUserspaceTunnel` (`gotatun` + DAITA + `smoltcp`).
//!
//! Security guarantees:
//! - **Zero Localhost TCP Ports:** Tor Guard TCP streams traverse in-memory Tokio/smoltcp
//!   channels directly into `gotatun` WireGuard — zero local SOCKS5/HTTP proxy ports!
//! - **Strict Fail-Closed Kill-Switch:** `MullvadNetStreamProvider::connect` NEVER touches OS
//!   clearnet sockets. If the Mullvad tunnel is down, expired, or uninitialized, it returns
//!   `Err(io::ErrorKind::NotConnected)` immediately.
//! - **Zero Listening Sockets:** `listen()` unconditionally fails closed with `Unsupported`.

use crate::arti_transport::is_local_or_private_ip;
use crate::mullvad::tunnel::{MullvadTcpStream, MullvadUserspaceTunnel};
use crate::mullvad::{MullvadConnectionState, MullvadTunnelStatus};
use crate::{NetPrivacyError, TransportMode};
use async_trait::async_trait;
use futures::stream;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, PreferredRuntime, TcpConnectOptions,
    TcpListenOptions, UdpProvider, UdpSocket,
};

/// Shared thread-safe slot holding the active `MullvadUserspaceTunnel` and kill-switch state.
pub struct MullvadTunnelSlot {
    tunnel: RwLock<Option<Arc<MullvadUserspaceTunnel>>>,
    kill_switch_armed: AtomicBool,
    last_error: Mutex<Option<String>>,
}

impl Default for MullvadTunnelSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MullvadTunnelSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MullvadTunnelSlot")
            .field("connected", &self.is_connected())
            .field("kill_switch_armed", &self.is_kill_switch_armed())
            .finish()
    }
}

impl MullvadTunnelSlot {
    pub fn new() -> Self {
        Self {
            tunnel: RwLock::new(None),
            kill_switch_armed: AtomicBool::new(false),
            last_error: Mutex::new(None),
        }
    }

    /// Installs a connected userspace Mullvad tunnel, disconnecting any previous tunnel cleanly
    /// and arming the kill-switch.
    pub fn install_tunnel(&self, tunnel: Arc<MullvadUserspaceTunnel>) {
        self.kill_switch_armed.store(true, Ordering::SeqCst);
        if let Ok(mut err_g) = self.last_error.lock() {
            *err_g = None;
        }
        if let Ok(mut guard) = self.tunnel.write() {
            if let Some(prev) = guard.replace(tunnel) {
                prev.disconnect();
            }
        }
    }

    /// Disconnects and clears any active tunnel.
    ///
    /// When `keep_kill_switch_armed == true` (e.g. Mullvad is enabled in `.vault` or a Zero-VPS
    /// Mullvad mode is active), subsequent connections fail closed instead of bypassing VPN.
    pub fn clear_tunnel(&self, keep_kill_switch_armed: bool) {
        self.kill_switch_armed
            .store(keep_kill_switch_armed, Ordering::SeqCst);
        if let Ok(mut guard) = self.tunnel.write() {
            if let Some(prev) = guard.take() {
                prev.disconnect();
            }
        }
    }

    pub fn set_kill_switch_armed(&self, armed: bool) {
        self.kill_switch_armed.store(armed, Ordering::SeqCst);
    }

    pub fn is_kill_switch_armed(&self) -> bool {
        self.kill_switch_armed.load(Ordering::SeqCst)
    }

    pub fn set_last_error(&self, reason: Option<String>) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = reason;
        }
    }

    pub fn is_connected(&self) -> bool {
        self.tunnel
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|t| t.is_connected()))
            .unwrap_or(false)
    }

    /// Returns the active connected tunnel or fails closed with `NetPrivacyError::FailClosedUnavailable`.
    pub fn require_connected_tunnel(
        &self,
        mode: TransportMode,
    ) -> Result<Arc<MullvadUserspaceTunnel>, NetPrivacyError> {
        let tunnel_opt = self
            .tunnel
            .read()
            .map_err(|_| NetPrivacyError::FailClosedUnavailable {
                mode,
                reason: "Mullvad tunnel slot lock poisoned".to_string(),
            })?
            .clone();
        match tunnel_opt {
            Some(t) if t.is_connected() => Ok(t),
            Some(_) => Err(NetPrivacyError::FailClosedUnavailable {
                mode,
                reason: "Mullvad VPN kill-switch active: WireGuard tunnel is disconnected or expired; clearnet fallback is forbidden"
                    .to_string(),
            }),
            None => Err(NetPrivacyError::FailClosedUnavailable {
                mode,
                reason: "Mullvad VPN kill-switch active: no WireGuard tunnel connected; clearnet fallback is forbidden"
                    .to_string(),
            }),
        }
    }

    /// Returns safe public telemetry for UI/IPC display.
    pub fn status(&self) -> MullvadTunnelStatus {
        let armed = self.is_kill_switch_armed();
        if let Ok(guard) = self.tunnel.read() {
            if let Some(ref t) = *guard {
                return t.status(armed);
            }
        }
        let err = self.last_error.lock().ok().and_then(|g| g.clone());
        MullvadTunnelStatus {
            connection: match err {
                Some(reason) => MullvadConnectionState::Failed { reason },
                None => MullvadConnectionState::Disconnected,
            },
            kill_switch_armed: armed,
            ..MullvadTunnelStatus::default()
        }
    }
}

/// Fail-closed dummy listener returned in `NetStreamProvider::Listener` (never constructed because
/// `listen()` unconditionally fails closed).
pub struct UnsupportedMullvadListener;

impl NetStreamListener<SocketAddr> for UnsupportedMullvadListener {
    type Stream = MullvadTcpStream;
    type Incoming = stream::Empty<io::Result<(MullvadTcpStream, SocketAddr)>>;

    fn incoming(self) -> Self::Incoming {
        stream::empty()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadNetStreamProvider does not support listening sockets",
        ))
    }
}

/// `tor_rtcompat::NetStreamProvider<SocketAddr>` backed strictly by `MullvadUserspaceTunnel`.
///
/// Every Tor Guard TCP dial initiated by `arti-client` flows strictly through userspace
/// `gotatun` (+DAITA/+Multihop) -> `smoltcp` with ZERO clearnet fallback.
#[derive(Clone)]
pub struct MullvadNetStreamProvider {
    slot: Arc<MullvadTunnelSlot>,
}

impl MullvadNetStreamProvider {
    pub fn new(slot: Arc<MullvadTunnelSlot>) -> Self {
        Self { slot }
    }
}

#[async_trait]
impl NetStreamProvider<SocketAddr> for MullvadNetStreamProvider {
    type Stream = MullvadTcpStream;
    type Listener = UnsupportedMullvadListener;
    type ConnectOptions = TcpConnectOptions;
    type ListenOptions = TcpListenOptions;

    async fn connect(
        &self,
        addr: &SocketAddr,
        _options: &Self::ConnectOptions,
    ) -> io::Result<Self::Stream> {
        if is_local_or_private_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MullvadNetStreamProvider refuses local/private/loopback Tor guard addresses",
            ));
        }
        let tunnel = self
            .slot
            .require_connected_tunnel(TransportMode::ZeroVpsMullvadTor)
            .map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e.to_string()))?;
        tunnel.connect_tcp(*addr).await
    }

    async fn listen(
        &self,
        _addr: &SocketAddr,
        _options: &Self::ListenOptions,
    ) -> io::Result<Self::Listener> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadNetStreamProvider forbids opening TCP listening sockets",
        ))
    }
}

/// Fail-closed placeholder UDP socket (never instantiated because `bind()` always fails).
pub struct UnsupportedMullvadUdpSocket;

#[async_trait]
impl UdpSocket for UnsupportedMullvadUdpSocket {
    async fn recv(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadTorRuntime forbids clearnet UDP sockets",
        ))
    }

    async fn send(&self, _buf: &[u8], _target: &SocketAddr) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadTorRuntime forbids clearnet UDP sockets",
        ))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadTorRuntime forbids clearnet UDP sockets",
        ))
    }
}

/// Fail-closed `tor_rtcompat::UdpProvider` ensuring future Arti upgrades (e.g. QUIC/UDP) can
/// NEVER open clearnet OS UDP sockets bypassing the Mullvad WireGuard tunnel (Red-Team LOW-2).
#[derive(Clone, Default)]
pub struct UnsupportedMullvadUdpProvider;

#[async_trait]
impl UdpProvider for UnsupportedMullvadUdpProvider {
    type UdpSocket = UnsupportedMullvadUdpSocket;

    async fn bind(&self, _addr: &SocketAddr) -> io::Result<Self::UdpSocket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MullvadTorRuntime forbids binding clearnet OS UDP sockets",
        ))
    }
}

/// Concrete `tor_rtcompat::CompoundRuntime` substituting BOTH the TCP stream provider (routed
/// strictly inside `MullvadUserspaceTunnel`) AND the UDP provider (fail-closed `Unsupported`)
/// while preserving Tokio tasks, timers, coarse time, and pure-Rust `RustlsProvider`.
pub type MullvadTorRuntime = CompoundRuntime<
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    MullvadNetStreamProvider,
    PreferredRuntime,
    PreferredRuntime,
    UnsupportedMullvadUdpProvider,
>;

/// Builds a `tor_rtcompat::CompoundRuntime` that routes ALL `arti-client` Tor Guard connections
/// strictly inside `slot`'s userspace Mullvad WireGuard (+DAITA) tunnel and blocks clearnet UDP.
pub fn build_mullvad_tor_runtime(
    slot: Arc<MullvadTunnelSlot>,
) -> Result<MullvadTorRuntime, NetPrivacyError> {
    let base = PreferredRuntime::current().map_err(|e| {
        NetPrivacyError::TorFailed(format!(
            "failed acquiring Tokio runtime for Mullvad->Tor CompoundRuntime: {e}"
        ))
    })?;
    Ok(CompoundRuntime::new(
        base.clone(),
        base.clone(),
        base.clone(),
        MullvadNetStreamProvider::new(slot),
        base.clone(),
        base,
        UnsupportedMullvadUdpProvider,
    ))
}
