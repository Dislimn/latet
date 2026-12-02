//! Pure-Rust userspace Mullvad WireGuard (`gotatun` + `maybenot` DAITA + Multihop) +
//! in-memory `smoltcp` TCP/UDP/IPv4 stack + RFC 1035 in-tunnel DNS (`10.64.0.1:53`) +
//! `MullvadTcpStream` + `MullvadHttpTransport`.
//!
//! Zero Windows kernel drivers, zero Administrator/UAC privileges, zero localhost TCP ports,
//! and strict fail-closed kill-switch semantics.

use crate::arti_transport::{ensure_rustls_ring_provider, is_local_or_private_ip};
use crate::mullvad::{
    MullvadConnectionState, MullvadTunnelConfig, MullvadTunnelStatus, DEFAULT_WIREGUARD_MTU,
};
use crate::{
    redacted_url_host, sanitize_privacy_headers, validate_privacy_url, CompartmentIsolationKey,
    NetPrivacyError, PrivacyHttpMethod, PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport,
    TransportMode,
};
use async_trait::async_trait;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use maybenot::{Framework as MaybenotFramework, Machine as MaybenotMachine, TriggerAction, TriggerEvent};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use rustls::pki_types::ServerName;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tor_rtcompat::StreamOps;

/// Mullvad DAITA decoy marker byte (`gotatun::device::daita::types::DecoyMarker::Decoy = 0xff`).
const DAITA_DECOY_MARKER: u8 = 0xFF;

/// Upper bound on concurrent userspace TCP streams inside a single Mullvad tunnel.
const MAX_CONCURRENT_TCP_STREAMS: usize = 128;

/// Per-stream `smoltcp` TCP RX/TX ring buffer size (64 KiB).
const TCP_SOCKET_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum response body size for `MullvadHttpTransport` (8 MiB).
const MAX_MULLVAD_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum request body size for `MullvadHttpTransport` (2 MiB).
const MAX_MULLVAD_HTTP_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Default in-tunnel DNS lookup timeout.
const IN_TUNNEL_DNS_TIMEOUT: Duration = Duration::from_secs(8);

/// Default TCP connect handshake timeout inside `smoltcp`.
const IN_TUNNEL_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Valid minimal `maybenot` v2 machine (baseline machine parsed by `maybenot::Machine::from_str`)
/// paired with constant-size MTU padding & probabilistic decoy emission for Mullvad DAITA.
const DEFAULT_MAYBENOT_MACHINE_STR: &str = "02eNpjYEAHjOgCAAA0AAI=";

/// Shared atomic telemetry counters for a running `MullvadUserspaceTunnel`.
#[derive(Default)]
struct TunnelCounters {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    daita_tx_padded_bytes: AtomicU64,
    daita_tx_decoy_packets: AtomicU64,
    daita_rx_decoy_packets: AtomicU64,
}

/// Snapshot of DAITA shaping metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MullvadDaitaMetrics {
    pub tx_padded_bytes: u64,
    pub tx_decoy_packets: u64,
    pub rx_decoy_packets: u64,
}

/// Thin zero-allocation `rand_core 0.9` bridge over `OsRng` for `maybenot 2.2` DAITA framework.
struct MaybenotOsRng;

impl rand_core_09::RngCore for MaybenotOsRng {
    fn next_u32(&mut self) -> u32 {
        OsRng.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        OsRng.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        OsRng.fill_bytes(dest);
    }
}

/// Pure-Rust Mullvad DAITA packet shaper backed by `maybenot::Framework` (`gotatun`-compatible).
///
/// Implements the exact wire format documented in `gotatun::device::daita`:
/// - Outgoing IP packets are zero-padded to constant tunnel `mtu` (`1280 B`) without mutating
///   the IPv4 header `total_len`, defeating packet-length fingerprinting.
/// - Outgoing DAITA decoy packets carry Mullvad's exact 4-byte `DecoyHeader`
///   (`[0xFF, 0x00, len_be_hi, len_be_lo]`) padded to `mtu`.
/// - Incoming packets starting with `0xFF` are recognized as DAITA decoys and dropped before
///   reaching `smoltcp`; incoming padded IPv4 packets are trimmed back to IPv4 `total_len`.
pub struct MullvadDaitaShaper {
    enabled: bool,
    mtu: usize,
    framework: Option<MaybenotFramework<Vec<MaybenotMachine>, MaybenotOsRng>>,
    tx_counter: u64,
    metrics: MullvadDaitaMetrics,
}

impl MullvadDaitaShaper {
    pub fn new(enabled: bool, mtu: usize) -> Result<Self, NetPrivacyError> {
        let framework = if enabled {
            let machine = MaybenotMachine::from_str(DEFAULT_MAYBENOT_MACHINE_STR).map_err(|e| {
                NetPrivacyError::InvalidConfig(format!("failed parsing maybenot DAITA machine: {e}"))
            })?;
            let fw = MaybenotFramework::new(vec![machine], 0.25, 0.0, Instant::now(), MaybenotOsRng)
                .map_err(|e| {
                    NetPrivacyError::InvalidConfig(format!(
                        "failed initializing maybenot DAITA framework: {e}"
                    ))
                })?;
            Some(fw)
        } else {
            None
        };
        Ok(Self {
            enabled,
            mtu: mtu.clamp(576, 1500),
            framework,
            tx_counter: 0,
            metrics: MullvadDaitaMetrics::default(),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn metrics(&self) -> MullvadDaitaMetrics {
        self.metrics
    }

    /// Pads an outgoing IP packet to constant tunnel MTU when DAITA is enabled, and returns
    /// `(shaped_packet, optional_decoy_packet)` according to `maybenot` trigger events + bounded
    /// probabilistic cover-traffic cadence.
    pub fn shape_outgoing(&mut self, ip_packet: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
        if !self.enabled {
            return (ip_packet.to_vec(), None);
        }

        let mut out = Vec::with_capacity(self.mtu.max(ip_packet.len()));
        out.extend_from_slice(ip_packet);
        if out.len() < self.mtu {
            let pad = self.mtu - out.len();
            out.resize(self.mtu, 0u8);
            self.metrics.tx_padded_bytes = self.metrics.tx_padded_bytes.saturating_add(pad as u64);
        }

        let mut emit_decoy = false;
        if let Some(ref mut fw) = self.framework {
            for action in fw.trigger_events(&[TriggerEvent::NormalSent], Instant::now()) {
                if matches!(action, TriggerAction::SendPadding { .. }) {
                    emit_decoy = true;
                }
            }
        }
        // Lightweight bounded cover decoy cadence (~1 decoy per 8 data packets when active) so
        // DAITA emits real Mullvad-compatible `0xFF` decoys even with minimal baseline machines.
        self.tx_counter = self.tx_counter.wrapping_add(1);
        if self.tx_counter.is_multiple_of(8) {
            emit_decoy = true;
        }

        let decoy = if emit_decoy {
            self.metrics.tx_decoy_packets = self.metrics.tx_decoy_packets.saturating_add(1);
            Some(Self::build_decoy_packet(self.mtu))
        } else {
            None
        };
        (out, decoy)
    }

    /// Builds an exact Mullvad/GotaTun DAITA decoy packet (`[0xFF, 0x00, len_be_hi, len_be_lo, ...]`).
    pub fn build_decoy_packet(mtu: usize) -> Vec<u8> {
        let len = mtu.clamp(64, u16::MAX as usize);
        let mut buf = vec![0u8; len];
        buf[0] = DAITA_DECOY_MARKER;
        buf[1] = 0x00;
        let len_be = (len as u16).to_be_bytes();
        buf[2] = len_be[0];
        buf[3] = len_be[1];
        OsRng.fill_bytes(&mut buf[4..]);
        buf
    }

    /// Strips incoming WireGuard keepalives, Mullvad DAITA decoy packets (`0xFF`), and constant-MTU
    /// zero padding beyond IPv4 `total_len` before delivering clean IPv4 packets to `smoltcp`.
    pub fn unshape_incoming(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.is_empty() {
            // WireGuard 0-byte keepalive packet.
            return None;
        }
        if payload[0] == DAITA_DECOY_MARKER {
            self.metrics.rx_decoy_packets = self.metrics.rx_decoy_packets.saturating_add(1);
            if let Some(ref mut fw) = self.framework {
                let _ = fw.trigger_events(
                    &[TriggerEvent::TunnelRecv, TriggerEvent::PaddingRecv],
                    Instant::now(),
                );
            }
            return None;
        }
        if let Some(ref mut fw) = self.framework {
            let _ = fw.trigger_events(
                &[TriggerEvent::TunnelRecv, TriggerEvent::NormalRecv],
                Instant::now(),
            );
        }
        // Trim constant-MTU trailing padding using IPv4 header total_len.
        if (payload[0] >> 4) == 4 && payload.len() >= 20 {
            let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            if total_len >= 20 && total_len <= payload.len() {
                return Some(payload[..total_len].to_vec());
            }
            return None;
        }
        // Non-IPv4 packets (e.g. IPv6) are ignored in this IPv4 userspace stack.
        None
    }
}

/// Pure-Rust in-memory `smoltcp::phy::Device` (`Medium::Ip`) — ZERO kernel TUN, ZERO OS sockets.
struct ChannelIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl ChannelIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }

    fn push_rx(&mut self, packet: Vec<u8>) {
        if self.rx_queue.len() < 512 {
            self.rx_queue.push_back(packet);
        }
    }

    fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if self.0.len() < 512 {
            self.0.push_back(buf);
        }
        res
    }
}

impl Device for ChannelIpDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VecTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Commands delivered from async callers to the `MullvadNetStack` driver task.
enum StackCommand {
    ConnectTcp {
        remote_ip: Ipv4Addr,
        remote_port: u16,
        reply: oneshot::Sender<io::Result<MullvadTcpStream>>,
    },
    ResolveDnsA {
        hostname: String,
        reply: oneshot::Sender<Result<Ipv4Addr, NetPrivacyError>>,
    },
    CloseStream {
        stream_id: u64,
    },
    Shutdown,
}

/// Shared state between a `MullvadTcpStream` handle and the `smoltcp` driver task.
///
/// All buffers, lifecycle flags, and wakers live under a SINGLE `Mutex<StreamPipeState>` so
/// checking `eof`/`error_flag`/`closed`/buffer occupancy and registering a `Waker` is strictly
/// atomic (eliminating missed-wakeup hangs — Red-Team HIGH-2).
struct StreamPipeState {
    read_buf: VecDeque<u8>,
    write_buf: VecDeque<u8>,
    eof: bool,
    closed: bool,
    write_shutdown: bool,
    error_flag: bool,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
}

struct StreamPipe {
    state: Mutex<StreamPipeState>,
    stack_wake: Arc<Notify>,
}

impl StreamPipe {
    fn new(stack_wake: Arc<Notify>) -> Self {
        Self {
            state: Mutex::new(StreamPipeState {
                read_buf: VecDeque::with_capacity(16 * 1024),
                write_buf: VecDeque::with_capacity(16 * 1024),
                eof: false,
                closed: false,
                write_shutdown: false,
                error_flag: false,
                read_waker: None,
                write_waker: None,
            }),
            stack_wake,
        }
    }

    fn is_closed(&self) -> bool {
        self.state.lock().map(|s| s.closed).unwrap_or(true)
    }

    fn is_error(&self) -> bool {
        self.state.lock().map(|s| s.error_flag).unwrap_or(true)
    }

    fn is_write_shutdown_and_empty(&self) -> bool {
        self.state
            .lock()
            .map(|s| (s.write_shutdown || s.closed) && s.write_buf.is_empty())
            .unwrap_or(true)
    }

    fn mark_eof(&self) {
        let waker = {
            let Ok(mut s) = self.state.lock() else {
                return;
            };
            s.eof = true;
            s.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn mark_error_closed(&self) {
        let (rw, ww) = {
            let Ok(mut s) = self.state.lock() else {
                return;
            };
            s.error_flag = true;
            s.closed = true;
            s.eof = true;
            (s.read_waker.take(), s.write_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
    }
}

/// Userspace TCP stream running strictly inside `MullvadUserspaceTunnel` (`gotatun` + `smoltcp`).
///
/// Implements BOTH `tokio::io::{AsyncRead, AsyncWrite}` (for `hyper` + `tokio-rustls`) AND
/// `futures::io::{AsyncRead, AsyncWrite}` + `tor_rtcompat::StreamOps` (for `arti-client`!).
pub struct MullvadTcpStream {
    stream_id: u64,
    pipe: Arc<StreamPipe>,
    cmd_tx: mpsc::Sender<StackCommand>,
}

impl MullvadTcpStream {
    fn poll_read_slice(&self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut s = self
            .pipe
            .state
            .lock()
            .map_err(|_| io::Error::other("MullvadTcpStream state lock poisoned"))?;
        if !s.read_buf.is_empty() {
            let to_copy = dst.len().min(s.read_buf.len());
            for byte in dst.iter_mut().take(to_copy) {
                if let Some(b) = s.read_buf.pop_front() {
                    *byte = b;
                }
            }
            drop(s);
            self.pipe.stack_wake.notify_one();
            return Poll::Ready(Ok(to_copy));
        }
        if s.error_flag {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Mullvad userspace TCP stream closed/reset",
            )));
        }
        if s.eof || s.closed {
            return Poll::Ready(Ok(0));
        }
        s.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_write_slice(&self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self
            .pipe
            .state
            .lock()
            .map_err(|_| io::Error::other("MullvadTcpStream state lock poisoned"))?;
        if s.closed || s.error_flag || s.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mullvad userspace TCP stream is closed",
            )));
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if s.write_buf.len() >= TCP_SOCKET_BUFFER_BYTES {
            s.write_waker = Some(cx.waker().clone());
            drop(s);
            self.pipe.stack_wake.notify_one();
            return Poll::Pending;
        }
        let avail = TCP_SOCKET_BUFFER_BYTES - s.write_buf.len();
        let to_write = src.len().min(avail);
        s.write_buf.extend(&src[..to_write]);
        drop(s);
        self.pipe.stack_wake.notify_one();
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush_inner(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self
            .pipe
            .state
            .lock()
            .map_err(|_| io::Error::other("MullvadTcpStream state lock poisoned"))?;
        if s.error_flag {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mullvad userspace TCP stream closed",
            )));
        }
        if s.write_buf.is_empty() || s.closed {
            return Poll::Ready(Ok(()));
        }
        s.write_waker = Some(cx.waker().clone());
        drop(s);
        self.pipe.stack_wake.notify_one();
        Poll::Pending
    }

    fn poll_shutdown_inner(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self
            .pipe
            .state
            .lock()
            .map_err(|_| io::Error::other("MullvadTcpStream state lock poisoned"))?;
        s.write_shutdown = true;
        if s.error_flag {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mullvad userspace TCP stream closed",
            )));
        }
        if s.write_buf.is_empty() || s.closed {
            drop(s);
            self.pipe.stack_wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        s.write_waker = Some(cx.waker().clone());
        drop(s);
        self.pipe.stack_wake.notify_one();
        Poll::Pending
    }
}

impl Drop for MullvadTcpStream {
    fn drop(&mut self) {
        if let Ok(mut s) = self.pipe.state.lock() {
            s.closed = true;
            s.write_shutdown = true;
        }
        let _ = self.cmd_tx.try_send(StackCommand::CloseStream {
            stream_id: self.stream_id,
        });
        self.pipe.stack_wake.notify_one();
    }
}

impl TokioAsyncRead for MullvadTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let dst = buf.initialize_unfilled();
        match self.poll_read_slice(cx, dst) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl TokioAsyncWrite for MullvadTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slice(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_inner(cx)
    }
}

impl futures::io::AsyncRead for MullvadTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_read_slice(cx, buf)
    }
}

impl futures::io::AsyncWrite for MullvadTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slice(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_inner(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_inner(cx)
    }
}

impl StreamOps for MullvadTcpStream {}

/// Outer WireGuard packet carrier abstraction (real OS UDP socket in production; in-memory
/// channel pair in deterministic loopback tests).
enum WireCarrier {
    Udp {
        socket: UdpSocket,
        remote: SocketAddr,
    },
    Channel {
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    },
}

impl WireCarrier {
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            WireCarrier::Udp { socket, remote } => {
                socket.send_to(bytes, *remote).await?;
                Ok(())
            }
            WireCarrier::Channel { tx, .. } => tx
                .send(bytes.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wire channel closed")),
        }
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            WireCarrier::Udp { socket, remote } => loop {
                match socket.recv_from(buf).await {
                    Ok((n, src)) => {
                        if src == *remote {
                            return Ok(n);
                        }
                    }
                    // On Windows, a single ICMP Port Unreachable delivers WSAECONNRESET (10054)
                    // on a UDP socket; ignore transient resets/interrupts instead of killing the tunnel (MED-1).
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            },
            WireCarrier::Channel { rx, .. } => match rx.recv().await {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "wire channel closed",
                )),
            },
        }
    }
}

struct ActiveTcpEntry {
    handle: SocketHandle,
    pipe: Arc<StreamPipe>,
    pending_connect: Option<oneshot::Sender<io::Result<MullvadTcpStream>>>,
    connect_deadline: Instant,
    linger_deadline: Option<Instant>,
    stream_id: u64,
}

struct PendingDnsQuery {
    txid: u16,
    hostname: String,
    deadline: Instant,
    reply: oneshot::Sender<Result<Ipv4Addr, NetPrivacyError>>,
}

/// Drop-guaranteed driver state (Red-Team HIGH-1): even if `driver_task.abort()` cancels
/// `run_userspace_tunnel_driver` mid-`.await`, `Drop` unconditionally marks `connected = false`,
/// fails closed every active `MullvadTcpStream` (waking blocked readers/writers), and errors all
/// pending connect/DNS oneshots.
struct DriverTables {
    connected: Arc<AtomicBool>,
    tcp_streams: HashMap<u64, ActiveTcpEntry>,
    pending_dns: HashMap<u16, PendingDnsQuery>,
}

impl Drop for DriverTables {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        for (_, entry) in self.tcp_streams.drain() {
            entry.pipe.mark_error_closed();
            if let Some(reply) = entry.pending_connect {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "Mullvad tunnel shut down",
                )));
            }
        }
        for (_, query) in self.pending_dns.drain() {
            let _ = query.reply.send(Err(NetPrivacyError::FailClosedUnavailable {
                mode: TransportMode::ZeroVpsMullvadTor,
                reason: "Mullvad tunnel shut down".to_string(),
            }));
        }
    }
}

/// Active userspace Mullvad WireGuard (`gotatun` + DAITA + Multihop) + `smoltcp` tunnel handle.
pub struct MullvadUserspaceTunnel {
    assigned_ipv4: Ipv4Addr,
    entry_hostname: String,
    exit_hostname: Option<String>,
    daita_enabled: bool,
    multihop_enabled: bool,
    expires_at_unix: Option<i64>,
    connected: Arc<AtomicBool>,
    counters: Arc<TunnelCounters>,
    cmd_tx: mpsc::Sender<StackCommand>,
    stack_wake: Arc<Notify>,
    driver_task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for MullvadUserspaceTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MullvadUserspaceTunnel")
            .field("assigned_ipv4", &self.assigned_ipv4)
            .field("entry_hostname", &self.entry_hostname)
            .field("exit_hostname", &self.exit_hostname)
            .field("daita_enabled", &self.daita_enabled)
            .field("multihop_enabled", &self.multihop_enabled)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl MullvadUserspaceTunnel {
    /// Connects a live userspace Mullvad WireGuard (+DAITA/+Multihop) tunnel over a single
    /// ephemeral OS UDP socket to the selected Mullvad entry relay, waiting for Noise_IKpsk2
    /// handshake completion (fails closed if handshake times out or account is expired).
    pub async fn connect(config: MullvadTunnelConfig) -> Result<Arc<Self>, NetPrivacyError> {
        config.validate()?;
        if is_local_or_private_ip(IpAddr::V4(config.entry_relay.ipv4_addr)) {
            return Err(NetPrivacyError::InvalidConfig(
                "Mullvad entry relay IPv4 must be a public routable IP (private/loopback blocked)"
                    .to_string(),
            ));
        }
        if let Some(ref exit) = config.exit_relay {
            if is_local_or_private_ip(IpAddr::V4(exit.ipv4_addr)) {
                return Err(NetPrivacyError::InvalidConfig(
                    "Mullvad exit relay IPv4 must be a public routable IP (private/loopback blocked)"
                        .to_string(),
                ));
            }
        }
        let remote = config.entry_relay.socket_addr();
        let udp = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| {
            NetPrivacyError::RequestFailed(format!(
                "failed binding outer UDP socket for Mullvad WireGuard tunnel: {e}"
            ))
        })?;
        let carrier = WireCarrier::Udp {
            socket: udp,
            remote,
        };
        Self::connect_with_carrier(config, carrier).await
    }

    /// Deterministic constructor using in-memory UDP packet channels for automated E2E testing
    /// of real `gotatun` Noise_IKpsk2 handshakes, DAITA shaping, Multihop, and `smoltcp` TCP.
    pub async fn connect_with_wire_channels(
        config: MullvadTunnelConfig,
        wire_tx: mpsc::Sender<Vec<u8>>,
        wire_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Arc<Self>, NetPrivacyError> {
        config.validate()?;
        let carrier = WireCarrier::Channel {
            tx: wire_tx,
            rx: wire_rx,
        };
        Self::connect_with_carrier(config, carrier).await
    }

    async fn connect_with_carrier(
        config: MullvadTunnelConfig,
        carrier: WireCarrier,
    ) -> Result<Arc<Self>, NetPrivacyError> {
        let entry_pub_bytes = config.entry_relay.parse_public_key()?;
        let static_priv = WgStaticSecret::from(*config.wg_private_key);
        let local_pub = WgPublicKey::from(&static_priv);
        let index_table = IndexTable::from_os_rng();
        let rate_limiter = Arc::new(RateLimiter::new(&local_pub, 100));

        let outer_tunn = Tunn::new(
            WgStaticSecret::from(*config.wg_private_key),
            WgPublicKey::from(entry_pub_bytes),
            None,
            Some(config.persistent_keepalive_secs.max(10)),
            index_table.clone(),
            Arc::clone(&rate_limiter),
        );

        let inner_hop = match config.exit_relay.as_ref() {
            Some(exit) => {
                let exit_pub = exit.parse_public_key()?;
                let inner_tunn = Tunn::new(
                    WgStaticSecret::from(*config.wg_private_key),
                    WgPublicKey::from(exit_pub),
                    None,
                    Some(config.persistent_keepalive_secs.max(10)),
                    index_table,
                    rate_limiter,
                );
                let inner_local_port: u16 = OsRng.gen_range(40_000..=55_000);
                Some(InnerMultihopState {
                    tunn: inner_tunn,
                    exit_ip: exit.ipv4_addr,
                    exit_port: exit.port,
                    local_port: inner_local_port,
                    handshake_done: false,
                })
            }
            None => None,
        };

        let daita = MullvadDaitaShaper::new(config.daita_enabled, config.mtu)?;
        let assigned_ipv4 = config.assigned_ipv4;
        let dns_server = config.dns_server;
        let mtu = config.mtu;
        let entry_hostname = config.entry_relay.hostname.clone();
        let exit_hostname = config.exit_relay.as_ref().map(|r| r.hostname.clone());
        let daita_enabled = config.daita_enabled;
        let multihop_enabled = inner_hop.is_some();
        let expires_at_unix = config.expires_at_unix;
        let handshake_timeout = config.handshake_timeout;

        let connected = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(TunnelCounters::default());
        let (cmd_tx, cmd_rx) = mpsc::channel::<StackCommand>(256);
        let stack_wake = Arc::new(Notify::new());
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), NetPrivacyError>>();

        let connected_task = Arc::clone(&connected);
        let counters_task = Arc::clone(&counters);
        let cmd_tx_task = cmd_tx.clone();
        let stack_wake_task = Arc::clone(&stack_wake);

        let driver_task = tokio::spawn(async move {
            run_userspace_tunnel_driver(
                carrier,
                outer_tunn,
                inner_hop,
                daita,
                assigned_ipv4,
                dns_server,
                mtu,
                expires_at_unix,
                connected_task,
                counters_task,
                cmd_tx_task,
                cmd_rx,
                stack_wake_task,
                ready_tx,
            )
            .await;
        });

        match tokio::time::timeout(handshake_timeout, ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(Arc::new(Self {
                assigned_ipv4,
                entry_hostname,
                exit_hostname,
                daita_enabled,
                multihop_enabled,
                expires_at_unix,
                connected,
                counters,
                cmd_tx,
                stack_wake,
                driver_task: Mutex::new(Some(driver_task)),
            })),
            Ok(Ok(Err(e))) => {
                driver_task.abort();
                Err(e)
            }
            Ok(Err(_)) => {
                driver_task.abort();
                Err(NetPrivacyError::FailClosedUnavailable {
                    mode: TransportMode::ZeroVpsMullvadTor,
                    reason: "Mullvad WireGuard tunnel driver terminated during handshake".to_string(),
                })
            }
            Err(_) => {
                driver_task.abort();
                Err(NetPrivacyError::FailClosedUnavailable {
                    mode: TransportMode::ZeroVpsMullvadTor,
                    reason: format!(
                        "Mullvad WireGuard handshake to {} timed out after {}ms (fail-closed)",
                        entry_hostname,
                        handshake_timeout.as_millis()
                    ),
                })
            }
        }
    }

    /// Returns `true` iff the WireGuard handshake is active, driver is alive, and subscription is
    /// not expired.
    pub fn is_connected(&self) -> bool {
        if !self.connected.load(Ordering::SeqCst) {
            return false;
        }
        if let Some(exp) = self.expires_at_unix {
            if chrono::Utc::now().timestamp() >= exp {
                self.connected.store(false, Ordering::SeqCst);
                return false;
            }
        }
        true
    }

    pub fn assigned_ipv4(&self) -> Ipv4Addr {
        self.assigned_ipv4
    }

    pub fn status(&self, kill_switch_armed: bool) -> MullvadTunnelStatus {
        let connection = if self.is_connected() {
            MullvadConnectionState::Connected
        } else {
            MullvadConnectionState::Disconnected
        };
        MullvadTunnelStatus {
            connection,
            kill_switch_armed,
            daita_active: self.daita_enabled && self.is_connected(),
            multihop_active: self.multihop_enabled && self.is_connected(),
            entry_relay_hostname: Some(self.entry_hostname.clone()),
            exit_relay_hostname: self.exit_hostname.clone(),
            assigned_ipv4: Some(self.assigned_ipv4.to_string()),
            tx_packets: self.counters.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.counters.rx_packets.load(Ordering::Relaxed),
            daita_tx_padded_bytes: self.counters.daita_tx_padded_bytes.load(Ordering::Relaxed),
            daita_tx_decoy_packets: self.counters.daita_tx_decoy_packets.load(Ordering::Relaxed),
            daita_rx_decoy_packets: self.counters.daita_rx_decoy_packets.load(Ordering::Relaxed),
        }
    }

    /// Opens a userspace TCP stream strictly INSIDE the Mullvad WireGuard (+DAITA) tunnel.
    ///
    /// Strict Kill-Switch: NEVER touches OS clearnet sockets. Fails closed immediately if
    /// disconnected or expired.
    pub async fn connect_tcp(&self, addr: SocketAddr) -> io::Result<MullvadTcpStream> {
        if !self.is_connected() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Mullvad VPN kill-switch active: tunnel is disconnected (clearnet fallback forbidden)",
            ));
        }
        let remote_ip = match addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "Mullvad userspace tunnel currently supports IPv4 targets only",
                ));
            }
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::ConnectTcp {
                remote_ip,
                remote_port: addr.port(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "Mullvad userspace tunnel command channel closed",
                )
            })?;
        self.stack_wake.notify_one();

        tokio::time::timeout(IN_TUNNEL_TCP_CONNECT_TIMEOUT, reply_rx)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Mullvad userspace TCP connect timed out",
                )
            })?
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "Mullvad userspace tunnel dropped pending connect",
                )
            })?
    }

    /// Resolves an IPv4 `A` record strictly via Mullvad's internal DNS (`10.64.0.1:53`) INSIDE
    /// the WireGuard tunnel — ZERO OS clearnet DNS queries!
    pub async fn resolve_ipv4_inside_tunnel(&self, hostname: &str) -> Result<Ipv4Addr, NetPrivacyError> {
        if !self.is_connected() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: TransportMode::ZeroVpsMullvadTor,
                reason: "Mullvad kill-switch active: cannot resolve DNS while tunnel is disconnected"
                    .to_string(),
            });
        }
        let trimmed = hostname.trim().trim_end_matches('.');
        if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
            if is_local_or_private_ip(IpAddr::V4(v4)) {
                return Err(NetPrivacyError::InvalidUrl(
                    "private/loopback IPv4 literals are forbidden in Mullvad in-tunnel resolution"
                        .to_string(),
                ));
            }
            return Ok(v4);
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.is_empty()
            || lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".onion")
        {
            return Err(NetPrivacyError::InvalidUrl(
                "forbidden hostname for Mullvad in-tunnel DNS resolution".to_string(),
            ));
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::ResolveDnsA {
                hostname: trimmed.to_string(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| NetPrivacyError::FailClosedUnavailable {
                mode: TransportMode::ZeroVpsMullvadTor,
                reason: "Mullvad userspace tunnel closed".to_string(),
            })?;
        self.stack_wake.notify_one();

        let resolved = tokio::time::timeout(IN_TUNNEL_DNS_TIMEOUT, reply_rx)
            .await
            .map_err(|_| {
                NetPrivacyError::RequestFailed(
                    "in-tunnel Mullvad DNS query (10.64.0.1:53) timed out".to_string(),
                )
            })?
            .map_err(|_| {
                NetPrivacyError::RequestFailed("in-tunnel Mullvad DNS task cancelled".to_string())
            })??;
        if is_local_or_private_ip(IpAddr::V4(resolved)) {
            return Err(NetPrivacyError::InvalidUrl(
                "Mullvad in-tunnel DNS resolved to private/loopback IP (SSRF blocked)".to_string(),
            ));
        }
        Ok(resolved)
    }

    /// Disconnects the tunnel cleanly, flips the kill-switch closed, and stops the background driver.
    pub fn disconnect(&self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.cmd_tx.try_send(StackCommand::Shutdown);
        self.stack_wake.notify_one();
        if let Ok(mut guard) = self.driver_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl Drop for MullvadUserspaceTunnel {
    fn drop(&mut self) {
        self.disconnect();
    }
}

struct InnerMultihopState {
    tunn: Tunn,
    exit_ip: Ipv4Addr,
    exit_port: u16,
    local_port: u16,
    handshake_done: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_userspace_tunnel_driver(
    mut carrier: WireCarrier,
    mut outer_tunn: Tunn,
    mut inner_hop: Option<InnerMultihopState>,
    mut daita: MullvadDaitaShaper,
    assigned_ipv4: Ipv4Addr,
    dns_server: Ipv4Addr,
    mtu: usize,
    expires_at_unix: Option<i64>,
    connected: Arc<AtomicBool>,
    counters: Arc<TunnelCounters>,
    cmd_tx: mpsc::Sender<StackCommand>,
    mut cmd_rx: mpsc::Receiver<StackCommand>,
    stack_wake: Arc<Notify>,
    ready_tx: oneshot::Sender<Result<(), NetPrivacyError>>,
) {
    let start_instant = Instant::now();
    let smol_now = || {
        let elapsed = start_instant.elapsed().as_millis();
        SmolInstant::from_millis(i64::try_from(elapsed).unwrap_or(i64::MAX))
    };

    // Red-Team HIGH-3: In Multihop mode, nested WireGuard (+32 B) + IPv4/UDP (+28 B) adds 60 B
    // inside the outer tunnel. Reserve 80 B headroom on the smoltcp IP device so EVERY wrapped
    // packet stays `<= mtu` (e.g. 1200 B -> 1260 B -> padded to exact 1280 B under DAITA!).
    let smoltcp_mtu = if inner_hop.is_some() {
        mtu.saturating_sub(80).max(576)
    } else {
        mtu
    };
    let mut device = ChannelIpDevice::new(smoltcp_mtu);
    let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut device, smol_now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(assigned_ipv4), 32));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(dns_server);

    let mut sockets = SocketSet::new(Vec::new());
    let dns_rx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
    let dns_tx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
    let mut dns_socket = udp::Socket::new(dns_rx_buf, dns_tx_buf);
    let dns_local_port: u16 = OsRng.gen_range(40_000..=59_999);
    let _ = dns_socket.bind(dns_local_port);
    let dns_handle = sockets.add(dns_socket);

    // Drop-guaranteed cleanup tables (Red-Team HIGH-1): even if `driver_task.abort()` cancels
    // this future mid-`.await`, every active `MullvadTcpStream` is marked error-closed and woken.
    let mut tables = DriverTables {
        connected: Arc::clone(&connected),
        tcp_streams: HashMap::new(),
        pending_dns: HashMap::new(),
    };
    let mut next_stream_id: u64 = 1;
    let mut next_ephemeral_port: u16 = OsRng.gen_range(49_152..=60_000);

    let mut ready_tx_opt = Some(ready_tx);
    let mut outer_handshake_done = false;
    let mut outer_mtu_watcher = gotatun::tun::MtuWatcher::new(mtu as u16);
    let mut recv_buf = vec![0u8; 4096];

    // Send initial outer WireGuard Noise_IKpsk2 handshake initiation immediately!
    if let Some(init_pkt) = outer_tunn.format_handshake_initiation(false) {
        let raw: Packet = WgKind::from(init_pkt).into();
        if let Err(e) = carrier.send(raw.as_ref()).await {
            if let Some(tx) = ready_tx_opt.take() {
                let _ = tx.send(Err(NetPrivacyError::RequestFailed(format!(
                    "failed sending initial Mullvad WireGuard handshake: {e}"
                ))));
            }
            return;
        }
        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut smol_tick = tokio::time::interval(Duration::from_millis(10));
    smol_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Helper closure to transmit an IPv4 packet through outer WireGuard (+ DAITA).
    async fn send_outer_ip(
        ip_bytes: &[u8],
        outer_tunn: &mut Tunn,
        daita: &mut MullvadDaitaShaper,
        carrier: &WireCarrier,
        counters: &TunnelCounters,
    ) {
        let (shaped, decoy_opt) = daita.shape_outgoing(ip_bytes);
        if let Some(wg) = outer_tunn.handle_outgoing_packet(Packet::copy_from(shaped.as_slice()), None) {
            let raw: Packet = wg.into();
            if carrier.send(raw.as_ref()).await.is_ok() {
                counters.tx_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(decoy) = decoy_opt {
            if let Some(wg) = outer_tunn.handle_outgoing_packet(Packet::copy_from(decoy.as_slice()), None) {
                let raw: Packet = wg.into();
                if carrier.send(raw.as_ref()).await.is_ok() {
                    counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let m = daita.metrics();
        counters
            .daita_tx_padded_bytes
            .store(m.tx_padded_bytes, Ordering::Relaxed);
        counters
            .daita_tx_decoy_packets
            .store(m.tx_decoy_packets, Ordering::Relaxed);
    }

    loop {
        // Subscription expiry kill-switch check.
        if let Some(exp) = expires_at_unix {
            if chrono::Utc::now().timestamp() >= exp {
                connected.store(false, Ordering::SeqCst);
                break;
            }
        }

        tokio::select! {
            recv_res = carrier.recv(&mut recv_buf) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                        let pkt = Packet::copy_from(&recv_buf[..n]);
                        if let Ok(wg_kind) = pkt.try_into_wg() {
                            match outer_tunn.handle_incoming_packet(wg_kind) {
                                TunnResult::WriteToNetwork(reply_wg) => {
                                    let raw: Packet = reply_wg.into();
                                    let _ = carrier.send(raw.as_ref()).await;
                                    counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    for queued in outer_tunn.get_queued_packets(&mut outer_mtu_watcher) {
                                        let qraw: Packet = queued.into();
                                        if carrier.send(qraw.as_ref()).await.is_ok() {
                                            counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    if !outer_handshake_done && outer_tunn.time_since_last_handshake().is_some() {
                                        outer_handshake_done = true;
                                        if let Some(ref mut inner) = inner_hop {
                                            if let Some(inner_init) = inner.tunn.format_handshake_initiation(false) {
                                                let inner_raw: Packet = WgKind::from(inner_init).into();
                                                let wrapped = build_ipv4_udp_packet(
                                                    assigned_ipv4,
                                                    inner.local_port,
                                                    inner.exit_ip,
                                                    inner.exit_port,
                                                    inner_raw.as_ref(),
                                                );
                                                send_outer_ip(&wrapped, &mut outer_tunn, &mut daita, &carrier, &counters).await;
                                            }
                                        } else {
                                            connected.store(true, Ordering::SeqCst);
                                            if let Some(tx) = ready_tx_opt.take() {
                                                let _ = tx.send(Ok(()));
                                            }
                                        }
                                    }
                                }
                                TunnResult::WriteToTunnel(decrypted) => {
                                    if !outer_handshake_done && outer_tunn.time_since_last_handshake().is_some() {
                                        outer_handshake_done = true;
                                        for queued in outer_tunn.get_queued_packets(&mut outer_mtu_watcher) {
                                            let qraw: Packet = queued.into();
                                            if carrier.send(qraw.as_ref()).await.is_ok() {
                                                counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        if let Some(ref mut inner) = inner_hop {
                                            if let Some(inner_init) = inner.tunn.format_handshake_initiation(false) {
                                                let inner_raw: Packet = WgKind::from(inner_init).into();
                                                let wrapped = build_ipv4_udp_packet(
                                                    assigned_ipv4,
                                                    inner.local_port,
                                                    inner.exit_ip,
                                                    inner.exit_port,
                                                    inner_raw.as_ref(),
                                                );
                                                send_outer_ip(&wrapped, &mut outer_tunn, &mut daita, &carrier, &counters).await;
                                            }
                                        } else {
                                            connected.store(true, Ordering::SeqCst);
                                            if let Some(tx) = ready_tx_opt.take() {
                                                let _ = tx.send(Ok(()));
                                            }
                                        }
                                    }
                                    if let Some(clean_ip) = daita.unshape_incoming(decrypted.as_ref()) {
                                        counters.daita_rx_decoy_packets.store(daita.metrics().rx_decoy_packets, Ordering::Relaxed);
                                        if let Some(ref mut inner) = inner_hop {
                                            if let Some((src_ip, src_port, udp_payload)) = parse_ipv4_udp_packet(&clean_ip) {
                                                if src_ip == inner.exit_ip && src_port == inner.exit_port {
                                                    if let Ok(inner_wg) = Packet::copy_from(udp_payload).try_into_wg() {
                                                        match inner.tunn.handle_incoming_packet(inner_wg) {
                                                            TunnResult::WriteToNetwork(inner_reply) => {
                                                                let inner_raw: Packet = inner_reply.into();
                                                                let wrapped = build_ipv4_udp_packet(
                                                                    assigned_ipv4,
                                                                    inner.local_port,
                                                                    inner.exit_ip,
                                                                    inner.exit_port,
                                                                    inner_raw.as_ref(),
                                                                );
                                                                send_outer_ip(&wrapped, &mut outer_tunn, &mut daita, &carrier, &counters).await;
                                                                if !inner.handshake_done && inner.tunn.time_since_last_handshake().is_some() {
                                                                    inner.handshake_done = true;
                                                                    connected.store(true, Ordering::SeqCst);
                                                                    if let Some(tx) = ready_tx_opt.take() {
                                                                        let _ = tx.send(Ok(()));
                                                                    }
                                                                }
                                                            }
                                                            TunnResult::WriteToTunnel(inner_dec) => {
                                                                if !inner.handshake_done && inner.tunn.time_since_last_handshake().is_some() {
                                                                    inner.handshake_done = true;
                                                                    connected.store(true, Ordering::SeqCst);
                                                                    if let Some(tx) = ready_tx_opt.take() {
                                                                        let _ = tx.send(Ok(()));
                                                                    }
                                                                }
                                                                if !inner_dec.is_empty() {
                                                                    device.push_rx(inner_dec.as_ref().to_vec());
                                                                }
                                                            }
                                                            TunnResult::Done | TunnResult::Err(_) => {}
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            device.push_rx(clean_ip);
                                        }
                                    } else {
                                        counters.daita_rx_decoy_packets.store(daita.metrics().rx_decoy_packets, Ordering::Relaxed);
                                    }
                                }
                                TunnResult::Done | TunnResult::Err(_) => {}
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        connected.store(false, Ordering::SeqCst);
                        break;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    break;
                };
                match cmd {
                    StackCommand::Shutdown => {
                        connected.store(false, Ordering::SeqCst);
                        break;
                    }
                    StackCommand::CloseStream { stream_id } => {
                        // Graceful close: mark linger deadline so queued TX bytes + FIN flush via
                        // `iface.poll()` before removing the smoltcp socket (Red-Team HIGH-2).
                        if let Some(entry) = tables.tcp_streams.get_mut(&stream_id) {
                            if entry.linger_deadline.is_none() {
                                entry.linger_deadline = Some(Instant::now() + Duration::from_secs(2));
                            }
                        }
                    }
                    StackCommand::ConnectTcp { remote_ip, remote_port, reply } => {
                        if !connected.load(Ordering::SeqCst) {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "Mullvad tunnel disconnected (kill-switch active)",
                            )));
                            continue;
                        }
                        if tables.tcp_streams.len() >= MAX_CONCURRENT_TCP_STREAMS {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "Mullvad userspace TCP stream limit reached",
                            )));
                            continue;
                        }
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUFFER_BYTES]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUFFER_BYTES]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(20)));
                        let local_port = next_ephemeral_port;
                        next_ephemeral_port = if next_ephemeral_port >= 65_000 { 49_152 } else { next_ephemeral_port + 1 };
                        let remote_ep = IpEndpoint::new(IpAddress::Ipv4(remote_ip), remote_port);
                        match sock.connect(iface.context(), remote_ep, local_port) {
                            Ok(()) => {
                                let handle = sockets.add(sock);
                                let stream_id = next_stream_id;
                                next_stream_id = next_stream_id.wrapping_add(1);
                                let pipe = Arc::new(StreamPipe::new(Arc::clone(&stack_wake)));
                                tables.tcp_streams.insert(stream_id, ActiveTcpEntry {
                                    handle,
                                    pipe,
                                    pending_connect: Some(reply),
                                    connect_deadline: Instant::now() + IN_TUNNEL_TCP_CONNECT_TIMEOUT,
                                    linger_deadline: None,
                                    stream_id,
                                });
                            }
                            Err(e) => {
                                let _ = reply.send(Err(io::Error::other(format!("smoltcp connect failed: {e}"))));
                            }
                        }
                    }
                    StackCommand::ResolveDnsA { hostname, reply } => {
                        if !connected.load(Ordering::SeqCst) {
                            let _ = reply.send(Err(NetPrivacyError::FailClosedUnavailable {
                                mode: TransportMode::ZeroVpsMullvadTor,
                                reason: "Mullvad tunnel disconnected (kill-switch active)".to_string(),
                            }));
                            continue;
                        }
                        let mut txid: u16 = OsRng.gen();
                        while txid == 0 || tables.pending_dns.contains_key(&txid) {
                            txid = OsRng.gen();
                        }
                        match build_dns_a_query(txid, &hostname) {
                            Ok(query_bytes) => {
                                let udp_sock = sockets.get_mut::<udp::Socket>(dns_handle);
                                let dest = IpEndpoint::new(IpAddress::Ipv4(dns_server), 53);
                                if let Err(e) = udp_sock.send_slice(&query_bytes, dest) {
                                    let _ = reply.send(Err(NetPrivacyError::RequestFailed(format!(
                                        "failed enqueuing in-tunnel DNS query: {e}"
                                    ))));
                                } else {
                                    tables.pending_dns.insert(txid, PendingDnsQuery {
                                        txid,
                                        hostname,
                                        deadline: Instant::now() + IN_TUNNEL_DNS_TIMEOUT,
                                        reply,
                                    });
                                }
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                        }
                    }
                }
            }
            _ = stack_wake.notified() => {}
            _ = smol_tick.tick() => {}
            _ = wg_timer.tick() => {
                // Red-Team MED-1: Handle `Err(WireGuardError::ConnectionExpired)` explicitly by
                // flipping `connected = false` and exiting fail-closed instead of silently hanging!
                match outer_tunn.update_timers() {
                    Ok(Some(timer_wg)) => {
                        let raw: Packet = timer_wg.into();
                        let _ = carrier.send(raw.as_ref()).await;
                        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        connected.store(false, Ordering::SeqCst);
                        break;
                    }
                }
                if let Some(ref mut inner) = inner_hop {
                    if outer_handshake_done {
                        match inner.tunn.update_timers() {
                            Ok(Some(inner_timer_wg)) => {
                                let inner_raw: Packet = inner_timer_wg.into();
                                let wrapped = build_ipv4_udp_packet(
                                    assigned_ipv4,
                                    inner.local_port,
                                    inner.exit_ip,
                                    inner.exit_port,
                                    inner_raw.as_ref(),
                                );
                                send_outer_ip(&wrapped, &mut outer_tunn, &mut daita, &carrier, &counters).await;
                            }
                            Ok(None) => {}
                            Err(_) => {
                                connected.store(false, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Pump smoltcp interface + active TCP/DNS sockets.
        let now_smol = smol_now();
        iface.poll(now_smol, &mut device, &mut sockets);

        // Drain incoming DNS replies from `10.64.0.1:53` with TXID + QNAME echo verification (LOW-1).
        {
            let udp_sock = sockets.get_mut::<udp::Socket>(dns_handle);
            let mut dns_buf = [0u8; 1024];
            while let Ok((len, meta)) = udp_sock.recv_slice(&mut dns_buf) {
                if meta.endpoint.addr == IpAddress::Ipv4(dns_server)
                    && meta.endpoint.port == 53
                    && len >= 12
                {
                    let txid = u16::from_be_bytes([dns_buf[0], dns_buf[1]]);
                    if let Some(expected_host) =
                        tables.pending_dns.get(&txid).map(|q| q.hostname.clone())
                    {
                        if let Some((parsed_txid, res)) =
                            parse_dns_a_response(&dns_buf[..len], Some(&expected_host))
                        {
                            if parsed_txid == txid {
                                if let Some(query) = tables.pending_dns.remove(&txid) {
                                    let _ = query.reply.send(res);
                                }
                            }
                        }
                    }
                }
            }
        }
        // Expire stale DNS queries.
        let now_inst = Instant::now();
        let expired_dns: Vec<u16> = tables
            .pending_dns
            .iter()
            .filter(|(_, q)| now_inst >= q.deadline)
            .map(|(k, _)| *k)
            .collect();
        for txid in expired_dns {
            if let Some(q) = tables.pending_dns.remove(&txid) {
                let _ = q.reply.send(Err(NetPrivacyError::RequestFailed(format!(
                    "in-tunnel DNS query for {} (txid={}) timed out",
                    q.hostname, q.txid
                ))));
            }
        }

        // Pump active TCP sockets (connect completion, RX -> read_buf, write_buf -> TX, graceful close).
        let mut to_remove = Vec::new();
        for (&stream_id, entry) in &mut tables.tcp_streams {
            let sock = sockets.get_mut::<tcp::Socket>(entry.handle);

            // Check pending handshake completion.
            if entry.pending_connect.is_some() {
                if sock.state() == tcp::State::Established {
                    if let Some(reply) = entry.pending_connect.take() {
                        let stream = MullvadTcpStream {
                            stream_id: entry.stream_id,
                            pipe: Arc::clone(&entry.pipe),
                            cmd_tx: cmd_tx.clone(),
                        };
                        let _ = reply.send(Ok(stream));
                    }
                } else if !sock.is_open() || now_inst >= entry.connect_deadline {
                    if let Some(reply) = entry.pending_connect.take() {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "Mullvad userspace TCP handshake failed or timed out",
                        )));
                    }
                    to_remove.push(stream_id);
                    continue;
                }
            }

            // Pump TX from user `write_buf` into `smoltcp` (single-lock atomic waker wake — HIGH-2).
            if sock.can_send() {
                let wake_writer = {
                    let mut waker = None;
                    if let Ok(mut s) = entry.pipe.state.lock() {
                        let mut sent_any = false;
                        while !s.write_buf.is_empty() && sock.can_send() {
                            let (front, _) = s.write_buf.as_slices();
                            if front.is_empty() {
                                break;
                            }
                            match sock.send_slice(front) {
                                Ok(0) => break,
                                Ok(n) => {
                                    s.write_buf.drain(..n);
                                    sent_any = true;
                                }
                                Err(_) => break,
                            }
                        }
                        if sent_any || s.write_buf.is_empty() {
                            waker = s.write_waker.take();
                        }
                    }
                    waker
                };
                if let Some(w) = wake_writer {
                    w.wake();
                }
            }

            // Detect dropped handles even if `cmd_tx` was full (zero socket leak — HIGH-2).
            if entry.pipe.is_closed() && entry.linger_deadline.is_none() {
                entry.linger_deadline = Some(now_inst + Duration::from_secs(2));
            }

            // Honor half-close / graceful close once `write_buf` drains (or immediately on error).
            if entry.pipe.is_error() {
                sock.abort();
                to_remove.push(stream_id);
                continue;
            }
            if entry.pipe.is_write_shutdown_and_empty()
                && matches!(sock.state(), tcp::State::Established | tcp::State::CloseWait)
            {
                sock.close();
            }

            // Pump RX from `smoltcp` into user `read_buf` (single-lock atomic waker wake — HIGH-2).
            if sock.can_recv() && !entry.pipe.is_closed() {
                let wake_reader = {
                    let mut waker = None;
                    if let Ok(mut s) = entry.pipe.state.lock() {
                        let mut recvd_any = false;
                        while sock.can_recv() && s.read_buf.len() < TCP_SOCKET_BUFFER_BYTES {
                            let avail = TCP_SOCKET_BUFFER_BYTES - s.read_buf.len();
                            let mut tmp = [0u8; 4096];
                            let cap = tmp.len().min(avail);
                            match sock.recv_slice(&mut tmp[..cap]) {
                                Ok(0) => break,
                                Ok(n) => {
                                    s.read_buf.extend(&tmp[..n]);
                                    recvd_any = true;
                                }
                                Err(_) => break,
                            }
                        }
                        if recvd_any {
                            waker = s.read_waker.take();
                        }
                    }
                    waker
                };
                if let Some(w) = wake_reader {
                    w.wake();
                }
            }

            if entry.pending_connect.is_none() && !sock.may_recv() && !sock.can_recv() {
                entry.pipe.mark_eof();
            }

            if sock.state() == tcp::State::Closed {
                if entry.pending_connect.is_none() {
                    entry.pipe.mark_eof();
                }
                to_remove.push(stream_id);
            } else if let Some(deadline) = entry.linger_deadline {
                if now_inst >= deadline {
                    sock.abort();
                    to_remove.push(stream_id);
                }
            }
        }
        for id in to_remove {
            if let Some(entry) = tables.tcp_streams.remove(&id) {
                sockets.remove(entry.handle);
            }
        }

        // Second poll flushes packets generated by send_slice / close immediately.
        iface.poll(smol_now(), &mut device, &mut sockets);

        // Encrypt and send every outbound IPv4 packet generated by `smoltcp` via `gotatun` (+ DAITA / Multihop).
        while let Some(ip_pkt) = device.pop_tx() {
            if !connected.load(Ordering::SeqCst) {
                continue;
            }
            if let Some(ref mut inner) = inner_hop {
                if let Some(inner_wg) = inner
                    .tunn
                    .handle_outgoing_packet(Packet::copy_from(ip_pkt.as_slice()), None)
                {
                    let inner_raw: Packet = inner_wg.into();
                    let wrapped = build_ipv4_udp_packet(
                        assigned_ipv4,
                        inner.local_port,
                        inner.exit_ip,
                        inner.exit_port,
                        inner_raw.as_ref(),
                    );
                    send_outer_ip(&wrapped, &mut outer_tunn, &mut daita, &carrier, &counters).await;
                }
            } else {
                send_outer_ip(&ip_pkt, &mut outer_tunn, &mut daita, &carrier, &counters).await;
            }
        }
    }

    // `tables` Drop runs automatically on exit or task abort, failing closed every stream & DNS query.
    drop(tables);
}

/// Builds a valid RFC 791 IPv4 + RFC 768 UDP packet for nested Mullvad Multihop encapsulation.
pub(crate) fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = vec![0u8; total_len as usize];

    // IPv4 Header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    let id: u16 = OsRng.gen();
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // Protocol UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP Header (8 bytes)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    // UDP checksum over pseudo-header + UDP header + payload
    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let mut udp_cksum = internet_checksum(&pseudo);
    if udp_cksum == 0 {
        udp_cksum = 0xFFFF;
    }
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    pkt
}

/// Parses an IPv4 + UDP packet, returning `(src_ip, src_port, udp_payload)`.
pub(crate) fn parse_ipv4_udp_packet(pkt: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    if pkt[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > pkt.len() {
        return None;
    }
    Some((src_ip, src_port, &pkt[ihl + 8..ihl + udp_len]))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(chunk)));
    }
    if let Some(&rem) = remainder.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([rem, 0])));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Encodes a standard RFC 1035 DNS `A` record query (`RD=1`, `QTYPE=A`, `QCLASS=IN`).
pub(crate) fn build_dns_a_query(txid: u16, hostname: &str) -> Result<Vec<u8>, NetPrivacyError> {
    let trimmed = hostname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(NetPrivacyError::InvalidUrl(
            "invalid DNS hostname length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(12 + trimmed.len() + 6);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, Recursion Desired
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetPrivacyError::InvalidUrl(
                "invalid DNS label length".to_string(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(NetPrivacyError::InvalidUrl(
                "invalid character in DNS hostname".to_string(),
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // Root label
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(out)
}

/// Decodes a DNS QNAME at `start_pos`, returning `(lowercase_hostname, next_pos_after_qname)`.
fn decode_dns_name(pkt: &[u8], start_pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start_pos;
    let mut end_pos = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            let next = pos + 1;
            return Some((labels.join("."), end_pos.unwrap_or(next)));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(pkt[pos + 1]);
            if ptr >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = usize::from(len);
        if pos + 1 + l > pkt.len() {
            return None;
        }
        total_len += l + 1;
        if total_len > 255 {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += 1 + l;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// Parses an RFC 1035 DNS response and extracts `(txid, Result<Ipv4Addr, NetPrivacyError>)`.
///
/// Red-Team LOW-1 hardened: rejects `TC=1` (truncated) responses, requires `qdcount == 1`, and
/// verifies the echoed QNAME matches `expected_hostname` (case-insensitively) when provided.
pub(crate) fn parse_dns_a_response(
    pkt: &[u8],
    expected_hostname: Option<&str>,
) -> Option<(u16, Result<Ipv4Addr, NetPrivacyError>)> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return None; // Not a response (QR=0)
    }
    if (flags & 0x0200) != 0 {
        return Some((
            txid,
            Err(NetPrivacyError::RequestFailed(
                "in-tunnel DNS resolver returned truncated (TC=1) response".to_string(),
            )),
        ));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 {
        return None;
    }

    let mut pos = 12usize;
    let (qname, next_pos) = decode_dns_name(pkt, pos)?;
    pos = next_pos;
    if pos + 4 > pkt.len() {
        return None;
    }
    if let Some(expected) = expected_hostname {
        let exp_norm = expected.trim().trim_end_matches('.').to_ascii_lowercase();
        if qname != exp_norm {
            return None;
        }
    }
    pos += 4;

    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Some((
            txid,
            Err(NetPrivacyError::RequestFailed(format!(
                "in-tunnel DNS resolver returned RCODE {rcode}"
            ))),
        ));
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
            return Some((txid, Ok(ip)));
        }
        pos += rdlen;
    }

    Some((
        txid,
        Err(NetPrivacyError::RequestFailed(
            "in-tunnel DNS response contained no A record".to_string(),
        )),
    ))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer (2 bytes)
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// HTTPS `PrivacyTransport` executing requests strictly inside a userspace `MullvadUserspaceTunnel`
/// (`hyper` HTTP/1.1 + `tokio-rustls` `ring` + `webpki-roots` over `MullvadTcpStream` + in-tunnel DNS).
///
/// Used as Plane 1 in `TransportMode::ZeroVpsSplitPlane` (strictly guarded by the Split-Plane
/// payload firewall) or for Mullvad-tunneled OHTTP relay requests.
pub struct MullvadHttpTransport {
    slot: Arc<crate::mullvad::MullvadTunnelSlot>,
    tls_connector: TlsConnector,
    timeout: Duration,
    mode: TransportMode,
}

impl MullvadHttpTransport {
    pub fn new(
        slot: Arc<crate::mullvad::MullvadTunnelSlot>,
        mode: TransportMode,
    ) -> Result<Self, NetPrivacyError> {
        ensure_rustls_ring_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            NetPrivacyError::RequestFailed(format!("rustls init failed for MullvadHttpTransport: {e}"))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();

        Ok(Self {
            slot,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            timeout: Duration::from_secs(45),
            mode,
        })
    }
}

/// Global anti-leak guard enforced inside `MullvadHttpTransport` (defense-in-depth).
fn enforce_mullvad_http_anti_leak(request: &PrivacyHttpRequest) -> Result<(), NetPrivacyError> {
    let lower_url = request.url.to_ascii_lowercase();
    for forbidden in ["/utxos/indices", "/merkle/proofv2", "/utxos/check"] {
        if lower_url.contains(forbidden) {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "forbidden leaky SDK path blocked in MullvadHttpTransport: {forbidden}"
            )));
        }
    }
    if !request.body.is_empty() {
        if let Ok(text) = std::str::from_utf8(&request.body) {
            if text.contains("getMultipleAccounts") {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "getMultipleAccounts is globally banned in MullvadHttpTransport".to_string(),
                ));
            }
        }
    }
    Ok(())
}

impl MullvadHttpTransport {
    /// Streams an HTTPS request over `MullvadUserspaceTunnel`, aborting immediately if the
    /// response exceeds `max_response_bytes` (Red-Team MED-4).
    pub async fn send_request_with_limit(
        &self,
        _isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
        max_response_bytes: usize,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        let limit = max_response_bytes.min(MAX_MULLVAD_HTTP_RESPONSE_BYTES);
        if request.body.len() > MAX_MULLVAD_HTTP_REQUEST_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: request.body.len(),
                limit: MAX_MULLVAD_HTTP_REQUEST_BYTES,
            });
        }
        enforce_mullvad_http_anti_leak(&request)?;

        let parsed = validate_privacy_url(&request.url, false, false)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| NetPrivacyError::InvalidUrl("URL missing host".to_string()))?
            .to_string();
        let port = parsed.port().unwrap_or(443);

        // Strict fail-closed kill-switch: acquire active connected Mullvad tunnel or abort.
        let tunnel = self.slot.require_connected_tunnel(self.mode)?;

        let fut = async {
            let resolved_ip = tunnel.resolve_ipv4_inside_tunnel(&host).await?;
            if is_local_or_private_ip(IpAddr::V4(resolved_ip)) {
                return Err(NetPrivacyError::InvalidUrl(
                    "Mullvad in-tunnel DNS resolved to private/loopback IP (SSRF blocked)"
                        .to_string(),
                ));
            }

            let tcp_stream = tunnel
                .connect_tcp(SocketAddr::new(IpAddr::V4(resolved_ip), port))
                .await
                .map_err(|e| {
                    NetPrivacyError::RequestFailed(format!(
                        "Mullvad userspace TCP connect to {} failed: {e}",
                        redacted_url_host(&request.url)
                    ))
                })?;

            let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                NetPrivacyError::InvalidUrl(format!("invalid TLS SNI host: {host}"))
            })?;
            let tls_stream = self
                .tls_connector
                .connect(server_name, tcp_stream)
                .await
                .map_err(|e| {
                    NetPrivacyError::RequestFailed(format!(
                        "TLS handshake over Mullvad tunnel to {host} failed: {e}"
                    ))
                })?;

            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
                NetPrivacyError::RequestFailed(format!(
                    "HTTP/1.1 handshake over Mullvad tunnel failed: {e}"
                ))
            })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut path_and_query = parsed.path().to_string();
            if path_and_query.is_empty() {
                path_and_query.push('/');
            }
            if let Some(q) = parsed.query() {
                path_and_query.push('?');
                path_and_query.push_str(q);
            }
            let host_header = if parsed.port().is_some() {
                format!("{host}:{port}")
            } else {
                host.clone()
            };

            let method = match request.method {
                PrivacyHttpMethod::Get => hyper::Method::GET,
                PrivacyHttpMethod::Post => hyper::Method::POST,
            };
            let mut builder = Request::builder()
                .method(method)
                .uri(&path_and_query)
                .header(hyper::header::HOST, &host_header)
                .header(hyper::header::CONNECTION, "close");

            let sanitized_extra = sanitize_privacy_headers(&request.extra_headers);
            if !sanitized_extra.iter().any(|(n, _)| n == "accept") {
                builder = builder.header(hyper::header::ACCEPT, "application/json");
            }
            if let Some(ref ct) = request.content_type {
                let trimmed = ct.trim();
                if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    builder = builder.header(hyper::header::CONTENT_TYPE, trimmed);
                }
            }
            if !request.body.is_empty() {
                builder = builder.header(hyper::header::CONTENT_LENGTH, request.body.len());
            }
            for (name, value) in sanitized_extra {
                if name == "content-type" {
                    continue;
                }
                builder = builder.header(name.as_str(), value.as_str());
            }

            let hyper_req = builder
                .body(Full::new(Bytes::from(request.body.clone())))
                .map_err(|e| {
                    NetPrivacyError::RequestFailed(format!(
                        "failed building Mullvad HTTP request: {e}"
                    ))
                })?;

            let resp = sender.send_request(hyper_req).await.map_err(|e| {
                NetPrivacyError::RequestFailed(format!(
                    "HTTP request over Mullvad tunnel to {} failed: {e}",
                    redacted_url_host(&request.url)
                ))
            })?;

            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let content_range = resp
                .headers()
                .get(hyper::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let retry_after_secs = crate::parse_retry_after_secs(
                resp.headers()
                    .get(hyper::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
            );

            if let Some(cl) = resp
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
            {
                if cl > limit {
                    return Err(NetPrivacyError::PayloadTooLarge { actual: cl, limit });
                }
            }

            let mut body_stream = resp.into_body();
            let mut collected = Vec::new();
            while let Some(frame_res) = body_stream.frame().await {
                let frame = frame_res.map_err(|e| {
                    NetPrivacyError::RequestFailed(format!(
                        "failed reading Mullvad HTTP response body: {e}"
                    ))
                })?;
                if let Some(data) = frame.data_ref() {
                    let next_len = collected.len().saturating_add(data.len());
                    if next_len > limit {
                        return Err(NetPrivacyError::PayloadTooLarge {
                            actual: next_len,
                            limit,
                        });
                    }
                    collected.extend_from_slice(data);
                }
            }

            Ok(PrivacyHttpResponse {
                status,
                content_type,
                content_range,
                retry_after_secs,
                body: collected,
            })
        };

        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            NetPrivacyError::RequestFailed("Mullvad HTTP request timed out (fail-closed)".to_string())
        })?
    }
}

#[async_trait]
impl PrivacyTransport for MullvadHttpTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.send_request_with_limit(isolation, request, MAX_MULLVAD_HTTP_RESPONSE_BYTES)
            .await
    }
}

/// Allows running RFC 9458 OHTTP Relay calls strictly INSIDE the userspace Mullvad (+DAITA)
/// WireGuard tunnel when `mullvad.enabled == true` in `PlanASplitPlane` or `HybridOhttpDefault`.
#[async_trait]
impl crate::ohttp_transport::OhttpRelaySender for MullvadHttpTransport {
    async fn post_ohttp_request(
        &self,
        isolation: CompartmentIsolationKey,
        relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<crate::ohttp_transport::OuterRelayResponse, NetPrivacyError> {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert(
            "accept".to_string(),
            crate::ohttp_transport::MEDIA_TYPE_OHTTP_RES.to_string(),
        );
        let resp = self
            .send_request_with_limit(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: relay_url.to_string(),
                    content_type: Some(crate::ohttp_transport::MEDIA_TYPE_OHTTP_REQ.to_string()),
                    body: encapsulated_request.to_vec(),
                    extra_headers: extra,
                },
                max_response_bytes,
            )
            .await?;
        Ok(crate::ohttp_transport::OuterRelayResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
        })
    }

    async fn fetch_key_configs(
        &self,
        isolation: CompartmentIsolationKey,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert(
            "accept".to_string(),
            crate::ohttp_transport::MEDIA_TYPE_OHTTP_KEYS.to_string(),
        );
        let resp = self
            .send_request_with_limit(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Get,
                    url: key_config_url.to_string(),
                    content_type: None,
                    body: Vec::new(),
                    extra_headers: extra,
                },
                max_bytes,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::OhttpRelayError {
                status: resp.status,
                reason: "Mullvad-tunneled KeyConfig endpoint returned non-2xx status".to_string(),
            });
        }
        if !crate::media_type_matches(
            resp.content_type.as_deref(),
            crate::ohttp_transport::MEDIA_TYPE_OHTTP_KEYS,
        ) {
            return Err(NetPrivacyError::OhttpRelayError {
                status: resp.status,
                reason: format!(
                    "expected Content-Type '{}' from Mullvad-tunneled OHTTP KeyConfig endpoint",
                    crate::ohttp_transport::MEDIA_TYPE_OHTTP_KEYS
                ),
            });
        }
        Ok(resp.body)
    }
}

/// Ensures `DEFAULT_WIREGUARD_MTU` is always within safe bounds.
pub const fn default_wireguard_mtu() -> usize {
    DEFAULT_WIREGUARD_MTU
}
