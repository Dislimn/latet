use async_trait::async_trait;
use base64::Engine as _;
use chrono::Utc;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::Packet;
use gotatun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use sha3::{Digest, Keccak256};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tor_rtcompat::{NetStreamProvider, TcpConnectOptions, TcpListenOptions};
use uuid::Uuid;
use zeroize::Zeroizing;
use zk_net_privacy::{
    compute_clean_round_funding_units, validate_monero_mainnet_address, validate_wintun_dll_path,
    CompartmentIsolationKey, MullvadApiClient, MullvadDaitaShaper, MullvadHttpTransport,
    MullvadNetStreamProvider, MullvadRelayEndpoint, MullvadTunnelConfig, MullvadTunnelSlot,
    MullvadUserspaceTunnel, NetPrivacyError, PrivacyHttpMethod, PrivacyHttpRequest,
    PrivacyHttpResponse, PrivacyTransport, PrivateTopUpQuote, PrivateTopUpQuoteRequest,
    PrivateTopUpSwapClient, PrivateTopUpTradeRequest, SplitPlanePrivacyTransport,
    SwapProviderKind, TopUpSourceAsset, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp,
    TransportMode, DEFAULT_WIREGUARD_MTU, MULLVAD_INTERNAL_DNS_IP,
};

struct PeerIpDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct PeerRx(Vec<u8>);
impl RxToken for PeerRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}
struct PeerTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for PeerTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}
impl Device for PeerIpDevice {
    type RxToken<'a>
        = PeerRx
    where
        Self: 'a;
    type TxToken<'a>
        = PeerTx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((PeerRx(p), PeerTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PeerTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

fn build_dns_a_reply(query: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[0..2]); // TXID
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // Standard response, no error
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..]); // Echo question
    resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
    resp.extend_from_slice(&answer_ip.octets());
    resp
}

#[tokio::test]
async fn real_gotatun_noise_handshake_daita_shaping_in_tunnel_dns_and_smoltcp_tcp_loopback() {
    let client_priv = [0x11u8; 32];
    let server_priv = [0x22u8; 32];
    let client_pub = WgPublicKey::from(&WgStaticSecret::from(client_priv));
    let server_pub = WgPublicKey::from(&WgStaticSecret::from(server_priv));
    let server_pub_b64 = base64::engine::general_purpose::STANDARD.encode(server_pub.as_bytes());

    let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(256);
    let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>(256);

    let observed_data_wire_lens = Arc::new(Mutex::new(Vec::<usize>::new()));
    let observed_lens_server = Arc::clone(&observed_data_wire_lens);
    let server_rx_decoys = Arc::new(AtomicUsize::new(0));
    let server_rx_decoys_task = Arc::clone(&server_rx_decoys);

    let echo_ip = Ipv4Addr::new(198, 51, 100, 42);
    let echo_port = 8443u16;

    // Spawn real peer-side `gotatun::noise::Tunn` + `smoltcp` TCP echo + `10.64.0.1:53` DNS server.
    let peer_task = tokio::spawn(async move {
        let mut server_tunn = Tunn::new(
            WgStaticSecret::from(server_priv),
            client_pub,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&server_pub, 100)),
        );
        let mut server_daita = MullvadDaitaShaper::new(true, DEFAULT_WIREGUARD_MTU).expect("daita");
        let start = Instant::now();
        let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);

        let mut dev = PeerIpDevice {
            mtu: DEFAULT_WIREGUARD_MTU,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(MULLVAD_INTERNAL_DNS_IP), 32));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(echo_ip), 32));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 66, 0, 2));

        let mut sockets = SocketSet::new(Vec::new());
        let mut dns_sock = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]),
        );
        dns_sock
            .bind(IpEndpoint::new(IpAddress::Ipv4(MULLVAD_INTERNAL_DNS_IP), 53))
            .expect("bind peer dns");
        let dns_h = sockets.add(dns_sock);

        let mut echo_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 32768]),
            tcp::SocketBuffer::new(vec![0u8; 32768]),
        );
        echo_sock
            .listen(IpEndpoint::new(IpAddress::Ipv4(echo_ip), echo_port))
            .expect("listen peer echo");
        let echo_h = sockets.add(echo_sock);

        let mut tick = tokio::time::interval(Duration::from_millis(5));
        loop {
            tokio::select! {
                pkt_opt = c2s_rx.recv() => {
                    let Some(raw) = pkt_opt else { break; };
                    if raw.first() == Some(&4) && raw.len() > 32 {
                        observed_lens_server.lock().expect("lock").push(raw.len());
                    }
                    if let Ok(wg) = Packet::copy_from(raw.as_slice()).try_into_wg() {
                        match server_tunn.handle_incoming_packet(wg) {
                            TunnResult::WriteToNetwork(resp) => {
                                let p: Packet = resp.into();
                                let _ = s2c_tx.send(p.as_ref().to_vec()).await;
                            }
                            TunnResult::WriteToTunnel(dec) => {
                                let before_decoys = server_daita.metrics().rx_decoy_packets;
                                if let Some(clean_ip) = server_daita.unshape_incoming(dec.as_ref()) {
                                    dev.rx.push_back(clean_ip);
                                } else if server_daita.metrics().rx_decoy_packets > before_decoys {
                                    server_rx_decoys_task.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Done | TunnResult::Err(_) => {}
                        }
                    }
                }
                _ = tick.tick() => {}
            }

            iface.poll(now(), &mut dev, &mut sockets);

            // Handle in-tunnel DNS query.
            {
                let sock = sockets.get_mut::<udp::Socket>(dns_h);
                let mut qbuf = [0u8; 512];
                if let Ok((n, meta)) = sock.recv_slice(&mut qbuf) {
                    let reply = build_dns_a_reply(&qbuf[..n], echo_ip);
                    let _ = sock.send_slice(&reply, meta.endpoint);
                }
            }

            // Handle in-tunnel TCP echo.
            {
                let sock = sockets.get_mut::<tcp::Socket>(echo_h);
                if sock.can_recv() && sock.can_send() {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.recv_slice(&mut buf) {
                        if n > 0 {
                            let mut echoed = b"ECHO:".to_vec();
                            echoed.extend_from_slice(&buf[..n]);
                            let _ = sock.send_slice(&echoed);
                        }
                    }
                }
            }

            iface.poll(now(), &mut dev, &mut sockets);
            while let Some(out_ip) = dev.tx.pop_front() {
                let (padded, decoy_opt) = server_daita.shape_outgoing(&out_ip);
                if let Some(wg) = server_tunn.handle_outgoing_packet(Packet::copy_from(padded.as_slice()), None) {
                    let p: Packet = wg.into();
                    let _ = s2c_tx.send(p.as_ref().to_vec()).await;
                }
                if let Some(decoy) = decoy_opt {
                    if let Some(wg) = server_tunn.handle_outgoing_packet(Packet::copy_from(decoy.as_slice()), None) {
                        let p: Packet = wg.into();
                        let _ = s2c_tx.send(p.as_ref().to_vec()).await;
                    }
                }
            }
        }
    });

    let cfg = MullvadTunnelConfig {
        wg_private_key: Zeroizing::new(client_priv),
        assigned_ipv4: Ipv4Addr::new(10, 66, 0, 2),
        entry_relay: MullvadRelayEndpoint {
            hostname: "se-got-wg-001".to_string(),
            ipv4_addr: Ipv4Addr::new(198, 51, 100, 1),
            port: 51820,
            public_key_b64: server_pub_b64,
            daita_capable: true,
            country: "Sweden".to_string(),
            city: "Gothenburg".to_string(),
        },
        exit_relay: None,
        daita_enabled: true,
        mtu: DEFAULT_WIREGUARD_MTU,
        dns_server: MULLVAD_INTERNAL_DNS_IP,
        persistent_keepalive_secs: 25,
        handshake_timeout: Duration::from_secs(5),
        expires_at_unix: Some(Utc::now().timestamp() + 3600),
    };

    let tunnel = MullvadUserspaceTunnel::connect_with_wire_channels(cfg, c2s_tx, s2c_rx)
        .await
        .expect("real gotatun Noise_IKpsk2 handshake must complete");
    assert!(tunnel.is_connected());

    // 1. Verify in-tunnel RFC 1035 DNS resolution strictly through 10.64.0.1:53!
    let resolved = tunnel
        .resolve_ipv4_inside_tunnel("rpc.latet.example")
        .await
        .expect("in-tunnel DNS resolution must succeed");
    assert_eq!(resolved, echo_ip);

    // 2. Verify userspace smoltcp TCP stream over gotatun + DAITA!
    let mut stream = tunnel
        .connect_tcp(SocketAddr::new(IpAddr::V4(resolved), echo_port))
        .await
        .expect("userspace smoltcp TCP connect must succeed");

    for round in 0..10 {
        let msg = format!("mullvad-daita-payload-{round}");
        stream.write_all(msg.as_bytes()).await.expect("write");
        stream.flush().await.expect("flush");

        let expected = format!("ECHO:{msg}");
        let mut resp = vec![0u8; expected.len()];
        stream.read_exact(&mut resp).await.expect("read_exact");
        assert_eq!(resp, expected.as_bytes());
    }

    // 3. Verify DAITA constant-MTU shaping: every encrypted WireGuard data packet is 1280 + 32 = 1312 B!
    let wire_lens = observed_data_wire_lens.lock().expect("lock").clone();
    assert!(!wire_lens.is_empty(), "must observe encrypted WireGuard data packets");
    for len in &wire_lens {
        assert_eq!(
            *len,
            DEFAULT_WIREGUARD_MTU + 32,
            "every DAITA data packet must be padded to constant MTU (1280 + 32 WG header/tag = 1312 B)"
        );
    }
    let status = tunnel.status(true);
    assert!(status.daita_active);
    assert!(status.daita_tx_padded_bytes > 0);
    assert!(status.daita_tx_decoy_packets > 0);
    assert!(
        server_rx_decoys.load(Ordering::Relaxed) > 0,
        "peer must receive and cleanly strip 0xFF DAITA decoy packets"
    );

    // 4. Verify disconnect flips kill-switch closed immediately!
    tunnel.disconnect();
    assert!(!tunnel.is_connected());
    assert!(tunnel
        .connect_tcp(SocketAddr::new(IpAddr::V4(echo_ip), echo_port))
        .await
        .is_err());

    peer_task.abort();
}

#[tokio::test]
async fn mullvad_kill_switch_fails_closed_with_zero_clearnet_fallback() {
    let slot = Arc::new(MullvadTunnelSlot::new());
    slot.set_kill_switch_armed(true);

    // 1. MullvadNetStreamProvider (for Arti Tor) MUST fail closed immediately when disconnected.
    let provider = MullvadNetStreamProvider::new(Arc::clone(&slot));
    let guard_addr: SocketAddr = "198.51.100.10:9001".parse().unwrap();
    let err = provider
        .connect(&guard_addr, &TcpConnectOptions::default())
        .await
        .err()
        .expect("disconnected MullvadNetStreamProvider must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);

    // 2. Local/private addresses MUST be rejected even before checking tunnel.
    let loopback_addr: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let err_local = provider
        .connect(&loopback_addr, &TcpConnectOptions::default())
        .await
        .err()
        .expect("loopback Tor guard dial must be rejected");
    assert_eq!(err_local.kind(), std::io::ErrorKind::PermissionDenied);

    // 3. listen() MUST unconditionally fail closed (zero listening sockets!).
    let listen_err = provider
        .listen(&loopback_addr, &TcpListenOptions::default())
        .await
        .err()
        .expect("listen must be unsupported");
    assert_eq!(listen_err.kind(), std::io::ErrorKind::Unsupported);

    // 4. MullvadHttpTransport MUST fail closed immediately when tunnel is down.
    let http = MullvadHttpTransport::new(Arc::clone(&slot), TransportMode::ZeroVpsSplitPlane)
        .expect("http transport");
    let http_err = http
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await
        .expect_err("MullvadHttpTransport must fail closed when disconnected");
    assert!(matches!(http_err, NetPrivacyError::FailClosedUnavailable { .. }));

    // 5. Expired Mullvad subscription MUST be rejected before opening any socket.
    let expired_cfg = MullvadTunnelConfig {
        wg_private_key: Zeroizing::new([0x33u8; 32]),
        assigned_ipv4: Ipv4Addr::new(10, 66, 0, 9),
        entry_relay: MullvadRelayEndpoint {
            hostname: "se-got-wg-001".to_string(),
            ipv4_addr: Ipv4Addr::new(198, 51, 100, 1),
            port: 51820,
            public_key_b64: base64::engine::general_purpose::STANDARD.encode([0x44u8; 32]),
            daita_capable: true,
            country: "Sweden".to_string(),
            city: "Gothenburg".to_string(),
        },
        exit_relay: None,
        daita_enabled: true,
        mtu: DEFAULT_WIREGUARD_MTU,
        dns_server: MULLVAD_INTERNAL_DNS_IP,
        persistent_keepalive_secs: 25,
        handshake_timeout: Duration::from_secs(2),
        expires_at_unix: Some(Utc::now().timestamp() - 60),
    };
    assert!(matches!(
        expired_cfg.validate(),
        Err(NetPrivacyError::FailClosedUnavailable { .. })
    ));
}

struct RecordingTransport {
    mode: TransportMode,
    hits: Arc<AtomicUsize>,
}

#[async_trait]
impl PrivacyTransport for RecordingTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }
    async fn send_request(
        &self,
        _isolation: CompartmentIsolationKey,
        _request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Ok(PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"jsonrpc":"2.0","result":123,"id":1}"#.to_vec(),
        })
    }
}

#[tokio::test]
async fn zero_vps_split_plane_enforces_firewall_and_never_downgrades_plane2_to_plane1() {
    let p1_hits = Arc::new(AtomicUsize::new(0));
    let p2_hits = Arc::new(AtomicUsize::new(0));

    let p1 = Arc::new(RecordingTransport {
        mode: TransportMode::ZeroVpsSplitPlane,
        hits: Arc::clone(&p1_hits),
    });
    let p2 = Arc::new(RecordingTransport {
        mode: TransportMode::ZeroVpsMullvadTor,
        hits: Arc::clone(&p2_hits),
    });

    let sp = SplitPlanePrivacyTransport::new_zero_vps(
        Some(p1.clone()),
        Some(p2),
        None,
        None,
        Default::default(),
    )
    .expect("zero vps split plane");
    assert_eq!(sp.mode(), TransportMode::ZeroVpsSplitPlane);

    // 1. Global zero-address read -> Plane 1 (Mullvad direct).
    let _ = sp
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await
        .expect("Plane 1 global getSlot succeeds");
    assert_eq!(p1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(p2_hits.load(Ordering::SeqCst), 0);

    // 2. Personal Ghost balance read -> Plane 2 (Mullvad -> Arti Tor) ONLY!
    let _ = sp
        .send_request(
            CompartmentIsolationKey::GhostCompartment {
                ghost_id: Uuid::new_v4(),
            },
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["11111111111111111111111111111111"]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await
        .expect("Plane 2 personal read succeeds");
    assert_eq!(p1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(p2_hits.load(Ordering::SeqCst), 1);

    // 3. Even under PublicSyncStream, personal `getBalance` or `/withdraw` is BLOCKED from Plane 1!
    let blocked_personal = sp
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["11111111111111111111111111111111"]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    assert!(matches!(
        blocked_personal,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));
    assert_eq!(p1_hits.load(Ordering::SeqCst), 1);

    // 4. When Plane 2 (Mullvad -> Arti Tor) is unavailable, personal query MUST FAIL CLOSED — ZERO downgrade to Plane 1!
    let sp_no_p2 = SplitPlanePrivacyTransport::new_zero_vps(
        Some(p1),
        None,
        None,
        None,
        Default::default(),
    )
    .expect("zero vps split plane without p2");
    let no_downgrade = sp_no_p2
        .send_request(
            CompartmentIsolationKey::GhostCompartment {
                ghost_id: Uuid::new_v4(),
            },
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AAAA"]}"#
                    .to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    assert!(matches!(
        no_downgrade,
        Err(NetPrivacyError::FailClosedUnavailable {
            mode: TransportMode::ZeroVpsSplitPlane,
            ..
        })
    ));
    assert_eq!(p1_hits.load(Ordering::SeqCst), 1, "Plane 1 MUST NOT receive Plane 2 traffic");
}

type MockTorApiHandler =
    Box<dyn Fn(TorApiMethod, &str, &[u8]) -> PrivacyHttpResponse + Send + Sync>;

struct MockTorApiHttp {
    recorded: Mutex<Vec<(CompartmentIsolationKey, TorApiMethod, String)>>,
    handler: MockTorApiHandler,
}

#[async_trait]
impl TorAuthenticatedHttp for MockTorApiHttp {
    async fn send_authenticated_tor_request(
        &self,
        isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        _content_type: Option<&str>,
        body: Vec<u8>,
        _auth: Option<&TorAuthHeader>,
        _extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.recorded
            .lock()
            .expect("lock")
            .push((isolation, method, url.to_string()));
        Ok((self.handler)(method, url, &body))
    }
}

fn make_valid_test_xmr_subaddress() -> String {
    const ALPH: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut raw = [0u8; 69];
    raw[0] = 42; // Mainnet subaddress (8...)
    for (i, b) in raw[1..65].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    let hash = Keccak256::digest(&raw[..65]);
    raw[65..69].copy_from_slice(&hash[..4]);

    let enc_block = |mut v: u64, chars: usize| -> Vec<u8> {
        let mut buf = vec![ALPH[0]; chars];
        for i in (0..chars).rev() {
            buf[i] = ALPH[(v % 58) as usize];
            v /= 58;
        }
        buf
    };
    let mut out = Vec::with_capacity(95);
    for i in 0..8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&raw[i * 8..(i + 1) * 8]);
        out.extend_from_slice(&enc_block(u64::from_be_bytes(arr), 11));
    }
    let mut tail = [0u8; 8];
    tail[3..8].copy_from_slice(&raw[64..69]);
    out.extend_from_slice(&enc_block(u64::from_be_bytes(tail), 7));
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn mullvad_api_and_private_topup_adversarial_tests() {
    // 1. MullvadApiClient enforces HTTPS + EphemeralOperation Tor isolation + full endpoint parsing.
    let mock_mullvad = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|method, url, _body| {
            if url.ends_with("/auth/v1/token") {
                return PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"access_token":"tok-ephemeral-123","expiry":"2030-01-01T00:00:00Z"}"#.to_vec(),
                };
            }
            if url.ends_with("/accounts/v1/accounts/me") {
                return PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"id":"acc-1","expiry":"2027-06-01T00:00:00Z","max_devices":5,"can_add_devices":true}"#.to_vec(),
                };
            }
            if url.ends_with("/accounts/v1/devices") && method == TorApiMethod::Post {
                return PrivacyHttpResponse {
                    status: 201,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"id":"dev-1","name":"Quiet Badger","pubkey":"ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=","ipv4_address":"10.66.1.2/32","ipv6_address":"fc00:bbbb::2/128"}"#.to_vec(),
                };
            }
            if url.ends_with("/app/v1/submit-voucher") {
                return PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"time_added":2592000,"new_expiry":"2027-07-01T00:00:00Z"}"#.to_vec(),
                };
            }
            if url.ends_with("/app/v1/relays") {
                return PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{
                        "locations": {"se-got": {"country": "Sweden", "city": "Gothenburg"}},
                        "wireguard": {
                            "port_ranges": [[53, 53], [51820, 51820]],
                            "ipv4_gateway": "10.64.0.1",
                            "relays": [
                                {"hostname":"se-got-wg-001","active":true,"owned":true,"location":"se-got","provider":"31173","ipv4_addr_in":"185.213.154.68","weight":100,"public_key":"ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=","daita":true},
                                {"hostname":"malformed-skipped"}
                            ]
                        }
                    }"#.to_vec(),
                };
            }
            PrivacyHttpResponse {
                status: 404,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            }
        }),
    });

    assert!(MullvadApiClient::with_base_url(mock_mullvad.clone(), "http://api.mullvad.net").is_err());
    let api = MullvadApiClient::new(mock_mullvad.clone());
    let info = api.get_account_info("1234567890123456").await.expect("acct info");
    assert_eq!(info.max_devices, 5);
    let dev = api
        .register_device(
            "1234567890123456",
            "ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=",
        )
        .await
        .expect("register");
    assert_eq!(dev.id, "dev-1");
    let voucher = api
        .redeem_voucher("1234567890123456", "ABCD-1234-EFGH-5678")
        .await
        .expect("voucher");
    assert_eq!(voucher.time_added_secs, 2_592_000);
    let relays = api.fetch_wireguard_relays().await.expect("relays");
    assert_eq!(relays.relays.len(), 1);
    assert!(relays.relays[0].daita_capable);

    // Every Mullvad API call used a fresh EphemeralOperation isolation key!
    {
        let recorded = mock_mullvad.recorded.lock().expect("lock");
        assert!(recorded.len() >= 5);
        for (iso, _, _) in recorded.iter() {
            assert!(matches!(iso, CompartmentIsolationKey::EphemeralOperation { .. }));
        }
    }

    // 2. PrivateTopUpSwapClient: Trocador rejects B/C-rated quotes & enforces strict A-rating + burner refund pinning!
    let valid_xmr = make_valid_test_xmr_subaddress();
    assert!(validate_monero_mainnet_address(&valid_xmr).is_ok());

    let mock_swap_bc_only = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|_, _, _| PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{
                "trade_id": "tr-bc-only",
                "quotes": {
                    "quotes": [
                        {"provider": "BadB", "kycrating": "B", "amount_from": 0.5, "fixed": true},
                        {"provider": "BadC", "kycrating": "C", "amount_from": 0.4, "fixed": true}
                    ]
                }
            }"#.to_vec(),
        }),
    });
    let client_bc = PrivateTopUpSwapClient::new(
        mock_swap_bc_only,
        None,
        Some(Zeroizing::new("test-trocador-key".to_string())),
    );
    let err_bc = client_bc
        .fetch_quote(&PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Trocador,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.05".to_string(),
            mullvad_xmr_address: valid_xmr.clone(),
        })
        .await
        .expect_err("B/C-only providers MUST be rejected");
    assert!(matches!(err_bc, NetPrivacyError::PlanePolicyViolation(_)));

    // 3. Invalid XMR address rejected BEFORE any network call!
    assert!(client_bc
        .fetch_quote(&PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Exolix,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.05".to_string(),
            mullvad_xmr_address: "not-a-monero-address".to_string(),
        })
        .await
        .is_err());

    // 4. Exolix fixed-rate exact-output quote + refund-hijacking rejection + expired-quote rejection.
    let burner_ghost = "9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD".to_string();
    let master_or_other = "ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS".to_string();
    let swap_deposit_addr = "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe".to_string();
    let swap_dep_clone = swap_deposit_addr.clone();

    let mock_exolix = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(move |method, url, _| {
            if url.contains("/rate") {
                return PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"fromAmount":0.8449803,"toAmount":0.15,"rate":0.17751894,"message":null}"#.to_vec(),
                };
            }
            if method == TorApiMethod::Post && url.ends_with("/transactions") {
                let body = format!(
                    r#"{{"id":"exo-999","depositAddress":"{}","amount":0.8449803,"status":"wait"}}"#,
                    swap_dep_clone
                );
                return PrivacyHttpResponse {
                    status: 201,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: body.into_bytes(),
                };
            }
            PrivacyHttpResponse {
                status: 404,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            }
        }),
    });
    let swap_client = PrivateTopUpSwapClient::new(mock_exolix, None, None);
    let quote = swap_client
        .fetch_quote(&PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Exolix,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.15".to_string(),
            mullvad_xmr_address: valid_xmr.clone(),
        })
        .await
        .expect("Exolix quote succeeds");
    assert_eq!(quote.required_deposit_units, 844_980_300);
    // Clean round funding rounds 0.8449803 + 0.0025 buffer -> 0.9 SOL (900_000_000 lamports)!
    assert_eq!(
        quote.recommended_clean_round_funding_units,
        compute_clean_round_funding_units(TopUpSourceAsset::Sol, 844_980_300)
    );
    assert_eq!(quote.recommended_clean_round_funding_units, 900_000_000);

    // Refund hijacking attempt (refund != burner Ghost) MUST fail closed!
    let hijack_err = swap_client
        .create_trade(&PrivateTopUpTradeRequest {
            quote: quote.clone(),
            refund_address: master_or_other,
            expected_burner_ghost_pubkey: burner_ghost.clone(),
        })
        .await
        .expect_err("refund address mismatch MUST be rejected");
    assert!(matches!(hijack_err, NetPrivacyError::PlanePolicyViolation(_)));

    // Expired quote MUST fail closed!
    let mut expired_quote: PrivateTopUpQuote = quote.clone();
    expired_quote.expires_at_unix = Utc::now().timestamp() - 10;
    assert!(swap_client
        .create_trade(&PrivateTopUpTradeRequest {
            quote: expired_quote,
            refund_address: burner_ghost.clone(),
            expected_burner_ghost_pubkey: burner_ghost.clone(),
        })
        .await
        .is_err());

    // Valid burner-pinned trade succeeds!
    let trade = swap_client
        .create_trade(&PrivateTopUpTradeRequest {
            quote,
            refund_address: burner_ghost.clone(),
            expected_burner_ghost_pubkey: burner_ghost.clone(),
        })
        .await
        .expect("valid trade succeeds");
    assert_eq!(trade.deposit_address, swap_deposit_addr);
    assert_eq!(trade.refund_address, burner_ghost);
}

#[test]
fn wintun_dll_path_validator_blocks_unc_traversal_and_non_wintun_filenames() {
    assert!(validate_wintun_dll_path(Path::new(r"\\attacker\share\wintun.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new(r"\\?\C:\wintun.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new(r"\\.\pipe\wintun.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new(r"C:\Users\test\..\wintun.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new(r"C:\Users\test\evil.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new("wintun.dll")).is_err());
    assert!(validate_wintun_dll_path(Path::new("C:\\bad\0\\wintun.dll")).is_err());

    // Red-Team CRIT-1 & CRIT-2: even when a regular local `wintun.dll` exists,
    // `WintunSystemWideAdapter::start` MUST fail closed (refusing pre-verify LoadLibraryW and
    // refusing unrouted dummy adapters) and `inspect_wintun_availability` MUST report `active=false`.
    let tmp = tempfile::tempdir().expect("tempdir");
    let wt_dir = tmp.path().join("wintun");
    std::fs::create_dir_all(&wt_dir).expect("mkdir wintun");
    let fake_dll = wt_dir.join("wintun.dll");
    std::fs::write(&fake_dll, b"MZ-not-loaded").expect("write dummy wintun.dll");
    assert!(validate_wintun_dll_path(&fake_dll).is_ok());
    let start_err = zk_net_privacy::WintunSystemWideAdapter::start(tmp.path(), Some(&fake_dll))
        .expect_err("CRIT-1/CRIT-2: WintunSystemWideAdapter::start MUST fail closed");
    assert!(matches!(
        start_err,
        NetPrivacyError::FailClosedUnavailable { .. }
    ));
    let avail = zk_net_privacy::inspect_wintun_availability(tmp.path(), Some(&fake_dll), true);
    assert!(!avail.active, "CRIT-1: must NEVER claim system-wide protection is active");
}

#[tokio::test]
async fn red_team_regressions_high1_med2_low1_low2_low3() {
    use tor_rtcompat::UdpProvider as _;
    use zk_net_privacy::mullvad::arti_bridge::UnsupportedMullvadUdpProvider;
    use zk_net_privacy::mullvad::topup::parse_decimal_units_ceil;

    // 1. Red-Team LOW-2: MullvadTorRuntime's UdpProvider unconditionally fails closed (zero clearnet UDP).
    let udp_err = UnsupportedMullvadUdpProvider
        .bind(&SocketAddr::from(([0, 0, 0, 0], 0)))
        .await
        .err()
        .expect("UnsupportedMullvadUdpProvider::bind MUST fail closed");
    assert_eq!(udp_err.kind(), std::io::ErrorKind::Unsupported);

    // 2. Red-Team LOW-3: Production `MullvadUserspaceTunnel::connect` rejects private/loopback relays.
    let priv_cfg = MullvadTunnelConfig {
        wg_private_key: Zeroizing::new([7u8; 32]),
        assigned_ipv4: Ipv4Addr::new(10, 66, 1, 2),
        entry_relay: MullvadRelayEndpoint {
            hostname: "evil-local".to_string(),
            ipv4_addr: Ipv4Addr::new(127, 0, 0, 1),
            port: 51820,
            public_key_b64: base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
            daita_capable: true,
            country: "XX".to_string(),
            city: "Loopback".to_string(),
        },
        exit_relay: None,
        daita_enabled: true,
        mtu: DEFAULT_WIREGUARD_MTU,
        dns_server: MULLVAD_INTERNAL_DNS_IP,
        persistent_keepalive_secs: 25,
        handshake_timeout: Duration::from_secs(2),
        expires_at_unix: None,
    };
    assert!(
        MullvadUserspaceTunnel::connect(priv_cfg).await.is_err(),
        "LOW-3: loopback entry relay IP MUST be rejected"
    );

    // 3. Red-Team MED-2: Scientific notation parsing, empty Trocador kycrating rejection, and
    //    overlong leading-'1' Base58 Solana address rejection!
    assert_eq!(parse_decimal_units_ceil("1e-5", 9).expect("1e-5"), 10_000);
    assert_eq!(parse_decimal_units_ceil("2.5E-6", 9).expect("2.5E-6"), 2_500);
    assert_eq!(parse_decimal_units_ceil("1e-12", 9).expect("ceil tiny"), 1);

    let valid_xmr = make_valid_test_xmr_subaddress();
    let burner_ghost = "9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD".to_string();
    let mock_empty_kyc = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|_, _, _| PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{
                "trade_id": "tr-empty-kyc",
                "address_provider": "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe",
                "amount_from": 0.5,
                "provider": "UnknownSwap",
                "kycrating": "",
                "status": "waiting"
            }"#
            .to_vec(),
        }),
    });
    let swap_client = PrivateTopUpSwapClient::new(
        mock_empty_kyc,
        None,
        Some(Zeroizing::new("test-key".to_string())),
    );
    let trocador_quote = PrivateTopUpQuote {
        provider: SwapProviderKind::Trocador,
        underlying_provider_name: "StealthX".to_string(),
        kyc_rating: "A".to_string(),
        source_asset: TopUpSourceAsset::Sol,
        exact_xmr_amount: "0.05".to_string(),
        mullvad_xmr_address: valid_xmr.clone(),
        required_deposit_display: "0.5".to_string(),
        required_deposit_units: 500_000_000,
        recommended_clean_round_funding_units: 1_000_000_000,
        quote_id: "tr-empty-kyc".to_string(),
        expires_at_unix: Utc::now().timestamp() + 300,
    };
    let kyc_err = swap_client
        .create_trade(&PrivateTopUpTradeRequest {
            quote: trocador_quote.clone(),
            refund_address: burner_ghost.clone(),
            expected_burner_ghost_pubkey: burner_ghost.clone(),
        })
        .await
        .expect_err("MED-2: empty Trocador kycrating MUST be rejected");
    assert!(matches!(kyc_err, NetPrivacyError::PlanePolicyViolation(_)));

    // Overlong leading-'1' Base58 Solana address (>32 decoded bytes) MUST be rejected!
    let bad_solana = format!("{}2", "1".repeat(40));
    assert!(
        swap_client
            .create_trade(&PrivateTopUpTradeRequest {
                quote: trocador_quote,
                refund_address: bad_solana.clone(),
                expected_burner_ghost_pubkey: bad_solana,
            })
            .await
            .is_err(),
        "MED-2: >32-byte leading-'1' Base58 Solana address MUST be rejected"
    );

    // 4. Red-Team HIGH-1: `tunnel.disconnect()` aborts driver task AND immediately wakes any
    //    blocked `MullvadTcpStream::read` with Err (zero permanent hang!).
    let client_priv = WgStaticSecret::from([0x31u8; 32]);
    let peer_priv = WgStaticSecret::from([0x42u8; 32]);
    let client_pub = WgPublicKey::from(&client_priv);
    let peer_pub = WgPublicKey::from(&peer_priv);
    let peer_pub_b64 = base64::engine::general_purpose::STANDARD.encode(peer_pub.as_bytes());
    let (c2p_tx, mut c2p_rx) = mpsc::channel::<Vec<u8>>(256);
    let (p2c_tx, p2c_rx) = mpsc::channel::<Vec<u8>>(256);
    let client_ip = Ipv4Addr::new(10, 66, 20, 2);
    let echo_ip = Ipv4Addr::new(198, 51, 100, 99);

    let peer_handle = tokio::spawn(async move {
        let mut peer_tunn = Tunn::new(
            peer_priv,
            client_pub,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&peer_pub, 100)),
        );
        let mut peer_dev = PeerIpDevice {
            mtu: DEFAULT_WIREGUARD_MTU,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let t0 = Instant::now();
        let now = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
        let mut peer_iface = Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            &mut peer_dev,
            now(),
        );
        peer_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(echo_ip), 32));
        });
        let _ = peer_iface.routes_mut().add_default_ipv4_route(client_ip);
        let mut peer_sockets = SocketSet::new(Vec::new());
        let mut listen_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 8192]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        );
        listen_sock.listen(8443).expect("listen");
        let _h = peer_sockets.add(listen_sock);
        let mut tick = tokio::time::interval(Duration::from_millis(2));
        loop {
            tokio::select! {
                pkt_opt = c2p_rx.recv() => {
                    let Some(pkt) = pkt_opt else { break; };
                    if let Ok(wg) = Packet::copy_from(pkt.as_slice()).try_into_wg() {
                        match peer_tunn.handle_incoming_packet(wg) {
                            TunnResult::WriteToNetwork(rep) => {
                                let raw: Packet = rep.into();
                                let _ = p2c_tx.send(raw.as_ref().to_vec()).await;
                            }
                            TunnResult::WriteToTunnel(dec) => {
                                let raw = dec.as_ref();
                                if raw.len() >= 20 && (raw[0] >> 4) == 4 {
                                    let ip_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                                    if ip_len >= 20 && ip_len <= raw.len() {
                                        peer_dev.rx.push_back(raw[..ip_len].to_vec());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ = tick.tick() => {}
            }
            peer_iface.poll(now(), &mut peer_dev, &mut peer_sockets);
            while let Some(out_ip) = peer_dev.tx.pop_front() {
                if let Some(wg) = peer_tunn.handle_outgoing_packet(Packet::copy_from(out_ip.as_slice()), None) {
                    let raw: Packet = wg.into();
                    let _ = p2c_tx.send(raw.as_ref().to_vec()).await;
                }
            }
        }
    });

    let cfg = MullvadTunnelConfig {
        wg_private_key: Zeroizing::new(client_priv.to_bytes()),
        assigned_ipv4: client_ip,
        entry_relay: MullvadRelayEndpoint {
            hostname: "se-got-wg-001".to_string(),
            ipv4_addr: Ipv4Addr::new(198, 51, 100, 1),
            port: 51820,
            public_key_b64: peer_pub_b64,
            daita_capable: false,
            country: "Sweden".to_string(),
            city: "Gothenburg".to_string(),
        },
        exit_relay: None,
        daita_enabled: false,
        mtu: DEFAULT_WIREGUARD_MTU,
        dns_server: MULLVAD_INTERNAL_DNS_IP,
        persistent_keepalive_secs: 25,
        handshake_timeout: Duration::from_secs(5),
        expires_at_unix: None,
    };
    let tunnel = MullvadUserspaceTunnel::connect_with_wire_channels(cfg, c2p_tx, p2c_rx)
        .await
        .expect("tunnel handshake");

    // LOW-1: direct resolve_ipv4_inside_tunnel rejects private IPs and .local/.localhost/.onion.
    assert!(tunnel.resolve_ipv4_inside_tunnel("127.0.0.1").await.is_err());
    assert!(tunnel.resolve_ipv4_inside_tunnel("10.0.0.5").await.is_err());
    assert!(tunnel.resolve_ipv4_inside_tunnel("foo.local").await.is_err());
    assert!(tunnel.resolve_ipv4_inside_tunnel("sub.localhost").await.is_err());
    assert!(tunnel.resolve_ipv4_inside_tunnel("test.onion").await.is_err());

    // Open a TCP stream and park a reader on it, then call `tunnel.disconnect()`.
    let mut stream = tunnel
        .connect_tcp(SocketAddr::new(IpAddr::V4(echo_ip), 8443))
        .await
        .expect("connect tcp");
    let reader_task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        stream.read(&mut buf).await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    tunnel.disconnect();
    let res = tokio::time::timeout(Duration::from_secs(2), reader_task)
        .await
        .expect("HIGH-1: blocked reader MUST wake immediately on tunnel.disconnect()")
        .expect("join reader task");
    assert!(
        res.is_err(),
        "HIGH-1: reader MUST receive error on fail-closed tunnel disconnect, got {:?}",
        res
    );
    peer_handle.abort();
}

#[tokio::test]
async fn mullvad_api_create_account_over_ephemeral_tor_and_honest_rate_limit_guidance() {
    use zk_net_privacy::MULLVAD_OFFICIAL_ONION_URL;

    // 1. Valid 201 Created response with full Mullvad schema (`id`, `expiry`, `number`).
    let mock_ok = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|method, url, body| {
            assert_eq!(method, TorApiMethod::Post);
            assert!(url.ends_with("/accounts/v1/accounts"));
            assert!(body.is_empty(), "create_account sends empty body");
            PrivacyHttpResponse {
                status: 201,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: br#"{"id":"acc-new-1","expiry":"2026-12-01T12:00:00Z","number":"1234567890123456"}"#
                    .to_vec(),
            }
        }),
    });
    let api_ok = MullvadApiClient::new(mock_ok.clone());
    let created = api_ok.create_account().await.expect("create_account succeeds");
    assert_eq!(created.account_number.as_str(), "1234567890123456");
    assert!(created.expires_at_unix.is_some());
    assert_eq!(created.id.as_deref(), Some("acc-new-1"));
    // Verify Debug output redacts the secret 16-digit account number!
    let dbg = format!("{created:?}");
    assert!(
        !dbg.contains("1234567890123456"),
        "CreatedMullvadAccount Debug MUST redact raw account number"
    );
    let calls = mock_ok.recorded.lock().expect("lock").clone();
    assert_eq!(calls.len(), 1);
    assert!(matches!(
        calls[0].0,
        CompartmentIsolationKey::EphemeralOperation { .. }
    ));

    // 2. Minimal schema with only `{"number":"9876 5432 1098 7654"}` normalizes cleanly.
    let mock_minimal = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|_, _, _| PrivacyHttpResponse {
            status: 201,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"number":"9876 5432 1098 7654"}"#.to_vec(),
        }),
    });
    let created_min = MullvadApiClient::new(mock_minimal)
        .create_account()
        .await
        .expect("minimal response succeeds");
    assert_eq!(created_min.account_number.as_str(), "9876543210987654");
    assert!(created_min.expires_at_unix.is_none());

    // 3. HTTP 429 & 403 fail honestly with official `.onion` guidance (ZERO CAPTCHA bypass!).
    for status in [429u16, 403u16] {
        let mock_blocked = Arc::new(MockTorApiHttp {
            recorded: Mutex::new(Vec::new()),
            handler: Box::new(move |_, _, _| PrivacyHttpResponse {
                status,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: Some(60),
                body: br#"{"code":"TOO_MANY_REQUESTS"}"#.to_vec(),
            }),
        });
        let err = MullvadApiClient::new(mock_blocked)
            .create_account()
            .await
            .expect_err("HTTP 429/403 must return honest error");
        let msg = err.to_string();
        assert!(
            msg.contains(MULLVAD_OFFICIAL_ONION_URL),
            "HTTP {status} error must guide user to official .onion URL: {msg}"
        );
        assert!(
            msg.contains(&status.to_string()),
            "HTTP {status} error must surface status code honestly: {msg}"
        );
    }

    // 4. Malformed / non-16-digit account number MUST be rejected cleanly.
    let mock_bad = Arc::new(MockTorApiHttp {
        recorded: Mutex::new(Vec::new()),
        handler: Box::new(|_, _, _| PrivacyHttpResponse {
            status: 201,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"number":"not-16-digits"}"#.to_vec(),
        }),
    });
    assert!(MullvadApiClient::new(mock_bad).create_account().await.is_err());
}
