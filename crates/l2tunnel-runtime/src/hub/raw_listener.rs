//! Multi-client Hub v2 Fake TCP (`raw-packet`) async listener and client connector.
//!
//! Runs a genuine userspace 3-way TCP handshake (`l2tunnel_raw_tcp::TcpEngine`)
//! over `HubRawSocket` (`AF_INET, SOCK_RAW, IPPROTO_TCP`, `IP_HDRINCL` + `SO_MARK`),
//! completes full TLS 1.3 (`--sni` + `--server-pin` + Ed25519 member auth) and
//! Noise IK/IKpsk2 v2 (`M1/M2/C_CONF/S_CONF` + `HubClientOffer`/`HubNegotiatedProfile`)
//! over the exact 5-tuple, then hands off to [`crate::hub::session_runner::run_fake_tcp_packet_session`]
//! for ACK-independent Fake TCP Swift FEC/ARQ/LZ4/jumbo MTU transport!

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::raw_carrier::{HubRawSocket, encode_fake_tcp_ack, parse_ipv4_tcp};
use crate::hub::server::admission::Admission;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::session_runner;
use crate::hub::{HubClient, client::ClientSetup};
use l2tunnel_auth::{ClientTls, ServerTls};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::sync::mpsc;
use tokio::sync::watch;

// The TCP handshake sets the scale for the entire packet phase. With a
// 65,535 window field, Linux clients need scale 7 for bursts above 4 MiB
// in flight. Only the temporary client stream pays for the larger buffer.
// Keep Android and the server's per-connection allocation unchanged.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const CLIENT_BOOTSTRAP_RX_BYTES: usize = if cfg!(target_os = "linux") {
    4 * 1024 * 1024
} else {
    2 * 1024 * 1024
};

#[cfg(any(target_os = "linux", target_os = "android"))]
fn seq_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 0x8000_0000
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn advance_seq_max(
    slot: &std::sync::atomic::AtomicU32,
    init: &std::sync::atomic::AtomicBool,
    value: u32,
) {
    use std::sync::atomic::Ordering;
    if !init.swap(true, Ordering::Relaxed) {
        slot.store(value, Ordering::Relaxed);
        return;
    }
    let mut cur = slot.load(Ordering::Relaxed);
    while seq_gt(value, cur) {
        match slot.compare_exchange_weak(cur, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

/// In-process `l2tunnel_raw_io::PacketIo` adapter bridging a channel of raw IPv4 packets
/// into `l2tunnel_raw_io::bridge` for the real TCP+TLS+Noise bootstrap phase before
/// handing off the exact 5-tuple to ACK-independent Fake TCP packet phase.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct ChannelPacketIo {
    rx: mpsc::Receiver<Vec<u8>>,
    raw_sock: Arc<HubRawSocket>,
    peer_v4: std::net::SocketAddrV4,
    last_tx_seq: Arc<std::sync::atomic::AtomicU32>,
    last_tx_init: Arc<std::sync::atomic::AtomicBool>,
    last_rx_ack: Arc<std::sync::atomic::AtomicU32>,
    last_rx_init: Arc<std::sync::atomic::AtomicBool>,
    peer_acked_seq: Arc<std::sync::atomic::AtomicU32>,
    peer_acked_init: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl l2tunnel_raw_io::PacketIo for ChannelPacketIo {
    fn receive(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        match self.rx.try_recv() {
            Ok(pkt) => {
                if pkt.len() > output.len() {
                    return Ok(None);
                }
                if let Some(parsed) = parse_ipv4_tcp(&pkt) {
                    let syn_len = u32::from((parsed.flags & 0x02) != 0);
                    let next_ack = parsed
                        .seq
                        .wrapping_add(parsed.payload.len() as u32)
                        .wrapping_add(syn_len);
                    advance_seq_max(&self.last_rx_ack, &self.last_rx_init, next_ack);
                    if (parsed.flags & 0x10) != 0 {
                        advance_seq_max(&self.peer_acked_seq, &self.peer_acked_init, parsed.ack);
                    }
                }
                output[..pkt.len()].copy_from_slice(&pkt);
                Ok(Some(pkt.len()))
            }
            Err(_) => Ok(None),
        }
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if let Some(parsed) = parse_ipv4_tcp(packet) {
            let syn_len = u32::from((parsed.flags & 0x02) != 0);
            let next_seq = parsed
                .seq
                .wrapping_add(parsed.payload.len() as u32)
                .wrapping_add(syn_len);
            advance_seq_max(&self.last_tx_seq, &self.last_tx_init, next_seq);
        }
        let _ = self.raw_sock.send_to(packet, self.peer_v4)?;
        Ok(())
    }
}

/// Bind and spawn the multi-client Linux/Android Fake TCP (`raw-packet`) Hub server listener.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn spawn_raw_hub_listener(
    bind_addr: SocketAddr,
    mark: u32,
    tls_like_cover: bool,
    admission: Admission,
    server_tls: Arc<ServerTls>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let SocketAddr::V4(bind_v4) = bind_addr else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "raw-packet hub listener requires an IPv4 bind address",
        ));
    };
    let (raw_sock, actual_v4) = HubRawSocket::bind(bind_v4, mark)?;
    let raw_sock = Arc::new(raw_sock);
    let tls = server_tls;

    let task = tokio::spawn(async move {
        use std::collections::HashMap;
        use std::net::SocketAddrV4;
        use tokio::io::unix::AsyncFd;

        let Ok(async_fd) =
            AsyncFd::with_interest(Arc::clone(&raw_sock), tokio::io::Interest::READABLE)
        else {
            return;
        };
        let mut rx_buf = vec![0u8; 65_536];
        // Map client 4-tuple `(client_v4)` -> active ingress channel (handshake or packet phase).
        let mut peers: HashMap<SocketAddrV4, mpsc::Sender<Vec<u8>>> = HashMap::new();

        let mut clients = crate::hub::server::accepted::Connections::new(admission.timeout);
        loop {
            tokio::select! {
                _ = clients.tasks.join_next(), if !clients.tasks.is_empty() => { peers.retain(|_, tx| !tx.is_closed()); }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                ready = async_fd.readable() => {
                    let Ok(mut guard) = ready else {
                        break;
                    };
                    for _ in 0..64 {
                        match guard.get_inner().try_recv(&mut rx_buf) {
                            Ok(Some(n)) => {
                                let pkt = &rx_buf[..n];
                                let Some(parsed) = parse_ipv4_tcp(pkt) else {
                                    continue;
                                };
                                if parsed.dst.port() != actual_v4.port() {
                                    continue;
                                }
                                let dst_v4 = parsed.dst;
                                let client_v4 = parsed.src;
                                if let Some(tx) = peers.get(&client_v4) {
                                    if tx.try_send(pkt.to_vec()).is_err() && tx.is_closed() {
                                        peers.remove(&client_v4);
                                    } else {
                                        continue;
                                    }
                                }
                                // New client TCP SYN -> spawn handshake + Fake TCP packet phase!
                                if (parsed.flags & 0x02) != 0 && (parsed.flags & 0x10) == 0 {
                                    if peers.len() >= 1024 {
                                        peers.retain(|_, tx| !tx.is_closed());
                                    }
                                    if peers.len() >= 1024 {
                                        continue;
                                    }
                                    let Some(setup) = clients.accept(&shutdown) else { continue; };
                                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
                                    let _ = in_tx.try_send(pkt.to_vec());
                                    peers.insert(client_v4, in_tx);

                                    let sock_c = Arc::clone(&raw_sock);
                                    let tls_c = Arc::clone(&tls);
                                    let admission = admission.clone();
                                    clients.tasks.spawn(async move {
                                        let _ = handle_raw_client(
                                            sock_c,
                                            dst_v4,
                                            client_v4,
                                            in_rx,
                                            tls_like_cover,
                                            admission,
                                            tls_c,
                                            setup,
                                        )
                                        .await;
                                    });
                                }
                            }
                            Ok(None) => {
                                guard.clear_ready();
                                break;
                            }
                            Err(_) => {
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                }
            }
        }
        clients.drain().await;
    });

    Ok((SocketAddr::V4(actual_v4), task))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn spawn_raw_hub_listener(
    _bind_addr: SocketAddr,
    _mark: u32,
    _tls_like_cover: bool,
    _admission: Admission,
    _server_tls: Arc<ServerTls>,
    _shutdown: watch::Receiver<bool>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "raw-packet hub listener is only supported on Linux and Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
async fn handle_raw_client(
    raw_sock: Arc<HubRawSocket>,
    local_v4: std::net::SocketAddrV4,
    client_v4: std::net::SocketAddrV4,
    mut ingress_rx: mpsc::Receiver<Vec<u8>>,
    tls_like_cover: bool,
    admission: Admission,
    server_tls: Arc<ServerTls>,
    mut setup: crate::hub::server::accepted::Setup,
) -> io::Result<()> {
    use crate::hub::server::admission::{Stream, StreamLane};
    use crate::hub::{RegisteredLane, random_bytes, write_framed};
    use l2tunnel_auth::{SessionConfig, server_accept_io};
    use l2tunnel_core::ConfigDigest;
    use l2tunnel_handshake::SessionId;
    let mut admission = admission;
    let handshake_timeout = admission.timeout;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Route inbound packets to the TCP bootstrap bridge during handshake, then directly
    // to Fake TCP packet phase after S_CONF!
    let (hs_tx, hs_rx) = mpsc::channel::<Vec<u8>>(256);
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (phase_tx, phase_rx) = watch::channel(false);
    let mut helpers = tokio::task::JoinSet::new();
    helpers.spawn(async move {
        while let Some(pkt) = ingress_rx.recv().await {
            if *phase_rx.borrow() {
                if pkt_tx.try_send(pkt).is_err() && pkt_tx.is_closed() {
                    break;
                }
            } else {
                let _ = hs_tx.try_send(pkt);
            }
        }
    });

    let last_tx_seq = Arc::new(AtomicU32::new(1000));
    let last_tx_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let last_rx_ack = Arc::new(AtomicU32::new(1000));
    let last_rx_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_acked_seq = Arc::new(AtomicU32::new(1000));
    let peer_acked_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let idle_ms = u64::try_from(handshake_timeout.as_millis())
        .unwrap_or(15_000)
        .max(4_000);
    let observed_route_mtu = l2tunnel_platform_linux::probe_ipv4_route_mtu(client_v4).ok();
    let bootstrap_mtu =
        observed_route_mtu.map_or(1400, |m| 1400_usize.min(usize::from(m)).max(576));
    if let Some(mtu) = observed_route_mtu {
        admission.clamp_path_mtu(mtu);
    }
    let tcp_cfg = l2tunnel_raw_tcp::Config {
        local: local_v4,
        peer: client_v4,
        mtu: bootstrap_mtu,
        send_bytes: 65_535,
        // Advertise a 2 MiB bootstrap receive buffer so RFC 7323 window scaling
        // (wscale > 0) is negotiated on SYN/SYN-ACK before transitioning to Fake
        // TCP packet phase; this prevents stateful NATs from dropping bursts past
        // a single unscaled 65,535-byte TCP window. Freed once bootstrap completes.
        receive_bytes: 2_097_152,
        packet_slots: 64,
        random_seed: u64::from_be_bytes(random_bytes::<8>()?).max(1),
        ack_delay_millis: 0,
        keepalive_millis: (idle_ms / 4).max(500),
        idle_timeout_millis: idle_ms,
    };
    let io_adapter = ChannelPacketIo {
        rx: hs_rx,
        raw_sock: Arc::clone(&raw_sock),
        peer_v4: client_v4,
        last_tx_seq: Arc::clone(&last_tx_seq),
        last_tx_init: Arc::clone(&last_tx_init),
        last_rx_ack: Arc::clone(&last_rx_ack),
        last_rx_init: Arc::clone(&last_rx_init),
        peer_acked_seq: Arc::clone(&peer_acked_seq),
        peer_acked_init: Arc::clone(&peer_acked_init),
    };
    let (stream, driver) =
        l2tunnel_raw_io::bridge(tcp_cfg, l2tunnel_raw_tcp::Role::Server, io_adapter)?;
    let driver_task = helpers.spawn(async move {
        // Both temporary streams share the measured bootstrap policy. The
        // initial SYN timer and the paired setup deadline remain unchanged.
        let _ = driver.with_bootstrap_rto_floor().run().await;
    });

    let cur_allowlist = admission.allowlist()?;
    let session_cfg = SessionConfig {
        layer: admission.mode.packet_layer(),
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = setup
        .wait(server_accept_io(
            stream,
            &server_tls,
            &cur_allowlist,
            session_cfg,
            handshake_timeout,
        ))
        .await?
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let tls_member = tls_io.info().member;
    let session_id = SessionId(tls_io.info().session_id);

    let StreamLane {
        pipeline,
        crypto,
        vport,
        registered:
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        confirmation,
    } = setup
        .wait(admission.stream(
            &mut tls_io,
            Stream::Raw,
            tls_member,
            session_id,
            SocketAddr::V4(client_v4),
        ))
        .await??;
    let pre_sconf_seq = last_tx_seq.load(Ordering::Relaxed);
    setup
        .wait(write_framed(&mut tls_io, confirmation.bytes()))
        .await??;
    // Keep the userspace TCP engine alive until S_CONF is transmitted and
    // acknowledged by the peer so dropped S_CONF segments retransmit cleanly
    // on lossy links before switching the 5-tuple to packet phase.
    let mut shutdown = setup.established();
    let ack_deadline = tokio::time::Instant::now() + handshake_timeout.min(Duration::from_secs(4));
    loop {
        let tx_seq = last_tx_seq.load(Ordering::Relaxed);
        let sent_sconf = last_tx_init.load(Ordering::Relaxed) && seq_gt(tx_seq, pre_sconf_seq);
        let peer_ack = peer_acked_seq.load(Ordering::Relaxed);
        if (sent_sconf && peer_acked_init.load(Ordering::Relaxed) && seq_ge(peer_ack, tx_seq))
            || tokio::time::Instant::now() >= ack_deadline
        {
            break;
        }
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
    let _ = phase_tx.send(true);
    driver_task.abort();
    drop(tls_io);

    let seq = last_tx_seq.load(Ordering::Relaxed);
    let ack = last_rx_ack.load(Ordering::Relaxed);
    guard.confirmed(None);
    let deliver = vport.server_delivery(guard.key, admission.fabric_tx.clone(), None);
    let send_sock = Arc::clone(&raw_sock);
    session_runner::run_fake_tcp_packet_session(
        local_v4,
        client_v4,
        seq,
        ack,
        tls_like_cover,
        pipeline,
        crypto,
        vport,
        pkt_rx,
        move |pkt| send_sock.send_to(pkt, client_v4).map(|_| ()),
        deliver,
        telemetry,
        None,
        shutdown,
        Some(cancel_rx),
        None,
    )
    .await;

    helpers.shutdown().await;
    drop(guard);
    Ok(())
}

/// Connect a Linux/Android Hub client using Fake TCP (`raw-packet`): real 3-way TCP + TLS 1.3
/// (`--sni`, `--server-pin`) + Noise v2 handshake on the exact 5-tuple, followed by
/// ACK-independent Fake TCP packet phase with full `HubSessionPipeline` (Swift FEC/ARQ/LZ4/MTU/control).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) async fn connect_hub_raw_packet(
    mut setup: ClientSetup,
    remote: SocketAddr,
    tls: ClientTls,
    server_name: &str,
    tls_like_cover: bool,
    mark: u32,
) -> io::Result<HubClient> {
    use l2tunnel_handshake::SessionId;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::unix::AsyncFd;

    let SocketAddr::V4(remote_v4) = remote else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "raw-packet hub client requires an IPv4 remote address",
        ));
    };
    // Resolve local IPv4 source address and cached kernel IP_MTU toward `remote_v4`
    // via a local connected UDP route lookup (emits zero packets).
    let route_probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    route_probe.connect(remote_v4)?;
    let observed_route_mtu = {
        use std::os::fd::AsFd;
        l2tunnel_platform_linux::query_socket_ip_mtu(route_probe.as_fd()).ok()
    };
    let local_ip = match route_probe.local_addr()? {
        SocketAddr::V4(v4) => *v4.ip(),
        SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    drop(route_probe);

    let (raw_sock, local_v4) = HubRawSocket::bind(SocketAddrV4::new(local_ip, 0), mark)?;
    if let Some(cb) = &setup.protector {
        cb(raw_sock.as_fd())?;
    }
    let address_bound = raw_sock.bind_client_address(local_ip);
    let raw_sock = Arc::new(raw_sock);

    let (hs_tx, hs_rx) = mpsc::channel::<Vec<u8>>(256);
    use super::raw_ingress::{RawIngress, RawSessionPacket, RawSocketStats};
    let ingress = RawIngress::default();
    let reader = ingress.clone();
    let (pkt_tx, pkt_rx) = mpsc::channel::<RawSessionPacket>(1024);
    let (phase_tx, phase_rx) = watch::channel(false);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let rx_sock = Arc::clone(&raw_sock);
    let mut rx_shutdown = shutdown_rx.clone();
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let Ok(async_fd) = AsyncFd::with_interest(rx_sock, tokio::io::Interest::READABLE) else {
            return;
        };
        let mut stats = RawSocketStats {
            address_bound,
            ..RawSocketStats::default()
        };
        let mut rx_buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                changed = rx_shutdown.changed() => {
                    if changed.is_err() || *rx_shutdown.borrow() {
                        break;
                    }
                }
                ready = async_fd.readable() => {
                    let Ok(mut guard) = ready else {
                        break;
                    };
                    for _ in 0..64 {
                        match guard.get_inner().try_recv(&mut rx_buf) {
                            Ok(Some(n)) => {
                                let pkt = &rx_buf[..n];
                                let active = *phase_rx.borrow();
                                if active {
                                    stats.received = stats.received.saturating_add(1);
                                }
                                let Some(parsed) = parse_ipv4_tcp(pkt) else {
                                    if active {
                                        stats.malformed = stats.malformed.saturating_add(1);
                                    }
                                    continue;
                                };
                                if parsed.src != remote_v4 || parsed.dst != local_v4 {
                                    if active {
                                        stats.unmatched = stats.unmatched.saturating_add(1);
                                    }
                                    continue;
                                }
                                if !active {
                                    let _ = hs_tx.try_send(pkt.to_vec());
                                    continue;
                                }
                                // Packet mode never opens bare ACKs. The bootstrap
                                // engine above still receives every matching packet.
                                if parsed.payload.is_empty() {
                                    stats.empty = stats.empty.saturating_add(1);
                                    continue;
                                }
                                if !stats.admit(&pkt_tx, &mut rx_shutdown, pkt, &reader).await {
                                    return;
                                }
                            }
                            Ok(None) => {
                                guard.clear_ready();
                                break;
                            }
                            Err(_) => {
                                stats.errors = stats.errors.saturating_add(1);
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                    reader.publish_socket(stats);
                    // AsyncFd can remain ready for many consecutive 64-packet turns.
                    // Let the consumer and device run before the FIFO fills.
                    if pkt_tx.capacity() < pkt_tx.max_capacity() / 2 {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    });

    let last_tx_seq = Arc::new(AtomicU32::new(1000));
    let last_tx_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let last_rx_ack = Arc::new(AtomicU32::new(1000));
    let last_rx_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_acked_seq = Arc::new(AtomicU32::new(1000));
    let peer_acked_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handshake_timeout = setup.budget.remaining()?;
    let idle_ms = u64::try_from(handshake_timeout.as_millis())
        .unwrap_or(15_000)
        .max(4_000);
    let bootstrap_mtu =
        observed_route_mtu.map_or(1400, |m| 1400_usize.min(usize::from(m)).max(576));
    let tcp_cfg = l2tunnel_raw_tcp::Config {
        local: local_v4,
        peer: remote_v4,
        mtu: bootstrap_mtu,
        send_bytes: 65_535,
        receive_bytes: CLIENT_BOOTSTRAP_RX_BYTES,
        packet_slots: 64,
        random_seed: u64::from_be_bytes(crate::hub::random_bytes::<8>()?).max(1),
        ack_delay_millis: 0,
        keepalive_millis: (idle_ms / 4).max(500),
        idle_timeout_millis: idle_ms,
    };
    let io_adapter = ChannelPacketIo {
        rx: hs_rx,
        raw_sock: Arc::clone(&raw_sock),
        peer_v4: remote_v4,
        last_tx_seq: Arc::clone(&last_tx_seq),
        last_tx_init: Arc::clone(&last_tx_init),
        last_rx_ack: Arc::clone(&last_rx_ack),
        last_rx_init: Arc::clone(&last_rx_init),
        peer_acked_seq: Arc::clone(&peer_acked_seq),
        peer_acked_init: Arc::clone(&peer_acked_init),
    };
    let (stream, driver) =
        l2tunnel_raw_io::bridge(tcp_cfg, l2tunnel_raw_tcp::Role::Client, io_adapter)?;
    let driver_task = workers.spawn(async move {
        // A lost client flight can consume the same shared setup deadline
        // as a lost server flight. This driver retires at packet handoff.
        let _ = driver.with_bootstrap_rto_floor().run().await;
    });

    setup.clamp_mtu(observed_route_mtu);
    let mut tls_io = setup.authenticate(stream, &tls, server_name).await?;
    let session_id = SessionId(tls_io.info().session_id);
    let established = setup.stream(&mut tls_io, session_id).await?;

    // Allow the userspace TCP engine to flush its ACK of S_CONF, then emit one
    // redundant RFC 793 bare ACK on entry to packet phase so lossy links still
    // transition the server promptly without waiting on a retransmit timeout.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let _ = phase_tx.send(true);
    driver_task.abort();
    drop(tls_io);

    let seq = last_tx_seq.load(Ordering::Relaxed);
    let ack = last_rx_ack.load(Ordering::Relaxed);
    let mut handoff_ack = Vec::with_capacity(40);
    if encode_fake_tcp_ack(local_v4, remote_v4, 1, seq, ack, &mut handoff_ack).is_ok() {
        let _ = raw_sock.send_to(&handoff_ack, remote_v4);
    }
    let send_sock = Arc::clone(&raw_sock);
    established.launch_with_shutdown((shutdown_tx, shutdown_rx), move |lane| async move {
        lane.telemetry.attach_raw_ingress(ingress);
        let deliver = lane.vport.client_delivery();
        session_runner::run_raw_session(
            local_v4,
            remote_v4,
            seq,
            ack,
            tls_like_cover,
            lane.pipeline,
            lane.crypto,
            lane.vport,
            pkt_rx,
            move |pkt| send_sock.send_to(pkt, remote_v4).map(|_| ()),
            deliver,
            lane.telemetry,
            Some(lane.commands),
            lane.shutdown,
            None,
            None,
        )
        .await;
        workers.shutdown().await;
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) async fn connect_hub_raw_packet(
    _setup: ClientSetup,
    _remote: SocketAddr,
    _tls: ClientTls,
    _server_name: &str,
    _tls_like_cover: bool,
    _mark: u32,
) -> io::Result<HubClient> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "raw-packet hub client is only supported on Linux and Android",
    ))
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::{advance_seq_max, seq_ge, seq_gt};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    #[test]
    fn wrapping_sequence_tracker_ignores_retransmits_across_u32_wrap() {
        let slot = AtomicU32::new(0);
        let init = AtomicBool::new(false);

        advance_seq_max(&slot, &init, u32::MAX - 10);
        assert!(init.load(Ordering::Relaxed));
        assert_eq!(slot.load(Ordering::Relaxed), u32::MAX - 10);

        // Older retransmit must not rewind tracked high-water mark.
        advance_seq_max(&slot, &init, u32::MAX - 500);
        assert_eq!(slot.load(Ordering::Relaxed), u32::MAX - 10);

        // Wrapped forward segment advances past u32::MAX cleanly.
        advance_seq_max(&slot, &init, 42);
        assert_eq!(slot.load(Ordering::Relaxed), 42);
        assert!(seq_gt(42, u32::MAX - 10));
        assert!(seq_ge(42, 42));
        assert!(!seq_gt(u32::MAX - 10, 42));

        // Stale pre-wrap retransmit stays ignored.
        advance_seq_max(&slot, &init, u32::MAX - 2);
        assert_eq!(slot.load(Ordering::Relaxed), 42);
    }
}
