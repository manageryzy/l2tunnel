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
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::session_pipeline::{HubDataCrypto, HubSessionPipeline};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::session_runner::{self, HubClientCommand, SharedPeerTelemetry};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::virtual_port::virtual_port_pair;
use crate::hub::{
    FabricCommand, HubClient, MaybeProtector, PeerCancelMap, PeerTelemetryMap, SharedAllowlist,
    SharedPeerPsks, SharedRegistry,
};
use l2tunnel_auth::{ClientTls, ServerTls};
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::{PeerKey, Profile as NoiseProfile};
use l2tunnel_hub::{HubClientOffer, HubServerTransportPolicy, SessionTable};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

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
#[allow(clippy::too_many_arguments)]
pub fn spawn_raw_hub_listener(
    bind_addr: SocketAddr,
    mark: u32,
    tls_like_cover: bool,
    mode: crate::hub::HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<ServerTls>,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    allowlist: SharedAllowlist,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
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

        loop {
            tokio::select! {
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
                                        continue;
                                    }
                                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
                                    let _ = in_tx.try_send(pkt.to_vec());
                                    peers.insert(client_v4, in_tx);

                                    let sock_c = Arc::clone(&raw_sock);
                                    let tls_c = Arc::clone(&tls);
                                    let reg_c = Arc::clone(&registry);
                                    let psks_c = Arc::clone(&peer_psks);
                                    let al_c = Arc::clone(&allowlist);
                                    let sec_c = Arc::clone(&server_secret);
                                    let sess_c = Arc::clone(&sessions);
                                    let cancels_c = Arc::clone(&peer_cancels);
                                    let telem_c = Arc::clone(&peer_telemetry);
                                    let ftx_c = fabric_tx.clone();
                                    let sd_c = shutdown.clone();
                                    tokio::spawn(async move {
                                        let _ = handle_raw_client(
                                            sock_c,
                                            dst_v4,
                                            client_v4,
                                            in_rx,
                                            tls_like_cover,
                                            mode,
                                            noise_profile,
                                            transport_policy,
                                            tls_c,
                                            al_c,
                                            sec_c,
                                            reg_c,
                                            psks_c,
                                            sess_c,
                                            cancels_c,
                                            telem_c,
                                            ftx_c,
                                            handshake_timeout,
                                            sd_c,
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
    });

    Ok((SocketAddr::V4(actual_v4), task))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(clippy::too_many_arguments)]
pub fn spawn_raw_hub_listener(
    _bind_addr: SocketAddr,
    _mark: u32,
    _tls_like_cover: bool,
    _mode: crate::hub::HubFabricMode,
    _noise_profile: NoiseProfile,
    _transport_policy: HubServerTransportPolicy,
    _server_tls: Arc<ServerTls>,
    _server_secret: Arc<Zeroizing<[u8; 32]>>,
    _registry: SharedRegistry,
    _peer_psks: SharedPeerPsks,
    _allowlist: SharedAllowlist,
    _sessions: Arc<Mutex<SessionTable>>,
    _peer_cancels: PeerCancelMap,
    _peer_telemetry: PeerTelemetryMap,
    _fabric_tx: mpsc::Sender<FabricCommand>,
    _handshake_timeout: Duration,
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
    mode: crate::hub::HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<ServerTls>,
    allowlist: SharedAllowlist,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    use crate::hub::{
        HUB_PORT_QUEUE_CAPACITY, finish_server_lane_cleanup, make_assigned_debug_info,
        policy_digest_from_metadata, random_bytes, read_framed, register_peer_cancel_lane,
        register_peer_telemetry_lane, write_framed,
    };
    use l2tunnel_auth::{SessionConfig, server_accept_io};
    use l2tunnel_core::ConfigDigest;
    use l2tunnel_handshake::hub::{HubBinding, HubConfig, HubResponder, PeerAdmission};
    use l2tunnel_handshake::{LocalSecret, MAX_INITIATION_BYTES, Psk, SessionId, Time};
    use l2tunnel_hub::{
        ActiveCarrier, HUB_CLIENT_OFFER_BYTES, HUB_CLIENT_OFFER_V2_BYTES, HubLaneTransportChannel,
        HubNegotiatedProfile, HubPeerId, HubProtectionSuite, NoiseKey, SessionCid, SessionSsrc,
    };
    use ring::rand::SystemRandom;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Route inbound packets to the TCP bootstrap bridge during handshake, then directly
    // to Fake TCP packet phase after S_CONF!
    let (hs_tx, hs_rx) = mpsc::channel::<Vec<u8>>(256);
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (phase_tx, phase_rx) = watch::channel(false);
    let forwarder = tokio::spawn(async move {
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
    let mut effective_policy = transport_policy;
    if let Some(mtu) = observed_route_mtu {
        effective_policy.max_path_mtu = effective_policy
            .max_path_mtu
            .min(mtu)
            .max(l2tunnel_hub::MIN_HUB_MTU);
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
    let driver_task = tokio::spawn(async move {
        let _ = driver.run().await;
    });

    let cur_allowlist = allowlist
        .read()
        .map_err(|_| io::Error::other("allowlist lock poisoned"))?
        .clone();
    let session_cfg = SessionConfig {
        layer: mode.packet_layer(),
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = server_accept_io(
        stream,
        &server_tls,
        &cur_allowlist,
        session_cfg,
        handshake_timeout,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let tls_member = tls_io.info().member;
    let session_id = SessionId(tls_io.info().session_id);

    let m1 = read_framed(&mut tls_io, MAX_INITIATION_BYTES + 64).await?;
    let now_micros = 100u64;
    let deadline = Time(
        now_micros
            .saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x99; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = crate::hub::RingEntropy(SystemRandom::new());
    let mut responder = HubResponder::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(**server_secret)),
        Time(now_micros),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
    let ssrc = SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1));
    let mut resolved_peer: Option<HubPeerId> = None;
    let mut negotiated: Option<HubNegotiatedProfile> = None;
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, init_payload| {
            let offer = if init_payload.is_empty() {
                None
            } else if init_payload.len() == HUB_CLIENT_OFFER_BYTES
                || init_payload.len() == HUB_CLIENT_OFFER_V2_BYTES
            {
                Some(HubClientOffer::decode(init_payload).ok()?)
            } else {
                return None;
            };
            let reg = registry.read().ok()?;
            let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
            if !reg.verify_member_binding(record.id, tls_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let psks_guard = peer_psks.read().ok()?;
                let raw = psks_guard.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let neg = if let Some(ref cli_offer) = offer {
                Some(HubNegotiatedProfile::negotiate(
                    Some(cli_offer),
                    &effective_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::RawPacket,
                    None,
                )?)
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc, neg);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
            negotiated = neg;
            Some(PeerAdmission {
                psk,
                policy_digest,
                response_metadata: meta,
            })
        })
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;

    let peer_id = resolved_peer
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown peer"))?;
    let mut m2_buf = [0u8; 512];
    let f2 = responder
        .write_response(Time(now_micros + 2), &mut m2_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut tls_io, 256).await?;
    responder
        .read_confirmation(Time(now_micros + 3), &c_conf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let mut s_conf_buf = [0u8; 256];
    let fs = responder
        .write_confirmation(Time(now_micros + 4), &mut s_conf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let est = responder
        .finish_with_confirmation(Time(now_micros + 5))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let record = registry
        .read()
        .ok()
        .and_then(|r| r.get(peer_id).cloned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(
        mode.packet_layer(),
        negotiated,
        0,
        false,
        record.quotas.max_bps,
    )?;
    let lane_role = pipeline.lane_role();
    let lane_id = lane_role.lane_id();
    let port_cap = record
        .quotas
        .max_port_queue_packets
        .max(HUB_PORT_QUEUE_CAPACITY)
        .clamp(64, 4096);
    let (vport, handle) = virtual_port_pair(mode.packet_layer(), port_cap)?;
    let port_sender = handle.sender_clone();

    let (active_sess, displaced, keep_companion) = {
        let mut guard = sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?;
        let (sess, disp) = guard
            .activate_lane(
                peer_id,
                lane_role,
                cid,
                ssrc,
                ActiveCarrier::RawPacket,
                HubLaneTransportChannel::for_negotiated(
                    ActiveCarrier::RawPacket,
                    negotiated.as_ref(),
                ),
                SocketAddr::V4(client_v4),
                now_micros,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let companion = guard.peer_lanes(peer_id).len() > 1;
        (sess, disp, companion)
    };
    let cancel_rx = register_peer_cancel_lane(
        &peer_cancels,
        peer_id,
        lane_id,
        active_sess.generation,
        &displaced,
    );
    let telemetry = SharedPeerTelemetry::new(negotiated);
    register_peer_telemetry_lane(
        &peer_telemetry,
        peer_id,
        lane_id,
        active_sess.generation,
        telemetry.clone(),
        &displaced,
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClientLane {
            record: Box::new(record),
            lane_role,
            port_sender: lane_role.carries_downlink_data().then_some(port_sender),
            keep_companion,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;
    let pre_sconf_seq = last_tx_seq.load(Ordering::Relaxed);
    write_framed(&mut tls_io, &s_conf_buf[..fs.bytes]).await?;
    // Keep the userspace TCP engine alive until S_CONF is transmitted and
    // acknowledged by the peer so dropped S_CONF segments retransmit cleanly
    // on lossy links before switching the 5-tuple to packet phase.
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
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = phase_tx.send(true);
    driver_task.abort();
    drop(tls_io);

    let seq = last_tx_seq.load(Ordering::Relaxed);
    let ack = last_rx_ack.load(Ordering::Relaxed);
    let deliver_ftx = fabric_tx.clone();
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
        move |packet| {
            let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
        },
        telemetry,
        None,
        shutdown,
        Some(cancel_rx),
        None,
    )
    .await;

    forwarder.abort();
    finish_server_lane_cleanup(
        &sessions,
        &peer_cancels,
        &peer_telemetry,
        &fabric_tx,
        peer_id,
        lane_id,
        active_sess.generation,
    )
    .await;
    Ok(())
}

/// Connect a Linux/Android Hub client using Fake TCP (`raw-packet`): real 3-way TCP + TLS 1.3
/// (`--sni`, `--server-pin`) + Noise v2 handshake on the exact 5-tuple, followed by
/// ACK-independent Fake TCP packet phase with full `HubSessionPipeline` (Swift FEC/ARQ/LZ4/MTU/control).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub async fn connect_hub_raw_packet(
    layer: PacketLayer,
    remote: SocketAddr,
    tls: ClientTls,
    server_name: &str,
    tls_like_cover: bool,
    mark: u32,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    use crate::hub::{policy_digest_from_metadata, read_framed, write_framed};
    use l2tunnel_auth::{MemberKey, SessionConfig, client_connect_io};
    use l2tunnel_core::ConfigDigest;
    use l2tunnel_handshake::hub::{HubBinding, HubConfig, HubInitiator};
    use l2tunnel_handshake::{LocalSecret, MAX_INITIATION_BYTES, Psk, SessionId, Time};
    use l2tunnel_hub::{AssignedDebugInfo, HubProtectionSuite};
    use ring::rand::SystemRandom;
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
    if let Some(cb) = &protector {
        cb(raw_sock.as_fd())?;
    }
    let raw_sock = Arc::new(raw_sock);

    let (hs_tx, hs_rx) = mpsc::channel::<Vec<u8>>(256);
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (phase_tx, phase_rx) = watch::channel(false);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let rx_sock = Arc::clone(&raw_sock);
    let mut rx_shutdown = shutdown_rx.clone();
    let reader_task = tokio::spawn(async move {
        let Ok(async_fd) = AsyncFd::with_interest(rx_sock, tokio::io::Interest::READABLE) else {
            return;
        };
        let mut rx_buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                _ = rx_shutdown.changed() => {
                    if *rx_shutdown.borrow() {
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
                                if parsed.src != remote_v4 || parsed.dst != local_v4 {
                                    continue;
                                }
                                if *phase_rx.borrow() {
                                    let _ = pkt_tx.try_send(pkt.to_vec());
                                } else {
                                    let _ = hs_tx.try_send(pkt.to_vec());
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
    let bootstrap_mtu =
        observed_route_mtu.map_or(1400, |m| 1400_usize.min(usize::from(m)).max(576));
    let tcp_cfg = l2tunnel_raw_tcp::Config {
        local: local_v4,
        peer: remote_v4,
        mtu: bootstrap_mtu,
        send_bytes: 65_535,
        // Advertise a 2 MiB bootstrap receive buffer so RFC 7323 window scaling
        // (wscale > 0) is negotiated on SYN/SYN-ACK before transitioning to Fake
        // TCP packet phase; this prevents stateful NATs from dropping bursts past
        // a single unscaled 65,535-byte TCP window. Freed once bootstrap completes.
        receive_bytes: 2_097_152,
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
    let driver_task = tokio::spawn(async move {
        let _ = driver.run().await;
    });

    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = client_connect_io(
        stream,
        &tls,
        server_name,
        &member,
        session_cfg,
        handshake_timeout,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let session_id = SessionId(tls_io.info().session_id);

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x99; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = crate::hub::RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    if let Some(mut offer) = transport_offer {
        if let Some(mtu) = observed_route_mtu {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
        let encoded = offer.encode().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        initiator
            .set_initiation_payload(&encoded)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut tls_io, 512).await?;
    initiator
        .read_response(Time(120), &m2)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let assigned = AssignedDebugInfo::decode(initiator.response_metadata())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut tls_io, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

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
    let (vport, port_handle) = virtual_port_pair(layer, crate::hub::HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let send_sock = Arc::clone(&raw_sock);

    let task = tokio::spawn(async move {
        session_runner::run_fake_tcp_packet_session(
            local_v4,
            remote_v4,
            seq,
            ack,
            tls_like_cover,
            pipeline,
            crypto,
            vport,
            pkt_rx,
            move |pkt| send_sock.send_to(pkt, remote_v4).map(|_| ()),
            move |packet| {
                let _ = to_fabric.try_send(packet);
            },
            task_telemetry,
            Some(cmd_rx),
            shutdown_rx,
            None,
            None,
        )
        .await;
        reader_task.abort();
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        l2tunnel_hub::ActiveCarrier::RawPacket,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(clippy::too_many_arguments)]
pub async fn connect_hub_raw_packet(
    _layer: PacketLayer,
    _remote: SocketAddr,
    _tls: ClientTls,
    _server_name: &str,
    _tls_like_cover: bool,
    _mark: u32,
    _noise_profile: NoiseProfile,
    _client_noise_secret: Zeroizing<[u8; 32]>,
    _server_noise_public: PeerKey,
    _psk: Option<Zeroizing<[u8; 32]>>,
    _member_pkcs8: Zeroizing<Vec<u8>>,
    _handshake_timeout: Duration,
    _transport_offer: Option<HubClientOffer>,
    _protector: MaybeProtector,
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
