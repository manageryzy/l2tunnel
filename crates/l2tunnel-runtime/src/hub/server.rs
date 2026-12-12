//! Server startup, listener supervision, live membership and shutdown.

use super::*;

mod obfs;
mod streams;
mod udp;

use obfs::run_udp_obfs_demux_loop;
use streams::{handle_https_client, handle_quic_client, handle_tcp_client};
use udp::run_udp_demux_loop;

#[derive(Clone)]
struct UdpPeerHandle {
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    cid: SessionCid,
    ssrc: SessionSsrc,
    ovpn_pid: u32,
    ingress_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

struct PendingOpenVpnHandshake {
    responder: HubResponder,
    session_id: SessionId,
    peer_id: HubPeerId,
    cid: SessionCid,
    ssrc: SessionSsrc,
    ovpn_pid: u32,
    server_sid: [u8; 8],
    client_sid: [u8; 8],
    remote_addr: SocketAddr,
    negotiated: Option<HubNegotiatedProfile>,
    m1_digest: [u8; 32],
    m2_wire: Vec<u8>,
    created: Instant,
}

struct PendingUdpHandshake {
    responder: HubResponder,
    session_id: SessionId,
    peer_id: HubPeerId,
    appearance: Appearance,
    cid: SessionCid,
    ssrc: SessionSsrc,
    client_cid: u64,
    remote_addr: SocketAddr,
    negotiated: Option<HubNegotiatedProfile>,
    m1_digest: [u8; 32],
    m2_wire: Vec<u8>,
    created: Instant,
}

/// Bounded confirmation replay entry retained after `C_CONF` activates a session,
/// so a lost `S_CONF` can be retransmitted idempotently without creating a second session.
struct CompletedUdpConfirmation {
    c_conf_digest: [u8; 32],
    s_conf_wire: Vec<u8>,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
    remote_addr: SocketAddr,
    created: Instant,
}

/// The unique owner, independent of cloned API handles. Dropping a join
/// handle alone detaches it, and a closed watch with a false last value
/// cannot signal the runners to leave their event loops.
struct ShutdownOnDrop(watch::Sender<bool>);

impl ShutdownOnDrop {
    fn request(&self) {
        let _ = self.0.send(true);
    }
}

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.request();
    }
}

/// Running multi-client hub server handle.
pub struct HubServer {
    mode: HubFabricMode,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    quic_addr: Option<SocketAddr>,
    raw_addr: Option<SocketAddr>,
    udp_obfs_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    allowlist: SharedAllowlist,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    shutdown: ShutdownOnDrop,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl HubServer {
    /// Start a multi-client hub server owning `fabric` and all configured mixed-carrier listeners.
    pub async fn start(config: HubServerConfig, mut fabric: HubFabric) -> io::Result<Self> {
        if config.udp_bind.is_none()
            && config.tcp_bind.is_none()
            && config.quic_bind.is_none()
            && config.raw_bind.is_none()
            && config.udp_obfs_bind.is_none()
            && config.https_bind.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hub server requires at least one of udp_bind, tcp_bind, quic_bind, raw_bind, udp_obfs_bind, or https_bind",
            ));
        }
        if config.udp_obfs_bind.is_some() && config.udp_obfs_key.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_obfs_bind requires udp_obfs_key",
            ));
        }
        if config.https_bind.is_some() && config.https_server_tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "https_bind requires https_server_tls credentials",
            ));
        }
        if (config.tcp_bind.is_some() || config.raw_bind.is_some()) && config.server_tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp_bind and raw_bind require server_tls credentials",
            ));
        }
        if config.quic_bind.is_some() && config.quic_server_config.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quic_bind requires quic_server_config credentials",
            ));
        }
        if fabric.mode() != config.mode {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fabric mode disagrees with HubServerConfig.mode",
            ));
        }

        let sessions = Arc::new(Mutex::new(
            SessionTable::new(config.max_sessions)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
        ));
        let peer_cancels: PeerCancelMap = Arc::new(Mutex::new(BTreeMap::new()));
        let peer_telemetry: PeerTelemetryMap = Arc::new(Mutex::new(BTreeMap::new()));
        let udp_stats = Arc::new(HubUdpStats::default());
        let initial_allowlist = rebuild_allowlist(&config.registry)?;
        let registry: SharedRegistry = Arc::new(RwLock::new(config.registry));
        let peer_psks: SharedPeerPsks = Arc::new(RwLock::new(config.peer_psks));
        let allowlist: SharedAllowlist = Arc::new(RwLock::new(initial_allowlist));
        let server_secret = Arc::new(config.server_noise_secret);
        let server_pub = LocalSecret::new(Zeroizing::new(**server_secret)).public_key();
        let transport_policy = config.transport_policy;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (fabric_tx, mut fabric_rx) = mpsc::channel::<FabricCommand>(8192);

        // Arm cleanup before any listener is spawned. A later bind error
        // or cancelled startup must release already running owners.
        let shutdown = ShutdownOnDrop(shutdown_tx);
        let mut tasks = Vec::new();

        // 1. Spawn the fabric owner loop (fair batch draining + immediate host-uplink polling,
        // eliminating both upload->download ACK starvation and the old 1 ms latency penalty!).
        let mut fab_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_micros(200));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut cmd_batch: Vec<FabricCommand> = Vec::with_capacity(128);
            loop {
                tokio::select! {
                    _ = fab_shutdown.changed() => {
                        if *fab_shutdown.borrow() {
                            break;
                        }
                    }
                    n = fabric_rx.recv_many(&mut cmd_batch, 128) => {
                        if n == 0 {
                            break;
                        }
                        for cmd in cmd_batch.drain(..) {
                            match cmd {
                                FabricCommand::AttachClientLane {
                                    record,
                                    lane_role,
                                    port_sender,
                                    keep_companion,
                                    ready,
                                } => {
                                    let _ = fabric.attach_client_lane(
                                        &record,
                                        lane_role,
                                        port_sender,
                                        keep_companion,
                                    );
                                    let _ = ready.send(());
                                }
                                FabricCommand::DetachClientDownlink { peer_id } => {
                                    fabric.detach_client_downlink(peer_id);
                                }
                                FabricCommand::DetachClient { peer_id } => {
                                    fabric.detach_client(peer_id);
                                }
                                FabricCommand::ClientPacket { peer_id, packet } => {
                                    fabric.handle_client_packet(peer_id, &packet);
                                }
                                FabricCommand::UnquarantinePort { domain, peer_id, reply } => {
                                    let _ = reply.send(fabric.unquarantine_client(domain, peer_id));
                                }
                                FabricCommand::Snapshot { reply } => {
                                    let _ = reply.send(fabric.stats_snapshot());
                                }
                            }
                        }
                        // Immediately service host TAP/TUN/VXLAN uplinks after every ingress batch
                        // so return traffic / TCP ACKs are never starved under heavy upload!
                        if fabric.has_host_uplinks() {
                            for _ in 0..4 {
                                if fabric.poll_host_uplinks(512) < 512 {
                                    break;
                                }
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if fabric.has_host_uplinks() {
                            for _ in 0..4 {
                                if fabric.poll_host_uplinks(512) < 512 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }));

        // 2. Spawn shared UDP demux listener with enlarged kernel socket buffers (`SO_RCVBUFFORCE`).
        let udp_addr = if let Some(bind_addr) = config.udp_bind {
            let socket = UdpSocket::bind(bind_addr).await?;
            tune_udp_socket_buffers(&socket, HUB_SERVER_UDP_RCVBUF, HUB_SERVER_UDP_SNDBUF);
            let socket = Arc::new(socket);
            let actual = socket.local_addr()?;
            let udp_sessions = Arc::clone(&sessions);
            let udp_cancels = Arc::clone(&peer_cancels);
            let udp_telemetry = Arc::clone(&peer_telemetry);
            let udp_stats_ref = Arc::clone(&udp_stats);
            let udp_registry = Arc::clone(&registry);
            let udp_psks = Arc::clone(&peer_psks);
            let udp_secret = Arc::clone(&server_secret);
            let udp_fabric_tx = fabric_tx.clone();
            let udp_mode = config.mode;
            let udp_profile = config.noise_profile;
            let udp_timeout = config.handshake_timeout;
            let udp_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_udp_demux_loop(
                    socket,
                    udp_mode,
                    udp_profile,
                    transport_policy,
                    udp_secret,
                    server_pub,
                    udp_registry,
                    udp_psks,
                    udp_sessions,
                    udp_cancels,
                    udp_telemetry,
                    udp_stats_ref,
                    udp_fabric_tx,
                    udp_timeout,
                    udp_shutdown,
                )
                .await;
            }));
            Some(actual)
        } else {
            None
        };

        // 3. Spawn concurrent TCP/TLS 1.3 listener (`TCP_NODELAY`, `TCP_NOTSENT_LOWAT`, coalesced batching).
        let shared_server_tls = config.server_tls.map(Arc::new);
        let tcp_addr = if let Some(bind_addr) = config.tcp_bind {
            let listener = TcpListener::bind(bind_addr).await?;
            let actual = listener.local_addr()?;
            let Some(tls) = shared_server_tls.as_ref().map(Arc::clone) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing server_tls",
                ));
            };
            let tcp_sessions = Arc::clone(&sessions);
            let tcp_cancels = Arc::clone(&peer_cancels);
            let tcp_telemetry = Arc::clone(&peer_telemetry);
            let tcp_registry = Arc::clone(&registry);
            let tcp_psks = Arc::clone(&peer_psks);
            let tcp_allowlist = Arc::clone(&allowlist);
            let tcp_secret = Arc::clone(&server_secret);
            let tcp_fabric_tx = fabric_tx.clone();
            let tcp_capsule_demux = if transport_policy.tcp_raw_capsule == TcpRawCapsuleMode::Off {
                None
            } else {
                tcp_capsule::TcpCapsuleServerDemux::try_spawn(actual, shutdown_rx.clone()).map(
                    |(demux, task)| {
                        tasks.push(task);
                        demux
                    },
                )
            };
            let mut tcp_transport_policy = transport_policy;
            if tcp_capsule_demux.is_none() {
                tcp_transport_policy.allowed_capabilities &=
                    !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
            }
            let tcp_mode = config.mode;
            let tcp_profile = config.noise_profile;
            let tcp_timeout = config.handshake_timeout;
            let mut tcp_shutdown = shutdown_rx.clone();

            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tcp_shutdown.changed() => {
                            if *tcp_shutdown.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((stream, remote_addr)) = accepted else {
                                continue;
                            };
                            tune_tcp_stream(&stream);
                            let cur_allowlist = tcp_allowlist
                                .read()
                                .map(|g| Arc::clone(&*g))
                                .ok();
                            let Some(cur_allowlist) = cur_allowlist else {
                                continue;
                            };
                            let tls = Arc::clone(&tls);
                            let reg = Arc::clone(&tcp_registry);
                            let psks = Arc::clone(&tcp_psks);
                            let sec = Arc::clone(&tcp_secret);
                            let sess = Arc::clone(&tcp_sessions);
                            let cancels = Arc::clone(&tcp_cancels);
                            let telem = Arc::clone(&tcp_telemetry);
                            let capsule_demux = tcp_capsule_demux.clone();
                            let ftx = tcp_fabric_tx.clone();
                            let sd = tcp_shutdown.clone();
                            tokio::spawn(async move {
                                let _ = handle_tcp_client(
                                    stream,
                                    remote_addr,
                                    tcp_mode,
                                    tcp_profile,
                                    tcp_transport_policy,
                                    tls,
                                    cur_allowlist,
                                    sec,
                                    server_pub,
                                    reg,
                                    psks,
                                    sess,
                                    cancels,
                                    telem,
                                    capsule_demux,
                                    ftx,
                                    tcp_timeout,
                                    sd,
                                )
                                .await;
                            });
                        }
                    }
                }
            }));
            Some(actual)
        } else {
            None
        };

        // 4. Spawn concurrent genuine Quinn QUIC listener with tuned UDP buffers & parallel accept.
        let quic_addr = if let Some(bind_addr) = config.quic_bind {
            let Some(qcfg) = config.quic_server_config else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing quic_server_config",
                ));
            };
            let std_sock = std::net::UdpSocket::bind(bind_addr)?;
            tune_udp_socket_buffers(&std_sock, HUB_SERVER_UDP_RCVBUF, HUB_SERVER_UDP_SNDBUF);
            let endpoint = QuicServerEndpoint::from_std_socket(std_sock, &qcfg)
                .map_err(|e| io::Error::other(format!("hub QUIC bind: {e}")))?;
            let actual = endpoint
                .local_addr()
                .map_err(|e| io::Error::other(format!("hub QUIC local_addr: {e}")))?;
            let q_sessions = Arc::clone(&sessions);
            let q_cancels = Arc::clone(&peer_cancels);
            let q_telemetry = Arc::clone(&peer_telemetry);
            let q_registry = Arc::clone(&registry);
            let q_psks = Arc::clone(&peer_psks);
            let q_allowlist = Arc::clone(&allowlist);
            let q_secret = Arc::clone(&server_secret);
            let q_fabric_tx = fabric_tx.clone();
            let q_mode = config.mode;
            let q_profile = config.noise_profile;
            let q_timeout = config.handshake_timeout;
            let mut q_shutdown = shutdown_rx.clone();
            let base_session_cfg = SessionConfig {
                layer: q_mode.packet_layer(),
                digest: ConfigDigest([0x42; 32]),
            };
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = q_shutdown.changed() => {
                            if *q_shutdown.borrow() {
                                break;
                            }
                        }
                        accepted = endpoint.accept_incoming() => {
                            let Ok(incoming) = accepted else {
                                continue;
                            };
                            let cur_allowlist = q_allowlist
                                .read()
                                .map(|g| Arc::clone(&*g))
                                .ok();
                            let Some(cur_allowlist) = cur_allowlist else {
                                continue;
                            };
                            let reg = Arc::clone(&q_registry);
                            let psks = Arc::clone(&q_psks);
                            let sec = Arc::clone(&q_secret);
                            let sess = Arc::clone(&q_sessions);
                            let cancels = Arc::clone(&q_cancels);
                            let telem = Arc::clone(&q_telemetry);
                            let ftx = q_fabric_tx.clone();
                            let sd = q_shutdown.clone();
                            tokio::spawn(async move {
                                let Ok(conn) = incoming.authenticate(&cur_allowlist, base_session_cfg).await else {
                                    return;
                                };
                                let _ = handle_quic_client(
                                    conn,
                                    q_mode,
                                    q_profile,
                                    transport_policy,
                                    sec,
                                    reg,
                                    psks,
                                    sess,
                                    cancels,
                                    telem,
                                    ftx,
                                    q_timeout,
                                    sd,
                                )
                                .await;
                            });
                        }
                    }
                }
            }));
            Some(actual)
        } else {
            None
        };

        // 5. Spawn optional Fake TCP (`raw-packet`) listener on Linux/Android.
        let raw_addr = if let Some(bind_addr) = config.raw_bind {
            let Some(tls) = shared_server_tls.as_ref().map(Arc::clone) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "raw_bind requires server_tls credentials",
                ));
            };
            let (actual, raw_task) = raw_listener::spawn_raw_hub_listener(
                bind_addr,
                config.raw_mark,
                config.raw_tls_like_cover,
                config.mode,
                config.noise_profile,
                transport_policy,
                tls,
                Arc::clone(&server_secret),
                Arc::clone(&registry),
                Arc::clone(&peer_psks),
                Arc::clone(&allowlist),
                Arc::clone(&sessions),
                Arc::clone(&peer_cancels),
                Arc::clone(&peer_telemetry),
                fabric_tx.clone(),
                config.handshake_timeout,
                shutdown_rx.clone(),
            )?;
            tasks.push(raw_task);
            Some(actual)
        } else {
            None
        };

        // 6. Spawn optional full-packet obfuscated UDP (`udp-obfs`) listener.
        let udp_obfs_addr = if let Some(bind_addr) = config.udp_obfs_bind {
            let Some(key_raw) = config.udp_obfs_key else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "udp_obfs_bind requires udp_obfs_key",
                ));
            };
            let obfs = Arc::new(
                l2tunnel_security::udp_obfs::UdpObfs::new(&key_raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?,
            );
            let socket = UdpSocket::bind(bind_addr).await?;
            tune_udp_socket_buffers(&socket, HUB_SERVER_UDP_RCVBUF, HUB_SERVER_UDP_SNDBUF);
            let socket = Arc::new(socket);
            let actual = socket.local_addr()?;
            let o_sessions = Arc::clone(&sessions);
            let o_cancels = Arc::clone(&peer_cancels);
            let o_telemetry = Arc::clone(&peer_telemetry);
            let o_stats = Arc::clone(&udp_stats);
            let o_registry = Arc::clone(&registry);
            let o_psks = Arc::clone(&peer_psks);
            let o_secret = Arc::clone(&server_secret);
            let o_fabric_tx = fabric_tx.clone();
            let o_mode = config.mode;
            let o_profile = config.noise_profile;
            let o_timeout = config.handshake_timeout;
            let o_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_udp_obfs_demux_loop(
                    socket,
                    obfs,
                    o_mode,
                    o_profile,
                    transport_policy,
                    o_secret,
                    server_pub,
                    o_registry,
                    o_psks,
                    o_sessions,
                    o_cancels,
                    o_telemetry,
                    o_stats,
                    o_fabric_tx,
                    o_timeout,
                    o_shutdown,
                )
                .await;
            }));
            Some(actual)
        } else {
            None
        };

        // 7. Spawn optional genuine HTTPS / HTTP/2 (`https`) listener (strictly zero TCP_RAW_CAPSULE).
        let https_addr = if let Some(bind_addr) = config.https_bind {
            let Some(https_tls) = config.https_server_tls else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "https_bind requires https_server_tls credentials",
                ));
            };
            let authority = if config.https_authority.is_empty() {
                "allowed.example".to_owned()
            } else {
                config.https_authority.clone()
            };
            let path = if config.https_path.is_empty() {
                "/api/v1/stream".to_owned()
            } else {
                config.https_path.clone()
            };
            let h2_cfg = build_hub_https_config(config.mode.packet_layer(), &authority, &path)?;
            let listener = TcpListener::bind(bind_addr).await?;
            let actual = listener.local_addr()?;
            let https_tls = Arc::new(https_tls);
            let h_sessions = Arc::clone(&sessions);
            let h_cancels = Arc::clone(&peer_cancels);
            let h_telemetry = Arc::clone(&peer_telemetry);
            let h_registry = Arc::clone(&registry);
            let h_psks = Arc::clone(&peer_psks);
            let h_allowlist = Arc::clone(&allowlist);
            let h_secret = Arc::clone(&server_secret);
            let h_fabric_tx = fabric_tx.clone();
            let mut h_policy = transport_policy;
            h_policy.tcp_raw_capsule = TcpRawCapsuleMode::Off;
            h_policy.allowed_capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
            let h_mode = config.mode;
            let h_profile = config.noise_profile;
            let h_timeout = config.handshake_timeout;
            let mut h_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = h_shutdown.changed() => {
                            if *h_shutdown.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((stream, remote_addr)) = accepted else {
                                continue;
                            };
                            tune_tcp_stream(&stream);
                            let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(
                                &stream,
                                HUB_TCP_NOTSENT_LOWAT,
                            );
                            let cur_allowlist = h_allowlist.read().map(|g| Arc::clone(&*g)).ok();
                            let Some(cur_allowlist) = cur_allowlist else {
                                continue;
                            };
                            let tls = Arc::clone(&https_tls);
                            let h2_cfg_clone = h2_cfg.clone();
                            let reg = Arc::clone(&h_registry);
                            let psks = Arc::clone(&h_psks);
                            let sec = Arc::clone(&h_secret);
                            let sess = Arc::clone(&h_sessions);
                            let cancels = Arc::clone(&h_cancels);
                            let telem = Arc::clone(&h_telemetry);
                            let ftx = h_fabric_tx.clone();
                            let sd = h_shutdown.clone();
                            tokio::spawn(async move {
                                let _ = handle_https_client(
                                    stream,
                                    remote_addr,
                                    h_mode,
                                    h_profile,
                                    h_policy,
                                    tls,
                                    h2_cfg_clone,
                                    cur_allowlist,
                                    sec,
                                    reg,
                                    psks,
                                    sess,
                                    cancels,
                                    telem,
                                    ftx,
                                    h_timeout,
                                    sd,
                                )
                                .await;
                            });
                        }
                    }
                }
            }));
            Some(actual)
        } else {
            None
        };

        Ok(Self {
            mode: config.mode,
            udp_addr,
            tcp_addr,
            quic_addr,
            raw_addr,
            udp_obfs_addr,
            https_addr,
            registry,
            peer_psks,
            allowlist,
            sessions,
            peer_cancels,
            peer_telemetry,
            udp_stats,
            fabric_tx,
            shutdown,
            tasks,
        })
    }

    /// Actual bound UDP demux address, if UDP listener is active.
    pub const fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addr
    }

    /// Actual bound TCP/TLS 1.3 address, if TCP listener is active.
    pub const fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Actual bound genuine Quinn QUIC address, if QUIC listener is active.
    pub const fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    /// Actual bound Fake TCP (`raw-packet`) address, if raw listener is active.
    pub const fn raw_addr(&self) -> Option<SocketAddr> {
        self.raw_addr
    }

    /// Actual bound full-packet obfuscated UDP (`udp-obfs`) address, if active.
    pub const fn udp_obfs_addr(&self) -> Option<SocketAddr> {
        self.udp_obfs_addr
    }

    /// Actual bound genuine HTTPS / HTTP/2 (`https`) address, if active.
    pub const fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    /// Live-add an authorized peer into the running hub server without restarting listeners.
    pub async fn add_peer_live(
        &self,
        record: PeerRecord,
        psk: Option<Zeroizing<[u8; 32]>>,
    ) -> io::Result<()> {
        let peer_id = record.id;
        let new_allowlist = {
            let mut reg = self
                .registry
                .write()
                .map_err(|_| io::Error::other("registry lock poisoned"))?;
            reg.insert(record)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            rebuild_allowlist(&reg)?
        };
        if let Some(p) = psk {
            let mut psks = self
                .peer_psks
                .write()
                .map_err(|_| io::Error::other("peer_psks lock poisoned"))?;
            psks.insert(peer_id, p);
        }
        if let Ok(mut al) = self.allowlist.write() {
            *al = new_allowlist;
        }
        Ok(())
    }

    /// Live-revoke an authorized peer from the running hub server AND immediately kick any active session
    /// so the revoked peer cannot reconnect without restarting `hub-serve`.
    pub async fn revoke_peer_live(&self, peer_id: HubPeerId) -> io::Result<bool> {
        let (existed, new_allowlist) = {
            let mut reg = self
                .registry
                .write()
                .map_err(|_| io::Error::other("registry lock poisoned"))?;
            let existed = reg.remove(peer_id).is_ok();
            let al = rebuild_allowlist(&reg)?;
            (existed, al)
        };
        if let Ok(mut psks) = self.peer_psks.write() {
            psks.remove(&peer_id);
        }
        if let Ok(mut al) = self.allowlist.write() {
            *al = new_allowlist;
        }
        let _ = self.kick_peer(peer_id).await?;
        Ok(existed)
    }

    /// Administratively disconnect/kick an active peer from both the session table and fabric,
    /// immediately cancelling its carrier session task.
    pub async fn kick_peer(&self, peer_id: HubPeerId) -> io::Result<bool> {
        let removed = !self
            .sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?
            .remove_all_peer_lanes(peer_id)
            .is_empty();
        cancel_peer(&self.peer_cancels, peer_id);
        let _ = self
            .fabric_tx
            .send(FabricCommand::DetachClient { peer_id })
            .await;
        Ok(removed)
    }

    /// Clear an active MAC-flap quarantine for `peer_id` inside L2/VXLAN `domain`.
    pub async fn unquarantine_port(
        &self,
        domain: DomainId,
        peer_id: HubPeerId,
    ) -> io::Result<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.fabric_tx
            .send(FabricCommand::UnquarantinePort {
                domain,
                peer_id,
                reply: tx,
            })
            .await
            .map_err(|_| io::Error::other("hub fabric task stopped"))?;
        rx.await
            .map_err(|_| io::Error::other("hub fabric unquarantine reply dropped"))
    }

    /// Query a live snapshot of connected sessions, FDB entries, fabric counters, and per-peer CSR metrics.
    pub async fn snapshot(&self) -> io::Result<HubSnapshot> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.fabric_tx
            .send(FabricCommand::Snapshot { reply: tx })
            .await
            .map_err(|_| io::Error::other("hub fabric task stopped"))?;
        let fabric = rx
            .await
            .map_err(|_| io::Error::other("hub fabric snapshot dropped"))?;
        let (active_sessions, peer_bindings) = self
            .sessions
            .lock()
            .map(|guard| (guard.iter().collect(), guard.all_peer_bindings()))
            .unwrap_or_default();
        let configured_peers = self.registry.read().map(|r| r.len()).unwrap_or(0);
        let peer_metrics = self
            .peer_telemetry
            .lock()
            .map(|guard| {
                let mut merged: BTreeMap<HubPeerId, HubPeerMetrics> = BTreeMap::new();
                for (&(pid, _lane_id), (_, telem)) in guard.iter() {
                    let m = telem.metrics();
                    merged
                        .entry(pid)
                        .and_modify(|cur| *cur = merge_lane_metrics(*cur, m))
                        .or_insert(m);
                }
                merged
            })
            .unwrap_or_default();
        Ok(HubSnapshot {
            mode: self.mode,
            udp_addr: self.udp_addr,
            tcp_addr: self.tcp_addr,
            quic_addr: self.quic_addr,
            raw_addr: self.raw_addr,
            udp_obfs_addr: self.udp_obfs_addr,
            https_addr: self.https_addr,
            configured_peers,
            active_sessions,
            fabric,
            udp: self.udp_stats.snapshot(),
            peer_metrics,
            peer_bindings,
        })
    }

    /// Gracefully stop all hub listeners, client sessions, and the fabric loop.
    pub async fn shutdown(self) {
        self.shutdown.request();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}
