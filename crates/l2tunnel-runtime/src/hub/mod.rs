//! Multi-client hub runtime supporting simultaneous mixed carriers (`quic-like`,
//! `media-like`, `tls-like` UDP demux + `tcp` TLS 1.3), Noise IK/IKpsk2 v2 +
//! Ed25519 peer authentication, read-only server-assigned debug metadata,
//! authenticated NAT roaming, atomic session replacement, and pluggable L2/VXLAN/L3
//! fabrics.

/// Pluggable L2/VXLAN/L3 server data-plane fabric.
pub mod fabric;
/// Bounded per-client virtual [`l2tunnel_device::PacketDevice`] ports.
pub mod virtual_port;

pub use fabric::{FabricStatsSnapshot, HubFabric, HubFabricMode};
pub use virtual_port::{
    FabricPortHandle, FabricPortSender, VirtualPort, VirtualPortCounters, VirtualPortStats,
    virtual_port_pair,
};

use l2tunnel_auth::{
    ClientTls, MemberAllowlist, MemberKey, ServerTls, SessionConfig, client_connect_io,
    server_accept_io,
};
use l2tunnel_core::ConfigDigest;
use l2tunnel_cover::{
    Appearance, Config as CoverConfig, ConnectionId, ConnectionIds, Limits as CoverLimits,
    MediaConfig, MediaTimestamp, PacketMeta, PacketNumber as CoverPacketNumber,
    Phase as CoverPhase, Ssrc,
};
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::hub::{HubBinding, HubConfig, HubInitiator, HubResponder, PeerAdmission};
use l2tunnel_handshake::{
    Entropy, EntropyError, LocalSecret, MAX_INITIATION_BYTES, PeerKey, Profile as NoiseProfile,
    Psk, SessionId, Time,
};
use l2tunnel_hub::{
    ActiveCarrier, ActiveSession, AssignedDebugInfo, HubPeerId, NoiseKey, PeerRecord, PeerRegistry,
    SessionCid, SessionSsrc, SessionTable,
};
use l2tunnel_identity::{IdentityKey, MemberPublicKey, verify_signature};
use l2tunnel_quic::{
    ClientConfig as QuicClientConfig, ClientEndpoint as QuicClientEndpoint,
    EndpointLimits as QuicEndpointLimits, Profile as QuicProfile, ServerConfig as QuicServerConfig,
    ServerEndpoint as QuicServerEndpoint,
};
use l2tunnel_security::{
    ConfigDigest as SecConfigDigest, Epoch, LaneId, Limits as SecurityLimits,
    Metadata as SecurityMetadata, Protection, Purpose, Receiver as SecurityReceiver,
    Sender as SecuritySender,
};
use l2tunnel_vxlan::vtep::DomainId;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

const HUB_UDP_HANDSHAKE_MAGIC: [u8; 4] = *b"L2H2";
const HUB_MSG_M1: u8 = 1;
const HUB_MSG_M2: u8 = 2;
const HUB_MSG_C_CONF: u8 = 3;
const HUB_MSG_S_CONF: u8 = 4;
const HUB_HANDSHAKE_MEMBER_DOMAIN: &[u8] = b"l2tunnel/hub-member-v2\0";
const MAX_HUB_DATAGRAM: usize = 65_507;
const HUB_PORT_QUEUE_CAPACITY: usize = 256;
const MAX_PENDING_HANDSHAKES_TOTAL: usize = 128;
const MAX_PENDING_HANDSHAKES_PER_IP: usize = 8;

type PeerCancelMap = Arc<Mutex<BTreeMap<HubPeerId, (u64, watch::Sender<bool>)>>>;

fn register_peer_cancel(
    cancels: &PeerCancelMap,
    peer_id: HubPeerId,
    generation: u64,
) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = cancels.lock()
        && let Some((_, old_tx)) = guard.insert(peer_id, (generation, tx))
    {
        let _ = old_tx.send(true);
    }
    rx
}

fn cancel_peer(cancels: &PeerCancelMap, peer_id: HubPeerId) {
    if let Ok(mut guard) = cancels.lock()
        && let Some((_, tx)) = guard.remove(&peer_id)
    {
        let _ = tx.send(true);
    }
}

fn clear_peer_cancel_if_gen(cancels: &PeerCancelMap, peer_id: HubPeerId, generation: u64) {
    if let Ok(mut guard) = cancels.lock()
        && guard
            .get(&peer_id)
            .is_some_and(|(gen_id, _)| *gen_id == generation)
    {
        guard.remove(&peer_id);
    }
}

struct RingEntropy(SystemRandom);

impl Entropy for RingEntropy {
    fn fill(&mut self, destination: &mut [u8; 32]) -> Result<(), EntropyError> {
        self.0.fill(destination).map_err(|_| EntropyError)
    }
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    Ok(out)
}

fn cover_for_session(
    appearance: Appearance,
    local_cid: u64,
    peer_cid: u64,
    local_ssrc: u32,
    peer_ssrc: u32,
) -> io::Result<CoverConfig> {
    CoverConfig::new(
        appearance,
        ConnectionIds {
            local: ConnectionId(local_cid.to_be_bytes()),
            peer: ConnectionId(peer_cid.to_be_bytes()),
        },
        MediaConfig {
            local_ssrc: Ssrc(local_ssrc),
            peer_ssrc: Ssrc(peer_ssrc),
            payload_type: 96,
        },
        CoverLimits {
            max_packet_bytes: MAX_HUB_DATAGRAM,
            max_protected_bytes: MAX_HUB_DATAGRAM - 64,
        },
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("cover config: {e:?}")))
}

fn security_limits() -> SecurityLimits {
    SecurityLimits {
        max_body_bytes: 65_000,
        packets_per_key: 1 << 20,
        max_body_bytes_per_key: 1 << 36,
    }
}

fn hub_security_metadata() -> SecurityMetadata<'static> {
    SecurityMetadata {
        epoch: Epoch(1),
        configuration: SecConfigDigest([0x42; 32]),
        extra: &[],
    }
}

fn member_transcript(
    session: SessionId,
    client_noise: PeerKey,
    server_noise: PeerKey,
) -> [u8; 103] {
    let mut out = [0u8; 103];
    let n = HUB_HANDSHAKE_MEMBER_DOMAIN.len();
    out[..n].copy_from_slice(HUB_HANDSHAKE_MEMBER_DOMAIN);
    out[n..n + 16].copy_from_slice(&session.0);
    out[n + 16..n + 48].copy_from_slice(&client_noise.0);
    out[n + 48..n + 80].copy_from_slice(&server_noise.0);
    out
}

fn policy_digest_from_metadata(metadata: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, metadata).as_ref());
    out
}

fn make_assigned_debug_info(
    record: &PeerRecord,
    cid: SessionCid,
    ssrc: SessionSsrc,
) -> AssignedDebugInfo {
    let forced_vni = record.l2.as_ref().and_then(|l| l.primary_forced_vni());
    let domain_id = record.l2.as_ref().and_then(|l| l.primary_domain());
    let isolated = record.l2.as_ref().is_some_and(|l| l.client_isolation);
    let (vrf_id, assigned_ipv4, assigned_ipv6) = match &record.l3 {
        Some(l3) => (l3.vrf_id, l3.assigned_ipv4, l3.assigned_ipv6),
        None => (0, None, None),
    };
    AssignedDebugInfo {
        peer_id: record.id,
        assigned_cid: cid,
        assigned_ssrc: ssrc,
        forced_vni,
        domain_id,
        vrf_id,
        assigned_ipv4,
        assigned_ipv6,
        isolated,
        peer_name: record.name.clone(),
    }
}

/// Canonical genuine Quinn QUIC profile for multi-client hub connections.
pub fn hub_quic_profile() -> QuicProfile {
    let mut profile = QuicProfile::new(*b"l2t-hub-v2\0\0\0\0\0\x01");
    profile.control_window_bytes = 262_144;
    profile.udp_payload_ceiling = 1350;
    profile.max_datagram_bytes = 1024;
    profile
}

/// Default bounded QUIC endpoint limits for multi-client hub endpoints.
pub fn hub_quic_limits(max_connections: usize, handshake_timeout: Duration) -> QuicEndpointLimits {
    QuicEndpointLimits {
        max_connections: max_connections.clamp(1, 1024),
        pending_connections: max_connections.clamp(1, 256),
        handshake_timeout: handshake_timeout
            .clamp(Duration::from_secs(1), Duration::from_secs(120)),
    }
}

/// Per-stage UDP handshake and data-plane diagnostic counters for [`HubServer`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HubUdpStatsSnapshot {
    /// Total UDP `M1` handshake initiations received.
    pub m1_received: u64,
    /// UDP `M1` initiations rejected (capacity, malformed, or failed auth).
    pub m1_rejected: u64,
    /// Duplicate UDP `M1` initiations answered with cached `M2` bytes.
    pub m1_replayed: u64,
    /// Total UDP `M2` handshake responses transmitted (initial + replays).
    pub m2_sent: u64,
    /// Total UDP `C_CONF` confirmations received.
    pub c_conf_received: u64,
    /// UDP `C_CONF` confirmations rejected (unknown/expired or invalid MAC/digest).
    pub c_conf_rejected: u64,
    /// Total UDP `S_CONF` confirmations transmitted (initial + replays).
    pub s_conf_sent: u64,
    /// Duplicate UDP `C_CONF` confirmations answered with cached `S_CONF` without creating a second session.
    pub s_conf_replayed: u64,
    /// Pending UDP handshakes pruned on timeout before receiving `C_CONF`.
    pub handshakes_expired: u64,
    /// Total UDP datagrams received on the hub UDP socket.
    pub rx_datagrams: u64,
    /// Incoming UDP datagrams rejected by cover header peek.
    pub rx_peek_rejected: u64,
    /// Established-phase UDP datagrams referencing an unknown CID/SSRC.
    pub rx_unknown_session: u64,
    /// Established-phase UDP datagrams failing cover decode inside a peer worker.
    pub rx_cover_decode_errors: u64,
    /// Established-phase UDP datagrams failing AEAD authentication/replay open.
    pub rx_aead_open_errors: u64,
    /// Established-phase decrypted packets forwarded into the L2/L3 fabric.
    pub rx_forwarded_to_fabric: u64,
    /// Largest UDP datagram received on the hub socket (bytes).
    pub rx_max_datagram_bytes: u64,
    /// Established-phase UDP datagrams transmitted to peers.
    pub tx_datagrams: u64,
    /// UDP socket `send_to` errors (handshake or established data).
    pub tx_send_errors: u64,
    /// Largest UDP datagram transmitted by the hub socket (bytes).
    pub tx_max_datagram_bytes: u64,
}

#[derive(Default)]
struct HubUdpStats {
    m1_received: AtomicU64,
    m1_rejected: AtomicU64,
    m1_replayed: AtomicU64,
    m2_sent: AtomicU64,
    c_conf_received: AtomicU64,
    c_conf_rejected: AtomicU64,
    s_conf_sent: AtomicU64,
    s_conf_replayed: AtomicU64,
    handshakes_expired: AtomicU64,
    rx_datagrams: AtomicU64,
    rx_peek_rejected: AtomicU64,
    rx_unknown_session: AtomicU64,
    rx_cover_decode_errors: AtomicU64,
    rx_aead_open_errors: AtomicU64,
    rx_forwarded_to_fabric: AtomicU64,
    rx_max_datagram_bytes: AtomicU64,
    tx_datagrams: AtomicU64,
    tx_send_errors: AtomicU64,
    tx_max_datagram_bytes: AtomicU64,
}

impl HubUdpStats {
    fn observe_max(slot: &AtomicU64, value: usize) {
        let val = u64::try_from(value).unwrap_or(u64::MAX);
        slot.fetch_max(val, Ordering::Relaxed);
    }

    fn snapshot(&self) -> HubUdpStatsSnapshot {
        HubUdpStatsSnapshot {
            m1_received: self.m1_received.load(Ordering::Relaxed),
            m1_rejected: self.m1_rejected.load(Ordering::Relaxed),
            m1_replayed: self.m1_replayed.load(Ordering::Relaxed),
            m2_sent: self.m2_sent.load(Ordering::Relaxed),
            c_conf_received: self.c_conf_received.load(Ordering::Relaxed),
            c_conf_rejected: self.c_conf_rejected.load(Ordering::Relaxed),
            s_conf_sent: self.s_conf_sent.load(Ordering::Relaxed),
            s_conf_replayed: self.s_conf_replayed.load(Ordering::Relaxed),
            handshakes_expired: self.handshakes_expired.load(Ordering::Relaxed),
            rx_datagrams: self.rx_datagrams.load(Ordering::Relaxed),
            rx_peek_rejected: self.rx_peek_rejected.load(Ordering::Relaxed),
            rx_unknown_session: self.rx_unknown_session.load(Ordering::Relaxed),
            rx_cover_decode_errors: self.rx_cover_decode_errors.load(Ordering::Relaxed),
            rx_aead_open_errors: self.rx_aead_open_errors.load(Ordering::Relaxed),
            rx_forwarded_to_fabric: self.rx_forwarded_to_fabric.load(Ordering::Relaxed),
            rx_max_datagram_bytes: self.rx_max_datagram_bytes.load(Ordering::Relaxed),
            tx_datagrams: self.tx_datagrams.load(Ordering::Relaxed),
            tx_send_errors: self.tx_send_errors.load(Ordering::Relaxed),
            tx_max_datagram_bytes: self.tx_max_datagram_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Read-only status snapshot of a running multi-client [`HubServer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubSnapshot {
    /// Active data-plane mode.
    pub mode: HubFabricMode,
    /// Bound UDP demux address, if enabled.
    pub udp_addr: Option<SocketAddr>,
    /// Bound TCP/TLS 1.3 address, if enabled.
    pub tcp_addr: Option<SocketAddr>,
    /// Bound genuine Quinn QUIC address, if enabled.
    pub quic_addr: Option<SocketAddr>,
    /// Number of configured peers in the server registry.
    pub configured_peers: usize,
    /// Currently connected authenticated client sessions.
    pub active_sessions: Vec<ActiveSession>,
    /// Data-plane fabric counters & FDB snapshot.
    pub fabric: FabricStatsSnapshot,
    /// Per-stage UDP handshake and established data-plane counters.
    pub udp: HubUdpStatsSnapshot,
}

/// Immutable server configuration for [`HubServer`].
pub struct HubServerConfig {
    /// Selected L2/VXLAN/L3 fabric mode.
    pub mode: HubFabricMode,
    /// Server static X25519 private key.
    pub server_noise_secret: Zeroizing<[u8; 32]>,
    /// Required Noise pattern (`Ik` or `IkPsk2`).
    pub noise_profile: NoiseProfile,
    /// Authorized peer registry.
    pub registry: PeerRegistry,
    /// Optional per-peer PSKs (required for every peer when `noise_profile == IkPsk2`).
    pub peer_psks: BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>,
    /// Optional UDP bind address accepting `quic-like`, `media-like`, and `tls-like` simultaneously.
    pub udp_bind: Option<SocketAddr>,
    /// Optional TCP/TLS 1.3 bind address accepting `tcp` clients into the same fabric.
    pub tcp_bind: Option<SocketAddr>,
    /// TLS server certificate/key (required when `tcp_bind.is_some()`).
    pub server_tls: Option<ServerTls>,
    /// Optional genuine Quinn QUIC bind address accepting `quic` clients into the same fabric.
    pub quic_bind: Option<SocketAddr>,
    /// QUIC server credentials (required when `quic_bind.is_some()`).
    pub quic_server_config: Option<QuicServerConfig>,
    /// Maximum concurrent active sessions (`1..=1024`).
    pub max_sessions: usize,
    /// Handshake completion timeout.
    pub handshake_timeout: Duration,
}

struct UdpPeerHandle {
    generation: u64,
    ingress_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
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
    generation: u64,
    created: Instant,
}

enum FabricCommand {
    AttachClient {
        record: Box<PeerRecord>,
        port_sender: FabricPortSender,
        ready: tokio::sync::oneshot::Sender<()>,
    },
    DetachClient {
        peer_id: HubPeerId,
    },
    ClientPacket {
        peer_id: HubPeerId,
        packet: Vec<u8>,
    },
    UnquarantinePort {
        domain: DomainId,
        peer_id: HubPeerId,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    Snapshot {
        reply: tokio::sync::oneshot::Sender<FabricStatsSnapshot>,
    },
}

/// Running multi-client hub server handle.
pub struct HubServer {
    mode: HubFabricMode,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    quic_addr: Option<SocketAddr>,
    configured_peers: usize,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl HubServer {
    /// Start a multi-client hub server owning `fabric` and all configured mixed-carrier listeners.
    pub async fn start(config: HubServerConfig, mut fabric: HubFabric) -> io::Result<Self> {
        if config.udp_bind.is_none() && config.tcp_bind.is_none() && config.quic_bind.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hub server requires at least one of udp_bind, tcp_bind, or quic_bind",
            ));
        }
        if config.tcp_bind.is_some() && config.server_tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp_bind requires server_tls credentials",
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
        let udp_stats = Arc::new(HubUdpStats::default());
        let registry = Arc::new(config.registry);
        let peer_psks = Arc::new(config.peer_psks);
        let server_secret = Arc::new(config.server_noise_secret);
        let server_pub = LocalSecret::new(Zeroizing::new(**server_secret)).public_key();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (fabric_tx, mut fabric_rx) = mpsc::channel::<FabricCommand>(2048);

        let mut tasks = Vec::new();

        // 1. Spawn the fabric owner loop (L2 switch / Multi-VNI VXLAN / L3 router / uplinks).
        let mut fab_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = fab_shutdown.changed() => {
                        if *fab_shutdown.borrow() {
                            break;
                        }
                    }
                    cmd = fabric_rx.recv() => {
                        match cmd {
                            Some(FabricCommand::AttachClient { record, port_sender, ready }) => {
                                let _ = fabric.attach_client(&record, port_sender);
                                let _ = ready.send(());
                            }
                            Some(FabricCommand::DetachClient { peer_id }) => {
                                fabric.detach_client(peer_id);
                            }
                            Some(FabricCommand::ClientPacket { peer_id, packet }) => {
                                fabric.handle_client_packet(peer_id, &packet);
                            }
                            Some(FabricCommand::UnquarantinePort { domain, peer_id, reply }) => {
                                let _ = reply.send(fabric.unquarantine_client(domain, peer_id));
                            }
                            Some(FabricCommand::Snapshot { reply }) => {
                                let _ = reply.send(fabric.stats_snapshot());
                            }
                            None => break,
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

        // 2. Spawn shared UDP demux listener (accepts quic-like, media-like, tls-like simultaneously).
        let udp_addr = if let Some(bind_addr) = config.udp_bind {
            let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
            let actual = socket.local_addr()?;
            let udp_sessions = Arc::clone(&sessions);
            let udp_cancels = Arc::clone(&peer_cancels);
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
                    udp_secret,
                    server_pub,
                    udp_registry,
                    udp_psks,
                    udp_sessions,
                    udp_cancels,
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

        // 3. Spawn concurrent TCP/TLS 1.3 listener into the exact same fabric & PeerRegistry.
        let tcp_addr = if let Some(bind_addr) = config.tcp_bind {
            let listener = TcpListener::bind(bind_addr).await?;
            let actual = listener.local_addr()?;
            let Some(tls) = config.server_tls else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing server_tls",
                ));
            };
            let tcp_sessions = Arc::clone(&sessions);
            let tcp_cancels = Arc::clone(&peer_cancels);
            let tcp_registry = Arc::clone(&registry);
            let tcp_psks = Arc::clone(&peer_psks);
            let tcp_secret = Arc::clone(&server_secret);
            let tcp_fabric_tx = fabric_tx.clone();
            let tcp_mode = config.mode;
            let tcp_profile = config.noise_profile;
            let tcp_timeout = config.handshake_timeout;
            let mut tcp_shutdown = shutdown_rx.clone();
            let members: Vec<MemberPublicKey> = tcp_registry.iter().map(|p| p.member_key).collect();
            let allowlist = MemberAllowlist::new(&members)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            let tls = Arc::new(tls);
            let allowlist = Arc::new(allowlist);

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
                            let tls = Arc::clone(&tls);
                            let allowlist = Arc::clone(&allowlist);
                            let reg = Arc::clone(&tcp_registry);
                            let psks = Arc::clone(&tcp_psks);
                            let sec = Arc::clone(&tcp_secret);
                            let sess = Arc::clone(&tcp_sessions);
                            let cancels = Arc::clone(&tcp_cancels);
                            let ftx = tcp_fabric_tx.clone();
                            let sd = tcp_shutdown.clone();
                            tokio::spawn(async move {
                                let _ = handle_tcp_client(
                                    stream,
                                    remote_addr,
                                    tcp_mode,
                                    tcp_profile,
                                    tls,
                                    allowlist,
                                    sec,
                                    server_pub,
                                    reg,
                                    psks,
                                    sess,
                                    cancels,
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

        // 4. Spawn concurrent genuine Quinn QUIC listener into the exact same fabric & PeerRegistry.
        let quic_addr = if let Some(bind_addr) = config.quic_bind {
            let Some(qcfg) = config.quic_server_config else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing quic_server_config",
                ));
            };
            let endpoint = QuicServerEndpoint::bind(bind_addr, &qcfg)
                .map_err(|e| io::Error::other(format!("hub QUIC bind: {e}")))?;
            let actual = endpoint
                .local_addr()
                .map_err(|e| io::Error::other(format!("hub QUIC local_addr: {e}")))?;
            let members: Vec<MemberPublicKey> = registry.iter().map(|p| p.member_key).collect();
            let allowlist = Arc::new(
                MemberAllowlist::new(&members)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
            );
            let q_sessions = Arc::clone(&sessions);
            let q_cancels = Arc::clone(&peer_cancels);
            let q_registry = Arc::clone(&registry);
            let q_psks = Arc::clone(&peer_psks);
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
                        accepted = endpoint.accept(&allowlist, base_session_cfg) => {
                            let Ok(conn) = accepted else {
                                continue;
                            };
                            let reg = Arc::clone(&q_registry);
                            let psks = Arc::clone(&q_psks);
                            let sec = Arc::clone(&q_secret);
                            let sess = Arc::clone(&q_sessions);
                            let cancels = Arc::clone(&q_cancels);
                            let ftx = q_fabric_tx.clone();
                            let sd = q_shutdown.clone();
                            tokio::spawn(async move {
                                let _ = handle_quic_client(
                                    conn,
                                    q_mode,
                                    q_profile,
                                    sec,
                                    reg,
                                    psks,
                                    sess,
                                    cancels,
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

        Ok(Self {
            mode: config.mode,
            udp_addr,
            tcp_addr,
            quic_addr,
            configured_peers: registry.len(),
            sessions,
            peer_cancels,
            udp_stats,
            fabric_tx,
            shutdown_tx,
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

    /// Administratively disconnect/kick an active peer from both the session table and fabric,
    /// immediately cancelling its carrier session task.
    pub async fn kick_peer(&self, peer_id: HubPeerId) -> io::Result<bool> {
        let removed = self
            .sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?
            .remove_peer(peer_id)
            .is_some();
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

    /// Query a live snapshot of connected sessions, FDB entries, and fabric counters.
    pub async fn snapshot(&self) -> io::Result<HubSnapshot> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.fabric_tx
            .send(FabricCommand::Snapshot { reply: tx })
            .await
            .map_err(|_| io::Error::other("hub fabric task stopped"))?;
        let fabric = rx
            .await
            .map_err(|_| io::Error::other("hub fabric snapshot dropped"))?;
        let active_sessions = self
            .sessions
            .lock()
            .map(|guard| guard.iter().collect())
            .unwrap_or_default();
        Ok(HubSnapshot {
            mode: self.mode,
            udp_addr: self.udp_addr,
            tcp_addr: self.tcp_addr,
            quic_addr: self.quic_addr,
            configured_peers: self.configured_peers,
            active_sessions,
            fabric,
            udp: self.udp_stats.snapshot(),
        })
    }

    /// Gracefully stop all hub listeners, client sessions, and the fabric loop.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PeekedUdpCover {
    appearance: Appearance,
    phase: CoverPhase,
    dst_cid: Option<u64>,
    src_cid: Option<u64>,
    ssrc: Option<u32>,
}

/// Detect which cover appearance and phase an incoming UDP packet carries, plus its demux keys.
fn peek_udp_cover(datagram: &[u8]) -> Option<PeekedUdpCover> {
    let first = *datagram.first()?;
    if first == 0xc3 && datagram.len() >= 24 {
        let dst_bytes: [u8; 8] = datagram.get(6..14)?.try_into().ok()?;
        let src_bytes: [u8; 8] = datagram.get(15..23)?.try_into().ok()?;
        return Some(PeekedUdpCover {
            appearance: Appearance::QuicLike,
            phase: CoverPhase::Handshake,
            dst_cid: Some(u64::from_be_bytes(dst_bytes)),
            src_cid: Some(u64::from_be_bytes(src_bytes)),
            ssrc: None,
        });
    }
    if first == 0x43 && datagram.len() >= 13 {
        let dst_bytes: [u8; 8] = datagram.get(1..9)?.try_into().ok()?;
        return Some(PeekedUdpCover {
            appearance: Appearance::QuicLike,
            phase: CoverPhase::Established,
            dst_cid: Some(u64::from_be_bytes(dst_bytes)),
            src_cid: None,
            ssrc: None,
        });
    }
    if datagram.len() >= 17 && (first == 0x16 || first == 0x17) && datagram[1] == 0x03 {
        let phase = if first == 0x16 {
            CoverPhase::Handshake
        } else {
            CoverPhase::Established
        };
        let cid_bytes: [u8; 8] = datagram.get(5..13)?.try_into().ok()?;
        return Some(PeekedUdpCover {
            appearance: Appearance::TlsLike,
            phase,
            dst_cid: Some(u64::from_be_bytes(cid_bytes)),
            src_cid: None,
            ssrc: None,
        });
    }
    if datagram.len() >= 14 && (first & 0xc0) == 0x80 {
        let pt = datagram[1] & 0x7f;
        let phase = if (datagram[1] & 0x80) != 0 {
            CoverPhase::Handshake
        } else {
            CoverPhase::Established
        };
        if pt == 96 {
            let ssrc_bytes: [u8; 4] = datagram.get(8..12)?.try_into().ok()?;
            return Some(PeekedUdpCover {
                appearance: Appearance::MediaLike,
                phase,
                dst_cid: None,
                src_cid: None,
                ssrc: Some(u32::from_be_bytes(ssrc_bytes)),
            });
        }
    }
    None
}

fn active_carrier_for_appearance(appearance: Appearance) -> ActiveCarrier {
    match appearance {
        Appearance::QuicLike => ActiveCarrier::QuicLike,
        Appearance::MediaLike => ActiveCarrier::MediaLike,
        Appearance::TlsLike => ActiveCarrier::TlsLike,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_peer_worker(
    socket: Arc<UdpSocket>,
    peer_id: HubPeerId,
    generation: u64,
    cover: CoverConfig,
    mut sender: SecuritySender,
    mut receiver: SecurityReceiver,
    mut remote_addr: SocketAddr,
    mut vport: VirtualPort,
    mut ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    clock_origin: Instant,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut tx_pkt_num = 1u32;

        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = cancel.changed() => {
                    if *cancel.borrow() {
                        break;
                    }
                }
                maybe_in = ingress_rx.recv() => {
                    let Some((src_addr, datagram)) = maybe_in else {
                        break;
                    };
                    let Ok(decoded) = cover.decode(&datagram) else {
                        udp_stats.rx_cover_decode_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok(opened) = receiver.open(
                        hub_security_metadata(),
                        decoded.protected,
                        &mut plain_buf,
                    ) else {
                        udp_stats.rx_aead_open_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if remote_addr != src_addr {
                        remote_addr = src_addr;
                        let now_micros = u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
                        if let Ok(mut guard) = sessions.lock() {
                            let _ = guard.record_authenticated_roam(
                                peer_id,
                                generation,
                                src_addr,
                                now_micros,
                            );
                        }
                    }
                    if fabric_tx
                        .try_send(FabricCommand::ClientPacket {
                            peer_id,
                            packet: plain_buf[..opened.bytes].to_vec(),
                        })
                        .is_ok()
                    {
                        udp_stats.rx_forwarded_to_fabric.fetch_add(1, Ordering::Relaxed);
                    }
                }
                maybe_out = vport.recv_from_fabric() => {
                    let Some(payload) = maybe_out else {
                        break;
                    };
                    if let Ok(sealed) = sender.seal(
                        hub_security_metadata(),
                        &payload,
                        &mut seal_buf,
                    ) {
                        tx_pkt_num = tx_pkt_num.wrapping_add(1);
                        let meta = PacketMeta {
                            phase: CoverPhase::Established,
                            packet_number: CoverPacketNumber(tx_pkt_num),
                            media_timestamp: MediaTimestamp(tx_pkt_num.wrapping_mul(160)),
                        };
                        if let Ok(wire_len) = cover.encode(meta, &seal_buf[..sealed.bytes], &mut wire_buf) {
                            match socket.send_to(&wire_buf[..wire_len], remote_addr).await {
                                Ok(_) => {
                                    udp_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                                    HubUdpStats::observe_max(&udp_stats.tx_max_datagram_bytes, wire_len);
                                }
                                Err(_) => {
                                    udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        }
        clear_peer_cancel_if_gen(&peer_cancels, peer_id, generation);
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_demux_loop(
    socket: Arc<UdpSocket>,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: Arc<PeerRegistry>,
    peer_psks: Arc<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let clock_origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut pending: BTreeMap<[u8; 16], PendingUdpHandshake> = BTreeMap::new();
    let mut completed: BTreeMap<[u8; 16], CompletedUdpConfirmation> = BTreeMap::new();
    let mut active_udp: BTreeMap<HubPeerId, UdpPeerHandle> = BTreeMap::new();

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut rx_buf) => {
                let Ok((len, src_addr)) = recv_res else {
                    continue;
                };
                udp_stats.rx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&udp_stats.rx_max_datagram_bytes, len);
                let now_micros = u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
                let datagram = &rx_buf[..len];
                let Some(PeekedUdpCover {
                    appearance,
                    phase,
                    dst_cid: cid_opt,
                    src_cid: src_cid_opt,
                    ssrc: ssrc_opt,
                }) = peek_udp_cover(datagram)
                else {
                    udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                if phase == CoverPhase::Established {
                    // O(1) established UDP demux by ConnectionId or Ssrc -> per-peer worker task.
                    let matched = sessions.lock().ok().and_then(|guard| {
                        if let Some(cid) = cid_opt {
                            guard.lookup_by_cid(SessionCid(cid))
                        } else if let Some(ssrc) = ssrc_opt {
                            guard.lookup_by_ssrc(SessionSsrc(ssrc))
                        } else {
                            None
                        }
                    });
                    let Some(sess) = matched else {
                        udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if let Some(handle) = active_udp.get(&sess.peer_id)
                        && handle.generation == sess.generation
                    {
                        let _ = handle.ingress_tx.try_send((src_addr, datagram.to_vec()));
                    } else {
                        udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }

                // Handshake phase: prune stale pending & confirmation-replay entries first.
                let before_pending = pending.len();
                pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                let expired = before_pending.saturating_sub(pending.len());
                if expired > 0 {
                    udp_stats
                        .handshakes_expired
                        .fetch_add(u64::try_from(expired).unwrap_or(u64::MAX), Ordering::Relaxed);
                }
                completed.retain(|_, c| c.created.elapsed() < handshake_timeout);

                let bootstrap_cover = match cover_for_session(appearance, 0, 0, 0, 0) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                // Extract handshake body (strip cover header using observed client CID/SSRC).
                let hs_cover = match cover_for_session(
                    appearance,
                    cid_opt.unwrap_or(0),
                    src_cid_opt.unwrap_or(0),
                    0,
                    ssrc_opt.unwrap_or(0),
                ) {
                    Ok(c) => c,
                    Err(_) => bootstrap_cover,
                };
                let Ok(decoded) = hs_cover.decode(datagram) else {
                    udp_stats.rx_cover_decode_errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let body = decoded.protected;
                if body.len() < 21 || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC {
                    udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let msg_kind = body[4];
                let mut sess_bytes = [0u8; 16];
                sess_bytes.copy_from_slice(&body[5..21]);
                let payload = &body[21..];

                if msg_kind == HUB_MSG_M1 {
                    udp_stats.m1_received.fetch_add(1, Ordering::Relaxed);
                    let m1_digest = policy_digest_from_metadata(payload);
                    if let Some(existing) = pending.get(&sess_bytes) {
                        if existing.m1_digest == m1_digest {
                            match socket.send_to(&existing.m2_wire, src_addr).await {
                                Ok(_) => {
                                    udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                    udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                    HubUdpStats::observe_max(
                                        &udp_stats.tx_max_datagram_bytes,
                                        existing.m2_wire.len(),
                                    );
                                }
                                Err(_) => {
                                    udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if completed.contains_key(&sess_bytes) {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let per_ip_pending = pending
                        .values()
                        .filter(|p| p.remote_addr.ip() == src_addr.ip())
                        .count();
                    if pending.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                        || per_ip_pending >= MAX_PENDING_HANDSHAKES_PER_IP
                        || payload.len() < 12
                    {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let client_cid = u64::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                        payload[6], payload[7],
                    ]);
                    let client_ssrc =
                        u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                    let m1_bytes = &payload[12..];
                    let session_id = SessionId(sess_bytes);
                    let deadline = Time(now_micros.saturating_add(
                        u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000),
                    ));
                    let hub_cfg = HubConfig {
                        profile: noise_profile,
                        binding: HubBinding {
                            session: session_id,
                            configuration: [0x42; 32],
                            carrier: [appearance as u8; 32],
                            outer: [0x24; 32],
                        },
                        deadline,
                    };
                    let mut rng = RingEntropy(SystemRandom::new());
                    let Ok(mut responder) = HubResponder::new(
                        hub_cfg,
                        LocalSecret::new(Zeroizing::new(**server_secret)),
                        Time(now_micros),
                        &mut rng,
                    ) else {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };

                    let Ok(cid_raw) = random_bytes::<8>() else {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok(ssrc_raw) = random_bytes::<4>() else {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                    let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));

                    let mut resolved_peer: Option<HubPeerId> = None;
                    let read_res = responder.read_initiation(
                        Time(now_micros),
                        m1_bytes,
                        |client_noise, init_payload| {
                            // Verify encrypted (MemberPublicKey[32] || Ed25519Sig[64]) inside M1.
                            if init_payload.len() != 96 {
                                return None;
                            }
                            let record = registry.lookup_by_noise(NoiseKey(client_noise.0))?;
                            let mut mem_bytes = [0u8; 32];
                            mem_bytes.copy_from_slice(&init_payload[..32]);
                            let member = MemberPublicKey(mem_bytes);
                            if !registry.verify_member_binding(record.id, member) {
                                return None;
                            }
                            let transcript = member_transcript(session_id, client_noise, server_pub);
                            if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
                                return None;
                            }
                            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                                let raw = peer_psks.get(&record.id)?;
                                Some(Psk::new(Zeroizing::new(**raw)))
                            } else {
                                None
                            };
                            let debug_info =
                                make_assigned_debug_info(record, assigned_cid, assigned_ssrc);
                            let meta = debug_info.encode().ok()?;
                            let policy_digest = policy_digest_from_metadata(&meta);
                            resolved_peer = Some(record.id);
                            Some(PeerAdmission {
                                psk,
                                policy_digest,
                                response_metadata: meta,
                            })
                        },
                    );
                    if read_res.is_err() {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some(peer_id) = resolved_peer else {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let mut m2_buf = [0u8; 512];
                    let Ok(f2) = responder.write_response(Time(now_micros), &mut m2_buf) else {
                        udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let mut resp_body = Vec::with_capacity(21 + f2.bytes);
                    resp_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                    resp_body.push(HUB_MSG_M2);
                    resp_body.extend_from_slice(&sess_bytes);
                    resp_body.extend_from_slice(&m2_buf[..f2.bytes]);

                    let reply_cover = match cover_for_session(
                        appearance,
                        assigned_cid.0,
                        client_cid,
                        assigned_ssrc.0,
                        client_ssrc,
                    ) {
                        Ok(c) => c,
                        Err(_) => {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let meta = PacketMeta {
                        phase: CoverPhase::Handshake,
                        packet_number: CoverPacketNumber(1),
                        media_timestamp: MediaTimestamp(1),
                    };
                    if let Ok(n) = reply_cover.encode(meta, &resp_body, &mut wire_buf) {
                        let m2_wire = wire_buf[..n].to_vec();
                        match socket.send_to(&m2_wire, src_addr).await {
                            Ok(_) => {
                                udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                HubUdpStats::observe_max(&udp_stats.tx_max_datagram_bytes, n);
                            }
                            Err(_) => {
                                udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        pending.insert(
                            sess_bytes,
                            PendingUdpHandshake {
                                responder,
                                session_id,
                                peer_id,
                                appearance,
                                cid: assigned_cid,
                                ssrc: assigned_ssrc,
                                client_cid,
                                remote_addr: src_addr,
                                m1_digest,
                                m2_wire,
                                created: Instant::now(),
                            },
                        );
                    }
                } else if msg_kind == HUB_MSG_C_CONF {
                    udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                    let c_conf_digest = policy_digest_from_metadata(payload);
                    if let Some(done) = completed.get(&sess_bytes) {
                        let still_active = sessions.lock().ok().is_some_and(|guard| {
                            guard
                                .get_peer(done.peer_id)
                                .is_some_and(|s| s.generation == done.generation)
                        });
                        if done.c_conf_digest == c_conf_digest && still_active {
                            match socket.send_to(&done.s_conf_wire, src_addr).await {
                                Ok(_) => {
                                    udp_stats.s_conf_replayed.fetch_add(1, Ordering::Relaxed);
                                    udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                    HubUdpStats::observe_max(
                                        &udp_stats.tx_max_datagram_bytes,
                                        done.s_conf_wire.len(),
                                    );
                                }
                                Err(_) => {
                                    udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    let Some(mut pend) = pending.remove(&sess_bytes) else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if pend
                        .responder
                        .read_confirmation(Time(now_micros), payload)
                        .is_err()
                    {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mut sconf_buf = [0u8; 256];
                    let Ok(fs) = pend
                        .responder
                        .write_confirmation(Time(now_micros), &mut sconf_buf)
                    else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok(est) = pend.responder.finish_with_confirmation(Time(now_micros)) else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let mut root = est.root;
                    let Ok(sender) = root.sender(
                        Purpose::Data,
                        LaneId(0),
                        security_limits(),
                        Protection::ChaCha20Poly1305,
                    ) else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok(receiver) = root.receiver(
                        Purpose::Data,
                        LaneId(0),
                        security_limits(),
                        Protection::ChaCha20Poly1305,
                    ) else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Some(record) = registry.get(pend.peer_id).cloned() else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok((vport, handle)) =
                        virtual_port_pair(mode.packet_layer(), HUB_PORT_QUEUE_CAPACITY)
                    else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let port_sender = handle.sender_clone();
                    let active_sess = match sessions.lock() {
                        Ok(mut guard) => match guard.activate(
                            pend.peer_id,
                            pend.cid,
                            pend.ssrc,
                            active_carrier_for_appearance(pend.appearance),
                            src_addr,
                            now_micros,
                        ) {
                            Ok((s, _displaced)) => s,
                            Err(_) => {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        },
                        Err(_) => {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let Ok(sess_cover) = cover_for_session(
                        pend.appearance,
                        pend.cid.0,
                        pend.client_cid,
                        pend.ssrc.0,
                        pend.ssrc.0,
                    ) else {
                        udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let peer_id = pend.peer_id;
                    let generation = active_sess.generation;
                    let cancel_rx = register_peer_cancel(&peer_cancels, peer_id, generation);
                    let (ingress_tx, ingress_rx) =
                        mpsc::channel::<(SocketAddr, Vec<u8>)>(HUB_PORT_QUEUE_CAPACITY);
                    active_udp.insert(
                        peer_id,
                        UdpPeerHandle {
                            generation,
                            ingress_tx,
                        },
                    );
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let _ = fabric_tx
                        .send(FabricCommand::AttachClient {
                            record: Box::new(record),
                            port_sender,
                            ready: ready_tx,
                        })
                        .await;
                    let _ = ready_rx.await;
                    spawn_udp_peer_worker(
                        Arc::clone(&socket),
                        peer_id,
                        generation,
                        sess_cover,
                        sender,
                        receiver,
                        src_addr,
                        vport,
                        ingress_rx,
                        Arc::clone(&sessions),
                        Arc::clone(&peer_cancels),
                        Arc::clone(&udp_stats),
                        fabric_tx.clone(),
                        clock_origin,
                        shutdown.clone(),
                        cancel_rx,
                    );
                    // Send server confirmation back to client and retain bounded replay entry
                    // so duplicate C_CONF recovers a lost S_CONF without installing a 2nd session.
                    let mut conf_body = Vec::with_capacity(21 + fs.bytes);
                    conf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                    conf_body.push(HUB_MSG_S_CONF);
                    conf_body.extend_from_slice(&pend.session_id.0);
                    conf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                    let meta = PacketMeta {
                        phase: CoverPhase::Handshake,
                        packet_number: CoverPacketNumber(2),
                        media_timestamp: MediaTimestamp(2),
                    };
                    if let Ok(n) = sess_cover.encode(meta, &conf_body, &mut wire_buf) {
                        let s_conf_wire = wire_buf[..n].to_vec();
                        completed.retain(|_, c| c.peer_id != peer_id);
                        if completed.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                            && let Some(oldest_key) = completed
                                .iter()
                                .min_by_key(|(_, v)| v.created)
                                .map(|(k, _)| *k)
                        {
                            completed.remove(&oldest_key);
                        }
                        completed.insert(
                            sess_bytes,
                            CompletedUdpConfirmation {
                                c_conf_digest,
                                s_conf_wire: s_conf_wire.clone(),
                                peer_id,
                                generation,
                                created: Instant::now(),
                            },
                        );
                        match socket.send_to(&s_conf_wire, src_addr).await {
                            Ok(_) => {
                                udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                HubUdpStats::observe_max(&udp_stats.tx_max_datagram_bytes, n);
                            }
                            Err(_) => {
                                udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn write_framed<W: AsyncWriteExt + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

async fn read_framed<R: AsyncReadExt + Unpin>(r: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hub TCP frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    server_tls: Arc<ServerTls>,
    allowlist: Arc<MemberAllowlist>,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: Arc<PeerRegistry>,
    peer_psks: Arc<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let session_cfg = SessionConfig {
        layer: mode.packet_layer(),
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = server_accept_io(
        stream,
        &server_tls,
        &allowlist,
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
            carrier: [0x77; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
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
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, _| {
            let record = registry.lookup_by_noise(NoiseKey(client_noise.0))?;
            // Enforce strict 1:1 binding between TLS-verified Ed25519 member and Noise X25519 key!
            if !registry.verify_member_binding(record.id, tls_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let raw = peer_psks.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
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
    let mut sender = root
        .sender(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut receiver = root
        .receiver(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let record = registry
        .get(peer_id)
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let (mut vport, handle) = virtual_port_pair(mode.packet_layer(), HUB_PORT_QUEUE_CAPACITY)?;
    let port_sender = handle.sender_clone();

    let active_sess = sessions
        .lock()
        .map_err(|_| io::Error::other("session lock poisoned"))?
        .activate(
            peer_id,
            cid,
            ssrc,
            ActiveCarrier::TcpTls,
            remote_addr,
            now_micros,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .0;
    let mut cancel_rx = register_peer_cancel(&peer_cancels, peer_id, active_sess.generation);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClient {
            record: Box::new(record),
            port_sender,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;
    // Emit S_CONF only AFTER the peer is attached to the fabric so packets never race startup.
    write_framed(&mut tls_io, &s_conf_buf[..fs.bytes]).await?;

    let (mut reader, mut writer) = tokio::io::split(tls_io);
    let mut writer_task = tokio::spawn(async move {
        let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
        while let Some(pkt) = vport.recv_from_fabric().await {
            if let Ok(sealed) = sender.seal(hub_security_metadata(), &pkt, &mut seal_buf)
                && write_framed(&mut writer, &seal_buf[..sealed.bytes])
                    .await
                    .is_err()
            {
                break;
            }
        }
    });
    let r_fabric_tx = fabric_tx.clone();
    let mut reader_task = tokio::spawn(async move {
        let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
        while let Ok(frame) = read_framed(&mut reader, MAX_HUB_DATAGRAM).await {
            if let Ok(opened) = receiver.open(hub_security_metadata(), &frame, &mut plain_buf) {
                let _ = r_fabric_tx.try_send(FabricCommand::ClientPacket {
                    peer_id,
                    packet: plain_buf[..opened.bytes].to_vec(),
                });
            }
        }
    });
    tokio::select! {
        _ = shutdown.changed() => {}
        _ = cancel_rx.changed() => {}
        _ = &mut writer_task => {}
        _ = &mut reader_task => {}
    }
    writer_task.abort();
    reader_task.abort();
    clear_peer_cancel_if_gen(&peer_cancels, peer_id, active_sess.generation);

    let should_detach = sessions.lock().ok().is_some_and(|mut guard| {
        if guard
            .get_peer(peer_id)
            .is_some_and(|s| s.generation == active_sess.generation)
        {
            guard.remove_peer(peer_id);
            true
        } else {
            false
        }
    });
    if should_detach {
        let _ = fabric_tx
            .send(FabricCommand::DetachClient { peer_id })
            .await;
    }
    let _ = server_pub;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_quic_client(
    conn: l2tunnel_quic::AuthenticatedConnection,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    registry: Arc<PeerRegistry>,
    peer_psks: Arc<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let info = *conn.info();
    let remote_addr = conn.peer_addr();
    let (mut control, _dg_tx, _dg_rx) = conn.into_parts();
    let session_id = SessionId(info.session_id);
    let authed_member = info.member;
    let now_micros = 1_000u64;
    let deadline = Time(
        now_micros
            .saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x88; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut responder = HubResponder::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(**server_secret)),
        Time(now_micros),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let m1 = read_framed(&mut control, MAX_INITIATION_BYTES).await?;
    let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
    let ssrc = SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1));
    let mut resolved_peer: Option<HubPeerId> = None;
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, _| {
            let record = registry.lookup_by_noise(NoiseKey(client_noise.0))?;
            if !registry.verify_member_binding(record.id, authed_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let raw = peer_psks.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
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
    write_framed(&mut control, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut control, 256).await?;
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
    let mut sender = root
        .sender(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut receiver = root
        .receiver(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let record = registry
        .get(peer_id)
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let (mut vport, handle) = virtual_port_pair(mode.packet_layer(), HUB_PORT_QUEUE_CAPACITY)?;
    let port_sender = handle.sender_clone();

    let active_sess = sessions
        .lock()
        .map_err(|_| io::Error::other("session lock poisoned"))?
        .activate(
            peer_id,
            cid,
            ssrc,
            ActiveCarrier::Quic,
            remote_addr,
            now_micros,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .0;
    let mut cancel_rx = register_peer_cancel(&peer_cancels, peer_id, active_sess.generation);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClient {
            record: Box::new(record),
            port_sender,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;
    write_framed(&mut control, &s_conf_buf[..fs.bytes]).await?;

    let (mut reader, mut writer) = tokio::io::split(control);
    let mut writer_task = tokio::spawn(async move {
        let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
        while let Some(pkt) = vport.recv_from_fabric().await {
            if let Ok(sealed) = sender.seal(hub_security_metadata(), &pkt, &mut seal_buf)
                && write_framed(&mut writer, &seal_buf[..sealed.bytes])
                    .await
                    .is_err()
            {
                break;
            }
        }
    });
    let r_fabric_tx = fabric_tx.clone();
    let mut reader_task = tokio::spawn(async move {
        let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
        while let Ok(frame) = read_framed(&mut reader, MAX_HUB_DATAGRAM).await {
            if let Ok(opened) = receiver.open(hub_security_metadata(), &frame, &mut plain_buf) {
                let _ = r_fabric_tx.try_send(FabricCommand::ClientPacket {
                    peer_id,
                    packet: plain_buf[..opened.bytes].to_vec(),
                });
            }
        }
    });
    tokio::select! {
        _ = shutdown.changed() => {}
        _ = cancel_rx.changed() => {}
        _ = &mut writer_task => {}
        _ = &mut reader_task => {}
    }
    writer_task.abort();
    reader_task.abort();
    clear_peer_cancel_if_gen(&peer_cancels, peer_id, active_sess.generation);

    let should_detach = sessions.lock().is_ok_and(|mut guard| {
        if guard
            .get_peer(peer_id)
            .is_some_and(|s| s.generation == active_sess.generation)
        {
            guard.remove_peer(peer_id);
            true
        } else {
            false
        }
    });
    if should_detach {
        let _ = fabric_tx
            .send(FabricCommand::DetachClient { peer_id })
            .await;
    }
    Ok(())
}

/// Client carrier transport selection when connecting to a multi-client [`HubServer`].
pub enum HubClientCarrier {
    /// Direct UDP with appearance cover (`QuicLike`, `MediaLike`, or `TlsLike`).
    Udp {
        /// Server UDP address.
        remote: SocketAddr,
        /// Selected UDP cover appearance.
        appearance: Appearance,
    },
    /// Maintained TCP/TLS 1.3 connection (supporting `--sni` cover + `--server-pin`).
    TcpTls {
        /// Server TCP address.
        remote: SocketAddr,
        /// Verified TLS client policy (CA + optional `--sni` + optional `--server-pin`).
        tls: ClientTls,
        /// Certificate verification hostname.
        server_name: String,
    },
    /// Genuine Quinn QUIC TLS 1.3 connection (supporting ALPN + `--server-pin`).
    Quic {
        /// Server QUIC UDP address.
        remote: SocketAddr,
        /// Verified QUIC client config (CA + optional `--server-pin`).
        config: QuicClientConfig,
        /// Certificate verification hostname.
        server_name: String,
    },
}

/// Client configuration for connecting to a multi-client [`HubServer`].
pub struct HubClientConfig {
    /// Selected inner layer (`Ethernet` for L2/VXLAN, `Ip` for L3).
    pub layer: PacketLayer,
    /// Selected outer carrier.
    pub carrier: HubClientCarrier,
    /// Required Noise pattern (`Ik` or `IkPsk2`).
    pub noise_profile: NoiseProfile,
    /// Client static X25519 private key.
    pub client_noise_secret: Zeroizing<[u8; 32]>,
    /// Pinned server static X25519 public key.
    pub server_noise_public: PeerKey,
    /// Optional per-peer PSK (`IkPsk2`).
    pub psk: Option<Zeroizing<[u8; 32]>>,
    /// Client Ed25519 PKCS#8 identity key.
    pub member_pkcs8: Zeroizing<Vec<u8>>,
    /// Handshake timeout.
    pub handshake_timeout: Duration,
}

/// Connected multi-client hub client handle carrying the server's read-only debug assignment.
pub struct HubClient {
    assigned: AssignedDebugInfo,
    port_handle: FabricPortHandle,
    roam_tx: Option<mpsc::Sender<SocketAddr>>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Optional Unix socket protector callback invoked before sending or connecting
/// an outer hub client socket (used on Android for `VpnService.protect()`).
#[cfg(unix)]
pub type HubSocketProtector =
    Arc<dyn Fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()> + Send + Sync>;

#[cfg(unix)]
type MaybeProtector = Option<HubSocketProtector>;
#[cfg(not(unix))]
type MaybeProtector = ();

#[cfg(unix)]
fn apply_protector<T: std::os::fd::AsFd>(protector: &MaybeProtector, socket: &T) -> io::Result<()> {
    if let Some(cb) = protector {
        cb(socket.as_fd())?;
    }
    Ok(())
}

impl HubClient {
    /// Connect and authenticate to a multi-client [`HubServer`], returning the verified
    /// read-only [`AssignedDebugInfo`] (forced VNI, domain ID, VRF, IP, isolation).
    pub async fn connect(config: HubClientConfig) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::connect_inner(config, None).await
        }
        #[cfg(not(unix))]
        {
            Self::connect_inner(config, ()).await
        }
    }

    /// Connect and authenticate to a multi-client [`HubServer`], protecting every
    /// outer UDP/TCP/QUIC socket via `protector` before sending or connecting
    /// (used on Android for `VpnService.protect()`).
    #[cfg(unix)]
    pub async fn connect_with_socket_protector(
        config: HubClientConfig,
        protector: Option<HubSocketProtector>,
    ) -> io::Result<Self> {
        Self::connect_inner(config, protector).await
    }

    async fn connect_inner(config: HubClientConfig, protector: MaybeProtector) -> io::Result<Self> {
        match config.carrier {
            HubClientCarrier::Udp { remote, appearance } => {
                connect_hub_udp(
                    config.layer,
                    remote,
                    appearance,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    protector,
                )
                .await
            }
            HubClientCarrier::TcpTls {
                remote,
                tls,
                server_name,
            } => {
                connect_hub_tcp(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    protector,
                )
                .await
            }
            HubClientCarrier::Quic {
                remote,
                config: qcfg,
                server_name,
            } => {
                connect_hub_quic(
                    config.layer,
                    remote,
                    qcfg,
                    &server_name,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    protector,
                )
                .await
            }
        }
    }

    /// Read-only server-assigned debug info received encrypted inside Noise M2
    /// (shows `forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `peer_name`).
    pub fn assigned_debug_info(&self) -> &AssignedDebugInfo {
        &self.assigned
    }

    /// Send an Ethernet or IP packet through the authenticated hub session.
    pub fn send_packet(&self, packet: Vec<u8>) -> bool {
        self.port_handle.try_send_to_client(packet)
    }

    /// Receive the next packet delivered by the server hub.
    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.port_handle.recv_from_client().await
    }

    /// Trigger a live UDP source-port rebind (simulating client NAT roaming) for UDP clients.
    pub async fn roam_udp_socket(&self, new_bind: SocketAddr) -> io::Result<()> {
        let Some(tx) = &self.roam_tx else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "roaming is only supported for UDP hub clients",
            ));
        };
        tx.send(new_bind)
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))
    }

    /// Close this client session cleanly.
    pub async fn close(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_udp(
    layer: PacketLayer,
    remote: SocketAddr,
    appearance: Appearance,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    #[cfg(unix)]
    apply_protector(&protector, &socket)?;
    #[cfg(not(unix))]
    let _ = &protector;
    let session_id = SessionId(random_bytes::<16>()?);
    let client_cid = u64::from_be_bytes(random_bytes::<8>()?).max(1);
    let client_ssrc = u32::from_be_bytes(random_bytes::<4>()?).max(1);

    let local_secret = LocalSecret::new(Zeroizing::new(*client_noise_secret));
    let client_noise_pub = local_secret.public_key();
    let id_key = IdentityKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let transcript = member_transcript(session_id, client_noise_pub, server_noise_public);
    let sig = id_key
        .sign(&transcript)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut init_payload = Vec::with_capacity(96);
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [appearance as u8; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        local_secret,
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    initiator
        .set_initiation_payload(&init_payload)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut m1_body = Vec::with_capacity(21 + 12 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&client_cid.to_be_bytes());
    m1_body.extend_from_slice(&client_ssrc.to_be_bytes());
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);

    const HUB_UDP_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_UDP_RETRY_MAX: Duration = Duration::from_secs(2);

    let started = Instant::now();
    let overall_deadline = started + handshake_timeout;

    let hs_send_cover = cover_for_session(appearance, client_cid, 0, client_ssrc, 0)?;
    let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let n1 = hs_send_cover
        .encode(
            PacketMeta {
                phase: CoverPhase::Handshake,
                packet_number: CoverPacketNumber(1),
                media_timestamp: MediaTimestamp(1),
            },
            &m1_body,
            &mut wire_buf,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let m1_wire = wire_buf[..n1].to_vec();

    // Stage 1: M1 -> M2 with bounded deadline-driven retries.
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut m1_attempts: u32 = 0;
    let mut retry_delay = HUB_UDP_RETRY_INITIAL;
    let assigned = 'm2_exchange: loop {
        let now = Instant::now();
        if now >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub UDP handshake failed at stage=m2_wait (remote={remote}, m1_attempts={m1_attempts}, elapsed_ms={})",
                    started.elapsed().as_millis()
                ),
            ));
        }
        m1_attempts = m1_attempts.saturating_add(1);
        socket.send_to(&m1_wire, remote).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("hub UDP handshake failed at stage=m1_send (remote={remote}, attempt={m1_attempts}): {e}"),
            )
        })?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(peek2) = peek_udp_cover(&rx_buf[..n2]) else {
                        continue;
                    };
                    let Ok(hs_recv_cover) = cover_for_session(
                        appearance,
                        client_cid,
                        peek2.src_cid.unwrap_or(0),
                        client_ssrc,
                        peek2.ssrc.unwrap_or(0),
                    ) else {
                        continue;
                    };
                    let Ok(dec2) = hs_recv_cover.decode(&rx_buf[..n2]) else {
                        continue;
                    };
                    if dec2.protected.len() < 21
                        || dec2.protected[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || dec2.protected[4] != HUB_MSG_M2
                        || dec2.protected[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_response(Time(120), &dec2.protected[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub UDP handshake failed at stage=m2_auth (remote={remote}): {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("hub UDP handshake failed at stage=m2_metadata: {e:?}"),
                            )
                        })?;
                    break 'm2_exchange info;
                }
                Ok(Err(e)) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("hub UDP handshake failed at stage=m2_wait (remote={remote}): {e}"),
                    ));
                }
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_UDP_RETRY_MAX);
    };

    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut cconf_body = Vec::with_capacity(21 + fc.bytes);
    cconf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    cconf_body.push(HUB_MSG_C_CONF);
    cconf_body.extend_from_slice(&session_id.0);
    cconf_body.extend_from_slice(&cconf_buf[..fc.bytes]);

    let sess_cover = cover_for_session(
        appearance,
        client_cid,
        assigned.assigned_cid.0,
        assigned.assigned_ssrc.0,
        assigned.assigned_ssrc.0,
    )?;
    let nc = sess_cover
        .encode(
            PacketMeta {
                phase: CoverPhase::Handshake,
                packet_number: CoverPacketNumber(2),
                media_timestamp: MediaTimestamp(2),
            },
            &cconf_body,
            &mut wire_buf,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let cconf_wire = wire_buf[..nc].to_vec();

    // Stage 2: C_CONF -> S_CONF with bounded deadline-driven retries (recovers dropped C_CONF or S_CONF).
    let mut cconf_attempts: u32 = 0;
    let mut retry_delay = HUB_UDP_RETRY_INITIAL;
    'sconf_exchange: loop {
        let now = Instant::now();
        if now >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub UDP handshake failed at stage=s_conf_wait (remote={remote}, c_conf_attempts={cconf_attempts}, elapsed_ms={})",
                    started.elapsed().as_millis()
                ),
            ));
        }
        cconf_attempts = cconf_attempts.saturating_add(1);
        socket.send_to(&cconf_wire, remote).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("hub UDP handshake failed at stage=c_conf_send (remote={remote}, attempt={cconf_attempts}): {e}"),
            )
        })?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((ns, _))) => {
                    let Ok(decs) = sess_cover.decode(&rx_buf[..ns]) else {
                        continue;
                    };
                    if decs.protected.len() < 21
                        || decs.protected[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || decs.protected[4] != HUB_MSG_S_CONF
                        || decs.protected[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_confirmation(Time(140), &decs.protected[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub UDP handshake failed at stage=s_conf_auth (remote={remote}): {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
                }
                Ok(Err(e)) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "hub UDP handshake failed at stage=s_conf_wait (remote={remote}): {e}"
                        ),
                    ));
                }
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_UDP_RETRY_MAX);
    }
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let mut sender = root
        .sender(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut receiver = root
        .receiver(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let (mut vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (roam_tx, mut roam_rx) = mpsc::channel::<SocketAddr>(8);

    let task = tokio::spawn(async move {
        let mut active_sock = socket;
        let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
        let mut pkt_num = 1u32;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(new_bind) = roam_rx.recv() => {
                    if let Ok(rebound) = UdpSocket::bind(new_bind).await {
                        #[cfg(unix)]
                        let ok = apply_protector(&protector, &rebound).is_ok();
                        #[cfg(not(unix))]
                        let ok = {
                            let _ = &protector;
                            true
                        };
                        if ok {
                            active_sock = rebound;
                        }
                    }
                }
                maybe_out = vport.recv_from_fabric() => {
                    let Some(pkt) = maybe_out else {
                        break;
                    };
                    if let Ok(sealed) = sender.seal(hub_security_metadata(), &pkt, &mut seal_buf) {
                        pkt_num = pkt_num.wrapping_add(1);
                        let meta = PacketMeta {
                            phase: CoverPhase::Established,
                            packet_number: CoverPacketNumber(pkt_num),
                            media_timestamp: MediaTimestamp(pkt_num.wrapping_mul(160)),
                        };
                        if let Ok(n) = sess_cover.encode(meta, &seal_buf[..sealed.bytes], &mut wire_buf) {
                            let _ = active_sock.send_to(&wire_buf[..n], remote).await;
                        }
                    }
                }
                in_res = active_sock.recv_from(&mut rx_buf) => {
                    let Ok((n, _)) = in_res else {
                        continue;
                    };
                    if let Ok(dec) = sess_cover.decode(&rx_buf[..n])
                        && let Ok(opened) = receiver.open(hub_security_metadata(), dec.protected, &mut plain_buf)
                    {
                        let _ = vport.try_send_to_fabric(plain_buf[..opened.bytes].to_vec());
                    }
                }
            }
        }
    });

    Ok(HubClient {
        assigned,
        port_handle,
        roam_tx: Some(roam_tx),
        shutdown_tx,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_tcp(
    layer: PacketLayer,
    remote: SocketAddr,
    tls: ClientTls,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let tcp = {
        #[cfg(unix)]
        {
            if let Some(cb) = &protector {
                let sock = if remote.is_ipv6() {
                    tokio::net::TcpSocket::new_v6()?
                } else {
                    tokio::net::TcpSocket::new_v4()?
                };
                cb(std::os::fd::AsFd::as_fd(&sock))?;
                tokio::time::timeout(handshake_timeout, sock.connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout")
                    })??
            } else {
                tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout")
                    })??
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &protector;
            tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout"))??
        }
    };
    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = client_connect_io(
        tcp,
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
            carrier: [0x77; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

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
    let mut sender = root
        .sender(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut receiver = root
        .receiver(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let (mut vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (mut reader, mut writer) = tokio::io::split(tls_io);

    let task = tokio::spawn(async move {
        let mut writer_task = tokio::spawn(async move {
            let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
            while let Some(pkt) = vport.recv_from_fabric().await {
                if let Ok(sealed) = sender.seal(hub_security_metadata(), &pkt, &mut seal_buf)
                    && write_framed(&mut writer, &seal_buf[..sealed.bytes])
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });
        let mut reader_task = tokio::spawn(async move {
            let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
            while let Ok(frame) = read_framed(&mut reader, MAX_HUB_DATAGRAM).await {
                if let Ok(opened) = receiver.open(hub_security_metadata(), &frame, &mut plain_buf) {
                    let _ = to_fabric.try_send(plain_buf[..opened.bytes].to_vec());
                }
            }
        });
        tokio::select! {
            _ = shutdown_rx.changed() => {}
            _ = &mut writer_task => {}
            _ = &mut reader_task => {}
        }
        writer_task.abort();
        reader_task.abort();
    });

    Ok(HubClient {
        assigned,
        port_handle,
        roam_tx: None,
        shutdown_tx,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_quic(
    layer: PacketLayer,
    remote: SocketAddr,
    qcfg: QuicClientConfig,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    #[cfg(unix)]
    apply_protector(&protector, &std_sock)?;
    #[cfg(not(unix))]
    let _ = &protector;
    let endpoint = QuicClientEndpoint::from_std_socket(std_sock, &qcfg)
        .map_err(|e| io::Error::other(format!("hub QUIC client bind: {e}")))?;
    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let conn = endpoint
        .connect(remote, server_name, &member, session_cfg)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e}")))?;
    let session_id = SessionId(conn.info().session_id);
    let (mut control, _dg_tx, _dg_rx) = conn.into_parts();

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x88; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut control, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut control, 512).await?;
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
    write_framed(&mut control, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut control, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let mut sender = root
        .sender(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut receiver = root
        .receiver(
            Purpose::Data,
            LaneId(0),
            security_limits(),
            Protection::ChaCha20Poly1305,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let (mut vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (mut reader, mut writer) = tokio::io::split(control);

    let task = tokio::spawn(async move {
        let mut writer_task = tokio::spawn(async move {
            let mut seal_buf = vec![0u8; MAX_HUB_DATAGRAM];
            while let Some(pkt) = vport.recv_from_fabric().await {
                if let Ok(sealed) = sender.seal(hub_security_metadata(), &pkt, &mut seal_buf)
                    && write_framed(&mut writer, &seal_buf[..sealed.bytes])
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });
        let mut reader_task = tokio::spawn(async move {
            let mut plain_buf = vec![0u8; MAX_HUB_DATAGRAM];
            while let Ok(frame) = read_framed(&mut reader, MAX_HUB_DATAGRAM).await {
                if let Ok(opened) = receiver.open(hub_security_metadata(), &frame, &mut plain_buf) {
                    let _ = to_fabric.try_send(plain_buf[..opened.bytes].to_vec());
                }
            }
        });
        tokio::select! {
            _ = shutdown_rx.changed() => {}
            _ = &mut writer_task => {}
            _ = &mut reader_task => {}
        }
        writer_task.abort();
        reader_task.abort();
    });

    Ok(HubClient {
        assigned,
        port_handle,
        roam_tx: None,
        shutdown_tx,
        task,
    })
}

#[cfg(test)]
mod tests;
