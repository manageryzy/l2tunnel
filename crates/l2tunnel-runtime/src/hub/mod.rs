//! Multi-client hub runtime supporting simultaneous mixed carriers (`quic-like`,
//! `media-like`, `tls-like` UDP demux + `tcp` TLS 1.3), Noise IK/IKpsk2 v2 +
//! Ed25519 peer authentication, read-only server-assigned debug metadata,
//! authenticated NAT roaming, atomic session replacement, and pluggable L2/VXLAN/L3
//! fabrics.

/// Pluggable L2/VXLAN/L3 server data-plane fabric.
pub mod fabric;
/// Full-packet obfuscated UDP (`udp-obfs`) wire framing for Hub v2.
pub mod obfs_carrier;
/// OpenVPN-like (`P_CONTROL_HARD_RESET_*` / `P_DATA_V2`) UDP wire framing for Hub v2.
pub mod openvpn_carrier;
/// Fake TCP (`raw-packet`) IPv4+TCP wire codec & Linux/Android raw socket owner for Hub v2.
pub mod raw_carrier;
mod raw_listener;
/// Per-peer high-speed Hub v2 Swift/FEC/fragmentation/LZ4/credit/control pipeline.
pub mod session_pipeline;
/// High-speed async QUIC DATAGRAM, coalesced stream, UDP, OpenVPN-like, and Fake TCP session runners.
pub mod session_runner;
/// Adaptive multi-connection TLS 1.3 data striping for Hub TCP/TLS sessions.
pub mod tcp_capsule;
/// Bounded per-client virtual [`l2tunnel_device::PacketDevice`] ports.
pub mod virtual_port;

pub use fabric::{FabricStatsSnapshot, HubFabric, HubFabricMode};
pub use raw_carrier::DEFAULT_HUB_RAW_MARK;
pub use session_pipeline::{
    HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF, HUB_SERVER_UDP_RCVBUF, HUB_SERVER_UDP_SNDBUF,
    HUB_TCP_NOTSENT_LOWAT, HubControlMsg, HubDataCrypto, HubPeerMetrics, HubPipelineEvent,
    HubRecordProfileSpec, HubSessionPipeline, OutboundWireFrame, tune_tcp_stream,
    tune_udp_socket_buffers,
};
pub use session_runner::{
    HubClientCommand, HubSessionExitReason, HubSessionTermination, HubTunnelPingResult,
    HubTunnelSpeedResult, HubUdpFlowRecoveryConfig, HubUdpFlowRecoverySnapshot,
    SharedPeerTelemetry, run_udp_client_session_with_sender,
};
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
    ActiveCarrier, ActiveSession, AssignedDebugInfo, HUB_CLIENT_OFFER_BYTES,
    HUB_CLIENT_OFFER_V2_BYTES, HubClientOffer, HubCompression, HubLaneBinding, HubLaneId,
    HubLaneRole, HubLaneState, HubLaneTransportChannel, HubNegotiatedProfile,
    HubPeerBindingSnapshot, HubPeerId, HubProtectionSuite, HubServerTransportPolicy, NoiseKey,
    PeerRecord, PeerRegistry, SessionCid, SessionSsrc, SessionTable, TcpRawCapsuleMode,
};
use l2tunnel_identity::{IdentityKey, MemberPublicKey, verify_signature};
use l2tunnel_quic::{
    ClientConfig as QuicClientConfig, ClientEndpoint as QuicClientEndpoint,
    EndpointLimits as QuicEndpointLimits, Profile as QuicProfile, ServerConfig as QuicServerConfig,
    ServerEndpoint as QuicServerEndpoint, TransportTuning as QuicTransportTuning,
};
use l2tunnel_vxlan::vtep::DomainId;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

const HUB_UDP_HANDSHAKE_MAGIC: [u8; 4] = *b"L2H2";
const HUB_MSG_M1: u8 = 1;
const HUB_MSG_M2: u8 = 2;
const HUB_MSG_C_CONF: u8 = 3;
const HUB_MSG_S_CONF: u8 = 4;
const HUB_HANDSHAKE_MEMBER_DOMAIN: &[u8] = b"l2tunnel/hub-member-v2\0";
const MAX_HUB_DATAGRAM: usize = 65_507;
pub(crate) const HUB_PORT_QUEUE_CAPACITY: usize = 2048;
const MAX_PENDING_HANDSHAKES_TOTAL: usize = 128;
const MAX_PENDING_HANDSHAKES_PER_IP: usize = 8;
const MAX_SEEN_M1_PER_PEER: usize = 64;
const MAX_SEEN_M1_TOTAL: usize = 4096;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Bounded per-peer wall-clock replay filter for Noise `M1` UDP handshakes (`L2HC` v2).
///
/// Rejects stale timestamps outside `±window_secs`, duplicate `(timestamp_secs, m1_digest)`
/// within `2 * window_secs`, and untimestamped `M1` when `require_timestamp` is enabled.
#[derive(Default)]
struct SeenM1Cache {
    per_peer: BTreeMap<HubPeerId, VecDeque<(u64, [u8; 32])>>,
    total: usize,
}

impl SeenM1Cache {
    fn check_and_record(
        &mut self,
        peer_id: HubPeerId,
        offer: Option<&HubClientOffer>,
        m1_digest: [u8; 32],
        window_secs: u64,
        require_timestamp: bool,
        now_secs: u64,
    ) -> bool {
        let client_ts = offer.map_or(0, |o| o.timestamp_secs);
        if client_ts == 0 {
            return !require_timestamp;
        }
        if window_secs == 0 {
            return true;
        }
        if now_secs == 0 || now_secs.abs_diff(client_ts) > window_secs {
            return false;
        }
        let retain = window_secs.saturating_mul(2);
        let ring = self.per_peer.entry(peer_id).or_default();
        while let Some(&(ts, _)) = ring.front() {
            if now_secs.abs_diff(ts) > retain {
                ring.pop_front();
                self.total = self.total.saturating_sub(1);
            } else {
                break;
            }
        }
        if ring
            .iter()
            .any(|&(ts, d)| ts == client_ts && d == m1_digest)
        {
            return false;
        }
        if ring.len() >= MAX_SEEN_M1_PER_PEER && ring.pop_front().is_some() {
            self.total = self.total.saturating_sub(1);
        }
        if self.total >= MAX_SEEN_M1_TOTAL
            && let Some(evict_peer) = self
                .per_peer
                .iter()
                .filter_map(|(pid, q)| q.front().map(|(ts, _)| (*pid, *ts)))
                .min_by_key(|&(_, ts)| ts)
                .map(|(pid, _)| pid)
            && let Some(q) = self.per_peer.get_mut(&evict_peer)
            && q.pop_front().is_some()
        {
            self.total = self.total.saturating_sub(1);
        }
        let ring = self.per_peer.entry(peer_id).or_default();
        ring.push_back((client_ts, m1_digest));
        self.total = self.total.saturating_add(1);
        true
    }
}

fn decode_udp_offer(init_payload: &[u8]) -> Option<Option<HubClientOffer>> {
    if init_payload.len() == 96 {
        Some(None)
    } else if init_payload.len() == 96 + HUB_CLIENT_OFFER_BYTES
        || init_payload.len() == 96 + HUB_CLIENT_OFFER_V2_BYTES
    {
        Some(Some(HubClientOffer::decode(&init_payload[96..]).ok()?))
    } else {
        None
    }
}

pub(crate) type PeerCancelMap =
    Arc<Mutex<BTreeMap<(HubPeerId, HubLaneId), (u64, watch::Sender<bool>)>>>;
pub(crate) type PeerTelemetryMap =
    Arc<Mutex<BTreeMap<(HubPeerId, HubLaneId), (u64, SharedPeerTelemetry)>>>;
pub(crate) type SharedRegistry = Arc<RwLock<PeerRegistry>>;
pub(crate) type SharedPeerPsks = Arc<RwLock<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>>;
pub(crate) type SharedAllowlist = Arc<RwLock<Arc<MemberAllowlist>>>;

pub(crate) fn register_peer_telemetry_lane(
    map: &PeerTelemetryMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
    telemetry: SharedPeerTelemetry,
    displaced: &[ActiveSession],
) {
    if let Ok(mut guard) = map.lock() {
        for old in displaced {
            if guard
                .get(&(old.peer_id, old.lane_id))
                .is_some_and(|(g, _)| *g == old.generation)
            {
                guard.remove(&(old.peer_id, old.lane_id));
            }
        }
        guard.insert((peer_id, lane_id), (generation, telemetry));
    }
}

pub(crate) fn clear_peer_telemetry_if_gen(
    map: &PeerTelemetryMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    if let Ok(mut guard) = map.lock()
        && guard
            .get(&(peer_id, lane_id))
            .is_some_and(|(gen_id, _)| *gen_id == generation)
    {
        guard.remove(&(peer_id, lane_id));
    }
}

fn rebuild_allowlist(registry: &PeerRegistry) -> io::Result<Arc<MemberAllowlist>> {
    let members: Vec<MemberPublicKey> = registry.iter().map(|p| p.member_key).collect();
    if members.is_empty() {
        // Keep a dummy zero allowlist if the last peer was revoked; lookups still fail closed.
        return Ok(Arc::new(
            MemberAllowlist::new(&[MemberPublicKey([0u8; 32])])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
        ));
    }
    Ok(Arc::new(MemberAllowlist::new(&members).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
    })?))
}

pub(crate) fn register_peer_cancel_lane(
    cancels: &PeerCancelMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
    displaced: &[ActiveSession],
) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = cancels.lock() {
        for old in displaced {
            if let Some((gen_id, old_tx)) = guard.get(&(old.peer_id, old.lane_id))
                && *gen_id == old.generation
            {
                let _ = old_tx.send(true);
                guard.remove(&(old.peer_id, old.lane_id));
            }
        }
        if let Some((_, old_tx)) = guard.insert((peer_id, lane_id), (generation, tx)) {
            let _ = old_tx.send(true);
        }
    }
    rx
}

fn cancel_peer(cancels: &PeerCancelMap, peer_id: HubPeerId) {
    if let Ok(mut guard) = cancels.lock() {
        for lane_id in [HubLaneId::PRIMARY, HubLaneId::SECONDARY] {
            if let Some((_, tx)) = guard.remove(&(peer_id, lane_id)) {
                let _ = tx.send(true);
            }
        }
    }
}

pub(crate) fn clear_peer_cancel_if_gen(
    cancels: &PeerCancelMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    if let Ok(mut guard) = cancels.lock()
        && guard
            .get(&(peer_id, lane_id))
            .is_some_and(|(gen_id, _)| *gen_id == generation)
    {
        guard.remove(&(peer_id, lane_id));
    }
}

pub(crate) async fn finish_server_lane_cleanup(
    sessions: &Arc<Mutex<SessionTable>>,
    peer_cancels: &PeerCancelMap,
    peer_telemetry: &PeerTelemetryMap,
    fabric_tx: &mpsc::Sender<FabricCommand>,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    clear_peer_cancel_if_gen(peer_cancels, peer_id, lane_id, generation);
    clear_peer_telemetry_if_gen(peer_telemetry, peer_id, lane_id, generation);
    let cleanup = sessions
        .lock()
        .ok()
        .map(|mut guard| guard.remove_lane(peer_id, lane_id, generation));
    if let Some((Some(_removed), remaining)) = cleanup {
        if !remaining {
            let _ = fabric_tx
                .send(FabricCommand::DetachClient { peer_id })
                .await;
        } else if lane_id == HubLaneId::SECONDARY {
            let _ = fabric_tx
                .send(FabricCommand::DetachClientDownlink { peer_id })
                .await;
        }
    }
}

fn merge_lane_metrics(primary: HubPeerMetrics, secondary: HubPeerMetrics) -> HubPeerMetrics {
    HubPeerMetrics {
        tx_packets: primary.tx_packets.saturating_add(secondary.tx_packets),
        tx_bytes: primary.tx_bytes.saturating_add(secondary.tx_bytes),
        rx_packets: primary.rx_packets.saturating_add(secondary.rx_packets),
        rx_bytes: primary.rx_bytes.saturating_add(secondary.rx_bytes),
        wire_tx_packets: primary
            .wire_tx_packets
            .saturating_add(secondary.wire_tx_packets),
        wire_tx_bytes: primary
            .wire_tx_bytes
            .saturating_add(secondary.wire_tx_bytes),
        wire_rx_packets: primary
            .wire_rx_packets
            .saturating_add(secondary.wire_rx_packets),
        wire_rx_bytes: primary
            .wire_rx_bytes
            .saturating_add(secondary.wire_rx_bytes),
        tx_drops: primary.tx_drops.saturating_add(secondary.tx_drops),
        rx_drops: primary.rx_drops.saturating_add(secondary.rx_drops),
        rtt_micros: if primary.rtt_micros > 0 {
            primary.rtt_micros
        } else {
            secondary.rtt_micros
        },
        swift_sources: primary
            .swift_sources
            .saturating_add(secondary.swift_sources),
        swift_repairs: primary
            .swift_repairs
            .saturating_add(secondary.swift_repairs),
        swift_retransmits: primary
            .swift_retransmits
            .saturating_add(secondary.swift_retransmits),
        swift_recovered: primary
            .swift_recovered
            .saturating_add(secondary.swift_recovered),
        swift_duplicates: primary
            .swift_duplicates
            .saturating_add(secondary.swift_duplicates),
        fec_numerator: primary.fec_numerator,
        fec_denominator: primary.fec_denominator,
        device_mtu: primary.device_mtu.max(secondary.device_mtu),
        path_mtu: primary.path_mtu.max(secondary.path_mtu),
        rate_budget_bps: primary.rate_budget_bps.max(secondary.rate_budget_bps),
        receive_rate_budget_bps: primary
            .receive_rate_budget_bps
            .max(secondary.receive_rate_budget_bps),
        tx_mux_channels: primary.tx_mux_channels.max(secondary.tx_mux_channels),
        rx_mux_channels: primary.rx_mux_channels.max(secondary.rx_mux_channels),
        record_epoch: primary.record_epoch.max(secondary.record_epoch),
        mux_admitted_packets: primary
            .mux_admitted_packets
            .saturating_add(secondary.mux_admitted_packets),
    }
}

pub(crate) struct RingEntropy(pub(crate) SystemRandom);

impl Entropy for RingEntropy {
    fn fill(&mut self, destination: &mut [u8; 32]) -> Result<(), EntropyError> {
        self.0.fill(destination).map_err(|_| EntropyError)
    }
}

pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    Ok(out)
}

fn observed_ipv4_route_mtu(addr: SocketAddr) -> Option<u16> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let v4 = match addr {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map(|ip4| std::net::SocketAddrV4::new(ip4, v6.port())),
        }?;
        l2tunnel_platform_linux::probe_ipv4_route_mtu(v4).ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = addr;
        None
    }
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

pub(crate) fn policy_digest_from_metadata(metadata: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, metadata).as_ref());
    out
}

pub(crate) fn make_assigned_debug_info(
    record: &PeerRecord,
    cid: SessionCid,
    ssrc: SessionSsrc,
    negotiated: Option<HubNegotiatedProfile>,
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
        negotiated,
    }
}

/// Canonical genuine Quinn QUIC profile for multi-client hub connections.
///
/// Retains the exact `v0.3.0` authenticated `SessionConfig` digest so legacy clients
/// remain wire-compatible, while [`hub_quic_transport_tuning`] upgrades the actual
/// Quinn transport to BBR congestion control, 4 MiB flow-control windows, and
/// 4 MiB / 2 MiB RFC 9221 `DATAGRAM` buffers.
pub fn hub_quic_profile() -> QuicProfile {
    let mut profile = QuicProfile::new(*b"l2t-hub-v2\0\0\0\0\0\x01");
    profile.control_window_bytes = 262_144;
    profile.udp_payload_ceiling = 1350;
    profile.max_datagram_bytes = 1024;
    profile
}

/// Recommended high-throughput Quinn transport tuning for multi-client Hub endpoints
/// (BBR congestion control, 4 MiB stream/connection windows, 4 MiB / 2 MiB DATAGRAM buffers,
/// and QUIC connection migration).
pub const fn hub_quic_transport_tuning() -> QuicTransportTuning {
    QuicTransportTuning::high_throughput_hub()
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
    /// Bound Fake TCP (`raw-packet`) address, if enabled (Linux/Android).
    pub raw_addr: Option<SocketAddr>,
    /// Bound full-packet obfuscated UDP (`udp-obfs`) address, if enabled.
    pub udp_obfs_addr: Option<SocketAddr>,
    /// Bound genuine HTTPS / HTTP/2 (`https`) address, if enabled.
    pub https_addr: Option<SocketAddr>,
    /// Number of configured peers in the server registry.
    pub configured_peers: usize,
    /// Currently connected authenticated client sessions.
    pub active_sessions: Vec<ActiveSession>,
    /// Data-plane fabric counters & FDB snapshot.
    pub fabric: FabricStatsSnapshot,
    /// Per-stage UDP handshake and established data-plane counters.
    pub udp: HubUdpStatsSnapshot,
    /// Per-peer live CSR throughput, RTT, drop, and Swift FEC/ARQ telemetry.
    pub peer_metrics: BTreeMap<HubPeerId, HubPeerMetrics>,
    /// Per-peer explicit control/uplink/downlink lane bindings and live states (`active`/`interrupted`/`unbound`).
    pub peer_bindings: BTreeMap<HubPeerId, HubPeerBindingSnapshot>,
}

/// Server configuration for [`HubServer`].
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
    /// Optional Fake TCP (`raw-packet`) bind address (Linux/Android; uses `server_tls`).
    pub raw_bind: Option<SocketAddr>,
    /// Optional `SO_MARK` value for `raw-packet` listener (default `0x1200_0000`).
    pub raw_mark: u32,
    /// Optional 5-byte `tls-like` Application Data cover on Fake TCP packets.
    pub raw_tls_like_cover: bool,
    /// Optional full-packet obfuscated UDP (`udp-obfs`) bind address.
    pub udp_obfs_bind: Option<SocketAddr>,
    /// 32-byte pre-shared obfuscation key (required when `udp_obfs_bind.is_some()`).
    pub udp_obfs_key: Option<Zeroizing<[u8; 32]>>,
    /// Optional genuine HTTPS / HTTP/2 (`https`) bind address.
    pub https_bind: Option<SocketAddr>,
    /// Verified HTTPS/H2 TLS server credentials & decoy policy (required when `https_bind.is_some()`).
    pub https_server_tls: Option<l2tunnel_https::ServerTls>,
    /// Canonical HTTPS `:authority` for `https_bind` (defaults to `"allowed.example"` when empty).
    pub https_authority: String,
    /// Canonical HTTPS `:path` for `https_bind` (defaults to `"/api/v1/stream"` when empty).
    pub https_path: String,
    /// Maximum concurrent active sessions (`1..=1024`).
    pub max_sessions: usize,
    /// Handshake completion timeout.
    pub handshake_timeout: Duration,
    /// Server-side transport negotiation policy (Swift FEC, QUIC DATAGRAM, MTU, LZ4, single-AEAD).
    pub transport_policy: HubServerTransportPolicy,
}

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

pub(crate) enum FabricCommand {
    AttachClientLane {
        record: Box<PeerRecord>,
        lane_role: HubLaneRole,
        port_sender: Option<FabricPortSender>,
        keep_companion: bool,
        ready: tokio::sync::oneshot::Sender<()>,
    },
    DetachClientDownlink {
        peer_id: HubPeerId,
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
    shutdown_tx: watch::Sender<bool>,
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
    if l2tunnel_cover::stun::is_stun_packet(datagram)
        && let Ok(decoded) = l2tunnel_cover::stun::decode_message(datagram)
        && decoded.has_fingerprint
        && decoded.msg_type == l2tunnel_cover::stun::MSG_BINDING_REQUEST
        && let Some((attr_type, _)) = decoded.payload
    {
        let phase = match attr_type {
            l2tunnel_cover::stun::ATTR_OPTIONAL_DATA => CoverPhase::Handshake,
            l2tunnel_cover::stun::ATTR_PADDING => CoverPhase::Established,
            _ => return None,
        };
        let cid_bytes: [u8; 8] = decoded.transaction_id[0..8].try_into().ok()?;
        return Some(PeekedUdpCover {
            appearance: Appearance::StunLike,
            phase,
            dst_cid: Some(u64::from_be_bytes(cid_bytes)),
            src_cid: None,
            ssrc: None,
        });
    }
    None
}

fn active_carrier_for_appearance(appearance: Appearance) -> ActiveCarrier {
    match appearance {
        Appearance::QuicLike => ActiveCarrier::QuicLike,
        Appearance::MediaLike => ActiveCarrier::MediaLike,
        Appearance::TlsLike => ActiveCarrier::TlsLike,
        Appearance::StunLike => ActiveCarrier::StunLike,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_peer_worker(
    socket: Arc<UdpSocket>,
    peer_id: HubPeerId,
    generation: u64,
    cover: CoverConfig,
    cid: SessionCid,
    client_cid: u64,
    ssrc: SessionSsrc,
    pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    remote_addr: SocketAddr,
    vport: VirtualPort,
    ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    telemetry: SharedPeerTelemetry,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    clock_origin: Instant,
    shutdown: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let lane_id = pipeline.lane_role().lane_id();
        let deliver_fabric_tx = fabric_tx.clone();
        let deliver_stats = Arc::clone(&udp_stats);
        let tx_stats = Arc::clone(&udp_stats);
        let (cover_errs, aead_errs) = session_runner::run_udp_server_peer_session(
            socket,
            peer_id,
            generation,
            cover,
            cid,
            client_cid,
            ssrc,
            pipeline,
            crypto,
            remote_addr,
            vport,
            ingress_rx,
            Arc::clone(&sessions),
            move |packet| {
                if deliver_fabric_tx
                    .try_send(FabricCommand::ClientPacket { peer_id, packet })
                    .is_ok()
                {
                    deliver_stats
                        .rx_forwarded_to_fabric
                        .fetch_add(1, Ordering::Relaxed);
                }
            },
            |app, lcid, pcid, ssrc_val| cover_for_session(app, lcid, pcid, ssrc_val, ssrc_val).ok(),
            move |wlen| {
                tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
            },
            telemetry,
            clock_origin,
            shutdown,
            cancel,
        )
        .await;
        if cover_errs > 0 {
            udp_stats
                .rx_cover_decode_errors
                .fetch_add(cover_errs, Ordering::Relaxed);
        }
        if aead_errs > 0 {
            udp_stats
                .rx_aead_open_errors
                .fetch_add(aead_errs, Ordering::Relaxed);
        }
        finish_server_lane_cleanup(
            &sessions,
            &peer_cancels,
            &peer_telemetry,
            &fabric_tx,
            peer_id,
            lane_id,
            generation,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_demux_loop(
    socket: Arc<UdpSocket>,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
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
    let mut pending_ovpn: BTreeMap<[u8; 16], PendingOpenVpnHandshake> = BTreeMap::new();
    let mut completed_ovpn: BTreeMap<[u8; 16], CompletedUdpConfirmation> = BTreeMap::new();
    let mut seen_m1 = SeenM1Cache::default();
    let mut ovpn_wire_buf = Vec::with_capacity(2048);
    // Lock-free local demux tables owned exclusively by the demux loop (zero SessionTable lock per packet!).
    let mut active_by_peer: BTreeMap<(HubPeerId, HubLaneId), UdpPeerHandle> = BTreeMap::new();
    let mut active_by_cid: HashMap<u64, UdpPeerHandle> = HashMap::new();
    let mut active_by_ssrc: HashMap<u32, UdpPeerHandle> = HashMap::new();
    let mut active_by_ovpn_pid: HashMap<u32, UdpPeerHandle> = HashMap::new();

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut rx_buf) => {
                let Ok((first_len, first_src)) = recv_res else {
                    continue;
                };
                // Drain up to 64 ready UDP datagrams per readiness event!
                let mut cur_len = first_len;
                let mut cur_src = first_src;
                for batch_idx in 0..64 {
                    if batch_idx > 0 {
                        match socket.try_recv_from(&mut rx_buf) {
                            Ok((n, s)) => {
                                cur_len = n;
                                cur_src = s;
                            }
                            Err(_) => break,
                        }
                    }
                    let len = cur_len;
                    let src_addr = cur_src;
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
                        // Answer bare RFC 8489 STUN Binding Requests (`0x0001` with FINGERPRINT
                        // and no payload attribute) so `stun-like` clients complete a standard
                        // bidirectional `0x0001 <-> 0x0101` transaction on the exact 5-tuple.
                        if l2tunnel_cover::stun::is_stun_packet(datagram) {
                            if let Ok(decoded) = l2tunnel_cover::stun::decode_message(datagram)
                                && decoded.has_fingerprint
                                && decoded.msg_type == l2tunnel_cover::stun::MSG_BINDING_REQUEST
                                && decoded.payload.is_none()
                            {
                                let mapped = match src_addr {
                                    SocketAddr::V4(v4) => l2tunnel_cover::stun::MappedAddr::V4(
                                        v4.ip().octets(),
                                        v4.port(),
                                    ),
                                    SocketAddr::V6(v6) => {
                                        if let Some(ip4) = v6.ip().to_ipv4_mapped() {
                                            l2tunnel_cover::stun::MappedAddr::V4(
                                                ip4.octets(),
                                                v6.port(),
                                            )
                                        } else {
                                            l2tunnel_cover::stun::MappedAddr::V6(
                                                v6.ip().octets(),
                                                v6.port(),
                                            )
                                        }
                                    }
                                };
                                let mut stun_resp =
                                    [0u8; l2tunnel_cover::stun::BARE_RESPONSE_V6_BYTES];
                                if let Ok(rn) = l2tunnel_cover::stun::encode_bare_binding_response(
                                    decoded.transaction_id,
                                    mapped,
                                    &mut stun_resp,
                                ) {
                                    let _ = socket.try_send_to(&stun_resp[..rn], src_addr);
                                }
                            }
                            continue;
                        }
                        // Also demux OpenVPN-like (`P_CONTROL_HARD_RESET_CLIENT_V2`, `P_CONTROL_V1`, `P_DATA_V2`)
                        // on the exact same shared UDP socket!
                        if let Some(ovpn) = openvpn_carrier::peek_openvpn_udp(datagram) {
                            match ovpn {
                                openvpn_carrier::PeekedOpenVpn::Data { peer_id24, .. } => {
                                    if let Some(handle) = active_by_ovpn_pid.get(&peer_id24) {
                                        if handle.ingress_tx.try_send((src_addr, datagram.to_vec())).is_err()
                                            && handle.ingress_tx.is_closed()
                                        {
                                            let cid_rm = handle.cid.0;
                                            let ssrc_rm = handle.ssrc.0;
                                            let opid_rm = handle.ovpn_pid;
                                            let pid_rm = handle.peer_id;
                                            let lane_rm = handle.lane_id;
                                            active_by_cid.remove(&cid_rm);
                                            active_by_ssrc.remove(&ssrc_rm);
                                            active_by_ovpn_pid.remove(&opid_rm);
                                            active_by_peer.remove(&(pid_rm, lane_rm));
                                        }
                                    } else {
                                        udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                openvpn_carrier::PeekedOpenVpn::Ack { .. } => {
                                    // Standard OpenVPN P_ACK_V1 acknowledging P_CONTROL_HARD_RESET_SERVER_V2.
                                }
                                openvpn_carrier::PeekedOpenVpn::Handshake {
                                    opcode,
                                    sender_sid,
                                    body,
                                } => {
                                    // Stateless standard 14-byte empty P_CONTROL_HARD_RESET_CLIENT_V2 ->
                                    // 26-byte empty P_CONTROL_HARD_RESET_SERVER_V2 prelude (< 2x size,
                                    // zero allocated state). Legacy non-empty 0x38 M1 remains accepted below.
                                    if opcode == openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2
                                        && body.is_empty()
                                        && datagram.len() == 14
                                    {
                                        if let Ok(reset_sid) = random_bytes::<8>()
                                            && openvpn_carrier::encode_openvpn_handshake(
                                                openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2,
                                                reset_sid,
                                                Some((sender_sid, 0)),
                                                0,
                                                &[],
                                                &mut ovpn_wire_buf,
                                            )
                                            .is_ok()
                                        {
                                            let _ = socket.send_to(&ovpn_wire_buf, src_addr).await;
                                        }
                                        continue;
                                    }
                                    pending_ovpn.retain(|_, p| p.created.elapsed() < handshake_timeout);
                                    completed_ovpn.retain(|_, c| c.created.elapsed() < handshake_timeout);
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
                                        if let Some(existing) = pending_ovpn.get(&sess_bytes) {
                                            if existing.m1_digest == m1_digest
                                                && existing.remote_addr == src_addr
                                            {
                                                if socket.send_to(&existing.m2_wire, src_addr).await.is_ok() {
                                                    udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                                    udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                                }
                                            } else {
                                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            continue;
                                        }
                                        if completed_ovpn.contains_key(&sess_bytes)
                                            || pending_ovpn.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                                        {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let session_id = SessionId(sess_bytes);
                                        let deadline = Time(now_micros.saturating_add(
                                            u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000),
                                        ));
                                        let hub_cfg = HubConfig {
                                            profile: noise_profile,
                                            binding: HubBinding {
                                                session: session_id,
                                                configuration: [0x42; 32],
                                                carrier: [0x55; 32],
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
                                        let Ok(cid_raw) = random_bytes::<8>() else { continue; };
                                        let Ok(ssrc_raw) = random_bytes::<4>() else { continue; };
                                        let Ok(server_sid) = random_bytes::<8>() else { continue; };
                                        let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                                        let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));
                                        let ovpn_pid = openvpn_carrier::ovpn_peer_id24(assigned_ssrc.0);
                                        let mut resolved_peer: Option<HubPeerId> = None;
                                        let mut negotiated_profile: Option<HubNegotiatedProfile> = None;
                                        let mut parsed_offer: Option<HubClientOffer> = None;
                                        let read_res = responder.read_initiation(
                                            Time(now_micros),
                                            payload,
                                            |client_noise, init_payload| {
                                                let offer = decode_udp_offer(init_payload)?;
                                                let reg = registry.read().ok()?;
                                                let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
                                                let mut mem_bytes = [0u8; 32];
                                                mem_bytes.copy_from_slice(&init_payload[..32]);
                                                let member = MemberPublicKey(mem_bytes);
                                                if !reg.verify_member_binding(record.id, member) {
                                                    return None;
                                                }
                                                let transcript = member_transcript(session_id, client_noise, server_pub);
                                                if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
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
                                                        &transport_policy,
                                                        record.quotas.max_bps,
                                                        ActiveCarrier::OpenVpnLike,
                                                        None,
                                                    )?)
                                                } else {
                                                    None
                                                };
                                                let debug_info = make_assigned_debug_info(
                                                    record,
                                                    assigned_cid,
                                                    assigned_ssrc,
                                                    neg,
                                                );
                                                let meta = debug_info.encode().ok()?;
                                                let policy_digest = policy_digest_from_metadata(&meta);
                                                resolved_peer = Some(record.id);
                                                negotiated_profile = neg;
                                                parsed_offer = offer;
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
                                        if !seen_m1.check_and_record(
                                            peer_id,
                                            parsed_offer.as_ref(),
                                            m1_digest,
                                            transport_policy.udp_replay_window_secs,
                                            transport_policy.require_m1_timestamp,
                                            unix_now_secs(),
                                        ) {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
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
                                        let (m2_opcode, m2_ack_id, m2_pkt_id) =
                                            if opcode == openvpn_carrier::OVPN_OP_CONTROL {
                                                (openvpn_carrier::OVPN_OP_CONTROL, 1, 1)
                                            } else {
                                                (openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2, 0, 0)
                                            };
                                        if openvpn_carrier::encode_openvpn_handshake(
                                            m2_opcode,
                                            server_sid,
                                            Some((sender_sid, m2_ack_id)),
                                            m2_pkt_id,
                                            &resp_body,
                                            &mut ovpn_wire_buf,
                                        )
                                        .is_ok()
                                        {
                                            let m2_wire = ovpn_wire_buf.clone();
                                            if socket.send_to(&m2_wire, src_addr).await.is_ok() {
                                                udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                            }
                                            pending_ovpn.insert(
                                                sess_bytes,
                                                PendingOpenVpnHandshake {
                                                    responder,
                                                    session_id,
                                                    peer_id,
                                                    cid: assigned_cid,
                                                    ssrc: assigned_ssrc,
                                                    ovpn_pid,
                                                    server_sid,
                                                    client_sid: sender_sid,
                                                    remote_addr: src_addr,
                                                    negotiated: negotiated_profile,
                                                    m1_digest,
                                                    m2_wire,
                                                    created: Instant::now(),
                                                },
                                            );
                                        }
                                    } else if msg_kind == HUB_MSG_C_CONF {
                                        udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                                        let c_conf_digest = policy_digest_from_metadata(payload);
                                        if let Some(done) = completed_ovpn.get(&sess_bytes) {
                                            if done.c_conf_digest == c_conf_digest
                                                && done.remote_addr == src_addr
                                                && socket.send_to(&done.s_conf_wire, src_addr).await.is_ok()
                                            {
                                                udp_stats.s_conf_replayed.fetch_add(1, Ordering::Relaxed);
                                                udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            continue;
                                        }
                                        let Some(mut pend) = pending_ovpn.remove(&sess_bytes) else {
                                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        };
                                        if pend.responder.read_confirmation(Time(now_micros), payload).is_err() {
                                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let mut sconf_buf = [0u8; 256];
                                        let Ok(fs) = pend.responder.write_confirmation(Time(now_micros), &mut sconf_buf) else {
                                            continue;
                                        };
                                        let Ok(est) = pend.responder.finish_with_confirmation(Time(now_micros)) else {
                                            continue;
                                        };
                                        let mut root = est.root;
                                        let suite = pend
                                            .negotiated
                                            .map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
                                        let Ok(crypto) = HubDataCrypto::from_root(&mut root, suite) else {
                                            continue;
                                        };
                                        let Some(record) = registry
                                            .read()
                                            .ok()
                                            .and_then(|r| r.get(pend.peer_id).cloned())
                                        else {
                                            continue;
                                        };
                                        let Ok(pipeline) = HubSessionPipeline::new_with_role(
                                            mode.packet_layer(),
                                            pend.negotiated,
                                            now_micros,
                                            false,
                                            record.quotas.max_bps,
                                        ) else {
                                            continue;
                                        };
                                        let lane_role = pipeline.lane_role();
                                        let lane_id = lane_role.lane_id();
                                        let port_cap = record
                                            .quotas
                                            .max_port_queue_packets
                                            .max(HUB_PORT_QUEUE_CAPACITY)
                                            .clamp(64, 4096);
                                        let Ok((vport, handle)) = virtual_port_pair(mode.packet_layer(), port_cap) else {
                                            continue;
                                        };
                                        let port_sender = handle.sender_clone();
                                        let (active_sess, displaced, keep_companion) = match sessions.lock() {
                                            Ok(mut guard) => match guard.activate_lane(
                                                pend.peer_id,
                                                lane_role,
                                                pend.cid,
                                                pend.ssrc,
                                                ActiveCarrier::OpenVpnLike,
                                                HubLaneTransportChannel::for_negotiated(
                                                    ActiveCarrier::OpenVpnLike,
                                                    pend.negotiated.as_ref(),
                                                ),
                                                src_addr,
                                                now_micros,
                                            ) {
                                                Ok((s, disp)) => {
                                                    let companion = guard.peer_lanes(pend.peer_id).len() > 1;
                                                    (s, disp, companion)
                                                }
                                                Err(_) => continue,
                                            },
                                            Err(_) => continue,
                                        };
                                        let peer_id = pend.peer_id;
                                        let generation = active_sess.generation;
                                        let cancel_rx = register_peer_cancel_lane(
                                            &peer_cancels,
                                            peer_id,
                                            lane_id,
                                            generation,
                                            &displaced,
                                        );
                                        let telemetry = SharedPeerTelemetry::new(pend.negotiated);
                                        register_peer_telemetry_lane(
                                            &peer_telemetry,
                                            peer_id,
                                            lane_id,
                                            generation,
                                            telemetry.clone(),
                                            &displaced,
                                        );
                                        let (ingress_tx, ingress_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(port_cap);
                                        for old_sess in &displaced {
                                            if let Some(old) = active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id)) {
                                                active_by_cid.remove(&old.cid.0);
                                                active_by_ssrc.remove(&old.ssrc.0);
                                                active_by_ovpn_pid.remove(&old.ovpn_pid);
                                            }
                                        }
                                        if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                                            active_by_cid.remove(&old.cid.0);
                                            active_by_ssrc.remove(&old.ssrc.0);
                                            active_by_ovpn_pid.remove(&old.ovpn_pid);
                                        }
                                        let peer_handle = UdpPeerHandle {
                                            peer_id,
                                            lane_id,
                                            cid: pend.cid,
                                            ssrc: pend.ssrc,
                                            ovpn_pid: pend.ovpn_pid,
                                            ingress_tx,
                                        };
                                        active_by_ovpn_pid.insert(pend.ovpn_pid, peer_handle.clone());
                                        active_by_peer.insert((peer_id, lane_id), peer_handle);

                                        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                                        let _ = fabric_tx
                                            .send(FabricCommand::AttachClientLane {
                                                record: Box::new(record),
                                                lane_role,
                                                port_sender: lane_role
                                                    .carries_downlink_data()
                                                    .then_some(port_sender),
                                                keep_companion,
                                                ready: ready_tx,
                                            })
                                            .await;
                                        let _ = ready_rx.await;

                                        // Spawn OpenVPN-like per-peer worker.
                                        let s_sock = Arc::clone(&socket);
                                        let s_sess = Arc::clone(&sessions);
                                        let s_cancels = Arc::clone(&peer_cancels);
                                        let s_telem = Arc::clone(&peer_telemetry);
                                        let s_stats = Arc::clone(&udp_stats);
                                        let s_ftx = fabric_tx.clone();
                                        let s_sd = shutdown.clone();
                                        let ovpn_pid = pend.ovpn_pid;
                                        tokio::spawn(async move {
                                            let deliver_ftx = s_ftx.clone();
                                            let deliver_stats = Arc::clone(&s_stats);
                                            let tx_stats = Arc::clone(&s_stats);
                                            let (cerr, aerr) = session_runner::run_openvpn_server_peer_session(
                                                s_sock,
                                                peer_id,
                                                generation,
                                                ovpn_pid,
                                                pipeline,
                                                crypto,
                                                src_addr,
                                                vport,
                                                ingress_rx,
                                                Arc::clone(&s_sess),
                                                move |packet| {
                                                    if deliver_ftx
                                                        .try_send(FabricCommand::ClientPacket { peer_id, packet })
                                                        .is_ok()
                                                    {
                                                        deliver_stats.rx_forwarded_to_fabric.fetch_add(1, Ordering::Relaxed);
                                                    }
                                                },
                                                move |wlen| {
                                                    tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                                                    HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
                                                },
                                                telemetry,
                                                clock_origin,
                                                s_sd,
                                                cancel_rx,
                                            )
                                            .await;
                                            if cerr > 0 {
                                                s_stats.rx_cover_decode_errors.fetch_add(cerr, Ordering::Relaxed);
                                            }
                                            if aerr > 0 {
                                                s_stats.rx_aead_open_errors.fetch_add(aerr, Ordering::Relaxed);
                                            }
                                            finish_server_lane_cleanup(
                                                &s_sess,
                                                &s_cancels,
                                                &s_telem,
                                                &s_ftx,
                                                peer_id,
                                                lane_id,
                                                generation,
                                            )
                                            .await;
                                        });

                                        let mut conf_body = Vec::with_capacity(21 + fs.bytes);
                                        conf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                                        conf_body.push(HUB_MSG_S_CONF);
                                        conf_body.extend_from_slice(&pend.session_id.0);
                                        conf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                                        if openvpn_carrier::encode_openvpn_handshake(
                                            openvpn_carrier::OVPN_OP_CONTROL,
                                            pend.server_sid,
                                            Some((pend.client_sid, 1)),
                                            1,
                                            &conf_body,
                                            &mut ovpn_wire_buf,
                                        )
                                        .is_ok()
                                        {
                                            let s_conf_wire = ovpn_wire_buf.clone();
                                            completed_ovpn.insert(
                                                sess_bytes,
                                                CompletedUdpConfirmation {
                                                    c_conf_digest,
                                                    s_conf_wire: s_conf_wire.clone(),
                                                    peer_id,
                                                    lane_id,
                                                    generation,
                                                    remote_addr: src_addr,
                                                    created: Instant::now(),
                                                },
                                            );
                                            if socket.send_to(&s_conf_wire, src_addr).await.is_ok() {
                                                udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };

                    if phase == CoverPhase::Established {
                        // Lock-free O(1) established UDP demux by CID or SSRC!
                        let handle_opt = if let Some(cid) = cid_opt {
                            active_by_cid.get(&cid)
                        } else if let Some(ssrc) = ssrc_opt {
                            active_by_ssrc.get(&ssrc)
                        } else {
                            None
                        };
                        if let Some(handle) = handle_opt {
                            if handle.ingress_tx.try_send((src_addr, datagram.to_vec())).is_err()
                                && handle.ingress_tx.is_closed()
                            {
                                let cid_rm = handle.cid.0;
                                let ssrc_rm = handle.ssrc.0;
                                let pid_rm = handle.peer_id;
                                let lane_rm = handle.lane_id;
                                active_by_cid.remove(&cid_rm);
                                active_by_ssrc.remove(&ssrc_rm);
                                active_by_peer.remove(&(pid_rm, lane_rm));
                            }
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
                            if existing.m1_digest == m1_digest && existing.remote_addr == src_addr {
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
                        let mut negotiated_profile: Option<HubNegotiatedProfile> = None;
                        let mut parsed_offer: Option<HubClientOffer> = None;
                        let carrier_kind = active_carrier_for_appearance(appearance);
                        let read_res = responder.read_initiation(
                            Time(now_micros),
                            m1_bytes,
                            |client_noise, init_payload| {
                                // Legacy v0.3.0 sends exact 96 bytes (`MemberPub[32] || Sig[64]`);
                                // upgraded clients append a 36-byte v1 or 52-byte v2 `HubClientOffer` (`L2HC`).
                                let offer = decode_udp_offer(init_payload)?;
                                let reg = registry.read().ok()?;
                                let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
                                let mut mem_bytes = [0u8; 32];
                                mem_bytes.copy_from_slice(&init_payload[..32]);
                                let member = MemberPublicKey(mem_bytes);
                                if !reg.verify_member_binding(record.id, member) {
                                    return None;
                                }
                                let transcript = member_transcript(session_id, client_noise, server_pub);
                                if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
                                    return None;
                                }
                                let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                                    let psks_guard = peer_psks.read().ok()?;
                                    let raw = psks_guard.get(&record.id)?;
                                    Some(Psk::new(Zeroizing::new(**raw)))
                                } else {
                                    None
                                };
                                let mut effective_policy = transport_policy;
                                if let Some(mtu) = observed_ipv4_route_mtu(src_addr) {
                                    effective_policy.max_path_mtu = effective_policy
                                        .max_path_mtu
                                        .min(mtu)
                                        .max(l2tunnel_hub::MIN_HUB_MTU);
                                }
                                let neg = if let Some(ref cli_offer) = offer {
                                    Some(HubNegotiatedProfile::negotiate(
                                        Some(cli_offer),
                                        &effective_policy,
                                        record.quotas.max_bps,
                                        carrier_kind,
                                        None,
                                    )?)
                                } else {
                                    None
                                };
                                let debug_info =
                                    make_assigned_debug_info(record, assigned_cid, assigned_ssrc, neg);
                                let meta = debug_info.encode().ok()?;
                                let policy_digest = policy_digest_from_metadata(&meta);
                                resolved_peer = Some(record.id);
                                negotiated_profile = neg;
                                parsed_offer = offer;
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
                        if !seen_m1.check_and_record(
                            peer_id,
                            parsed_offer.as_ref(),
                            m1_digest,
                            transport_policy.udp_replay_window_secs,
                            transport_policy.require_m1_timestamp,
                            unix_now_secs(),
                        ) {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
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
                                    negotiated: negotiated_profile,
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
                                    .get_peer_lane(done.peer_id, done.lane_id)
                                    .is_some_and(|s| s.generation == done.generation)
                            });
                            if done.c_conf_digest == c_conf_digest
                                && done.remote_addr == src_addr
                                && still_active
                            {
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
                        let suite = pend
                            .negotiated
                            .map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
                        let Ok(crypto) = HubDataCrypto::from_root(&mut root, suite) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Some(record) = registry
                            .read()
                            .ok()
                            .and_then(|r| r.get(pend.peer_id).cloned())
                        else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Ok(pipeline) = HubSessionPipeline::new_with_role(
                            mode.packet_layer(),
                            pend.negotiated,
                            now_micros,
                            false,
                            record.quotas.max_bps,
                        ) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let lane_role = pipeline.lane_role();
                        let lane_id = lane_role.lane_id();
                        let port_cap = record
                            .quotas
                            .max_port_queue_packets
                            .max(HUB_PORT_QUEUE_CAPACITY)
                            .clamp(64, 4096);
                        let Ok((vport, handle)) =
                            virtual_port_pair(mode.packet_layer(), port_cap)
                        else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let port_sender = handle.sender_clone();
                        let carrier = active_carrier_for_appearance(pend.appearance);
                        let (active_sess, displaced, keep_companion) = match sessions.lock() {
                            Ok(mut guard) => match guard.activate_lane(
                                pend.peer_id,
                                lane_role,
                                pend.cid,
                                pend.ssrc,
                                carrier,
                                HubLaneTransportChannel::for_negotiated(
                                    carrier,
                                    pend.negotiated.as_ref(),
                                ),
                                src_addr,
                                now_micros,
                            ) {
                                Ok((s, disp)) => {
                                    let companion = guard.peer_lanes(pend.peer_id).len() > 1;
                                    (s, disp, companion)
                                }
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
                        let cancel_rx = register_peer_cancel_lane(
                            &peer_cancels,
                            peer_id,
                            lane_id,
                            generation,
                            &displaced,
                        );
                        let telemetry = SharedPeerTelemetry::new(pend.negotiated);
                        register_peer_telemetry_lane(
                            &peer_telemetry,
                            peer_id,
                            lane_id,
                            generation,
                            telemetry.clone(),
                            &displaced,
                        );
                        let (ingress_tx, ingress_rx) =
                            mpsc::channel::<(SocketAddr, Vec<u8>)>(port_cap);
                        for old_sess in &displaced {
                            if let Some(old) =
                                active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id))
                            {
                                active_by_cid.remove(&old.cid.0);
                                active_by_ssrc.remove(&old.ssrc.0);
                                active_by_ovpn_pid.remove(&old.ovpn_pid);
                            }
                        }
                        if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                            active_by_cid.remove(&old.cid.0);
                            active_by_ssrc.remove(&old.ssrc.0);
                            active_by_ovpn_pid.remove(&old.ovpn_pid);
                        }
                        let peer_handle = UdpPeerHandle {
                            peer_id,
                            lane_id,
                            cid: pend.cid,
                            ssrc: pend.ssrc,
                            ovpn_pid: openvpn_carrier::ovpn_peer_id24(pend.ssrc.0),
                            ingress_tx,
                        };
                        active_by_cid.insert(pend.cid.0, peer_handle.clone());
                        active_by_ssrc.insert(pend.ssrc.0, peer_handle.clone());
                        active_by_peer.insert((peer_id, lane_id), peer_handle);

                        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                        let _ = fabric_tx
                            .send(FabricCommand::AttachClientLane {
                                record: Box::new(record),
                                lane_role,
                                port_sender: lane_role
                                    .carries_downlink_data()
                                    .then_some(port_sender),
                                keep_companion,
                                ready: ready_tx,
                            })
                            .await;
                        let _ = ready_rx.await;
                        spawn_udp_peer_worker(
                            Arc::clone(&socket),
                            peer_id,
                            generation,
                            sess_cover,
                            pend.cid,
                            pend.client_cid,
                            pend.ssrc,
                            pipeline,
                            crypto,
                            src_addr,
                            vport,
                            ingress_rx,
                            Arc::clone(&sessions),
                            Arc::clone(&peer_cancels),
                            Arc::clone(&peer_telemetry),
                            telemetry,
                            Arc::clone(&udp_stats),
                            fabric_tx.clone(),
                            clock_origin,
                            shutdown.clone(),
                            cancel_rx,
                        );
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
                            completed.retain(|_, c| !(c.peer_id == peer_id && c.lane_id == lane_id));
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
                                    lane_id,
                                    generation,
                                    remote_addr: src_addr,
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
}

pub(crate) async fn write_framed<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

pub(crate) async fn read_framed<R: AsyncReadExt + Unpin>(
    r: &mut R,
    max_len: usize,
) -> io::Result<Vec<u8>> {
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
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<ServerTls>,
    allowlist: Arc<MemberAllowlist>,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    tcp_capsule_demux: Option<tcp_capsule::TcpCapsuleServerDemux>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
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
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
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
    let mut negotiated: Option<HubNegotiatedProfile> = None;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tcp_observed_mtu = {
        use std::os::fd::AsFd;
        l2tunnel_platform_linux::query_socket_ip_mtu(tls_io.tcp_ref().as_fd()).ok()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let tcp_observed_mtu: Option<u16> = None;
    let mut effective_tcp_policy = transport_policy;
    if tcp_capsule_demux.is_some()
        && let Some(mtu) = tcp_observed_mtu
    {
        effective_tcp_policy.max_path_mtu = effective_tcp_policy
            .max_path_mtu
            .min(mtu)
            .max(l2tunnel_hub::MIN_HUB_MTU);
    }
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
                    &effective_tcp_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::TcpTls,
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
    let use_raw_capsule = negotiated
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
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
                ActiveCarrier::TcpTls,
                HubLaneTransportChannel::for_negotiated(ActiveCarrier::TcpTls, negotiated.as_ref()),
                remote_addr,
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

    let deliver_ftx = fabric_tx.clone();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let raw_capsule_setup = if use_raw_capsule
        && let Some(demux) = tcp_capsule_demux
        && let (Ok(SocketAddr::V4(local_v4)), SocketAddr::V4(client_v4)) =
            (tls_io.local_addr(), remote_addr)
    {
        Some((local_v4, client_v4, demux.attach_peer(client_v4)?))
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (&use_raw_capsule, &tcp_capsule_demux);

    write_framed(&mut tls_io, &s_conf_buf[..fs.bytes]).await?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some((local_v4, client_v4, (pkt_rx, seq, ack, raw_sock, _peer_guard))) =
        raw_capsule_setup
    {
        let held_tls = Arc::new(tls_io);
        let silence_tls = Arc::clone(&held_tls);
        let on_first_rx: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = tcp_capsule::silence_authenticated_tcp(&silence_tls);
        });
        session_runner::run_fake_tcp_packet_session(
            local_v4,
            client_v4,
            seq,
            ack,
            true,
            pipeline,
            crypto,
            vport,
            pkt_rx,
            move |pkt| raw_sock.send_to(pkt, client_v4).map(|_| ()),
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
            Some(on_first_rx),
        )
        .await;
        drop(held_tls);
    } else {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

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
    let _ = server_pub;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_quic_client(
    conn: l2tunnel_quic::AuthenticatedConnection,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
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
    let info = *conn.info();
    let remote_addr = conn.peer_addr();
    let (mut control, dg_tx, dg_rx) = conn.into_parts();
    let quic_max_dg = dg_tx.max_datagram_size();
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

    let m1 = read_framed(&mut control, MAX_INITIATION_BYTES + 64).await?;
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
            if !reg.verify_member_binding(record.id, authed_member) {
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
                    &transport_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::Quic,
                    quic_max_dg,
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
                ActiveCarrier::Quic,
                HubLaneTransportChannel::for_negotiated(ActiveCarrier::Quic, negotiated.as_ref()),
                remote_addr,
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
    write_framed(&mut control, &s_conf_buf[..fs.bytes]).await?;

    let (ctrl_r, ctrl_w) = control.into_split();
    let deliver_ftx = fabric_tx.clone();
    if negotiated.is_some_and(|n| n.use_quic_datagram) {
        session_runner::run_quic_datagram_session(
            ctrl_r,
            ctrl_w,
            dg_tx,
            dg_rx,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    } else {
        session_runner::run_stream_session(
            ctrl_r,
            ctrl_w,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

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

/// Client carrier transport selection when connecting to a multi-client [`HubServer`].
#[allow(clippy::large_enum_variant)]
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
    /// OpenVPN-like UDP outer handshake (`P_CONTROL_HARD_RESET_CLIENT_V2`) + `P_DATA_V2`.
    OpenVpnLike {
        /// Server UDP address (same shared UDP port as `quic-like`/`media-like`/`tls-like`).
        remote: SocketAddr,
    },
    /// Full-packet obfuscated UDP (`UdpObfs` ChaCha20 XOR with zero cleartext header bytes).
    UdpObfs {
        /// Server `udp-obfs` UDP address.
        remote: SocketAddr,
        /// 32-byte pre-shared obfuscation key matching the server's `udp_obfs_key`.
        key: Zeroizing<[u8; 32]>,
    },
    /// Genuine HTTPS / HTTP/2 (`l2tunnel-https` over TLS 1.3 + `h2`, strictly zero raw TCP capsule).
    HttpsH2 {
        /// Server HTTPS TCP address.
        remote: SocketAddr,
        /// Verified HTTPS TLS client policy (CA + optional `--sni` + `--server-pin` + `--tls-fragment-hello`).
        tls: l2tunnel_https::ClientTls,
        /// Certificate verification hostname.
        server_name: String,
        /// Canonical HTTP/2 `:authority`.
        authority: String,
        /// Canonical HTTP/2 `:path`.
        path: String,
    },
    /// Fake TCP (`raw-packet`) over Linux/Android raw IPv4 TCP socket (real TCP+TLS+Noise handshake -> Fake TCP packet phase).
    RawPacket {
        /// Server raw-packet IPv4 address.
        remote: SocketAddr,
        /// Verified TLS client policy (CA + optional `--sni` + optional `--server-pin`).
        tls: ClientTls,
        /// Certificate verification hostname.
        server_name: String,
        /// Wrap Fake TCP payloads in 5-byte `tls-like` Application Data headers.
        tls_like_cover: bool,
        /// `SO_MARK` ownership tag (`0` uses [`DEFAULT_HUB_RAW_MARK`]).
        mark: u32,
    },
}

impl HubClientCarrier {
    /// Wire [`ActiveCarrier`] corresponding to this client carrier selection.
    pub const fn active_carrier(&self) -> ActiveCarrier {
        match self {
            Self::Udp { appearance, .. } => match appearance {
                Appearance::QuicLike => ActiveCarrier::QuicLike,
                Appearance::MediaLike => ActiveCarrier::MediaLike,
                Appearance::TlsLike => ActiveCarrier::TlsLike,
                Appearance::StunLike => ActiveCarrier::StunLike,
            },
            Self::TcpTls { .. } => ActiveCarrier::TcpTls,
            Self::Quic { .. } => ActiveCarrier::Quic,
            Self::OpenVpnLike { .. } => ActiveCarrier::OpenVpnLike,
            Self::UdpObfs { .. } => ActiveCarrier::UdpObfs,
            Self::HttpsH2 { .. } => ActiveCarrier::HttpsH2,
            Self::RawPacket { .. } => ActiveCarrier::RawPacket,
        }
    }

    /// Configured remote server socket address for this carrier.
    pub const fn remote_addr(&self) -> SocketAddr {
        match self {
            Self::Udp { remote, .. }
            | Self::TcpTls { remote, .. }
            | Self::Quic { remote, .. }
            | Self::OpenVpnLike { remote }
            | Self::UdpObfs { remote, .. }
            | Self::HttpsH2 { remote, .. }
            | Self::RawPacket { remote, .. } => *remote,
        }
    }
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
    /// Optional Hub v2 client capability/transport offer (`None` negotiates exact legacy v0.3.0 wire mode).
    pub transport_offer: Option<HubClientOffer>,
}

#[derive(Clone)]
struct HubClientLaneMeta {
    carrier: ActiveCarrier,
    remote: SocketAddr,
    cid: SessionCid,
    ssrc: SessionSsrc,
    telemetry: SharedPeerTelemetry,
    cmd_tx: mpsc::Sender<HubClientCommand>,
    is_udp: bool,
    shutdown_tx: watch::Sender<bool>,
}

impl HubClientLaneMeta {
    fn to_lane_binding(&self, lane_id: HubLaneId, default_role: HubLaneRole) -> HubLaneBinding {
        let negotiated = self.telemetry.negotiated();
        let role = negotiated.map_or(default_role, |n| n.lane_role);
        let state = if self.telemetry.termination().is_some() {
            HubLaneState::Interrupted
        } else {
            HubLaneState::Active
        };
        HubLaneBinding {
            lane_id,
            role,
            state,
            carrier: self.carrier,
            channel: HubLaneTransportChannel::for_negotiated(self.carrier, negotiated.as_ref()),
            remote_addr: self.remote,
            generation: 1,
            cid: self.cid,
            ssrc: self.ssrc,
            last_authenticated_micros: 0,
        }
    }
}

fn build_client_binding_snapshot(
    peer_id: HubPeerId,
    primary: &HubClientLaneMeta,
    secondary: Option<&HubClientLaneMeta>,
) -> HubPeerBindingSnapshot {
    if let Some(sec) = secondary {
        let uplink = primary.to_lane_binding(HubLaneId::PRIMARY, HubLaneRole::PairedUplink);
        let downlink = sec.to_lane_binding(HubLaneId::SECONDARY, HubLaneRole::PairedDownlink);
        let active_outer_connections = u8::from(uplink.state == HubLaneState::Active)
            + u8::from(downlink.state == HubLaneState::Active);
        HubPeerBindingSnapshot {
            peer_id,
            paired: true,
            active_outer_connections,
            control_lane: Some(uplink),
            uplink_data_lane: Some(uplink),
            downlink_data_lane: Some(downlink),
            control_shares_data_channel: true,
        }
    } else {
        let lane = primary.to_lane_binding(HubLaneId::PRIMARY, HubLaneRole::FullDuplex);
        let active_outer_connections = u8::from(lane.state == HubLaneState::Active);
        HubPeerBindingSnapshot {
            peer_id,
            paired: false,
            active_outer_connections,
            control_lane: Some(lane),
            uplink_data_lane: Some(lane),
            downlink_data_lane: Some(lane),
            control_shares_data_channel: true,
        }
    }
}

/// Cloneable live telemetry and in-band control handle for a connected [`HubClient`].
/// Allows daemon/service/Android API handlers to query CSR metrics, live-tune FEC/MTU/rate-budget,
/// switch record profiles, inspect lane bindings/exit reasons, switch UDP cover, or run in-band
/// tunnel ping/speed tests concurrently with the packet loop.
#[derive(Clone)]
pub struct HubClientControl {
    assigned: Arc<AssignedDebugInfo>,
    primary: HubClientLaneMeta,
    secondary: Option<HubClientLaneMeta>,
}

impl HubClientControl {
    /// Read-only server-assigned debug info received inside Noise M2.
    pub fn assigned_debug_info(&self) -> &AssignedDebugInfo {
        &self.assigned
    }

    /// Live local peer CSR telemetry snapshot (merged across paired outer lanes when paired).
    pub fn metrics(&self) -> HubPeerMetrics {
        match &self.secondary {
            Some(sec) => {
                merge_lane_metrics(self.primary.telemetry.metrics(), sec.telemetry.metrics())
            }
            None => self.primary.telemetry.metrics(),
        }
    }

    /// Current live negotiated transport profile.
    pub fn negotiated_profile(&self) -> Option<HubNegotiatedProfile> {
        self.primary.telemetry.negotiated()
    }

    /// Live explicit control/uplink/downlink lane bindings and states (`active`/`interrupted`/`unbound`).
    pub fn lane_binding(&self) -> HubPeerBindingSnapshot {
        build_client_binding_snapshot(
            self.assigned.peer_id,
            &self.primary,
            self.secondary.as_ref(),
        )
    }

    /// Number of currently active outer connections (`0`, `1`, or `2`).
    pub fn active_outer_connections(&self) -> usize {
        usize::from(self.lane_binding().active_outer_connections)
    }

    /// Whether this client is running opt-in paired two-connection directional mode.
    pub const fn is_paired(&self) -> bool {
        self.secondary.is_some()
    }

    /// Recorded typed termination of the primary (control/uplink or full-duplex) session, if exited.
    pub fn termination(&self) -> Option<HubSessionTermination> {
        self.primary.telemetry.termination()
    }

    /// Recorded typed termination of the paired downlink lane, if paired and exited.
    pub fn downlink_termination(&self) -> Option<HubSessionTermination> {
        self.secondary
            .as_ref()
            .and_then(|s| s.telemetry.termination())
    }

    /// Live bare-UDP same-flow transient send-error recovery snapshot.
    pub fn flow_recovery(&self) -> HubUdpFlowRecoverySnapshot {
        self.primary.telemetry.flow_recovery()
    }

    /// Whether the primary session uses a UDP datagram carrier supporting cover/roam control.
    pub const fn is_udp(&self) -> bool {
        self.primary.is_udp
    }

    /// Trigger a live UDP source-port rebind (NAT roam).
    pub async fn roam_udp_socket(&self, new_bind: SocketAddr) -> io::Result<()> {
        if !self.primary.is_udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "roaming is only supported for UDP hub clients",
            ));
        }
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::RoamUdp { new_bind, reply })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        rx.await
            .map_err(|_| io::Error::other("hub client roam reply dropped"))?
    }

    /// Live-tune FEC ratio, LZ4 compression, internal/path MTU, and wire rate budget.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_tune(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
        timeout: Duration,
    ) -> io::Result<HubNegotiatedProfile> {
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::LiveTune {
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                reply,
            })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        let applied = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub live tuning timed out"))?
            .map_err(|_| io::Error::other("hub live tuning reply dropped"))??;
        if let Some(sec) = &self.secondary
            && sec.telemetry.termination().is_none()
        {
            let (sreply, srx) = oneshot::channel();
            if sec
                .cmd_tx
                .send(HubClientCommand::LiveTune {
                    fec_num: applied.fec_numerator,
                    fec_den: applied.fec_denominator,
                    compression: applied.compression,
                    device_mtu: applied.device_mtu,
                    path_mtu: applied.path_mtu,
                    rate_budget_bps: applied.rate_budget_bps,
                    reply: sreply,
                })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(timeout.min(Duration::from_secs(2)), srx).await;
            }
        }
        Ok(applied)
    }

    /// Request independent live send and receive wire rate budgets (in bits/s).
    ///
    /// Fails closed with `io::ErrorKind::Unsupported` if `send_rate_bps != receive_rate_bps`
    /// and the negotiated peer lacks `capabilities::ASYMMETRIC_RATE_BUDGET`.
    pub async fn set_rate_budget(
        &self,
        send_rate_bps: u64,
        receive_rate_bps: u64,
        timeout: Duration,
    ) -> io::Result<(u64, u64)> {
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::SetRateBudget {
                send_rate_bps,
                receive_rate_bps,
                reply,
            })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        let applied = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub rate budget timed out"))?
            .map_err(|_| io::Error::other("hub rate budget reply dropped"))??;
        if let Some(sec) = &self.secondary
            && sec.telemetry.termination().is_none()
        {
            let (sreply, srx) = oneshot::channel();
            if sec
                .cmd_tx
                .send(HubClientCommand::SetRateBudget {
                    send_rate_bps: applied.0,
                    receive_rate_bps: applied.1,
                    reply: sreply,
                })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(timeout.min(Duration::from_secs(2)), srx).await;
            }
        }
        Ok(applied)
    }

    /// Live-switch the active cataloged record family (`Direct`, `SwiftArq`, `SwiftFec`,
    /// `Aligned`, `Packed`) and per-direction logical MUX layout using authenticated epochs,
    /// digests, and drain barriers without reconnecting.
    pub async fn switch_record_profile(
        &self,
        spec: HubRecordProfileSpec,
        timeout: Duration,
    ) -> io::Result<(u32, HubNegotiatedProfile)> {
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::SwitchRecordProfile { spec, reply })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        let applied = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub record switch timed out"))?
            .map_err(|_| io::Error::other("hub record switch reply dropped"))??;
        if let Some(sec) = &self.secondary
            && sec.telemetry.termination().is_none()
        {
            let (sreply, srx) = oneshot::channel();
            if sec
                .cmd_tx
                .send(HubClientCommand::SwitchRecordProfile {
                    spec,
                    reply: sreply,
                })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(timeout.min(Duration::from_secs(2)), srx).await;
            }
        }
        Ok(applied)
    }

    /// Query remote Hub server CSR metrics for this peer.
    pub async fn request_remote_meters(&self, timeout: Duration) -> io::Result<HubPeerMetrics> {
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::RemoteMeters { reply })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub remote meters timed out"))?
            .map_err(|_| io::Error::other("hub remote meters reply dropped"))?
    }

    /// Switch active UDP cover appearance (`quic-like` <-> `media-like` <-> `tls-like`) live.
    pub async fn switch_udp_cover(
        &self,
        appearance: Appearance,
        timeout: Duration,
    ) -> io::Result<()> {
        if !self.primary.is_udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live UDP cover switching is only supported for UDP hub clients",
            ));
        }
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::SwitchUdpCover { appearance, reply })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub cover switch timed out"))?
            .map_err(|_| io::Error::other("hub cover switch reply dropped"))?
    }

    /// Execute an in-band tunnel ping test without touching TUN/TAP.
    pub async fn tunnel_ping(
        &self,
        count: u32,
        timeout: Duration,
    ) -> io::Result<HubTunnelPingResult> {
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::TunnelPing { count, reply })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub tunnel ping timed out"))?
            .map_err(|_| io::Error::other("hub tunnel ping reply dropped"))?
    }

    /// Execute an in-band tunnel speed test (`upload = true` or `download = false`).
    pub async fn tunnel_speed_test(
        &self,
        upload: bool,
        duration: Duration,
        timeout: Duration,
    ) -> io::Result<HubTunnelSpeedResult> {
        let duration_ms = u64::try_from(duration.as_millis())
            .unwrap_or(2000)
            .clamp(100, 10_000);
        let (reply, rx) = oneshot::channel();
        self.primary
            .cmd_tx
            .send(HubClientCommand::TunnelSpeedTest {
                upload,
                duration_ms,
                reply,
            })
            .await
            .map_err(|_| io::Error::other("hub client task stopped"))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "hub tunnel speed test timed out")
            })?
            .map_err(|_| io::Error::other("hub tunnel speed test reply dropped"))?
    }

    /// Explicitly interrupt only the paired downlink outer lane while keeping the primary
    /// control + uplink outer lane alive.
    pub fn interrupt_downlink(&self) -> io::Result<()> {
        let Some(sec) = &self.secondary else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "downlink lane interruption requires a paired two-connection hub client",
            ));
        };
        let _ = sec.shutdown_tx.send(true);
        Ok(())
    }

    /// Request graceful shutdown of the underlying Hub client session (all lanes).
    pub fn request_shutdown(&self) {
        let _ = self.primary.shutdown_tx.send(true);
        if let Some(sec) = &self.secondary {
            let _ = sec.shutdown_tx.send(true);
        }
    }
}

/// Connected multi-client hub client handle carrying the server's read-only debug assignment
/// and live telemetry / in-band control channels.
pub struct HubClient {
    assigned: AssignedDebugInfo,
    port_handle: FabricPortHandle,
    primary: HubClientLaneMeta,
    secondary: Option<HubClientLaneMeta>,
    task: tokio::task::JoinHandle<()>,
    secondary_task: Option<tokio::task::JoinHandle<()>>,
}

/// Optional Unix socket protector callback invoked before sending or connecting
/// an outer hub client socket (used on Android for `VpnService.protect()`).
#[cfg(unix)]
pub type HubSocketProtector =
    Arc<dyn Fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()> + Send + Sync>;

#[cfg(unix)]
pub(crate) type MaybeProtector = Option<HubSocketProtector>;
#[cfg(not(unix))]
pub(crate) type MaybeProtector = ();

#[cfg(unix)]
fn apply_protector<T: std::os::fd::AsFd>(protector: &MaybeProtector, socket: &T) -> io::Result<()> {
    if let Some(cb) = protector {
        cb(socket.as_fd())?;
    }
    Ok(())
}

impl HubClient {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        assigned: AssignedDebugInfo,
        port_handle: FabricPortHandle,
        carrier: ActiveCarrier,
        remote: SocketAddr,
        telemetry: SharedPeerTelemetry,
        cmd_tx: mpsc::Sender<HubClientCommand>,
        is_udp: bool,
        shutdown_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    ) -> Self {
        let cid = assigned.assigned_cid;
        let ssrc = assigned.assigned_ssrc;
        Self {
            assigned,
            port_handle,
            primary: HubClientLaneMeta {
                carrier,
                remote,
                cid,
                ssrc,
                telemetry,
                cmd_tx,
                is_udp,
                shutdown_tx,
            },
            secondary: None,
            task,
            secondary_task: None,
        }
    }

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

    /// Connect an opt-in paired two-connection Hub session for one logical peer:
    /// - `uplink` establishes Lane 0 (`PairedUplink`: authoritative control + client->hub user data).
    /// - `downlink` establishes Lane 1 (`PairedDownlink`: hub->client user data).
    ///
    /// Both outer connections authenticate as the same peer and receive the exact same
    /// server-assigned peer ID, IP, VRF, domain, and forced VNI placement, failing closed if
    /// the server disables paired lanes (`allow_paired_lanes == false`) or returns mismatched
    /// assignments.
    pub async fn connect_pair(
        uplink: HubClientConfig,
        downlink: HubClientConfig,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::connect_pair_inner(uplink, downlink, None).await
        }
        #[cfg(not(unix))]
        {
            Self::connect_pair_inner(uplink, downlink, ()).await
        }
    }

    /// Connect an opt-in paired two-connection Hub session with socket protection (`VpnService.protect()`).
    #[cfg(unix)]
    pub async fn connect_pair_with_socket_protector(
        uplink: HubClientConfig,
        downlink: HubClientConfig,
        protector: Option<HubSocketProtector>,
    ) -> io::Result<Self> {
        Self::connect_pair_inner(uplink, downlink, protector).await
    }

    async fn connect_pair_inner(
        mut uplink: HubClientConfig,
        mut downlink: HubClientConfig,
        protector: MaybeProtector,
    ) -> io::Result<Self> {
        if uplink.layer != downlink.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "paired hub uplink and downlink must share the same packet layer",
            ));
        }
        let mut up_offer = uplink
            .transport_offer
            .unwrap_or_else(|| HubClientOffer::for_carrier(uplink.carrier.active_carrier()));
        up_offer.lane_role = HubLaneRole::PairedUplink;
        up_offer.capabilities |= l2tunnel_hub::capabilities::PAIRED_LANES;
        uplink.transport_offer = Some(up_offer);

        let mut dn_offer = downlink
            .transport_offer
            .unwrap_or_else(|| HubClientOffer::for_carrier(downlink.carrier.active_carrier()));
        dn_offer.lane_role = HubLaneRole::PairedDownlink;
        dn_offer.capabilities |= l2tunnel_hub::capabilities::PAIRED_LANES;
        downlink.transport_offer = Some(dn_offer);

        #[cfg(unix)]
        let up_protector = protector.clone();
        #[cfg(not(unix))]
        let up_protector = ();

        let up_client = Self::connect_inner(uplink, up_protector).await?;
        let dn_client = match Self::connect_inner(downlink, protector).await {
            Ok(c) => c,
            Err(err) => {
                up_client.close().await;
                return Err(err);
            }
        };

        let up_role = up_client
            .assigned
            .negotiated
            .map_or(HubLaneRole::FullDuplex, |n| n.lane_role);
        let dn_role = dn_client
            .assigned
            .negotiated
            .map_or(HubLaneRole::FullDuplex, |n| n.lane_role);
        if up_role != HubLaneRole::PairedUplink || dn_role != HubLaneRole::PairedDownlink {
            up_client.close().await;
            dn_client.close().await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hub server did not negotiate paired directional lanes",
            ));
        }
        let consistent = up_client.assigned.peer_id == dn_client.assigned.peer_id
            && up_client.assigned.forced_vni == dn_client.assigned.forced_vni
            && up_client.assigned.domain_id == dn_client.assigned.domain_id
            && up_client.assigned.vrf_id == dn_client.assigned.vrf_id
            && up_client.assigned.assigned_ipv4 == dn_client.assigned.assigned_ipv4
            && up_client.assigned.assigned_ipv6 == dn_client.assigned.assigned_ipv6
            && up_client.assigned.isolated == dn_client.assigned.isolated;
        if !consistent {
            up_client.close().await;
            dn_client.close().await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "paired hub lanes returned inconsistent peer assignments",
            ));
        }
        let port_handle =
            match FabricPortHandle::combine_paired(up_client.port_handle, dn_client.port_handle) {
                Ok(h) => h,
                Err(err) => {
                    let _ = up_client.primary.shutdown_tx.send(true);
                    let _ = dn_client.primary.shutdown_tx.send(true);
                    let _ = up_client.task.await;
                    let _ = dn_client.task.await;
                    return Err(err);
                }
            };
        Ok(Self {
            assigned: up_client.assigned,
            port_handle,
            primary: up_client.primary,
            secondary: Some(dn_client.primary),
            task: up_client.task,
            secondary_task: Some(dn_client.task),
        })
    }

    /// Connect a bare-UDP Hub client with an injectable post-handshake send seam and
    /// explicit [`HubUdpFlowRecoveryConfig`] (for deterministic transient send-error tests).
    pub async fn connect_udp_with_sender<S>(
        config: HubClientConfig,
        send_wire: S,
        recovery_cfg: HubUdpFlowRecoveryConfig,
    ) -> io::Result<Self>
    where
        S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize> + Send + 'static,
    {
        let HubClientCarrier::Udp { remote, appearance } = config.carrier else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connect_udp_with_sender requires HubClientCarrier::Udp",
            ));
        };
        #[cfg(unix)]
        let protector: MaybeProtector = None;
        #[cfg(not(unix))]
        let protector: MaybeProtector = ();
        connect_hub_udp_inner(
            config.layer,
            remote,
            appearance,
            config.noise_profile,
            config.client_noise_secret,
            config.server_noise_public,
            config.psk,
            config.member_pkcs8,
            config.handshake_timeout,
            config.transport_offer,
            protector,
            send_wire,
            recovery_cfg,
        )
        .await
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
                    config.transport_offer,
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
                    config.transport_offer,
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
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::OpenVpnLike { remote } => {
                connect_hub_openvpn(
                    config.layer,
                    remote,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::UdpObfs { remote, key } => {
                connect_hub_udp_obfs(
                    config.layer,
                    remote,
                    key,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::HttpsH2 {
                remote,
                tls,
                server_name,
                authority,
                path,
            } => {
                connect_hub_https(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    &authority,
                    &path,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::RawPacket {
                remote,
                tls,
                server_name,
                tls_like_cover,
                mark,
            } => {
                raw_listener::connect_hub_raw_packet(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    tls_like_cover,
                    mark,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
        }
    }

    /// Read-only server-assigned debug info received encrypted inside Noise M2
    /// (shows `forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `peer_name`, `negotiated`).
    pub fn assigned_debug_info(&self) -> &AssignedDebugInfo {
        &self.assigned
    }

    /// Live local peer CSR telemetry snapshot (merged across paired outer lanes when paired).
    pub fn metrics(&self) -> HubPeerMetrics {
        match &self.secondary {
            Some(sec) => {
                merge_lane_metrics(self.primary.telemetry.metrics(), sec.telemetry.metrics())
            }
            None => self.primary.telemetry.metrics(),
        }
    }

    /// Current live negotiated transport profile (updated dynamically on live tuning / record switch).
    pub fn negotiated_profile(&self) -> Option<HubNegotiatedProfile> {
        self.primary.telemetry.negotiated()
    }

    /// Explicit control/uplink/downlink lane bindings and live states (`active`/`interrupted`/`unbound`).
    pub fn lane_binding(&self) -> HubPeerBindingSnapshot {
        build_client_binding_snapshot(
            self.assigned.peer_id,
            &self.primary,
            self.secondary.as_ref(),
        )
    }

    /// Recorded typed termination of the primary session, if exited.
    pub fn termination(&self) -> Option<HubSessionTermination> {
        self.primary.telemetry.termination()
    }

    /// Recorded typed termination of the paired downlink lane, if paired and exited.
    pub fn downlink_termination(&self) -> Option<HubSessionTermination> {
        self.secondary
            .as_ref()
            .and_then(|s| s.telemetry.termination())
    }

    /// Live bare-UDP same-flow transient send-error recovery snapshot.
    pub fn flow_recovery(&self) -> HubUdpFlowRecoverySnapshot {
        self.primary.telemetry.flow_recovery()
    }

    /// Send an Ethernet or IP packet through the authenticated hub session.
    pub fn send_packet(&self, packet: Vec<u8>) -> bool {
        self.port_handle.try_send_to_client(packet)
    }

    /// Receive the next packet delivered by the server hub.
    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.port_handle.recv_from_client().await
    }

    /// Batch receive up to `limit` packets delivered by the server hub.
    pub async fn recv_many_packets(&mut self, buf: &mut Vec<Vec<u8>>, limit: usize) -> usize {
        self.port_handle.recv_many_from_client(buf, limit).await
    }

    /// Trigger a live UDP source-port rebind (simulating client NAT roaming) for UDP clients.
    pub async fn roam_udp_socket(&self, new_bind: SocketAddr) -> io::Result<()> {
        self.control().roam_udp_socket(new_bind).await
    }

    /// Live-tune FEC ratio, LZ4 compression, internal/path MTU, and wire rate budget
    /// without reconnecting or dropping in-flight Swift state.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_tune(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
        timeout: Duration,
    ) -> io::Result<HubNegotiatedProfile> {
        self.control()
            .live_tune(
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                timeout,
            )
            .await
    }

    /// Request independent live send and receive wire rate budgets (in bits/s).
    pub async fn set_rate_budget(
        &self,
        send_rate_bps: u64,
        receive_rate_bps: u64,
        timeout: Duration,
    ) -> io::Result<(u64, u64)> {
        self.control()
            .set_rate_budget(send_rate_bps, receive_rate_bps, timeout)
            .await
    }

    /// Live-switch the active cataloged record family (`Direct`, `SwiftArq`, `SwiftFec`,
    /// `Aligned`, `Packed`) and per-direction logical MUX layout within this established session.
    pub async fn switch_record_profile(
        &self,
        spec: HubRecordProfileSpec,
        timeout: Duration,
    ) -> io::Result<(u32, HubNegotiatedProfile)> {
        self.control().switch_record_profile(spec, timeout).await
    }

    /// Query remote Hub server CSR metrics for this peer over the authenticated in-band control channel.
    pub async fn request_remote_meters(&self, timeout: Duration) -> io::Result<HubPeerMetrics> {
        self.control().request_remote_meters(timeout).await
    }

    /// Switch active UDP cover appearance (`quic-like` <-> `media-like` <-> `tls-like`) live without reconnecting.
    pub async fn switch_udp_cover(
        &self,
        appearance: Appearance,
        timeout: Duration,
    ) -> io::Result<()> {
        self.control().switch_udp_cover(appearance, timeout).await
    }

    /// Execute an in-band tunnel ping test (`count` probes) without touching TUN/TAP.
    pub async fn tunnel_ping(
        &self,
        count: u32,
        timeout: Duration,
    ) -> io::Result<HubTunnelPingResult> {
        self.control().tunnel_ping(count, timeout).await
    }

    /// Execute an in-band tunnel speed test (`upload = true` or `download = false`) without touching TUN/TAP.
    pub async fn tunnel_speed_test(
        &self,
        upload: bool,
        duration: Duration,
        timeout: Duration,
    ) -> io::Result<HubTunnelSpeedResult> {
        self.control()
            .tunnel_speed_test(upload, duration, timeout)
            .await
    }

    /// Explicitly interrupt only the paired downlink lane while keeping control + uplink alive.
    pub fn interrupt_downlink(&self) -> io::Result<()> {
        self.control().interrupt_downlink()
    }

    /// Return a cloneable live control & telemetry handle for concurrent API/UI operations.
    pub fn control(&self) -> HubClientControl {
        HubClientControl {
            assigned: Arc::new(self.assigned.clone()),
            primary: self.primary.clone(),
            secondary: self.secondary.clone(),
        }
    }

    /// Await natural termination of the primary session task without forcing shutdown first,
    /// cleaning up any paired secondary lane and returning the typed [`HubSessionTermination`].
    pub async fn wait_for_termination(self) -> HubSessionTermination {
        let _ = self.task.await;
        if let Some(sec) = &self.secondary {
            let _ = sec.shutdown_tx.send(true);
        }
        if let Some(sec_task) = self.secondary_task {
            let _ = sec_task.await;
        }
        self.primary
            .telemetry
            .termination()
            .unwrap_or(HubSessionTermination {
                reason: HubSessionExitReason::PeerClosed,
                since_last_authenticated_rx_micros: 0,
                session_uptime_micros: 0,
            })
    }

    /// Close this client session cleanly and return its recorded [`HubSessionTermination`].
    pub async fn close_with_reason(self) -> HubSessionTermination {
        let _ = self.primary.shutdown_tx.send(true);
        if let Some(sec) = &self.secondary {
            let _ = sec.shutdown_tx.send(true);
        }
        let _ = self.task.await;
        if let Some(sec_task) = self.secondary_task {
            let _ = sec_task.await;
        }
        self.primary
            .telemetry
            .termination()
            .unwrap_or(HubSessionTermination {
                reason: HubSessionExitReason::Shutdown,
                since_last_authenticated_rx_micros: 0,
                session_uptime_micros: 0,
            })
    }

    /// Close this client session cleanly.
    pub async fn close(self) {
        let _ = self.close_with_reason().await;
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
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    connect_hub_udp_inner(
        layer,
        remote,
        appearance,
        noise_profile,
        client_noise_secret,
        server_noise_public,
        psk,
        member_pkcs8,
        handshake_timeout,
        transport_offer,
        protector,
        |sock, buf, dst| sock.try_send_to(buf, dst),
        HubUdpFlowRecoveryConfig::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_udp_inner<S>(
    layer: PacketLayer,
    remote: SocketAddr,
    appearance: Appearance,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
    send_wire: S,
    recovery_cfg: HubUdpFlowRecoveryConfig,
) -> io::Result<HubClient>
where
    S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize> + Send + 'static,
{
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    tune_udp_socket_buffers(&socket, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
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
    let mut init_payload = Vec::with_capacity(
        96 + if transport_offer.is_some() {
            HUB_CLIENT_OFFER_V2_BYTES
        } else {
            0
        },
    );
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);
    if let Some(mut offer) = transport_offer {
        if let Some(mtu) = observed_ipv4_route_mtu(remote) {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
        if offer.timestamp_secs == 0 {
            offer.timestamp_secs = unix_now_secs();
            if offer.timestamp_secs != 0 {
                offer.handshake_salt = random_bytes::<8>()?;
            }
        }
        let encoded = offer.encode_wire().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        init_payload.extend_from_slice(&encoded);
    }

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

    // Stage 0 (stun-like only): best-effort 1-RTT bare RFC 8489 STUN Binding exchange
    // (`0x0001` -> `0x0101` with `XOR-MAPPED-ADDRESS` + `FINGERPRINT`) before Noise M1.
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    if appearance == Appearance::StunLike
        && let Ok(txid) = random_bytes::<12>()
    {
        let mut probe = [0u8; l2tunnel_cover::stun::BARE_REQUEST_BYTES];
        if let Ok(pn) = l2tunnel_cover::stun::encode_bare_binding_request(txid, &mut probe)
            && socket.send_to(&probe[..pn], remote).await.is_ok()
        {
            let probe_wait = Duration::from_millis(350)
                .min(overall_deadline.saturating_duration_since(Instant::now()));
            let probe_deadline = Instant::now() + probe_wait;
            loop {
                let rem = probe_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, socket.recv_from(&mut rx_buf)).await {
                    Ok(Ok((rn, _)))
                        if l2tunnel_cover::stun::decode_message(&rx_buf[..rn]).is_ok_and(|d| {
                            d.has_fingerprint
                                && d.msg_type == l2tunnel_cover::stun::MSG_BINDING_RESPONSE
                                && d.transaction_id == txid
                        }) =>
                    {
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    _ => break,
                }
            }
        }
    }

    // Stage 1: M1 -> M2 with bounded deadline-driven retries.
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
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let server_cid = assigned.assigned_cid.0;
    let server_ssrc = assigned.assigned_ssrc.0;

    let task = tokio::spawn(async move {
        let _ = session_runner::run_udp_client_session_with_sender(
            socket,
            remote,
            sess_cover,
            client_cid,
            server_cid,
            server_ssrc,
            pipeline,
            crypto,
            vport,
            |app, lcid, pcid, ssrc_val| cover_for_session(app, lcid, pcid, ssrc_val, ssrc_val).ok(),
            move |sock| {
                #[cfg(unix)]
                {
                    apply_protector(&protector, sock)
                }
                #[cfg(not(unix))]
                {
                    let _ = (&protector, sock);
                    Ok(())
                }
            },
            send_wire,
            recovery_cfg,
            task_telemetry,
            cmd_rx,
            shutdown_rx,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        active_carrier_for_appearance(appearance),
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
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
    transport_offer: Option<HubClientOffer>,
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
    tune_tcp_stream(&tcp);
    let want_raw_capsule = !tls.fragment_hello()
        && transport_offer
            .is_some_and(|o| (o.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let mut raw_client = if want_raw_capsule {
        tcp.local_addr()
            .ok()
            .and_then(|local| tcp_capsule::TcpCapsuleClientRaw::try_open(local, remote, &protector))
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let raw_client: Option<()> = {
        let _ = want_raw_capsule;
        None
    };
    if tls.fragment_hello() {
        return connect_hub_tcp_fragmented(
            tcp,
            remote,
            layer,
            tls,
            server_name,
            noise_profile,
            client_noise_secret,
            server_noise_public,
            psk,
            member_pkcs8,
            handshake_timeout,
            transport_offer,
        )
        .await;
    }

    let mut effective_offer = transport_offer;
    if raw_client.is_none()
        && let Some(offer) = effective_offer.as_mut()
    {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    } else if let Some(offer) = effective_offer.as_mut() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsFd;
            if let Ok(mtu) = l2tunnel_platform_linux::query_socket_ip_mtu(tcp.as_fd()) {
                offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
            }
        }
    }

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
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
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
    if let Some(offer) = effective_offer {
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
    let use_raw_capsule = negotiated
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let mut pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let task = if use_raw_capsule && let Some(mut rc) = raw_client.take() {
        rc.observe_handshake_seq();
        tcp_capsule::silence_authenticated_tcp(&tls_io)?;
        // Emit one immediate KeepalivePing raw capsule so the server observes our first
        // authenticated raw packet within 1 RTT and immediately silences its TcpStream too.
        pipeline.queue_control(&session_pipeline::HubControlMsg::KeepalivePing {
            seq: 1,
            tx_micros: 0,
        });
        let (local_v4, remote_v4, seq, ack, raw_sock, pkt_rx, reader_task) =
            rc.into_reader(shutdown_rx.clone());
        let held_tls = tls_io;
        tokio::spawn(async move {
            session_runner::run_fake_tcp_packet_session(
                local_v4,
                remote_v4,
                seq,
                ack,
                true,
                pipeline,
                crypto,
                vport,
                pkt_rx,
                move |pkt| raw_sock.send_to(pkt, remote_v4).map(|_| ()),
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
            drop(held_tls);
        })
    } else {
        drop(raw_client);
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        tokio::spawn(async move {
            session_runner::run_stream_session(
                reader,
                writer,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        })
    };

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let task = {
        let _ = (&use_raw_capsule, &raw_client, &mut pipeline);
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        tokio::spawn(async move {
            session_runner::run_stream_session(
                reader,
                writer,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        })
    };

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::TcpTls,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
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
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let (std_sock, _sport_le_dport) =
        l2tunnel_quic::bind_client_udp_for_remote(remote, qcfg.prefer_low_sport())?;
    tune_udp_socket_buffers(&std_sock, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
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
    let (mut control, dg_tx, dg_rx) = conn.into_parts();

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
    if let Some(offer) = transport_offer {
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
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (ctrl_r, ctrl_w) = control.into_split();

    let task = tokio::spawn(async move {
        if negotiated.is_some_and(|n| n.use_quic_datagram) {
            session_runner::run_quic_datagram_session(
                ctrl_r,
                ctrl_w,
                dg_tx,
                dg_rx,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        } else {
            session_runner::run_stream_session(
                ctrl_r,
                ctrl_w,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        }
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::Quic,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_openvpn(
    layer: PacketLayer,
    remote: SocketAddr,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    tune_udp_socket_buffers(&socket, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
    #[cfg(unix)]
    apply_protector(&protector, &socket)?;
    #[cfg(not(unix))]
    let _ = &protector;

    let session_id = SessionId(random_bytes::<16>()?);
    let client_sid = random_bytes::<8>()?;

    let local_secret = LocalSecret::new(Zeroizing::new(*client_noise_secret));
    let client_noise_pub = local_secret.public_key();
    let id_key = IdentityKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let transcript = member_transcript(session_id, client_noise_pub, server_noise_public);
    let sig = id_key
        .sign(&transcript)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut init_payload = Vec::with_capacity(
        96 + if transport_offer.is_some() {
            HUB_CLIENT_OFFER_V2_BYTES
        } else {
            0
        },
    );
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);
    if let Some(mut offer) = transport_offer {
        if let Some(mtu) = observed_ipv4_route_mtu(remote) {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
        if offer.timestamp_secs == 0 {
            offer.timestamp_secs = unix_now_secs();
            if offer.timestamp_secs != 0 {
                offer.handshake_salt = random_bytes::<8>()?;
            }
        }
        let encoded = offer.encode_wire().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        init_payload.extend_from_slice(&encoded);
    }

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x55; 32],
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
    let mut m1_body = Vec::with_capacity(21 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);

    const HUB_OVPN_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_OVPN_RETRY_MAX: Duration = Duration::from_secs(2);
    const HUB_OVPN_RESET_WAIT: Duration = Duration::from_millis(200);
    let started = Instant::now();
    let overall_deadline = started + handshake_timeout;

    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];

    // Send a standard 14-byte empty P_CONTROL_HARD_RESET_CLIENT_V2 prelude before
    // transmitting Noise M1 in P_CONTROL_V1. Falls back to legacy embedded 0x38(M1)
    // automatically if a pre-v0.3.4 server does not answer the empty hard-reset.
    let mut reset_wire = Vec::with_capacity(14);
    openvpn_carrier::encode_openvpn_handshake(
        openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2,
        client_sid,
        None,
        0,
        &[],
        &mut reset_wire,
    )?;
    let mut prelude_server_sid: Option<[u8; 8]> = None;
    'hard_reset: for _ in 0..2 {
        if Instant::now() >= overall_deadline {
            break;
        }
        socket.send_to(&reset_wire, remote).await?;
        let wait_until = (Instant::now() + HUB_OVPN_RESET_WAIT).min(overall_deadline);
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((nr, _))) => {
                    if let Some(openvpn_carrier::PeekedOpenVpn::Handshake {
                        opcode: openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2,
                        sender_sid,
                        body,
                    }) = openvpn_carrier::peek_openvpn_udp(&rx_buf[..nr])
                        && body.is_empty()
                    {
                        prelude_server_sid = Some(sender_sid);
                        break 'hard_reset;
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
    }

    let mut m1_wire = Vec::with_capacity(m1_body.len() + 32);
    let used_standard_reset = if let Some(srv_reset_sid) = prelude_server_sid {
        let mut ack_wire = Vec::with_capacity(22);
        openvpn_carrier::encode_openvpn_ack(client_sid, srv_reset_sid, 0, &mut ack_wire)?;
        let _ = socket.send_to(&ack_wire, remote).await;
        openvpn_carrier::encode_openvpn_handshake(
            openvpn_carrier::OVPN_OP_CONTROL,
            client_sid,
            None,
            1,
            &m1_body,
            &mut m1_wire,
        )?;
        true
    } else {
        openvpn_carrier::encode_openvpn_handshake(
            openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2,
            client_sid,
            None,
            0,
            &m1_body,
            &mut m1_wire,
        )?;
        false
    };

    let mut m1_attempts = 0u32;
    let mut retry_delay = HUB_OVPN_RETRY_INITIAL;
    let (assigned, server_sid) = 'm2_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub OpenVPN-like handshake timed out at stage=m2_wait (remote={remote}, attempts={m1_attempts})"
                ),
            ));
        }
        m1_attempts = m1_attempts.saturating_add(1);
        socket.send_to(&m1_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(openvpn_carrier::PeekedOpenVpn::Handshake {
                        opcode,
                        sender_sid,
                        body,
                    }) = openvpn_carrier::peek_openvpn_udp(&rx_buf[..n2])
                    else {
                        continue;
                    };
                    let valid_m2_op = opcode == openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2
                        || (used_standard_reset && opcode == openvpn_carrier::OVPN_OP_CONTROL);
                    if !valid_m2_op
                        || body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_M2
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_response(Time(120), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub OpenVPN-like m2 auth failed: {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                        })?;
                    break 'm2_exchange (info, sender_sid);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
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

    let mut cconf_wire = Vec::with_capacity(cconf_body.len() + 32);
    let (cconf_ack_id, cconf_pkt_id) = if used_standard_reset { (1, 2) } else { (0, 1) };
    openvpn_carrier::encode_openvpn_handshake(
        openvpn_carrier::OVPN_OP_CONTROL,
        client_sid,
        Some((server_sid, cconf_ack_id)),
        cconf_pkt_id,
        &cconf_body,
        &mut cconf_wire,
    )?;

    let mut cconf_attempts = 0u32;
    let mut retry_delay = HUB_OVPN_RETRY_INITIAL;
    'sconf_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub OpenVPN-like handshake timed out at stage=s_conf_wait (remote={remote}, attempts={cconf_attempts})"
                ),
            ));
        }
        cconf_attempts = cconf_attempts.saturating_add(1);
        socket.send_to(&cconf_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((ns, _))) => {
                    let Some(openvpn_carrier::PeekedOpenVpn::Handshake { opcode, body, .. }) =
                        openvpn_carrier::peek_openvpn_udp(&rx_buf[..ns])
                    else {
                        continue;
                    };
                    if opcode != openvpn_carrier::OVPN_OP_CONTROL
                        || body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_S_CONF
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_confirmation(Time(140), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub OpenVPN-like s_conf auth failed: {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
    }

    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let peer_id24 = openvpn_carrier::ovpn_peer_id24(assigned.assigned_ssrc.0);

    let task = tokio::spawn(async move {
        session_runner::run_openvpn_client_session(
            socket,
            remote,
            peer_id24,
            pipeline,
            crypto,
            vport,
            move |sock| {
                #[cfg(unix)]
                {
                    apply_protector(&protector, sock)
                }
                #[cfg(not(unix))]
                {
                    let _ = (&protector, sock);
                    Ok(())
                }
            },
            task_telemetry,
            cmd_rx,
            shutdown_rx,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::OpenVpnLike,
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_obfs_demux_loop(
    socket: Arc<UdpSocket>,
    obfs: Arc<l2tunnel_security::udp_obfs::UdpObfs>,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    struct PendingObfsHandshake {
        responder: HubResponder,
        peer_id: HubPeerId,
        cid: SessionCid,
        ssrc: SessionSsrc,
        remote_addr: SocketAddr,
        negotiated: Option<HubNegotiatedProfile>,
        m1_digest: [u8; 32],
        m2_wire: Vec<u8>,
        created: Instant,
    }

    let origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut pending: HashMap<[u8; 16], PendingObfsHandshake> = HashMap::new();
    let mut completed: HashMap<[u8; 16], CompletedUdpConfirmation> = HashMap::new();
    let mut seen_m1 = SeenM1Cache::default();
    let mut active_by_cid: HashMap<u64, UdpPeerHandle> = HashMap::new();
    let mut active_by_peer: HashMap<(HubPeerId, HubLaneId), UdpPeerHandle> = HashMap::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(1));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = sweep.tick() => {
                let before = pending.len();
                pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                let expired = before.saturating_sub(pending.len());
                if expired > 0 {
                    udp_stats.handshakes_expired.fetch_add(expired as u64, Ordering::Relaxed);
                }
                completed.retain(|_, c| c.created.elapsed() < handshake_timeout);
            }
            recv_res = socket.recv_from(&mut rx_buf) => {
                let Ok((n, src_addr)) = recv_res else {
                    continue;
                };
                udp_stats.rx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&udp_stats.rx_max_datagram_bytes, n);
                let now_micros = u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);

                let Some(opened) = obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n], &mut open_buf) else {
                    udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                match opened {
                    obfs_carrier::OpenedObfsPacket::Data { cid, protected } => {
                        if let Some(handle) = active_by_cid.get(&cid) {
                            let _ = handle.ingress_tx.try_send((src_addr, protected.to_vec()));
                        } else {
                            udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    obfs_carrier::OpenedObfsPacket::Handshake(body) => {
                        pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                        completed.retain(|_, c| c.created.elapsed() < handshake_timeout);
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
                                if existing.m1_digest == m1_digest && existing.remote_addr == src_addr {
                                    if socket.send_to(&existing.m2_wire, src_addr).await.is_ok() {
                                        udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                        udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                } else {
                                    udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                            let per_ip_count = pending
                                .values()
                                .filter(|p| p.remote_addr.ip() == src_addr.ip())
                                .count();
                            if completed.contains_key(&sess_bytes)
                                || pending.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                                || per_ip_count >= MAX_PENDING_HANDSHAKES_PER_IP
                            {
                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let session_id = SessionId(sess_bytes);
                            let deadline = Time(now_micros.saturating_add(
                                u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000),
                            ));
                            let hub_cfg = HubConfig {
                                profile: noise_profile,
                                binding: HubBinding {
                                    session: session_id,
                                    configuration: [0x42; 32],
                                    carrier: [0x66; 32],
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
                            let Ok(cid_raw) = random_bytes::<8>() else { continue; };
                            let Ok(ssrc_raw) = random_bytes::<4>() else { continue; };
                            let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                            let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));
                            let mut resolved_peer: Option<HubPeerId> = None;
                            let mut negotiated_profile: Option<HubNegotiatedProfile> = None;
                            let mut parsed_offer: Option<HubClientOffer> = None;
                            let read_res = responder.read_initiation(
                                Time(now_micros),
                                payload,
                                |client_noise, init_payload| {
                                    let offer = decode_udp_offer(init_payload)?;
                                    let reg = registry.read().ok()?;
                                    let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
                                    let mut mem_bytes = [0u8; 32];
                                    mem_bytes.copy_from_slice(&init_payload[..32]);
                                    let member = MemberPublicKey(mem_bytes);
                                    if !reg.verify_member_binding(record.id, member) {
                                        return None;
                                    }
                                    let transcript = member_transcript(session_id, client_noise, server_pub);
                                    if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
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
                                            &transport_policy,
                                            record.quotas.max_bps,
                                            ActiveCarrier::UdpObfs,
                                            None,
                                        )?)
                                    } else {
                                        None
                                    };
                                    let debug_info = make_assigned_debug_info(
                                        record,
                                        assigned_cid,
                                        assigned_ssrc,
                                        neg,
                                    );
                                    let meta = debug_info.encode().ok()?;
                                    let policy_digest = policy_digest_from_metadata(&meta);
                                    resolved_peer = Some(record.id);
                                    negotiated_profile = neg;
                                    parsed_offer = offer;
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
                            if !seen_m1.check_and_record(
                                peer_id,
                                parsed_offer.as_ref(),
                                m1_digest,
                                transport_policy.udp_replay_window_secs,
                                transport_policy.require_m1_timestamp,
                                unix_now_secs(),
                            ) {
                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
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
                            let Ok(m2_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &resp_body) else {
                                continue;
                            };
                            if socket.send_to(&m2_wire, src_addr).await.is_ok() {
                                udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            pending.insert(
                                sess_bytes,
                                PendingObfsHandshake {
                                    responder,
                                    peer_id,
                                    cid: assigned_cid,
                                    ssrc: assigned_ssrc,
                                    remote_addr: src_addr,
                                    negotiated: negotiated_profile,
                                    m1_digest,
                                    m2_wire,
                                    created: Instant::now(),
                                },
                            );
                        } else if msg_kind == HUB_MSG_C_CONF {
                            udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                            let c_conf_digest = policy_digest_from_metadata(payload);
                            if let Some(done) = completed.get(&sess_bytes) {
                                if done.c_conf_digest == c_conf_digest
                                    && done.remote_addr == src_addr
                                    && socket.send_to(&done.s_conf_wire, src_addr).await.is_ok()
                                {
                                    udp_stats.s_conf_replayed.fetch_add(1, Ordering::Relaxed);
                                    udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                            let Some(mut pend) = pending.remove(&sess_bytes) else {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            if pend.responder.read_confirmation(Time(now_micros), payload).is_err() {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let mut sconf_buf = [0u8; 256];
                            let Ok(fs) = pend.responder.write_confirmation(Time(now_micros), &mut sconf_buf) else {
                                continue;
                            };
                            let Ok(est) = pend.responder.finish_with_confirmation(Time(now_micros)) else {
                                continue;
                            };
                            let mut root = est.root;
                            let suite = pend
                                .negotiated
                                .map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
                            let Ok(crypto) = HubDataCrypto::from_root(&mut root, suite) else {
                                continue;
                            };
                            let Some(record) = registry
                                .read()
                                .ok()
                                .and_then(|r| r.get(pend.peer_id).cloned())
                            else {
                                continue;
                            };
                            let Ok(pipeline) = HubSessionPipeline::new_with_role(
                                mode.packet_layer(),
                                pend.negotiated,
                                now_micros,
                                false,
                                record.quotas.max_bps,
                            ) else {
                                continue;
                            };
                            let lane_role = pipeline.lane_role();
                            let lane_id = lane_role.lane_id();
                            let port_cap = record
                                .quotas
                                .max_port_queue_packets
                                .max(HUB_PORT_QUEUE_CAPACITY)
                                .clamp(64, 4096);
                            let Ok((vport, handle)) = virtual_port_pair(mode.packet_layer(), port_cap) else {
                                continue;
                            };
                            let port_sender = handle.sender_clone();
                            let (active_sess, displaced, keep_companion) = match sessions.lock() {
                                Ok(mut guard) => match guard.activate_lane(
                                    pend.peer_id,
                                    lane_role,
                                    pend.cid,
                                    pend.ssrc,
                                    ActiveCarrier::UdpObfs,
                                    HubLaneTransportChannel::for_negotiated(
                                        ActiveCarrier::UdpObfs,
                                        pend.negotiated.as_ref(),
                                    ),
                                    src_addr,
                                    now_micros,
                                ) {
                                    Ok((s, disp)) => {
                                        let companion = guard.peer_lanes(pend.peer_id).len() > 1;
                                        (s, disp, companion)
                                    }
                                    Err(_) => continue,
                                },
                                Err(_) => continue,
                            };
                            let peer_id = pend.peer_id;
                            let generation = active_sess.generation;
                            let cancel_rx = register_peer_cancel_lane(
                                &peer_cancels,
                                peer_id,
                                lane_id,
                                generation,
                                &displaced,
                            );
                            let telemetry = SharedPeerTelemetry::new(pend.negotiated);
                            register_peer_telemetry_lane(
                                &peer_telemetry,
                                peer_id,
                                lane_id,
                                generation,
                                telemetry.clone(),
                                &displaced,
                            );
                            let (ingress_tx, ingress_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(port_cap);
                            for old_sess in &displaced {
                                if let Some(old) =
                                    active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id))
                                {
                                    active_by_cid.remove(&old.cid.0);
                                }
                            }
                            if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                                active_by_cid.remove(&old.cid.0);
                            }
                            let peer_handle = UdpPeerHandle {
                                peer_id,
                                lane_id,
                                cid: pend.cid,
                                ssrc: pend.ssrc,
                                ovpn_pid: 0,
                                ingress_tx,
                            };
                            active_by_cid.insert(pend.cid.0, peer_handle.clone());
                            active_by_peer.insert((peer_id, lane_id), peer_handle);

                            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                            let _ = fabric_tx
                                .send(FabricCommand::AttachClientLane {
                                    record: Box::new(record),
                                    lane_role,
                                    port_sender: lane_role
                                        .carries_downlink_data()
                                        .then_some(port_sender),
                                    keep_companion,
                                    ready: ready_tx,
                                })
                                .await;
                            let _ = ready_rx.await;

                            let s_sock = Arc::clone(&socket);
                            let s_obfs = Arc::clone(&obfs);
                            let s_sess = Arc::clone(&sessions);
                            let s_cancels = Arc::clone(&peer_cancels);
                            let s_telem = Arc::clone(&peer_telemetry);
                            let s_stats = Arc::clone(&udp_stats);
                            let s_ftx = fabric_tx.clone();
                            let s_sd = shutdown.clone();
                            let cid_val = pend.cid.0;
                            tokio::spawn(async move {
                                let deliver_ftx = s_ftx.clone();
                                let deliver_stats = Arc::clone(&s_stats);
                                let tx_stats = Arc::clone(&s_stats);
                                let aerr = session_runner::run_udp_obfs_server_peer_session(
                                    s_sock,
                                    s_obfs,
                                    peer_id,
                                    generation,
                                    cid_val,
                                    pipeline,
                                    crypto,
                                    src_addr,
                                    vport,
                                    ingress_rx,
                                    Arc::clone(&s_sess),
                                    move |packet| {
                                        if deliver_ftx
                                            .try_send(FabricCommand::ClientPacket { peer_id, packet })
                                            .is_ok()
                                        {
                                            deliver_stats
                                                .rx_forwarded_to_fabric
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    },
                                    move |wlen| {
                                        tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                                        HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
                                    },
                                    telemetry,
                                    origin,
                                    s_sd,
                                    cancel_rx,
                                )
                                .await;
                                if aerr > 0 {
                                    s_stats.rx_aead_open_errors.fetch_add(aerr, Ordering::Relaxed);
                                }
                                finish_server_lane_cleanup(
                                    &s_sess,
                                    &s_cancels,
                                    &s_telem,
                                    &s_ftx,
                                    peer_id,
                                    lane_id,
                                    generation,
                                )
                                .await;
                            });

                            let mut sconf_body = Vec::with_capacity(21 + fs.bytes);
                            sconf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                            sconf_body.push(HUB_MSG_S_CONF);
                            sconf_body.extend_from_slice(&sess_bytes);
                            sconf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                            if let Ok(s_conf_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &sconf_body) {
                                if socket.send_to(&s_conf_wire, src_addr).await.is_ok() {
                                    udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                }
                                completed.insert(
                                    sess_bytes,
                                    CompletedUdpConfirmation {
                                        c_conf_digest,
                                        s_conf_wire,
                                        peer_id,
                                        lane_id,
                                        generation,
                                        remote_addr: src_addr,
                                        created: Instant::now(),
                                    },
                                );
                            }
                        } else {
                            udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_udp_obfs(
    layer: PacketLayer,
    remote: SocketAddr,
    key: Zeroizing<[u8; 32]>,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let obfs = Arc::new(
        l2tunnel_security::udp_obfs::UdpObfs::new(&key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?,
    );
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    tune_udp_socket_buffers(&socket, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
    #[cfg(unix)]
    apply_protector(&protector, &socket)?;
    #[cfg(not(unix))]
    let _ = &protector;

    let session_id = SessionId(random_bytes::<16>()?);
    let local_secret = LocalSecret::new(Zeroizing::new(*client_noise_secret));
    let client_noise_pub = local_secret.public_key();
    let id_key = IdentityKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let transcript = member_transcript(session_id, client_noise_pub, server_noise_public);
    let sig = id_key
        .sign(&transcript)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut init_payload = Vec::with_capacity(
        96 + if transport_offer.is_some() {
            HUB_CLIENT_OFFER_V2_BYTES
        } else {
            0
        },
    );
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);
    if let Some(mut offer) = transport_offer {
        if let Some(mtu) = observed_ipv4_route_mtu(remote) {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
        if offer.timestamp_secs == 0 {
            offer.timestamp_secs = unix_now_secs();
            if offer.timestamp_secs != 0 {
                offer.handshake_salt = random_bytes::<8>()?;
            }
        }
        let encoded = offer.encode_wire().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        init_payload.extend_from_slice(&encoded);
    }

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x66; 32],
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
    let mut m1_body = Vec::with_capacity(21 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);

    const RETRY_INITIAL: Duration = Duration::from_millis(250);
    const RETRY_MAX: Duration = Duration::from_secs(2);
    let overall_deadline = Instant::now() + handshake_timeout;
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut retry_delay = RETRY_INITIAL;

    let assigned = 'm2_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("hub udp-obfs handshake timed out at stage=m2_wait (remote={remote})"),
            ));
        }
        let m1_wire = obfs_carrier::seal_obfs_handshake(&obfs, &m1_body)?;
        socket.send_to(&m1_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(obfs_carrier::OpenedObfsPacket::Handshake(body)) =
                        obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n2], &mut open_buf)
                    else {
                        continue;
                    };
                    if body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_M2
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_response(Time(120), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub udp-obfs m2 auth failed: {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("hub udp-obfs m2 metadata failed: {e:?}"),
                            )
                        })?;
                    break 'm2_exchange info;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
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

    retry_delay = RETRY_INITIAL;
    'sconf_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("hub udp-obfs handshake timed out at stage=s_conf_wait (remote={remote})"),
            ));
        }
        let cconf_wire = obfs_carrier::seal_obfs_handshake(&obfs, &cconf_body)?;
        socket.send_to(&cconf_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n3, _))) => {
                    let Some(obfs_carrier::OpenedObfsPacket::Handshake(body)) =
                        obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n3], &mut open_buf)
                    else {
                        continue;
                    };
                    if body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_S_CONF
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_confirmation(Time(140), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub udp-obfs s_conf auth failed: {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
    }

    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let server_cid = assigned.assigned_cid.0;

    let task = tokio::spawn(async move {
        session_runner::run_udp_obfs_client_session(
            socket,
            remote,
            obfs,
            server_cid,
            pipeline,
            crypto,
            vport,
            move |sock| {
                #[cfg(unix)]
                {
                    apply_protector(&protector, sock)
                }
                #[cfg(not(unix))]
                {
                    let _ = (&protector, sock);
                    Ok(())
                }
            },
            task_telemetry,
            cmd_rx,
            shutdown_rx,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::UdpObfs,
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}

fn build_hub_https_config(
    layer: PacketLayer,
    authority: &str,
    path: &str,
) -> io::Result<l2tunnel_https::Config> {
    let base = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    l2tunnel_https::Config::new(
        authority,
        path,
        base,
        l2tunnel_https::Duplex::Full,
        16_384,
        Duration::from_secs(10),
        Duration::from_secs(3600),
    )
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_tcp_fragmented(
    tcp: TcpStream,
    remote: SocketAddr,
    layer: PacketLayer,
    tls: ClientTls,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    mut transport_offer: Option<HubClientOffer>,
) -> io::Result<HubClient> {
    if let Some(offer) = transport_offer.as_mut() {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    }
    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = client_connect_io(
        l2tunnel_auth::fragment::FragmentingIo::new(tcp, true),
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
    if let Some(offer) = transport_offer {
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
    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (reader, writer) = tokio::io::split(tls_io);
    let task = tokio::spawn(async move {
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = to_fabric.try_send(packet);
            },
            task_telemetry,
            Some(cmd_rx),
            shutdown_rx,
            None,
        )
        .await;
    });
    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::TcpTls,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_https_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<l2tunnel_https::ServerTls>,
    h2_cfg: l2tunnel_https::Config,
    allowlist: Arc<MemberAllowlist>,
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
    let setup_deadline = tokio::time::Instant::now() + handshake_timeout;
    let sess = l2tunnel_https::server_full(stream, &server_tls, &allowlist, h2_cfg, setup_deadline)
        .await?;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let tls_member = info.member;
    let session_id = SessionId(info.session_id);

    let m1 = read_framed(&mut h2_io, MAX_INITIATION_BYTES + 64).await?;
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
                    &transport_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::HttpsH2,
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
    write_framed(&mut h2_io, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut h2_io, 256).await?;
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
    let suite = negotiated.map_or(HubProtectionSuite::OuterTransportOnly, |n| n.protection);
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
                ActiveCarrier::HttpsH2,
                HubLaneTransportChannel::for_negotiated(
                    ActiveCarrier::HttpsH2,
                    negotiated.as_ref(),
                ),
                remote_addr,
                now_micros,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let companion = guard.peer_lanes(peer_id).len() > 1;
        (sess, disp, companion)
    };
    let generation = active_sess.generation;
    let cancel_rx =
        register_peer_cancel_lane(&peer_cancels, peer_id, lane_id, generation, &displaced);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    register_peer_telemetry_lane(
        &peer_telemetry,
        peer_id,
        lane_id,
        generation,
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

    write_framed(&mut h2_io, &s_conf_buf[..fs.bytes]).await?;

    let deliver_ftx = fabric_tx.clone();
    let (reader, writer) = tokio::io::split(h2_io);
    session_runner::run_stream_session(
        reader,
        writer,
        pipeline,
        crypto,
        vport,
        move |packet| {
            let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
        },
        telemetry,
        None,
        shutdown,
        Some(cancel_rx),
    )
    .await;

    finish_server_lane_cleanup(
        &sessions,
        &peer_cancels,
        &peer_telemetry,
        &fabric_tx,
        peer_id,
        lane_id,
        generation,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_https(
    layer: PacketLayer,
    remote: SocketAddr,
    tls: l2tunnel_https::ClientTls,
    server_name: &str,
    authority: &str,
    path: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    mut transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    if let Some(offer) = transport_offer.as_mut() {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    }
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
                        io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                    })??
            } else {
                tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                    })??
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &protector;
            tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                })??
        }
    };
    tune_tcp_stream(&tcp);
    let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(&tcp, HUB_TCP_NOTSENT_LOWAT);

    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let h2_cfg = build_hub_https_config(layer, authority, path)?;
    let verify_name = l2tunnel_https::ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPS server_name"))?;
    let setup_deadline = tokio::time::Instant::now() + handshake_timeout;
    let sess = l2tunnel_https::client_full(tcp, &tls, verify_name, &member, h2_cfg, setup_deadline)
        .await?;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let session_id = SessionId(info.session_id);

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
    if let Some(offer) = transport_offer {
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
    write_framed(&mut h2_io, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut h2_io, 512).await?;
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
    write_framed(&mut h2_io, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut h2_io, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::OuterTransportOnly, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (reader, writer) = tokio::io::split(h2_io);
    let task = tokio::spawn(async move {
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = to_fabric.try_send(packet);
            },
            task_telemetry,
            Some(cmd_rx),
            shutdown_rx,
            None,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::HttpsH2,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}

#[cfg(test)]
mod tests;
