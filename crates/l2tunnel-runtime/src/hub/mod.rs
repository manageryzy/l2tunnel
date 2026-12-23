//! Multi-client hub runtime supporting simultaneous mixed carriers (`quic-like`,
//! `media-like`, `tls-like` UDP demux + `tcp` TLS 1.3), Noise IK/IKpsk2 v2 +
//! Ed25519 peer authentication, read-only server-assigned debug metadata,
//! authenticated NAT roaming, atomic session replacement, and pluggable L2/VXLAN/L3
//! fabrics.

mod client;
mod client_operations;
mod membership;
mod peer_registry;
mod server;
mod transcript;
mod udp_stats;
use membership::{Membership, PeerLease, SharedRegistry};
use peer_registry::{LaneEndpoint, LaneKey, LaneRegistry, RegisteredLane, register_lane};
pub use server::HubServer;
use udp_stats::HubUdpStats;
pub use udp_stats::HubUdpStatsSnapshot;

/// Pluggable L2/VXLAN/L3 server data-plane fabric.
pub mod fabric;
/// Full-packet obfuscated UDP (`udp-obfs`) wire framing for Hub v2.
pub mod obfs_carrier;
/// OpenVPN-like (`P_CONTROL_HARD_RESET_*` / `P_DATA_V2`) UDP wire framing for Hub v2.
pub mod openvpn_carrier;
/// Fake TCP (`raw-packet`) IPv4+TCP wire codec & Linux/Android raw socket owner for Hub v2.
pub mod raw_carrier;
mod raw_ingress;
mod raw_listener;
pub use raw_ingress::{RawDrainStats, RawIngressSnapshot, RawSocketStats};
/// Per-peer high-speed Hub v2 Swift/FEC/fragmentation/LZ4/credit/control pipeline.
pub mod session_pipeline;
/// High-speed async QUIC DATAGRAM, coalesced stream, UDP, OpenVPN-like, and Fake TCP session runners.
pub mod session_runner;
/// Single-connection raw TCP capsule transition for Hub TCP/TLS sessions.
pub mod tcp_capsule;
mod terminal;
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
    HubTunnelSpeedResult, HubUdpFlowRecoveryConfig, HubUdpFlowRecoverySnapshot, QuicLaneSample,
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

/// Domain-separate Hub bundles from Common and from single-stream Hub TLS.
/// The subsequent Noise exchange authenticates the full Hub transport offer.
fn bundle_tls_config(layer: PacketLayer, lanes: usize) -> io::Result<SessionConfig> {
    let profile: &[u8] = match lanes {
        2 => b"l2tunnel/hub-bundle-v1/tcp-full-duplex\x02",
        4 => b"l2tunnel/hub-bundle-v1/tcp-full-duplex\x04",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest(&SHA256, profile).as_ref());
    Ok(SessionConfig {
        layer,
        digest: ConfigDigest(bytes),
    })
}

/// Explicit bundles require an authenticated full-duplex Hub v2 assignment.
/// Check it before the server emits M2 or the client confirms the assignment.
fn validate_bundle_assignment(profile: Option<HubNegotiatedProfile>) -> io::Result<()> {
    if profile.is_some_and(|p| {
        p.lane_role == HubLaneRole::FullDuplex
            && p.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE == 0
    }) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP bundles require a negotiated full-duplex Hub v2 TLS profile",
        ))
    }
}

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

fn merge_lane_metrics(primary: HubPeerMetrics, secondary: HubPeerMetrics) -> HubPeerMetrics {
    // Report both fields from the busier Swift sender. Prefer primary on ties.
    let fec = if secondary.swift_sources > primary.swift_sources {
        &secondary
    } else {
        &primary
    };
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
        fec_numerator: fec.fec_numerator,
        fec_denominator: fec.fec_denominator,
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
    /// Local Swift decisions by authenticated peer, lane and generation.
    pub swift_lanes: BTreeMap<(HubPeerId, HubLaneId, u64), l2tunnel_swift::SenderObservation>,
    /// Per-generation QUIC DATAGRAM observations, keyed by peer, lane and generation.
    pub quic_lanes: BTreeMap<(HubPeerId, HubLaneId, u64), QuicLaneSample>,
    /// Per-peer explicit control/uplink/downlink lane bindings and live states (`active`/`interrupted`/`unbound`).
    pub peer_bindings: BTreeMap<HubPeerId, HubPeerBindingSnapshot>,
}

/// Server configuration for [`HubServer`].
pub struct HubServerConfig {
    /// Select independent TCP/TLS connections for this listener only.
    pub tcp_bundle: Option<crate::bundle::Width>,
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

pub(crate) enum Disconnect {
    Kick,
    Revoke,
}

pub(crate) enum FabricCommand {
    AttachClientLane(Box<peer_registry::LaneRequest>),
    FinishLane(LaneKey),
    Disconnect {
        peer_id: HubPeerId,
        action: Disconnect,
        reply: tokio::sync::oneshot::Sender<io::Result<bool>>,
    },
    ClientPacket {
        source: LaneKey,
        packet: virtual_port::QueuedPacket,
        _slot: tokio::sync::OwnedSemaphorePermit,
        terminal: Option<terminal::Ticket>,
    },
    UnquarantinePort {
        domain: DomainId,
        peer_id: HubPeerId,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    Snapshot {
        reply: tokio::sync::oneshot::Sender<
            io::Result<(FabricStatsSnapshot, peer_registry::LaneSnapshot)>,
        >,
    },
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

const fn active_carrier_for_appearance(appearance: Appearance) -> ActiveCarrier {
    match appearance {
        Appearance::QuicLike => ActiveCarrier::QuicLike,
        Appearance::MediaLike => ActiveCarrier::MediaLike,
        Appearance::TlsLike => ActiveCarrier::TlsLike,
        Appearance::StunLike => ActiveCarrier::StunLike,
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

/// Optional maximum segment size requested before connecting a Linux Hub TCP socket.
/// This is a local socket policy and does not change negotiated packet geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubTcpMss(u16);

impl HubTcpMss {
    /// Accept a conservative range for standard links. The kernel may use a smaller MSS.
    pub fn new(bytes: u16) -> io::Result<Self> {
        if !(536..=1460).contains(&bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp_mss must be 536..=1460 bytes",
            ));
        }
        if !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_mss requires Linux",
            ));
        }
        Ok(Self(bytes))
    }

    /// Requested upper bound on the outer socket, in bytes.
    pub const fn bytes(self) -> u16 {
        self.0
    }
}

/// Client carrier transport selection when connecting to a multi-client [`HubServer`].
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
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
        /// Width of the full-duplex TLS connection group for this client.
        tcp_bundle: Option<crate::bundle::Width>,
        /// Server TCP address.
        remote: SocketAddr,
        /// Optional outer TCP segment limit applied before connecting.
        tcp_mss: Option<HubTcpMss>,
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
        /// Optional outer TCP segment limit applied before connecting.
        tcp_mss: Option<HubTcpMss>,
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
            Self::Udp { appearance, .. } => active_carrier_for_appearance(*appearance),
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
#[derive(Clone)]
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
    update_lock: Arc<tokio::sync::Mutex<u32>>,
    pair_view: session_pipeline::ClientPair,
    bundle: Option<crate::bundle::Monitor>,
    carrier: ActiveCarrier,
    remote: SocketAddr,
    cid: SessionCid,
    ssrc: SessionSsrc,
    telemetry: SharedPeerTelemetry,
    cmd_tx: mpsc::Sender<HubClientCommand>,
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
        let (carrier, _) = self.telemetry.carrier_status(self.carrier);
        HubLaneBinding {
            lane_id,
            role,
            state,
            carrier,
            channel: HubLaneTransportChannel::for_negotiated(carrier, negotiated.as_ref()),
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
    /// RawPacket client receive stages for this connection, if attached.
    pub fn raw_ingress(&self) -> Option<RawIngressSnapshot> {
        self.primary.telemetry.raw_ingress().map(|rx| rx.snapshot())
    }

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

    /// Independent local Swift sender observations in primary and secondary lane order.
    pub fn swift_senders(&self) -> [Option<l2tunnel_swift::SenderObservation>; 2] {
        [
            self.primary.telemetry.snapshot().2,
            self.secondary
                .as_ref()
                .and_then(|lane| lane.telemetry.snapshot().2),
        ]
    }

    /// Last local Quinn sample for the specified lane, absent before sampling or on other carriers.
    pub fn quic_transport(&self, lane_id: HubLaneId) -> Option<QuicLaneSample> {
        let lane = match lane_id {
            HubLaneId::PRIMARY => &self.primary,
            HubLaneId::SECONDARY => self.secondary.as_ref()?,
            _ => return None,
        };
        lane.telemetry.snapshot().1
    }

    /// Current live negotiated transport profile.
    pub fn negotiated_profile(&self) -> Option<HubNegotiatedProfile> {
        self.primary.pair_view.read(|old| {
            old.map(|v| v.0)
                .or_else(|| self.primary.telemetry.negotiated())
        })
    }

    /// Live explicit control/uplink/downlink lane bindings and states (`active`/`interrupted`/`unbound`).
    pub fn lane_binding(&self) -> HubPeerBindingSnapshot {
        build_client_binding_snapshot(
            self.assigned.peer_id,
            &self.primary,
            self.secondary.as_ref(),
        )
    }

    /// Current authenticated sockets for this full-duplex TLS bundle only.
    /// A suspect socket remains authenticated until retirement. A retained
    /// session with no live sockets returns an empty vector, distinct from
    /// a session without a bundle. Logical Hub lane bindings never change.
    pub fn bundle_slots(&self) -> Option<Vec<crate::bundle::SlotSnapshot>> {
        let monitor = self.primary.bundle.as_ref()?;
        Some(if self.termination().is_some() {
            Vec::new()
        } else {
            monitor.slots()
        })
    }

    /// Number of currently active authenticated physical connections,
    /// independent of Hub directional roles and logical MUX channels.
    pub fn active_outer_connections(&self) -> usize {
        self.bundle_slots().map_or_else(
            || usize::from(self.lane_binding().active_outer_connections),
            |slots| slots.len(),
        )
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

    /// Whether the primary carrier supports UDP socket roaming.
    pub const fn is_udp(&self) -> bool {
        matches!(
            HubLaneTransportChannel::default_for_carrier(self.primary.carrier),
            HubLaneTransportChannel::UdpDatagram
                | HubLaneTransportChannel::OpenVpnDatagram
                | HubLaneTransportChannel::UdpObfsDatagram
        )
    }

    /// Whether the primary socket uses ordinary UDP framing. Live cover
    /// changes also require an active, negotiated Hub v2 session.
    pub const fn is_bare_udp(&self) -> bool {
        matches!(
            HubLaneTransportChannel::default_for_carrier(self.primary.carrier),
            HubLaneTransportChannel::UdpDatagram
        )
    }

    /// Trigger a live UDP source-port rebind (NAT roam).
    pub async fn roam_udp_socket(&self, new_bind: SocketAddr) -> io::Result<()> {
        if !self.is_udp() {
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

#[cfg(test)]
mod tests;
