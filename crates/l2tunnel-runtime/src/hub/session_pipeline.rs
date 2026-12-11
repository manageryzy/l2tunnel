//! Per-peer high-speed Hub v2 data & control plane pipeline.
//!
//! Unifies all P2P Common transport capabilities inside every multi-client Hub peer:
//! - Legacy `v0.3.0` passthrough (`negotiated = None`) for 100% backward compatibility.
//! - Direct low-CPU mode with optional LZ4 compression (`l2tunnel-codec`) and inner
//!   MTU fragmentation/reassembly (`device_mtu > path_mtu`, up to 9000 B jumbo frames).
//! - Per-peer `l2tunnel-swift` packed-stream ARQ + SIMD GF(2^8) Reed-Solomon FEC
//!   with live FEC ratio tuning and optional loss-driven adaptive FEC scaling.
//! - All P2P data protection suites (`ChaCha20Poly1305`, Compact v3 `Aes128Ccm4` /
//!   `ChaCha20Crc32c` / `HmacSha256`, plus single-AEAD `OuterTransportOnly` on TLS/QUIC),
//!   with strong authenticated `Purpose::Management` protection for control & feedback.
//! - Wire rate-budget token-bucket pacing (honoring `PeerQuotas` & live `RateBudget`),
//!   `L2CR` receiver credit feedback, keepalive Ping/Pong RTT & dead-peer expiry,
//!   in-band live tuning, CSR meters, live UDP cover switch, and in-tunnel ping/speed test.
//! - Cross-platform socket buffer (`SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`), `TCP_NODELAY`,
//!   and `TCP_NOTSENT_LOWAT` tuning helpers.

use l2tunnel::mux::Mux as LogicalMux;
use l2tunnel_aligned::{
    ChannelId as AlignedChannelId, Config as AlignedConfig, Endpoint as AlignedEndpoint,
    NativePolicy as AlignedNativePolicy, Prepared as AlignedPrepared, packed as aligned_packed,
};
use l2tunnel_codec::{
    CodecConfig, Compression, FrameCodec, FrameLayer, RecordCodec, aligned_body, aligned_envelope,
    aligned_receiver,
};
use l2tunnel_device::PacketLayer;
use l2tunnel_fec::{BlockConfig as FecBlockConfig, DecoderConfig as FecDecoderConfig};
use l2tunnel_hub::{
    HubCompression, HubDataPlaneMode, HubLaneRole, HubMuxMapping, HubNegotiatedProfile,
    HubProtectionSuite, MAX_HUB_DEVICE_MTU, MAX_HUB_FEC_DENOMINATOR, MAX_HUB_MUX_CHANNELS,
    MAX_HUB_PATH_MTU, MAX_HUB_RATE_BUDGET_BPS, MIN_HUB_MTU, capabilities,
};
use l2tunnel_packet::{
    FlowTable, FlowTableConfig, Mapping as PacketMuxMapping, PacketLayer as FlowPacketLayer,
    ParseLimits, classify as classify_packet,
};
use l2tunnel_recovery::{ArqConfig, EndpointRole, RecoveryContext};
use l2tunnel_reliable::{OutboundBudget, ReliableConfig};
use l2tunnel_security::compact::{
    Protection as CompactProtection, Receiver as CompactReceiver, Selection as CompactSelection,
    Sender as CompactSender,
};
use l2tunnel_security::{
    ConfigDigest as SecConfigDigest, Epoch, LaneId, Limits as SecurityLimits,
    Metadata as SecurityMetadata, Protection as LegacyProtection, Purpose,
    Receiver as LegacyReceiver, Sender as LegacySender, SessionRoot,
};
use l2tunnel_swift::{Config as SwiftConfig, Receiver as SwiftReceiver, Sender as SwiftSender};
use ring::digest::{SHA256, digest};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::time::Duration;

/// Wire tag byte identifying a negotiated Hub v2 payload kind.
pub const TAG_DIRECT_RAW: u8 = 0x01;
/// Direct LZ4-compressed complete inner frame (`FrameCodec` body).
pub const TAG_DIRECT_LZ4: u8 = 0x02;
/// Direct fragmented inner frame (`msg_id[4] || idx[1] || total[1] || flags[1] || rsv[1] || body`).
pub const TAG_DIRECT_FRAG: u8 = 0x03;
/// Swift source/repair datagram (`seed[8] || swift_body`).
pub const TAG_SWIFT_DATA: u8 = 0x04;
/// Swift receiver feedback datagram (`swift_feedback_body`, strongly authenticated).
pub const TAG_SWIFT_FEEDBACK: u8 = 0x05;
/// Authenticated in-band Hub control message (`HubControlMsg`).
pub const TAG_CONTROL: u8 = 0x06;
/// Epoch-tagged Common-family record data (`epoch[4] || aligned_or_packed_body`).
pub const TAG_RECORD_EPOCH_DATA: u8 = 0x07;
/// Epoch-tagged Common-family record feedback (`epoch[4] || feedback_body`, strongly authenticated).
pub const TAG_RECORD_EPOCH_FEEDBACK: u8 = 0x08;

const FRAG_HEADER_BYTES: usize = 8;
const MAX_FRAGMENTS_PER_PACKET: usize = 32;
const MAX_REASSEMBLY_ENTRIES: usize = 64;
const REASSEMBLY_TIMEOUT_MICROS: u64 = 5_000_000;
const MAX_HUB_INNER_PACKET: usize = 9_216;
const HUB_CTRL_MAGIC: [u8; 2] = [0x4c, 0x48]; // "LH"

/// Default Hub server UDP/QUIC socket receive buffer target (16 MiB).
pub const HUB_SERVER_UDP_RCVBUF: usize = 16 * 1024 * 1024;
/// Default Hub server UDP/QUIC socket send buffer target (4 MiB).
pub const HUB_SERVER_UDP_SNDBUF: usize = 4 * 1024 * 1024;
/// Default Hub client UDP/QUIC socket receive buffer target (8 MiB).
pub const HUB_CLIENT_UDP_RCVBUF: usize = 8 * 1024 * 1024;
/// Default Hub client UDP/QUIC socket send buffer target (4 MiB).
pub const HUB_CLIENT_UDP_SNDBUF: usize = 4 * 1024 * 1024;
/// Default Linux `TCP_NOTSENT_LOWAT` threshold for Hub TCP/TLS sockets (32 KiB).
pub const HUB_TCP_NOTSENT_LOWAT: u32 = 32 * 1024;

/// Best-effort kernel UDP socket buffer sizing (`SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` on Linux
/// with portable `socket2` fallback). Never fails on unprivileged hosts.
#[cfg(unix)]
pub fn tune_udp_socket_buffers<S: std::os::fd::AsFd>(socket: &S, rcvbuf: usize, sndbuf: usize) {
    #[cfg(target_os = "linux")]
    {
        let fd = socket.as_fd();
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size_force(fd, rcvbuf)
            .or_else(|_| rustix::net::sockopt::set_socket_recv_buffer_size(fd, rcvbuf));
        let _ = rustix::net::sockopt::set_socket_send_buffer_size_force(fd, sndbuf)
            .or_else(|_| rustix::net::sockopt::set_socket_send_buffer_size(fd, sndbuf));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let sock_ref = socket2::SockRef::from(socket);
        let _ = sock_ref.set_recv_buffer_size(rcvbuf);
        let _ = sock_ref.set_send_buffer_size(sndbuf);
    }
}

/// Best-effort Windows UDP socket buffer sizing via `socket2`.
#[cfg(windows)]
pub fn tune_udp_socket_buffers<S: std::os::windows::io::AsSocket>(
    socket: &S,
    rcvbuf: usize,
    sndbuf: usize,
) {
    let sock_ref = socket2::SockRef::from(socket);
    let _ = sock_ref.set_recv_buffer_size(rcvbuf);
    let _ = sock_ref.set_send_buffer_size(sndbuf);
}

/// Apply low-latency TCP options (`TCP_NODELAY` and enlarged kernel send/recv buffers)
/// to a Hub TCP/TLS stream. (`TCP_NOTSENT_LOWAT` is applied on `l2tunnel_auth::TlsIo`.)
pub fn tune_tcp_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
}

/// Security metadata used by Hub data & management channels (identical to legacy v0.3.0).
pub fn hub_security_meta() -> SecurityMetadata<'static> {
    SecurityMetadata {
        epoch: Epoch(1),
        configuration: SecConfigDigest([0x42; 32]),
        extra: &[],
    }
}

fn hub_security_limits() -> SecurityLimits {
    SecurityLimits {
        max_body_bytes: 65_000,
        packets_per_key: 1 << 20,
        max_body_bytes_per_key: 1 << 36,
    }
}

/// Per-peer runtime counters & CSR telemetry exposed locally and over `MetersRequest`/`Response`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HubPeerMetrics {
    /// Inner packets enqueued for transmission.
    pub tx_packets: u64,
    /// Inner payload bytes enqueued for transmission.
    pub tx_bytes: u64,
    /// Inner packets delivered to fabric/device.
    pub rx_packets: u64,
    /// Inner payload bytes delivered to fabric/device.
    pub rx_bytes: u64,
    /// Wire datagrams/frames transmitted.
    pub wire_tx_packets: u64,
    /// Wire bytes transmitted.
    pub wire_tx_bytes: u64,
    /// Wire datagrams/frames received.
    pub wire_rx_packets: u64,
    /// Wire bytes received.
    pub wire_rx_bytes: u64,
    /// Outbound packets dropped (queue full or oversize).
    pub tx_drops: u64,
    /// Inbound packets dropped (malformed, decrypt error, reassembly timeout).
    pub rx_drops: u64,
    /// Latest smoothed round-trip time in microseconds (0 before first sample).
    pub rtt_micros: u64,
    /// Swift original source symbols emitted.
    pub swift_sources: u64,
    /// Swift SIMD GF(2^8) repair symbols emitted.
    pub swift_repairs: u64,
    /// Swift explicit ARQ retransmissions emitted.
    pub swift_retransmits: u64,
    /// Swift missing sources recovered via FEC repairs.
    pub swift_recovered: u64,
    /// Swift duplicate symbols observed.
    pub swift_duplicates: u64,
    /// Current effective FEC numerator.
    pub fec_numerator: u16,
    /// Current effective FEC denominator.
    pub fec_denominator: u16,
    /// Current effective inner device MTU.
    pub device_mtu: u16,
    /// Current effective outer path MTU.
    pub path_mtu: u16,
    /// Current effective wire send rate budget in bits/s (`0` = uncapped).
    pub rate_budget_bps: u64,
    /// Current effective peer-send / local-receive wire rate budget in bits/s (`0` = uncapped).
    pub receive_rate_budget_bps: u64,
    /// Active client->hub logical MUX channel count (`1..=16`, distinct from outer connections).
    pub tx_mux_channels: u8,
    /// Active hub->client logical MUX channel count (`1..=16`, distinct from outer connections).
    pub rx_mux_channels: u8,
    /// Current authenticated record-profile epoch (starts at `1`, increments on live switches).
    pub record_epoch: u32,
    /// Total inner packets admitted through the logical multi-channel MUX scheduler.
    pub mux_admitted_packets: u64,
}

const METRICS_V1_BYTES: usize = 17 * 8 + 8;
const METRICS_V2_BYTES: usize = METRICS_V1_BYTES + 22;

impl HubPeerMetrics {
    /// Encode into the compact 144-byte legacy v1 format (for peers without v2 capability bits).
    pub fn encode_legacy(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(METRICS_V1_BYTES);
        for v in [
            self.tx_packets,
            self.tx_bytes,
            self.rx_packets,
            self.rx_bytes,
            self.wire_tx_packets,
            self.wire_tx_bytes,
            self.wire_rx_packets,
            self.wire_rx_bytes,
            self.tx_drops,
            self.rx_drops,
            self.rtt_micros,
            self.swift_sources,
            self.swift_repairs,
            self.swift_retransmits,
            self.swift_recovered,
            self.swift_duplicates,
            self.rate_budget_bps,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.fec_numerator.to_be_bytes());
        out.extend_from_slice(&self.fec_denominator.to_be_bytes());
        out.extend_from_slice(&self.device_mtu.to_be_bytes());
        out.extend_from_slice(&self.path_mtu.to_be_bytes());
        out
    }

    /// Encode into the extended 166-byte v2 big-endian payload for in-band `MetersResponse`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_legacy();
        out.reserve(22);
        out.extend_from_slice(&self.receive_rate_budget_bps.to_be_bytes());
        out.extend_from_slice(&self.mux_admitted_packets.to_be_bytes());
        out.extend_from_slice(&self.record_epoch.to_be_bytes());
        out.push(self.tx_mux_channels);
        out.push(self.rx_mux_channels);
        out
    }

    /// Decode either a 144-byte v1 or 166-byte v2 `HubPeerMetrics` payload.
    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() != METRICS_V1_BYTES && input.len() != METRICS_V2_BYTES {
            return None;
        }
        let u64_at = |off: usize| -> u64 {
            u64::from_be_bytes([
                input[off],
                input[off + 1],
                input[off + 2],
                input[off + 3],
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ])
        };
        let tail = 17 * 8;
        let rate_budget_bps = u64_at(16 * 8);
        let (receive_rate_budget_bps, mux_admitted_packets, record_epoch, tx_mux, rx_mux) =
            if input.len() == METRICS_V2_BYTES {
                let v2 = METRICS_V1_BYTES;
                (
                    u64_at(v2),
                    u64_at(v2 + 8),
                    u32::from_be_bytes([
                        input[v2 + 16],
                        input[v2 + 17],
                        input[v2 + 18],
                        input[v2 + 19],
                    ]),
                    input[v2 + 20].max(1),
                    input[v2 + 21].max(1),
                )
            } else {
                (rate_budget_bps, 0, 1, 1, 1)
            };
        Some(Self {
            tx_packets: u64_at(0),
            tx_bytes: u64_at(8),
            rx_packets: u64_at(2 * 8),
            rx_bytes: u64_at(3 * 8),
            wire_tx_packets: u64_at(4 * 8),
            wire_tx_bytes: u64_at(5 * 8),
            wire_rx_packets: u64_at(6 * 8),
            wire_rx_bytes: u64_at(7 * 8),
            tx_drops: u64_at(8 * 8),
            rx_drops: u64_at(9 * 8),
            rtt_micros: u64_at(10 * 8),
            swift_sources: u64_at(11 * 8),
            swift_repairs: u64_at(12 * 8),
            swift_retransmits: u64_at(13 * 8),
            swift_recovered: u64_at(14 * 8),
            swift_duplicates: u64_at(15 * 8),
            rate_budget_bps,
            fec_numerator: u16::from_be_bytes([input[tail], input[tail + 1]]),
            fec_denominator: u16::from_be_bytes([input[tail + 2], input[tail + 3]]),
            device_mtu: u16::from_be_bytes([input[tail + 4], input[tail + 5]]),
            path_mtu: u16::from_be_bytes([input[tail + 6], input[tail + 7]]),
            receive_rate_budget_bps,
            tx_mux_channels: tx_mux,
            rx_mux_channels: rx_mux,
            record_epoch,
            mux_admitted_packets,
        })
    }
}

/// Cataloged Hub record-profile target for authenticated live epoch transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubRecordProfileSpec {
    /// Selected record-family engine (`Direct`, `SwiftArq`, `SwiftFec`, `Aligned`, `Packed`).
    pub mode: HubDataPlaneMode,
    /// Client->hub logical MUX channels (`1..=16`, independent of outer connections).
    pub tx_mux_channels: u8,
    /// Hub->client logical MUX channels (`1..=16`, independent of outer connections).
    pub rx_mux_channels: u8,
    /// Logical MUX flow-to-channel mapping policy.
    pub mux_mapping: HubMuxMapping,
    /// FEC repair numerator (`0..=fec_denominator`).
    pub fec_numerator: u16,
    /// FEC repair denominator (`1..=256`).
    pub fec_denominator: u16,
    /// Optional inner LZ4 compression (`None` for `Aligned`/`Packed`).
    pub compression: HubCompression,
}

impl HubRecordProfileSpec {
    /// Extract the active specification from a [`HubNegotiatedProfile`].
    pub const fn from_profile(prof: &HubNegotiatedProfile) -> Self {
        Self {
            mode: prof.mode,
            tx_mux_channels: prof.tx_mux_channels,
            rx_mux_channels: prof.rx_mux_channels,
            mux_mapping: prof.mux_mapping,
            fec_numerator: prof.fec_numerator,
            fec_denominator: prof.fec_denominator,
            compression: prof.compression,
        }
    }

    /// Build the default authenticated record-family catalog for a negotiated session.
    pub fn default_catalog(base: &HubNegotiatedProfile) -> Vec<Self> {
        let tx = base.tx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        let rx = base.rx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        let map = base.mux_mapping;
        vec![
            Self {
                mode: HubDataPlaneMode::Direct,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::SwiftArq,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::SwiftFec,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: base.fec_numerator.max(1),
                fec_denominator: base.fec_denominator.max(4),
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::Aligned,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
            Self {
                mode: HubDataPlaneMode::Packed,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
        ]
    }

    /// Validate all bounded fields before preparing a switch.
    pub fn validate(&self) -> io::Result<()> {
        if self.tx_mux_channels == 0
            || self.tx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.rx_mux_channels == 0
            || self.rx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.fec_denominator == 0
            || self.fec_denominator > MAX_HUB_FEC_DENOMINATOR
            || self.fec_numerator > self.fec_denominator
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hub record profile specification",
            ));
        }
        Ok(())
    }

    /// Deterministic domain-separated SHA-256 configuration digest binding the exact transition target.
    pub fn config_digest(
        &self,
        layer: PacketLayer,
        device_mtu: u16,
        path_mtu: u16,
        max_datagram_payload: u16,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"l2tunnel/hub-record-profile/v1\0");
        buf.push(match layer {
            PacketLayer::Ethernet => 1,
            PacketLayer::Ip => 2,
        });
        buf.push(self.mode as u8);
        buf.push(self.tx_mux_channels);
        buf.push(self.rx_mux_channels);
        buf.push(self.mux_mapping as u8);
        buf.extend_from_slice(&self.fec_numerator.to_be_bytes());
        buf.extend_from_slice(&self.fec_denominator.to_be_bytes());
        buf.push(self.compression as u8);
        buf.extend_from_slice(&device_mtu.to_be_bytes());
        buf.extend_from_slice(&path_mtu.to_be_bytes());
        buf.extend_from_slice(&max_datagram_payload.to_be_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(digest(&SHA256, &buf).as_ref());
        out
    }
}

/// Authenticated in-band Hub control messages multiplexed alongside tunnel data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HubControlMsg {
    /// Keepalive & RTT measurement probe.
    KeepalivePing {
        /// Monotonic probe sequence.
        seq: u64,
        /// Sender local clock in microseconds.
        tx_micros: u64,
    },
    /// Keepalive & RTT reply echoing the sender's timestamp.
    KeepalivePong {
        /// Echoed probe sequence.
        seq: u64,
        /// Echoed sender timestamp.
        echo_tx_micros: u64,
    },
    /// `L2CR`-style session receiver credit & drain-rate advisory.
    CreditUpdate {
        /// Available receiver window in bytes.
        window_bytes: u32,
        /// Observed receiver drain rate in bits/s.
        drain_bps: u64,
    },
    /// Authenticated live tuning request (FEC, compression, MTU, rate budget).
    LiveTuneRequest {
        /// Request identifier.
        req_id: u32,
        /// Desired FEC numerator (`0..=fec_den`).
        fec_num: u16,
        /// Desired FEC denominator (`1..=256`).
        fec_den: u16,
        /// Desired compression policy.
        compression: HubCompression,
        /// Desired inner device MTU (`576..=9000`).
        device_mtu: u16,
        /// Desired outer path MTU (`576..=9000`).
        path_mtu: u16,
        /// Desired wire rate budget in bits/s (`0` = uncapped).
        rate_budget_bps: u64,
    },
    /// Peer acknowledgement of a live tuning update with effective applied values.
    LiveTuneAck {
        /// Request identifier.
        req_id: u32,
        /// Whether the update was accepted.
        accepted: bool,
        /// Effective FEC numerator.
        fec_num: u16,
        /// Effective FEC denominator.
        fec_den: u16,
        /// Effective compression policy.
        compression: HubCompression,
        /// Effective inner device MTU.
        device_mtu: u16,
        /// Effective outer path MTU.
        path_mtu: u16,
        /// Effective wire rate budget in bits/s.
        rate_budget_bps: u64,
    },
    /// Request remote peer CSR metrics snapshot (`MetersV1`).
    MetersRequest {
        /// Request identifier.
        req_id: u32,
    },
    /// Remote peer CSR metrics response (`MetersV1`).
    MetersResponse {
        /// Request identifier.
        req_id: u32,
        /// Remote peer snapshot.
        metrics: HubPeerMetrics,
    },
    /// Request live UDP cover appearance switch (`0=quic-like, 1=media-like, 2=tls-like`).
    CoverSwitchRequest {
        /// Request identifier.
        req_id: u32,
        /// Requested cover tag.
        appearance: u8,
    },
    /// Acknowledgement of live UDP cover switch.
    CoverSwitchAck {
        /// Request identifier.
        req_id: u32,
        /// Whether accepted.
        accepted: bool,
        /// Effective cover tag.
        appearance: u8,
    },
    /// In-band tunnel ping / speed test frame (`TunnelTestV1` without touching TUN/TAP).
    TunnelTest {
        /// Test identifier.
        test_id: u32,
        /// Sub-kind: `1=ping_req, 2=ping_rsp, 3=upload_chunk, 4=download_req, 5=download_chunk, 6=summary`.
        kind: u8,
        /// Sequence number.
        seq: u64,
        /// Sender timestamp in microseconds (or byte count in `summary`).
        value: u64,
        /// Optional payload bytes (bounded to <= 1200 B).
        payload: Vec<u8>,
    },
    /// Authenticated PREPARE for a live cataloged record-profile / logical-MUX transition.
    RecordSwitchPrepare {
        /// Request identifier.
        req_id: u32,
        /// Target monotonic record epoch (`current_epoch + 1`).
        next_epoch: u32,
        /// Target record-family engine mode.
        mode: HubDataPlaneMode,
        /// Target client->hub logical MUX channel count (`1..=16`).
        tx_mux_channels: u8,
        /// Target hub->client logical MUX channel count (`1..=16`).
        rx_mux_channels: u8,
        /// Target logical MUX flow-to-channel mapping policy.
        mux_mapping: HubMuxMapping,
        /// Target FEC numerator.
        fec_num: u16,
        /// Target FEC denominator.
        fec_den: u16,
        /// Target inner compression mode.
        compression: HubCompression,
        /// Exact SHA-256 configuration digest binding the transition.
        config_digest: [u8; 32],
    },
    /// Responder READY / refusal reply for a staged record-profile transition.
    RecordSwitchReady {
        /// Request identifier.
        req_id: u32,
        /// Staged target epoch.
        next_epoch: u32,
        /// Whether the target profile was validated and staged.
        accepted: bool,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Initiator COMMIT after drain barrier; activates `next_epoch`.
    RecordSwitchCommit {
        /// Request identifier.
        req_id: u32,
        /// Target epoch being activated.
        next_epoch: u32,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Responder COMMIT acknowledgement confirming `next_epoch` is live.
    RecordSwitchCommitAck {
        /// Request identifier.
        req_id: u32,
        /// Activated epoch.
        next_epoch: u32,
        /// Whether commit succeeded.
        applied: bool,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Authenticated independent send/receive wire rate-budget update request.
    RateBudgetRequest {
        /// Request identifier.
        req_id: u32,
        /// Requester (client) outbound send wire budget in bits/s (`0` = uncapped).
        send_rate_bps: u64,
        /// Peer (server) outbound send / requester download wire budget in bits/s (`0` = uncapped).
        receive_rate_bps: u64,
    },
    /// Peer acknowledgement of an independent send/receive rate-budget update.
    RateBudgetAck {
        /// Request identifier.
        req_id: u32,
        /// Whether accepted.
        accepted: bool,
        /// Effective requester (client) outbound send wire budget in bits/s.
        effective_send_rate_bps: u64,
        /// Effective peer (server) outbound send / requester download wire budget in bits/s.
        effective_receive_rate_bps: u64,
    },
}

impl HubControlMsg {
    /// Encode into bounded binary control bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&HUB_CTRL_MAGIC);
        match self {
            Self::KeepalivePing { seq, tx_micros } => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&tx_micros.to_be_bytes());
            }
            Self::KeepalivePong {
                seq,
                echo_tx_micros,
            } => {
                out.push(2);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&echo_tx_micros.to_be_bytes());
            }
            Self::CreditUpdate {
                window_bytes,
                drain_bps,
            } => {
                out.push(3);
                out.extend_from_slice(&window_bytes.to_be_bytes());
                out.extend_from_slice(&drain_bps.to_be_bytes());
            }
            Self::LiveTuneRequest {
                req_id,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                out.push(4);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(&device_mtu.to_be_bytes());
                out.extend_from_slice(&path_mtu.to_be_bytes());
                out.extend_from_slice(&rate_budget_bps.to_be_bytes());
            }
            Self::LiveTuneAck {
                req_id,
                accepted,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                out.push(5);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(&device_mtu.to_be_bytes());
                out.extend_from_slice(&path_mtu.to_be_bytes());
                out.extend_from_slice(&rate_budget_bps.to_be_bytes());
            }
            Self::MetersRequest { req_id } => {
                out.push(6);
                out.extend_from_slice(&req_id.to_be_bytes());
            }
            Self::MetersResponse { req_id, metrics } => {
                out.push(7);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&metrics.encode());
            }
            Self::CoverSwitchRequest { req_id, appearance } => {
                out.push(8);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(*appearance);
            }
            Self::CoverSwitchAck {
                req_id,
                accepted,
                appearance,
            } => {
                out.push(9);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.push(*appearance);
            }
            Self::TunnelTest {
                test_id,
                kind,
                seq,
                value,
                payload,
            } => {
                out.push(10);
                out.extend_from_slice(&test_id.to_be_bytes());
                out.push(*kind);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
                let capped = payload.len().min(1200);
                out.extend_from_slice(&(capped as u16).to_be_bytes());
                out.extend_from_slice(&payload[..capped]);
            }
            Self::RecordSwitchPrepare {
                req_id,
                next_epoch,
                mode,
                tx_mux_channels,
                rx_mux_channels,
                mux_mapping,
                fec_num,
                fec_den,
                compression,
                config_digest,
            } => {
                out.push(11);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(*mode as u8);
                out.push(*tx_mux_channels);
                out.push(*rx_mux_channels);
                out.push(*mux_mapping as u8);
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchReady {
                req_id,
                next_epoch,
                accepted,
                config_digest,
            } => {
                out.push(12);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchCommit {
                req_id,
                next_epoch,
                config_digest,
            } => {
                out.push(13);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchCommitAck {
                req_id,
                next_epoch,
                applied,
                config_digest,
            } => {
                out.push(14);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(u8::from(*applied));
                out.extend_from_slice(config_digest);
            }
            Self::RateBudgetRequest {
                req_id,
                send_rate_bps,
                receive_rate_bps,
            } => {
                out.push(15);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&send_rate_bps.to_be_bytes());
                out.extend_from_slice(&receive_rate_bps.to_be_bytes());
            }
            Self::RateBudgetAck {
                req_id,
                accepted,
                effective_send_rate_bps,
                effective_receive_rate_bps,
            } => {
                out.push(16);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(&effective_send_rate_bps.to_be_bytes());
                out.extend_from_slice(&effective_receive_rate_bps.to_be_bytes());
            }
        }
        out
    }

    /// Decode a bounded control message; never panics on malformed bytes.
    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() < 3 || input[0..2] != HUB_CTRL_MAGIC {
            return None;
        }
        let body = &input[3..];
        match input[2] {
            1 if body.len() == 16 => Some(Self::KeepalivePing {
                seq: u64::from_be_bytes(body[0..8].try_into().ok()?),
                tx_micros: u64::from_be_bytes(body[8..16].try_into().ok()?),
            }),
            2 if body.len() == 16 => Some(Self::KeepalivePong {
                seq: u64::from_be_bytes(body[0..8].try_into().ok()?),
                echo_tx_micros: u64::from_be_bytes(body[8..16].try_into().ok()?),
            }),
            3 if body.len() == 12 => Some(Self::CreditUpdate {
                window_bytes: u32::from_be_bytes(body[0..4].try_into().ok()?),
                drain_bps: u64::from_be_bytes(body[4..12].try_into().ok()?),
            }),
            4 if body.len() == 21 => Some(Self::LiveTuneRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                fec_num: u16::from_be_bytes(body[4..6].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[6..8].try_into().ok()?),
                compression: HubCompression::from_wire(body[8]).ok()?,
                device_mtu: u16::from_be_bytes(body[9..11].try_into().ok()?),
                path_mtu: u16::from_be_bytes(body[11..13].try_into().ok()?),
                rate_budget_bps: u64::from_be_bytes(body[13..21].try_into().ok()?),
            }),
            5 if body.len() == 22 && body[4] <= 1 => Some(Self::LiveTuneAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                fec_num: u16::from_be_bytes(body[5..7].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[7..9].try_into().ok()?),
                compression: HubCompression::from_wire(body[9]).ok()?,
                device_mtu: u16::from_be_bytes(body[10..12].try_into().ok()?),
                path_mtu: u16::from_be_bytes(body[12..14].try_into().ok()?),
                rate_budget_bps: u64::from_be_bytes(body[14..22].try_into().ok()?),
            }),
            6 if body.len() == 4 => Some(Self::MetersRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
            }),
            7 if body.len() == 4 + METRICS_V1_BYTES || body.len() == 4 + METRICS_V2_BYTES => {
                Some(Self::MetersResponse {
                    req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                    metrics: HubPeerMetrics::decode(&body[4..])?,
                })
            }
            8 if body.len() == 5 => Some(Self::CoverSwitchRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                appearance: body[4],
            }),
            9 if body.len() == 6 && body[4] <= 1 => Some(Self::CoverSwitchAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                appearance: body[5],
            }),
            10 if body.len() >= 23 => {
                let test_id = u32::from_be_bytes(body[0..4].try_into().ok()?);
                let kind = body[4];
                let seq = u64::from_be_bytes(body[5..13].try_into().ok()?);
                let value = u64::from_be_bytes(body[13..21].try_into().ok()?);
                let plen = usize::from(u16::from_be_bytes(body[21..23].try_into().ok()?));
                if plen > 1200 || body.len() != 23 + plen {
                    return None;
                }
                Some(Self::TunnelTest {
                    test_id,
                    kind,
                    seq,
                    value,
                    payload: body[23..].to_vec(),
                })
            }
            11 if body.len() == 49 => Some(Self::RecordSwitchPrepare {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                mode: HubDataPlaneMode::from_wire(body[8]).ok()?,
                tx_mux_channels: body[9],
                rx_mux_channels: body[10],
                mux_mapping: HubMuxMapping::from_wire(body[11]).ok()?,
                fec_num: u16::from_be_bytes(body[12..14].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[14..16].try_into().ok()?),
                compression: HubCompression::from_wire(body[16]).ok()?,
                config_digest: body[17..49].try_into().ok()?,
            }),
            12 if body.len() == 41 && body[8] <= 1 => Some(Self::RecordSwitchReady {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                accepted: body[8] == 1,
                config_digest: body[9..41].try_into().ok()?,
            }),
            13 if body.len() == 40 => Some(Self::RecordSwitchCommit {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                config_digest: body[8..40].try_into().ok()?,
            }),
            14 if body.len() == 41 && body[8] <= 1 => Some(Self::RecordSwitchCommitAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                applied: body[8] == 1,
                config_digest: body[9..41].try_into().ok()?,
            }),
            15 if body.len() == 20 => Some(Self::RateBudgetRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                send_rate_bps: u64::from_be_bytes(body[4..12].try_into().ok()?),
                receive_rate_bps: u64::from_be_bytes(body[12..20].try_into().ok()?),
            }),
            16 if body.len() == 21 && body[4] <= 1 => Some(Self::RateBudgetAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                effective_send_rate_bps: u64::from_be_bytes(body[5..13].try_into().ok()?),
                effective_receive_rate_bps: u64::from_be_bytes(body[13..21].try_into().ok()?),
            }),
            _ => None,
        }
    }
}

/// Cryptographic owner for one Hub session (supports Legacy, Compact v3, and OuterTransportOnly).
pub enum HubDataCrypto {
    /// Legacy v1 Noise ChaCha20-Poly1305 or HMAC-SHA256.
    Legacy {
        /// Outbound data sealer.
        sender: Box<LegacySender>,
        /// Inbound data opener.
        receiver: Box<LegacyReceiver>,
    },
    /// Compact v3 data suite (`Aes128Ccm4`, `ChaCha20Crc32c`, `ChaCha20Poly1305`, `HmacSha256`)
    /// paired with strong authenticated `Purpose::Management` channel for feedback & control.
    Compact {
        /// Compact data sealer.
        data_sender: Box<CompactSender>,
        /// Compact data opener.
        data_receiver: Box<CompactReceiver>,
        /// Strong authenticated control/feedback sealer.
        ctrl_sender: Box<LegacySender>,
        /// Strong authenticated control/feedback opener.
        ctrl_receiver: Box<LegacyReceiver>,
    },
    /// Outer TLS 1.3 / QUIC AEAD already protects every byte; skip redundant inner AEAD.
    OuterTransportOnly,
}

impl HubDataCrypto {
    /// Derive the appropriate session crypto owners from an established Noise [`SessionRoot`].
    pub fn from_root(root: &mut SessionRoot, suite: HubProtectionSuite) -> io::Result<Self> {
        let limits = hub_security_limits();
        match suite {
            HubProtectionSuite::OuterTransportOnly => Ok(Self::OuterTransportOnly),
            HubProtectionSuite::ChaCha20Poly1305 => {
                let sender = root
                    .sender(
                        Purpose::Data,
                        LaneId(0),
                        limits,
                        LegacyProtection::ChaCha20Poly1305,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                let receiver = root
                    .receiver(
                        Purpose::Data,
                        LaneId(0),
                        limits,
                        LegacyProtection::ChaCha20Poly1305,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                Ok(Self::Legacy {
                    sender: Box::new(sender),
                    receiver: Box::new(receiver),
                })
            }
            HubProtectionSuite::HmacSha256 => {
                let sender = root
                    .sender(
                        Purpose::Data,
                        LaneId(0),
                        limits,
                        LegacyProtection::HmacSha256,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                let receiver = root
                    .receiver(
                        Purpose::Data,
                        LaneId(0),
                        limits,
                        LegacyProtection::HmacSha256,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                Ok(Self::Legacy {
                    sender: Box::new(sender),
                    receiver: Box::new(receiver),
                })
            }
            HubProtectionSuite::Aes128Ccm4 | HubProtectionSuite::ChaCha20Crc32c => {
                let cprot = match suite {
                    HubProtectionSuite::Aes128Ccm4 => CompactProtection::Aes128Ccm4,
                    HubProtectionSuite::ChaCha20Crc32c => CompactProtection::ChaCha20Crc32c,
                    _ => unreachable!(),
                };
                let sel = CompactSelection {
                    max_forward_packets: 1 << 20,
                    max_failed_checks: 65_536,
                };
                let data_sender = root
                    .compact_sender(Purpose::Data, LaneId(0), limits, cprot, sel)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                let data_receiver = root
                    .compact_receiver(Purpose::Data, LaneId(0), limits, cprot, sel)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                let ctrl_sender = root
                    .sender(
                        Purpose::Management,
                        LaneId(0),
                        limits,
                        LegacyProtection::ChaCha20Poly1305,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                let ctrl_receiver = root
                    .receiver(
                        Purpose::Management,
                        LaneId(0),
                        limits,
                        LegacyProtection::ChaCha20Poly1305,
                    )
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                Ok(Self::Compact {
                    data_sender: Box::new(data_sender),
                    data_receiver: Box::new(data_receiver),
                    ctrl_sender: Box::new(ctrl_sender),
                    ctrl_receiver: Box::new(ctrl_receiver),
                })
            }
        }
    }

    /// Seal one payload into `out`, returning written length.
    /// For Compact suites, `strong_control == true` uses the strong `Purpose::Management` channel
    /// prefixed with `0x01`, while data uses the compact channel prefixed with `0x00`.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        strong_control: bool,
        out: &mut [u8],
    ) -> io::Result<usize> {
        match self {
            Self::OuterTransportOnly => {
                if plaintext.len() > out.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "hub outer-tls output buffer too small",
                    ));
                }
                out[..plaintext.len()].copy_from_slice(plaintext);
                Ok(plaintext.len())
            }
            Self::Legacy { sender, .. } => {
                let sealed = sender
                    .seal(hub_security_meta(), plaintext, out)
                    .map_err(|e| io::Error::other(format!("hub seal: {e:?}")))?;
                Ok(sealed.bytes)
            }
            Self::Compact {
                data_sender,
                ctrl_sender,
                ..
            } => {
                if out.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "hub compact output buffer too small",
                    ));
                }
                if strong_control {
                    out[0] = 1;
                    let sealed = ctrl_sender
                        .seal(hub_security_meta(), plaintext, &mut out[1..])
                        .map_err(|e| io::Error::other(format!("hub ctrl seal: {e:?}")))?;
                    Ok(1 + sealed.bytes)
                } else {
                    out[0] = 0;
                    let sealed = data_sender
                        .seal(hub_security_meta(), plaintext, &mut out[1..])
                        .map_err(|e| io::Error::other(format!("hub compact seal: {e:?}")))?;
                    Ok(1 + sealed.bytes)
                }
            }
        }
    }

    /// Open one protected payload into `out`, returning `(plaintext_len, strongly_authenticated)`.
    pub fn open(&mut self, ciphertext: &[u8], out: &mut [u8]) -> io::Result<(usize, bool)> {
        match self {
            Self::OuterTransportOnly => {
                if ciphertext.len() > out.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "hub outer-tls input too large",
                    ));
                }
                out[..ciphertext.len()].copy_from_slice(ciphertext);
                Ok((ciphertext.len(), true))
            }
            Self::Legacy { receiver, .. } => {
                let opened = receiver
                    .open(hub_security_meta(), ciphertext, out)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                Ok((opened.bytes, true))
            }
            Self::Compact {
                data_receiver,
                ctrl_receiver,
                ..
            } => {
                let (&channel, body) = ciphertext
                    .split_first()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty compact"))?;
                if channel == 1 {
                    let opened =
                        ctrl_receiver
                            .open(hub_security_meta(), body, out)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                            })?;
                    Ok((opened.bytes, true))
                } else if channel == 0 {
                    let opened =
                        data_receiver
                            .open(hub_security_meta(), body, out)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                            })?;
                    Ok((opened.bytes, false))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown compact channel",
                    ))
                }
            }
        }
    }
}

struct ReassemblyEntry {
    created_micros: u64,
    total: usize,
    received: usize,
    lz4: bool,
    parts: Vec<Option<Vec<u8>>>,
}

struct RatePacer {
    rate_bps: u64,
    tokens_bytes: f64,
    burst_bytes: f64,
    last_micros: u64,
}

impl RatePacer {
    fn new(rate_bps: u64, now_micros: u64) -> Self {
        let burst = Self::burst_for(rate_bps);
        Self {
            rate_bps,
            tokens_bytes: burst,
            burst_bytes: burst,
            last_micros: now_micros,
        }
    }

    fn burst_for(rate_bps: u64) -> f64 {
        if rate_bps == 0 {
            return f64::INFINITY;
        }
        let bytes_per_sec = (rate_bps / 8) as f64;
        // 10 ms burst floor of 64 KiB, capped at 2 MiB.
        (bytes_per_sec * 0.010).clamp(65_536.0, 2.0 * 1024.0 * 1024.0)
    }

    fn set_rate(&mut self, rate_bps: u64, now_micros: u64) {
        self.refill(now_micros);
        self.rate_bps = rate_bps;
        self.burst_bytes = Self::burst_for(rate_bps);
        if self.tokens_bytes > self.burst_bytes {
            self.tokens_bytes = self.burst_bytes;
        }
    }

    fn refill(&mut self, now_micros: u64) {
        if self.rate_bps == 0 {
            return;
        }
        let elapsed = now_micros.saturating_sub(self.last_micros);
        if elapsed > 0 {
            let add = ((self.rate_bps as f64) / 8.0) * ((elapsed as f64) / 1_000_000.0);
            self.tokens_bytes = (self.tokens_bytes + add).min(self.burst_bytes);
            self.last_micros = now_micros;
        }
    }

    fn can_send(&mut self, now_micros: u64) -> bool {
        if self.rate_bps == 0 {
            return true;
        }
        self.refill(now_micros);
        self.tokens_bytes >= 1.0
    }

    fn charge(&mut self, now_micros: u64, wire_bytes: usize) {
        if self.rate_bps == 0 {
            return;
        }
        self.refill(now_micros);
        self.tokens_bytes -= wire_bytes as f64;
    }

    fn can_send_readonly(&self) -> bool {
        self.rate_bps == 0 || self.tokens_bytes >= 1.0
    }

    fn next_ready_micros(&self) -> Option<u64> {
        if self.rate_bps == 0 || self.tokens_bytes >= 1.0 {
            return None;
        }
        let deficit = 1.0 - self.tokens_bytes;
        let bytes_per_sec = ((self.rate_bps / 8).max(1)) as f64;
        let wait_us = ((deficit / bytes_per_sec) * 1_000_000.0).ceil() as u64;
        Some(self.last_micros.saturating_add(wait_us.max(200)))
    }
}

/// Outbound wire payload emitted by [`HubSessionPipeline::poll_outbound`].
#[derive(Clone, Debug)]
pub struct OutboundWireFrame {
    /// Complete wire body (tagged, ready to be passed to [`HubDataCrypto::seal`]).
    pub bytes: Vec<u8>,
    /// True when this frame requires strong authentication (feedback or control).
    pub strong_control: bool,
}

/// Event surfaced to the Hub runtime when an inbound control message arrives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HubPipelineEvent {
    /// Peer applied or requested a live tuning update.
    TuningUpdated(HubNegotiatedProfile),
    /// Remote peer metrics arrived in response to a `MetersRequest`.
    RemoteMeters {
        /// Request ID.
        req_id: u32,
        /// Remote metrics snapshot.
        metrics: HubPeerMetrics,
    },
    /// Peer requested or acknowledged a UDP cover switch.
    CoverSwitch {
        /// Request ID.
        req_id: u32,
        /// Cover appearance tag (`0=quic-like, 1=media-like, 2=tls-like`).
        appearance: u8,
        /// Whether this is an incoming request (`true`) or ack (`false`).
        is_request: bool,
        /// Accepted flag (for ack).
        accepted: bool,
    },
    /// In-band tunnel test packet arrived (ping or speed test).
    TunnelTest {
        /// Test ID.
        test_id: u32,
        /// Sub-kind.
        kind: u8,
        /// Sequence number.
        seq: u64,
        /// Value/timestamp.
        value: u64,
        /// Payload bytes.
        payload: Vec<u8>,
    },
    /// Peer applied or rejected an independent send/receive wire rate-budget update.
    RateBudgetUpdated {
        /// Request ID.
        req_id: u32,
        /// Whether accepted.
        accepted: bool,
        /// Effective client->hub wire send budget in bits/s.
        send_rate_bps: u64,
        /// Effective hub->client wire receive budget in bits/s.
        receive_rate_bps: u64,
        /// Updated negotiated profile snapshot.
        profile: HubNegotiatedProfile,
    },
    /// Live cataloged record-profile / logical-MUX epoch transition finished or was rejected.
    RecordSwitched {
        /// Request ID.
        req_id: u32,
        /// Whether the transition committed.
        accepted: bool,
        /// Active record epoch after the transition.
        epoch: u32,
        /// Active negotiated profile after the transition.
        profile: HubNegotiatedProfile,
    },
}

/// Real per-direction logical MUX scheduler (`l2tunnel-packet` classification + `l2tunnel-mux`
/// bounded FIFO-per-channel round-robin admission), completely independent of outer carrier lanes.
struct LogicalMuxScheduler {
    layer: FlowPacketLayer,
    channels: u8,
    flows: FlowTable,
    mux: LogicalMux,
    parse_limits: ParseLimits,
    admitted: u64,
}

impl LogicalMuxScheduler {
    fn new(layer: PacketLayer, channels: u8, mapping: HubMuxMapping) -> io::Result<Self> {
        let channels = channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        let pkt_mapping = match mapping {
            HubMuxMapping::Crc32 => PacketMuxMapping::Crc32,
            HubMuxMapping::ConnectionRoundRobin => PacketMuxMapping::ConnectionRoundRobin,
        };
        let flows = FlowTable::new(FlowTableConfig {
            capacity: 256,
            channels: u16::from(channels),
            mapping: pkt_mapping,
            idle_timeout: Duration::from_secs(60),
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("hub mux flows: {e}")))?;
        let mux = LogicalMux::new(u16::from(channels), 4 * 1024 * 1024, 1024)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("hub mux: {e}")))?;
        Ok(Self {
            layer: match layer {
                PacketLayer::Ethernet => FlowPacketLayer::Ethernet,
                PacketLayer::Ip => FlowPacketLayer::Ip,
            },
            channels,
            flows,
            mux,
            parse_limits: ParseLimits {
                max_packet_bytes: MAX_HUB_INNER_PACKET,
                ..ParseLimits::default()
            },
            admitted: 0,
        })
    }

    fn classify_channel(&mut self, now_micros: u64, packet: &[u8]) -> u16 {
        if self.channels <= 1 {
            return 0;
        }
        let now = Duration::from_micros(now_micros);
        if let Ok(class) = classify_packet(self.layer, packet, self.parse_limits)
            && let Ok(binding) = self.flows.assign(class.key, now)
        {
            return binding.channel;
        }
        // Deterministic FNV-1a fallback for short/opaque test frames that lack a full L2/L3 header.
        let mut h = 0x811c_9dc5u32;
        for &b in packet.iter().take(64) {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        (h % u32::from(self.channels)) as u16
    }

    fn enqueue(&mut self, now_micros: u64, packet: &[u8]) -> bool {
        let ch = self.classify_channel(now_micros, packet);
        match self.mux.push(ch, packet.to_vec()) {
            Ok(()) => {
                self.admitted = self.admitted.saturating_add(1);
                true
            }
            Err(_) => false,
        }
    }

    fn dequeue(&mut self) -> Option<(u8, Vec<u8>)> {
        self.mux
            .pop()
            .map(|(ch, bytes)| (u8::try_from(ch).unwrap_or(0), bytes))
    }

    fn is_empty(&self) -> bool {
        self.mux.queued_bytes() == 0
    }
}

/// Active Common-family record owner (`Aligned` or `Packed`) hosted inside a Hub peer epoch.
#[allow(clippy::large_enum_variant)]
enum HubRecordOwner {
    Aligned(Box<AlignedEndpoint>),
    Packed(Box<aligned_packed::Endpoint>),
}

impl HubRecordOwner {
    fn new(
        mode: HubDataPlaneMode,
        layer: PacketLayer,
        prof: &HubNegotiatedProfile,
        epoch: u32,
        is_client: bool,
    ) -> io::Result<Option<Self>> {
        match mode {
            HubDataPlaneMode::Aligned => {
                let (send_ch, recv_ch) = if is_client {
                    (prof.tx_mux_channels, prof.rx_mux_channels)
                } else {
                    (prof.rx_mux_channels, prof.tx_mux_channels)
                };
                let send_cfg = build_aligned_config(layer, prof, send_ch, false)?;
                let recv_cfg = build_aligned_config(layer, prof, recv_ch, false)?;
                let ctx = RecoveryContext {
                    session: 0x4c32_5448,
                    epoch: u64::from(epoch),
                    role: if is_client {
                        EndpointRole::Initiator
                    } else {
                        EndpointRole::Responder
                    },
                };
                let ep = AlignedEndpoint::new_duplex(send_cfg, recv_cfg, ctx).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("hub aligned endpoint: {e}"),
                    )
                })?;
                Ok(Some(Self::Aligned(Box::new(ep))))
            }
            HubDataPlaneMode::Packed => {
                let (send_ch, recv_ch) = if is_client {
                    (prof.tx_mux_channels, prof.rx_mux_channels)
                } else {
                    (prof.rx_mux_channels, prof.tx_mux_channels)
                };
                let send_cfg = build_packed_config(layer, prof, send_ch)?;
                let recv_cfg = build_packed_config(layer, prof, recv_ch)?;
                let ctx = RecoveryContext {
                    session: 0x4c32_5448,
                    epoch: u64::from(epoch),
                    role: if is_client {
                        EndpointRole::Initiator
                    } else {
                        EndpointRole::Responder
                    },
                };
                let ep =
                    aligned_packed::Endpoint::new_duplex(send_cfg, recv_cfg, ctx).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("hub packed endpoint: {e}"),
                        )
                    })?;
                Ok(Some(Self::Packed(Box::new(ep))))
            }
            HubDataPlaneMode::Direct | HubDataPlaneMode::SwiftArq | HubDataPlaneMode::SwiftFec => {
                Ok(None)
            }
        }
    }

    fn max_packet_bytes(&self) -> usize {
        match self {
            Self::Aligned(ep) => ep.max_packet_bytes(),
            Self::Packed(ep) => ep.max_packet_bytes(),
        }
    }

    fn enqueue(&mut self, channel: u8, frame: &[u8], now: Duration) -> Result<(), String> {
        match self {
            Self::Aligned(ep) => ep
                .enqueue_admitted(AlignedChannelId(channel), frame, now)
                .map_err(|e| format!("{e}")),
            Self::Packed(ep) => ep
                .enqueue_admitted(AlignedChannelId(channel), frame, now)
                .map_err(|e| format!("{e}")),
        }
    }

    fn tick(&mut self, now: Duration) {
        let _ = match self {
            Self::Aligned(ep) => ep.tick(now),
            Self::Packed(ep) => ep.tick(now),
        };
    }

    fn poll_feedback(&mut self, now: Duration, out: &mut [u8]) -> Option<usize> {
        let mut budget = OutboundBudget {
            packets: 1,
            wire_bytes: out.len() + 256,
        };
        match self {
            Self::Aligned(ep) => ep.poll_feedback(now, out, &mut budget).ok().flatten(),
            Self::Packed(ep) => ep.poll_feedback(now, out, &mut budget).ok().flatten(),
        }
    }

    fn poll_data(&mut self, now: Duration, out: &mut [u8]) -> Option<usize> {
        let mut budget = OutboundBudget {
            packets: 1,
            wire_bytes: out.len() + 256,
        };
        match self {
            Self::Aligned(ep) => ep.poll_data(now, out, &mut budget).ok().flatten(),
            Self::Packed(ep) => ep.poll_data(now, out, &mut budget).ok().flatten(),
        }
    }

    fn receive_authenticated(
        &mut self,
        packet: &[u8],
        now: Duration,
        recv_channels: u8,
        delivered: &mut Vec<Vec<u8>>,
    ) -> bool {
        let ok = match self {
            Self::Aligned(ep) => ep.receive_authenticated(packet, now).is_ok(),
            Self::Packed(ep) => ep.receive_authenticated(packet, now).is_ok(),
        };
        if !ok {
            return false;
        }
        self.drain_deliveries(now, recv_channels, delivered);
        true
    }

    fn drain_deliveries(&mut self, now: Duration, recv_channels: u8, delivered: &mut Vec<Vec<u8>>) {
        let count = recv_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        for _ in 0..64 {
            let mut progress = false;
            for ch in 0..count {
                let res = match self {
                    Self::Aligned(ep) => ep.prepare(AlignedChannelId(ch), now, 8),
                    Self::Packed(ep) => ep.prepare(AlignedChannelId(ch), now, 8),
                };
                match res {
                    Ok(AlignedPrepared::Ready) => {
                        let bytes = match self {
                            Self::Aligned(ep) => ep.pending().map(|d| d.bytes.to_vec()),
                            Self::Packed(ep) => ep.pending().map(|d| d.bytes.to_vec()),
                        };
                        if let Some(pkt) = bytes {
                            delivered.push(pkt);
                        }
                        let _ = match self {
                            Self::Aligned(ep) => ep.commit_delivery(now),
                            Self::Packed(ep) => ep.commit_delivery(now),
                        };
                        progress = true;
                    }
                    Ok(AlignedPrepared::Progress) => progress = true,
                    Ok(AlignedPrepared::Idle) | Err(_) => {}
                }
            }
            if !progress {
                break;
            }
        }
    }

    fn feedback_deadline(&self) -> Option<Duration> {
        match self {
            Self::Aligned(ep) => ep.feedback_deadline(),
            Self::Packed(ep) => ep.feedback_deadline(),
        }
    }
}

struct StagedEpochState {
    profile: HubNegotiatedProfile,
    swift_sender: Option<SwiftSender>,
    swift_receiver: Option<SwiftReceiver>,
    record_owner: Option<HubRecordOwner>,
    mux_scheduler: Option<LogicalMuxScheduler>,
}

struct DrainingEpochState {
    epoch: u32,
    recv_channels: u8,
    expires_micros: u64,
    record_owner: Option<HubRecordOwner>,
    swift_receiver: Option<SwiftReceiver>,
}

enum PendingRecordSwitch {
    InitiatorPreparing {
        req_id: u32,
        next_epoch: u32,
        spec: HubRecordProfileSpec,
        config_digest: [u8; 32],
        staged: Box<StagedEpochState>,
        started_micros: u64,
        last_tx_micros: u64,
    },
    InitiatorCommitting {
        req_id: u32,
        next_epoch: u32,
        config_digest: [u8; 32],
        started_micros: u64,
        last_tx_micros: u64,
    },
    ResponderPrepared {
        req_id: u32,
        next_epoch: u32,
        config_digest: [u8; 32],
        staged: Box<StagedEpochState>,
    },
}

const RECORD_SWITCH_RETRY_MICROS: u64 = 100_000;
const RECORD_SWITCH_TIMEOUT_MICROS: u64 = 4_000_000;
const DRAINING_EPOCH_TTL_MICROS: u64 = 2_000_000;
const MAX_SWITCH_HOLD_PACKETS: usize = 256;

/// Unified per-peer Hub v2 data & control plane engine.
///
/// Pure clock-injected (`now_micros: u64`), zero-socket state machine powering
/// UDP (`quic-like`/`media-like`/`tls-like`/`openvpn-like`), QUIC `DATAGRAM`,
/// TCP/TLS 1.3, and `raw-packet` Hub sessions identically.
pub struct HubSessionPipeline {
    layer: PacketLayer,
    is_client: bool,
    peer_max_bps: u64,
    negotiated: Option<HubNegotiatedProfile>,
    record_epoch: u32,
    last_committed_digest: Option<[u8; 32]>,
    swift_sender: Option<SwiftSender>,
    swift_receiver: Option<SwiftReceiver>,
    swift_seed: u64,
    swift_scratch: Vec<u8>,
    record_owner: Option<HubRecordOwner>,
    record_scratch: Vec<u8>,
    mux_scheduler: Option<LogicalMuxScheduler>,
    draining: Option<DrainingEpochState>,
    pending_switch: Option<PendingRecordSwitch>,
    switch_hold_queue: VecDeque<Vec<u8>>,
    codec_lz4: FrameCodec,
    codec_scratch: Vec<u8>,
    next_frag_id: u32,
    reassembly: BTreeMap<u32, ReassemblyEntry>,
    direct_out: VecDeque<OutboundWireFrame>,
    ctrl_out: VecDeque<OutboundWireFrame>,
    pacer: RatePacer,
    metrics: HubPeerMetrics,
    last_rx_micros: u64,
    last_keepalive_tx_micros: u64,
    keepalive_seq: u64,
    adaptive_last_check_micros: u64,
    adaptive_last_sources: u64,
    adaptive_last_retransmits: u64,
    adaptive_clean_windows: u8,
    adaptive_lossy_windows: u8,
    adaptive_downstep_threshold: u8,
}

impl HubSessionPipeline {
    /// Construct a pipeline for either a legacy `v0.3.0` session (`negotiated = None`)
    /// or an upgraded negotiated session (`negotiated = Some(profile)`), defaulting to server role.
    pub fn new(
        layer: PacketLayer,
        negotiated: Option<HubNegotiatedProfile>,
        now_micros: u64,
    ) -> io::Result<Self> {
        Self::new_with_role(layer, negotiated, now_micros, false, 0)
    }

    /// Construct a pipeline with explicit endpoint role (`is_client`) and server-side peer rate cap.
    pub fn new_with_role(
        layer: PacketLayer,
        negotiated: Option<HubNegotiatedProfile>,
        now_micros: u64,
        is_client: bool,
        peer_max_bps: u64,
    ) -> io::Result<Self> {
        let frame_layer = match layer {
            PacketLayer::Ethernet => FrameLayer::Ethernet,
            PacketLayer::Ip => FrameLayer::Ip,
        };
        let codec_lz4 = FrameCodec::new(CodecConfig {
            layer: frame_layer,
            max_frame_bytes: MAX_HUB_INNER_PACKET,
            compression: Compression::Lz4IfSmaller,
        })
        .map_err(|e| io::Error::other(format!("hub codec_lz4: {e}")))?;

        let record_epoch = 1u32;
        let (swift_sender, swift_receiver, record_owner, mux_scheduler, rate_budget, metrics) =
            if let Some(prof) = negotiated {
                let (local_tx_rate, local_rx_rate) = if is_client {
                    (prof.rate_budget_bps, prof.receive_rate_budget_bps)
                } else {
                    (prof.receive_rate_budget_bps, prof.rate_budget_bps)
                };
                let mut m = HubPeerMetrics {
                    fec_numerator: prof.fec_numerator,
                    fec_denominator: prof.fec_denominator,
                    device_mtu: prof.device_mtu,
                    path_mtu: prof.path_mtu,
                    rate_budget_bps: local_tx_rate,
                    receive_rate_budget_bps: local_rx_rate,
                    tx_mux_channels: prof.tx_mux_channels,
                    rx_mux_channels: prof.rx_mux_channels,
                    record_epoch,
                    ..HubPeerMetrics::default()
                };
                let staged = build_epoch_state(layer, &prof, record_epoch, is_client)?;
                if staged.swift_sender.is_some()
                    && let Ok(scfg) = swift_config_for(&prof)
                {
                    m.fec_numerator = u16::try_from(scfg.repair_numerator).unwrap_or(0);
                    m.fec_denominator = u16::try_from(scfg.repair_denominator).unwrap_or(8);
                }
                (
                    staged.swift_sender,
                    staged.swift_receiver,
                    staged.record_owner,
                    staged.mux_scheduler,
                    local_tx_rate,
                    m,
                )
            } else {
                (
                    None,
                    None,
                    None,
                    None,
                    0,
                    HubPeerMetrics {
                        tx_mux_channels: 1,
                        rx_mux_channels: 1,
                        record_epoch,
                        ..HubPeerMetrics::default()
                    },
                )
            };

        Ok(Self {
            layer,
            is_client,
            peer_max_bps,
            negotiated,
            record_epoch,
            last_committed_digest: None,
            swift_sender,
            swift_receiver,
            swift_seed: 1,
            swift_scratch: Vec::with_capacity(2048),
            record_owner,
            record_scratch: vec![0u8; 4096],
            mux_scheduler,
            draining: None,
            pending_switch: None,
            switch_hold_queue: VecDeque::with_capacity(32),
            codec_lz4,
            codec_scratch: vec![0u8; MAX_HUB_INNER_PACKET + 32],
            next_frag_id: 1,
            reassembly: BTreeMap::new(),
            direct_out: VecDeque::with_capacity(128),
            ctrl_out: VecDeque::with_capacity(32),
            pacer: RatePacer::new(rate_budget, now_micros),
            metrics,
            last_rx_micros: now_micros,
            last_keepalive_tx_micros: now_micros,
            keepalive_seq: 0,
            adaptive_last_check_micros: now_micros,
            adaptive_last_sources: 0,
            adaptive_last_retransmits: 0,
            adaptive_clean_windows: 0,
            adaptive_lossy_windows: 0,
            adaptive_downstep_threshold: 8,
        })
    }

    /// Active negotiated profile (`None` for legacy v0.3.0 clients).
    pub const fn negotiated(&self) -> Option<HubNegotiatedProfile> {
        self.negotiated
    }

    /// Current authenticated record-profile epoch (starts at `1`).
    pub const fn record_epoch(&self) -> u32 {
        self.record_epoch
    }

    /// Active negotiated outer lane role (`FullDuplex` for legacy sessions).
    pub const fn lane_role(&self) -> HubLaneRole {
        match self.negotiated {
            Some(p) => p.lane_role,
            None => HubLaneRole::FullDuplex,
        }
    }

    /// Elapsed monotonic microseconds since the last authenticated wire payload arrived.
    pub const fn since_last_authenticated_rx_micros(&self, now_micros: u64) -> u64 {
        now_micros.saturating_sub(self.last_rx_micros)
    }

    /// Configured dead-peer idle timeout in seconds (`0` = disabled).
    pub const fn idle_timeout_secs(&self) -> u16 {
        match self.negotiated {
            Some(p) => p.idle_timeout_secs,
            None => 0,
        }
    }

    fn local_tx_channels(&self) -> u8 {
        match self.negotiated {
            Some(p) => {
                if self.is_client {
                    p.tx_mux_channels
                } else {
                    p.rx_mux_channels
                }
            }
            None => 1,
        }
    }

    fn local_rx_channels(&self) -> u8 {
        match self.negotiated {
            Some(p) => {
                if self.is_client {
                    p.rx_mux_channels
                } else {
                    p.tx_mux_channels
                }
            }
            None => 1,
        }
    }

    /// Whether this side is permitted to admit outbound user data on this lane.
    pub const fn allows_outbound_user_data(&self) -> bool {
        match self.lane_role() {
            HubLaneRole::FullDuplex => true,
            HubLaneRole::PairedUplink => self.is_client,
            HubLaneRole::PairedDownlink => !self.is_client,
        }
    }

    /// Whether this side is permitted to deliver inbound user data from this lane.
    pub const fn allows_inbound_user_data(&self) -> bool {
        match self.lane_role() {
            HubLaneRole::FullDuplex => true,
            HubLaneRole::PairedUplink => !self.is_client,
            HubLaneRole::PairedDownlink => self.is_client,
        }
    }

    /// Whether this session uses the upgraded framed/Swift/control pipeline.
    pub const fn is_upgraded(&self) -> bool {
        self.negotiated.is_some()
    }

    /// Snapshot of all per-peer runtime metrics (including Swift FEC/ARQ counters).
    pub fn metrics(&self) -> HubPeerMetrics {
        let mut m = self.metrics;
        if let Some(s) = &self.swift_sender {
            let st = s.stats();
            m.swift_sources = st.sources;
            m.swift_repairs = st.repairs.saturating_add(st.tail_repairs);
            m.swift_retransmits = st.retransmits;
            if st.smoothed_rtt_micros > 0
                && (m.rtt_micros == 0 || st.smoothed_rtt_micros < m.rtt_micros)
            {
                m.rtt_micros = st.smoothed_rtt_micros;
            }
        }
        if let Some(r) = &self.swift_receiver {
            let rt = r.stats();
            m.swift_recovered = rt.recovered;
            m.swift_duplicates = rt.duplicates;
        }
        if let Some(mux) = &self.mux_scheduler {
            m.mux_admitted_packets = m.mux_admitted_packets.max(mux.admitted);
        }
        m.record_epoch = self.record_epoch;
        m
    }

    /// Check if this peer has exceeded its negotiated dead-peer idle timeout.
    pub fn is_idle_expired(&self, now_micros: u64) -> bool {
        let Some(prof) = self.negotiated else {
            return false;
        };
        if prof.idle_timeout_secs == 0 {
            return false;
        }
        let timeout_us = u64::from(prof.idle_timeout_secs).saturating_mul(1_000_000);
        now_micros.saturating_sub(self.last_rx_micros) >= timeout_us
    }

    /// Queue an authenticated in-band control message for transmission.
    pub fn queue_control(&mut self, msg: &HubControlMsg) {
        if self.negotiated.is_none() {
            return;
        }
        if self.ctrl_out.len() >= 128 {
            return;
        }
        let encoded = msg.encode();
        let mut frame = Vec::with_capacity(1 + encoded.len());
        frame.push(TAG_CONTROL);
        frame.extend_from_slice(&encoded);
        self.ctrl_out.push_back(OutboundWireFrame {
            bytes: frame,
            strong_control: true,
        });
    }

    /// Enqueue one inner Ethernet/IP packet from local TAP/TUN or HubFabric for outbound sending.
    pub fn enqueue_inner_packet(&mut self, now_micros: u64, packet: &[u8]) -> bool {
        if packet.is_empty() || packet.len() > MAX_HUB_INNER_PACKET {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
            return false;
        }
        if !self.allows_outbound_user_data() {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
            return false;
        }
        // Hold new admissions cleanly while a record-profile switch drain barrier is preparing.
        if matches!(
            self.pending_switch,
            Some(PendingRecordSwitch::InitiatorPreparing { .. })
        ) {
            if self.switch_hold_queue.len() >= MAX_SWITCH_HOLD_PACKETS {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            self.switch_hold_queue.push_back(packet.to_vec());
            return true;
        }
        if let Some(mux) = &mut self.mux_scheduler {
            if !mux.enqueue(now_micros, packet) {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            self.metrics.mux_admitted_packets = self.metrics.mux_admitted_packets.saturating_add(1);
            self.drain_mux_to_owner(now_micros);
            return true;
        }
        self.enqueue_classified_packet(now_micros, 0, packet)
    }

    fn drain_mux_to_owner(&mut self, now_micros: u64) {
        let mut drained = 0usize;
        while drained < 64 {
            let next = self.mux_scheduler.as_mut().and_then(|m| m.dequeue());
            let Some((channel, pkt)) = next else {
                break;
            };
            drained += 1;
            let _ = self.enqueue_classified_packet(now_micros, channel, &pkt);
        }
    }

    fn enqueue_classified_packet(&mut self, now_micros: u64, channel: u8, packet: &[u8]) -> bool {
        let Some(prof) = self.negotiated else {
            // Legacy v0.3.0 passthrough: raw packet bytes with no tag.
            if self.direct_out.len() >= 1024 {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
            self.metrics.tx_bytes = self.metrics.tx_bytes.saturating_add(packet.len() as u64);
            self.direct_out.push_back(OutboundWireFrame {
                bytes: packet.to_vec(),
                strong_control: false,
            });
            return true;
        };

        let max_ch = self.local_tx_channels().saturating_sub(1);
        if let Some(owner) = &mut self.record_owner {
            let ch = channel.min(max_ch);
            let now = Duration::from_micros(now_micros);
            return match owner.enqueue(ch, packet, now) {
                Ok(()) => {
                    self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
                    self.metrics.tx_bytes =
                        self.metrics.tx_bytes.saturating_add(packet.len() as u64);
                    true
                }
                Err(_) => {
                    self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                    false
                }
            };
        }

        // Optional LZ4 compression before Swift or Direct framing.
        let (encoded_slice, is_lz4): (&[u8], bool) =
            if prof.compression == HubCompression::Lz4 && packet.len() >= 64 {
                if let Ok(n) = self.codec_lz4.encode(packet, &mut self.codec_scratch)
                    && n < packet.len()
                {
                    (&self.codec_scratch[..n], true)
                } else {
                    (packet, false)
                }
            } else {
                (packet, false)
            };

        if let Some(swift) = &mut self.swift_sender {
            // Inside Swift, prefix 1 byte ONLY if LZ4 capability is active & enabled,
            // otherwise push exact raw packet bytes for zero per-packet overhead!
            let pushed = if (prof.capabilities & capabilities::LZ4_COMPRESSION) != 0
                && prof.compression == HubCompression::Lz4
            {
                let mut tagged = Vec::with_capacity(1 + encoded_slice.len());
                tagged.push(u8::from(is_lz4));
                tagged.extend_from_slice(encoded_slice);
                swift.push_packet(now_micros, &tagged)
            } else {
                swift.push_packet(now_micros, packet)
            };
            match pushed {
                Ok(true) => {
                    self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
                    self.metrics.tx_bytes =
                        self.metrics.tx_bytes.saturating_add(packet.len() as u64);
                    true
                }
                _ => {
                    self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                    false
                }
            }
        } else {
            // Direct mode with optional LZ4 + inner MTU fragmentation when packet exceeds max_datagram_payload.
            let max_dg = usize::from(prof.max_datagram_payload);
            if self.direct_out.len() >= 1024 {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            if encoded_slice.len() < max_dg {
                let mut frame = Vec::with_capacity(1 + encoded_slice.len());
                frame.push(if is_lz4 {
                    TAG_DIRECT_LZ4
                } else {
                    TAG_DIRECT_RAW
                });
                frame.extend_from_slice(encoded_slice);
                self.direct_out.push_back(OutboundWireFrame {
                    bytes: frame,
                    strong_control: false,
                });
            } else if (prof.capabilities & capabilities::INNER_FRAGMENTATION) != 0 {
                let chunk_cap = max_dg.saturating_sub(1 + FRAG_HEADER_BYTES).max(256);
                let total = encoded_slice.len().div_ceil(chunk_cap);
                if total > MAX_FRAGMENTS_PER_PACKET {
                    self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                    return false;
                }
                let msg_id = self.next_frag_id;
                self.next_frag_id = self.next_frag_id.wrapping_add(1).max(1);
                for (idx, chunk) in encoded_slice.chunks(chunk_cap).enumerate() {
                    let mut frame = Vec::with_capacity(1 + FRAG_HEADER_BYTES + chunk.len());
                    frame.push(TAG_DIRECT_FRAG);
                    frame.extend_from_slice(&msg_id.to_be_bytes());
                    frame.push(idx as u8);
                    frame.push(total as u8);
                    frame.push(u8::from(is_lz4));
                    frame.push(0);
                    frame.extend_from_slice(chunk);
                    self.direct_out.push_back(OutboundWireFrame {
                        bytes: frame,
                        strong_control: false,
                    });
                }
            } else {
                // Stream carrier or peer without fragmentation: send directly.
                let mut frame = Vec::with_capacity(1 + encoded_slice.len());
                frame.push(if is_lz4 {
                    TAG_DIRECT_LZ4
                } else {
                    TAG_DIRECT_RAW
                });
                frame.extend_from_slice(encoded_slice);
                self.direct_out.push_back(OutboundWireFrame {
                    bytes: frame,
                    strong_control: false,
                });
            }
            self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
            self.metrics.tx_bytes = self.metrics.tx_bytes.saturating_add(packet.len() as u64);
            true
        }
    }

    /// Drive periodic timers (keepalive ping, adaptive FEC ratio check, stale reassembly cleanup)
    /// and poll the next outbound wire frame (prioritizing control -> recovery feedback -> data).
    pub fn poll_outbound(&mut self, now_micros: u64) -> Option<OutboundWireFrame> {
        self.maintenance_tick(now_micros);

        // 1. Control frames always bypass data pacing so keepalives/tuning/acks/switches stay responsive.
        if let Some(ctrl) = self.ctrl_out.pop_front() {
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(ctrl.bytes.len() as u64);
            return Some(ctrl);
        }

        // 2. Recovery feedback (Swift or Aligned/Packed) goes before bulk data so peer ARQ/RTT stays tight!
        if let Some(receiver) = &mut self.swift_receiver
            && receiver.feedback(now_micros, &mut self.swift_scratch)
        {
            let mut frame = Vec::with_capacity(1 + self.swift_scratch.len());
            frame.push(TAG_SWIFT_FEEDBACK);
            frame.extend_from_slice(&self.swift_scratch);
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(frame.len() as u64);
            return Some(OutboundWireFrame {
                bytes: frame,
                strong_control: true,
            });
        }

        if let Some(owner) = &mut self.record_owner {
            let need = owner.max_packet_bytes().max(256);
            if self.record_scratch.len() < need {
                self.record_scratch.resize(need, 0);
            }
            let now = Duration::from_micros(now_micros);
            owner.tick(now);
            if let Some(n) = owner.poll_feedback(now, &mut self.record_scratch[..need]) {
                let mut frame = Vec::with_capacity(5 + n);
                frame.push(TAG_RECORD_EPOCH_FEEDBACK);
                frame.extend_from_slice(&self.record_epoch.to_be_bytes());
                frame.extend_from_slice(&self.record_scratch[..n]);
                self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
                self.metrics.wire_tx_bytes = self
                    .metrics
                    .wire_tx_bytes
                    .saturating_add(frame.len() as u64);
                return Some(OutboundWireFrame {
                    bytes: frame,
                    strong_control: true,
                });
            }
        }

        // Also flush any queued logical MUX packets into the active owner.
        if self.mux_scheduler.as_ref().is_some_and(|m| !m.is_empty()) {
            self.drain_mux_to_owner(now_micros);
        }

        // 3. Paced user data (Aligned/Packed, Swift sources/repairs/retransmits, or Direct frames).
        if !self.pacer.can_send(now_micros) {
            return None;
        }

        if let Some(owner) = &mut self.record_owner {
            let need = owner.max_packet_bytes().max(256);
            if self.record_scratch.len() < need {
                self.record_scratch.resize(need, 0);
            }
            let now = Duration::from_micros(now_micros);
            if let Some(n) = owner.poll_data(now, &mut self.record_scratch[..need]) {
                let mut frame = Vec::with_capacity(5 + n);
                frame.push(TAG_RECORD_EPOCH_DATA);
                frame.extend_from_slice(&self.record_epoch.to_be_bytes());
                frame.extend_from_slice(&self.record_scratch[..n]);
                self.pacer.charge(now_micros, frame.len());
                self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
                self.metrics.wire_tx_bytes = self
                    .metrics
                    .wire_tx_bytes
                    .saturating_add(frame.len() as u64);
                return Some(OutboundWireFrame {
                    bytes: frame,
                    strong_control: false,
                });
            }
        }

        if let Some(sender) = &mut self.swift_sender {
            let seed = self.swift_seed;
            if let Ok(true) = sender.poll(now_micros, seed, &mut self.swift_scratch) {
                self.swift_seed = self.swift_seed.wrapping_add(1).max(1);
                let mut frame = Vec::with_capacity(9 + self.swift_scratch.len());
                frame.push(TAG_SWIFT_DATA);
                frame.extend_from_slice(&seed.to_be_bytes());
                frame.extend_from_slice(&self.swift_scratch);
                self.pacer.charge(now_micros, frame.len());
                self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
                self.metrics.wire_tx_bytes = self
                    .metrics
                    .wire_tx_bytes
                    .saturating_add(frame.len() as u64);
                return Some(OutboundWireFrame {
                    bytes: frame,
                    strong_control: false,
                });
            }
        }

        if let Some(frame) = self.direct_out.pop_front() {
            self.pacer.charge(now_micros, frame.bytes.len());
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(frame.bytes.len() as u64);
            return Some(frame);
        }

        None
    }

    /// Returns `true` when [`Self::poll_outbound`] has at least one ready frame right now.
    pub fn has_immediate_outbound(&self, now_micros: u64) -> bool {
        if !self.ctrl_out.is_empty() {
            return true;
        }
        if let Some(r) = &self.swift_receiver
            && r.deadline().is_some_and(|t| t <= now_micros)
        {
            return true;
        }
        if let Some(o) = &self.record_owner
            && o.feedback_deadline()
                .is_some_and(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX) <= now_micros)
        {
            return true;
        }
        if !self.pacer.can_send_readonly() {
            return false;
        }
        if self.mux_scheduler.as_ref().is_some_and(|m| !m.is_empty()) {
            return true;
        }
        if !self.direct_out.is_empty() {
            return true;
        }
        self.swift_sender
            .as_ref()
            .is_some_and(|s| s.ready(now_micros))
    }

    /// Earliest monotonic microsecond timestamp when [`Self::poll_outbound`] may have new work
    /// (Swift flush/probe/feedback timer, Aligned/Packed timer, pacer token refill, switch retry, or keepalive timer).
    pub fn next_deadline_micros(&self, now_micros: u64) -> Option<u64> {
        if self.has_immediate_outbound(now_micros) {
            return Some(now_micros);
        }
        let mut best: Option<u64> = None;
        let mut consider = |t: u64| {
            best = Some(best.map_or(t, |cur| cur.min(t)));
        };
        if let Some(r) = &self.swift_receiver
            && let Some(t) = r.deadline()
        {
            consider(t);
        }
        if let Some(s) = &self.swift_sender
            && let Some(t) = s.deadline()
        {
            consider(t);
        }
        if let Some(o) = &self.record_owner {
            if let Some(fd) = o.feedback_deadline() {
                consider(u64::try_from(fd.as_micros()).unwrap_or(u64::MAX));
            }
            // Packed/Aligned flush & ARQ polling cadence.
            consider(now_micros.saturating_add(1_000));
        }
        if matches!(
            self.pending_switch,
            Some(
                PendingRecordSwitch::InitiatorPreparing { .. }
                    | PendingRecordSwitch::InitiatorCommitting { .. }
            )
        ) {
            consider(now_micros.saturating_add(25_000));
        }
        if let Some(t) = self.pacer.next_ready_micros() {
            consider(t);
        }
        if let Some(prof) = self.negotiated
            && prof.keepalive_secs > 0
        {
            let next_ka = self
                .last_keepalive_tx_micros
                .saturating_add(u64::from(prof.keepalive_secs) * 1_000_000);
            consider(next_ka);
        }
        best
    }

    /// Earliest wait duration for async `tokio::time::sleep_until` integration.
    pub fn next_wait_duration(&self, now_micros: u64) -> Option<Duration> {
        self.next_deadline_micros(now_micros).map(|dl| {
            let delta = dl.saturating_sub(now_micros);
            Duration::from_micros(delta)
        })
    }

    /// Process one decrypted/opened wire payload, emitting zero or more complete inner packets
    /// into `delivered_packets` and optional control events into `events`.
    pub fn on_wire_payload(
        &mut self,
        now_micros: u64,
        payload: &[u8],
        strongly_authenticated: bool,
        delivered_packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<HubPipelineEvent>,
    ) {
        if payload.is_empty() {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        self.last_rx_micros = now_micros;
        self.metrics.wire_rx_packets = self.metrics.wire_rx_packets.saturating_add(1);
        self.metrics.wire_rx_bytes = self
            .metrics
            .wire_rx_bytes
            .saturating_add(payload.len() as u64);

        let Some(prof) = self.negotiated else {
            // Legacy v0.3.0 client: raw packet directly.
            self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
            self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(payload.len() as u64);
            delivered_packets.push(payload.to_vec());
            return;
        };

        let tag = payload[0];
        let body = &payload[1..];
        let is_user_data_tag = matches!(
            tag,
            TAG_DIRECT_RAW
                | TAG_DIRECT_LZ4
                | TAG_DIRECT_FRAG
                | TAG_SWIFT_DATA
                | TAG_RECORD_EPOCH_DATA
        );
        if is_user_data_tag && !self.allows_inbound_user_data() {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        match tag {
            TAG_DIRECT_RAW => {
                if body.is_empty() || body.len() > MAX_HUB_INNER_PACKET {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(body.len() as u64);
                delivered_packets.push(body.to_vec());
            }
            TAG_DIRECT_LZ4 => match self.codec_lz4.decode(body, &mut self.codec_scratch) {
                Ok(n) if n > 0 && n <= MAX_HUB_INNER_PACKET => {
                    self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                    self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(n as u64);
                    delivered_packets.push(self.codec_scratch[..n].to_vec());
                }
                _ => {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                }
            },
            TAG_DIRECT_FRAG => {
                self.handle_fragment(now_micros, body, delivered_packets);
            }
            TAG_SWIFT_DATA => {
                if body.len() < 9 {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                let seed = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let swift_body = &body[8..];
                let lz4_active = (prof.capabilities & capabilities::LZ4_COMPRESSION) != 0
                    && prof.compression == HubCompression::Lz4;
                let receiver = match self.swift_receiver.as_mut() {
                    Some(r) => r,
                    None => match self
                        .draining
                        .as_mut()
                        .and_then(|d| d.swift_receiver.as_mut())
                    {
                        Some(r) => r,
                        None => {
                            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                            return;
                        }
                    },
                };
                if receiver.on_datagram(seed, swift_body).is_err() {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                let mut pkt_buf = Vec::new();
                while let Ok(true) = receiver.pop_packet(&mut pkt_buf) {
                    if lz4_active {
                        if pkt_buf.is_empty() {
                            continue;
                        }
                        if pkt_buf[0] == 1 {
                            if let Ok(n) = self
                                .codec_lz4
                                .decode(&pkt_buf[1..], &mut self.codec_scratch)
                                && n > 0
                                && n <= MAX_HUB_INNER_PACKET
                            {
                                self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                                self.metrics.rx_bytes =
                                    self.metrics.rx_bytes.saturating_add(n as u64);
                                delivered_packets.push(self.codec_scratch[..n].to_vec());
                            } else {
                                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                            }
                        } else if pkt_buf[0] == 0 && pkt_buf.len() > 1 {
                            let raw = pkt_buf[1..].to_vec();
                            self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                            self.metrics.rx_bytes =
                                self.metrics.rx_bytes.saturating_add(raw.len() as u64);
                            delivered_packets.push(raw);
                        }
                    } else if !pkt_buf.is_empty() && pkt_buf.len() <= MAX_HUB_INNER_PACKET {
                        self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                        self.metrics.rx_bytes =
                            self.metrics.rx_bytes.saturating_add(pkt_buf.len() as u64);
                        delivered_packets.push(std::mem::take(&mut pkt_buf));
                    }
                }
            }
            TAG_SWIFT_FEEDBACK => {
                if !strongly_authenticated {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                if let Some(sender) = &mut self.swift_sender
                    && sender.on_feedback(now_micros, body).is_err()
                {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                }
            }
            TAG_RECORD_EPOCH_DATA | TAG_RECORD_EPOCH_FEEDBACK => {
                if tag == TAG_RECORD_EPOCH_FEEDBACK && !strongly_authenticated {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                if body.len() < 5 {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                let pkt_epoch = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let rec_body = &body[4..];
                let now = Duration::from_micros(now_micros);
                let before = delivered_packets.len();
                let handled = if pkt_epoch == self.record_epoch {
                    let recv_ch = self.local_rx_channels();
                    self.record_owner.as_mut().is_some_and(|owner| {
                        owner.receive_authenticated(rec_body, now, recv_ch, delivered_packets)
                    })
                } else if let Some(draining) = self.draining.as_mut()
                    && draining.epoch == pkt_epoch
                {
                    let recv_ch = draining.recv_channels;
                    draining.record_owner.as_mut().is_some_and(|owner| {
                        owner.receive_authenticated(rec_body, now, recv_ch, delivered_packets)
                    })
                } else {
                    false
                };
                if !handled {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                } else {
                    for pkt in &delivered_packets[before..] {
                        self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                        self.metrics.rx_bytes =
                            self.metrics.rx_bytes.saturating_add(pkt.len() as u64);
                    }
                }
            }
            TAG_CONTROL => {
                if !strongly_authenticated {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                }
                let Some(msg) = HubControlMsg::decode(body) else {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
                };
                self.handle_control_msg(now_micros, msg, events);
            }
            _ => {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            }
        }
    }

    /// Apply independent send (client->hub) and receive (hub->client) wire rate budgets in bits/s.
    ///
    /// Fails closed with [`io::ErrorKind::Unsupported`] when `send_rate_bps != receive_rate_bps`
    /// and the negotiated session lacks [`capabilities::ASYMMETRIC_RATE_BUDGET`].
    pub fn apply_rate_budget(
        &mut self,
        now_micros: u64,
        req_id: u32,
        send_rate_bps: u64,
        receive_rate_bps: u64,
    ) -> io::Result<()> {
        let Some(prof) = self.negotiated else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live rate-budget tuning requires a negotiated Hub v2 session",
            ));
        };
        if send_rate_bps > MAX_HUB_RATE_BUDGET_BPS || receive_rate_bps > MAX_HUB_RATE_BUDGET_BPS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rate budget exceeds 10 Gbit/s limit",
            ));
        }
        if (prof.capabilities & capabilities::ASYMMETRIC_RATE_BUDGET) == 0 {
            if send_rate_bps != receive_rate_bps {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "peer does not support independent send and receive rate budgets",
                ));
            }
            let _ = self.apply_live_tune(
                now_micros,
                req_id,
                prof.fec_numerator,
                prof.fec_denominator,
                prof.compression,
                prof.device_mtu,
                prof.path_mtu,
                send_rate_bps,
            )?;
            return Ok(());
        }
        self.queue_control(&HubControlMsg::RateBudgetRequest {
            req_id,
            send_rate_bps,
            receive_rate_bps,
        });
        Ok(())
    }

    /// Begin an authenticated, digest-bound live record-profile / logical-MUX epoch transition.
    pub fn begin_record_switch(
        &mut self,
        now_micros: u64,
        req_id: u32,
        spec: HubRecordProfileSpec,
    ) -> io::Result<()> {
        let Some(prof) = self.negotiated else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "record-profile switching requires a negotiated Hub v2 session",
            ));
        };
        if (prof.capabilities & capabilities::LOGICAL_MUX_CATALOG) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer does not advertise LOGICAL_MUX_CATALOG capability",
            ));
        }
        if self.pending_switch.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "a record-profile switch is already in progress",
            ));
        }
        spec.validate()?;
        let next_epoch = self
            .record_epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("record epoch exhausted"))?;
        let target_profile = profile_with_record_spec(prof, spec);
        let staged = Box::new(build_epoch_state(
            self.layer,
            &target_profile,
            next_epoch,
            self.is_client,
        )?);
        let config_digest = spec.config_digest(
            self.layer,
            prof.device_mtu,
            prof.path_mtu,
            prof.max_datagram_payload,
        );
        self.queue_control(&HubControlMsg::RecordSwitchPrepare {
            req_id,
            next_epoch,
            mode: spec.mode,
            tx_mux_channels: spec.tx_mux_channels,
            rx_mux_channels: spec.rx_mux_channels,
            mux_mapping: spec.mux_mapping,
            fec_num: spec.fec_numerator,
            fec_den: spec.fec_denominator,
            compression: spec.compression,
            config_digest,
        });
        self.pending_switch = Some(PendingRecordSwitch::InitiatorPreparing {
            req_id,
            next_epoch,
            spec,
            config_digest,
            staged,
            started_micros: now_micros,
            last_tx_micros: now_micros,
        });
        Ok(())
    }

    /// Synchronize local rate budgets when the paired control lane (lane 0) updates budgets
    /// for a companion downlink lane (lane 1).
    pub fn apply_paired_lane_rates(
        &mut self,
        now_micros: u64,
        client_send_bps: u64,
        server_send_bps: u64,
    ) {
        if let Some(mut prof) = self.negotiated {
            prof.rate_budget_bps = client_send_bps;
            prof.receive_rate_budget_bps = server_send_bps;
            self.install_rate_budgets_local(now_micros, prof);
        }
    }

    /// Synchronize a paired downlink lane (lane 1) after a live tuning update on control lane 0.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_paired_lane_tuning(
        &mut self,
        now_micros: u64,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
    ) {
        if let Some(mut prof) = self.negotiated {
            prof.fec_numerator = fec_num;
            prof.fec_denominator = fec_den;
            prof.compression = compression;
            prof.device_mtu = device_mtu;
            prof.path_mtu = path_mtu;
            prof.rate_budget_bps = rate_budget_bps;
            prof.receive_rate_budget_bps = rate_budget_bps;
            self.install_tuning_local(now_micros, prof);
        }
    }

    fn install_rate_budgets_local(&mut self, now_micros: u64, prof: HubNegotiatedProfile) {
        self.negotiated = Some(prof);
        let (local_tx, local_rx) = if self.is_client {
            (prof.rate_budget_bps, prof.receive_rate_budget_bps)
        } else {
            (prof.receive_rate_budget_bps, prof.rate_budget_bps)
        };
        self.metrics.rate_budget_bps = local_tx;
        self.metrics.receive_rate_budget_bps = local_rx;
        self.pacer.set_rate(local_tx, now_micros);
    }

    fn install_staged_epoch(
        &mut self,
        now_micros: u64,
        next_epoch: u32,
        config_digest: [u8; 32],
        staged: StagedEpochState,
    ) {
        let old_epoch = self.record_epoch;
        let old_recv_ch = self.local_rx_channels();
        let old_owner = self.record_owner.take();
        let old_swift_rx = self.swift_receiver.take();
        if old_owner.is_some() || old_swift_rx.is_some() {
            self.draining = Some(DrainingEpochState {
                epoch: old_epoch,
                recv_channels: old_recv_ch,
                expires_micros: now_micros.saturating_add(DRAINING_EPOCH_TTL_MICROS),
                record_owner: old_owner,
                swift_receiver: old_swift_rx,
            });
        }
        self.record_epoch = next_epoch;
        self.last_committed_digest = Some(config_digest);
        self.swift_sender = staged.swift_sender;
        self.swift_receiver = staged.swift_receiver;
        self.record_owner = staged.record_owner;
        self.mux_scheduler = staged.mux_scheduler;
        self.negotiated = Some(staged.profile);
        self.metrics.fec_numerator = staged.profile.fec_numerator;
        self.metrics.fec_denominator = staged.profile.fec_denominator;
        self.metrics.tx_mux_channels = staged.profile.tx_mux_channels;
        self.metrics.rx_mux_channels = staged.profile.rx_mux_channels;
        self.metrics.record_epoch = next_epoch;
        self.install_rate_budgets_local(now_micros, staged.profile);
    }

    fn clamp_to_peer_quota(&self, bps: u64) -> u64 {
        let cap = if self.peer_max_bps == 0 || self.peer_max_bps >= MAX_HUB_RATE_BUDGET_BPS {
            0
        } else {
            self.peer_max_bps
        };
        match (bps, cap) {
            (0, 0) => 0,
            (0, q) => q,
            (r, 0) => r,
            (r, q) => r.min(q),
        }
    }

    /// Apply a local live tuning update and emit a `LiveTuneRequest` to synchronize the peer.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_live_tune(
        &mut self,
        now_micros: u64,
        req_id: u32,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
    ) -> io::Result<HubNegotiatedProfile> {
        let Some(mut prof) = self.negotiated else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live tuning requires a negotiated Hub v2 session",
            ));
        };
        if fec_den == 0
            || fec_den > MAX_HUB_FEC_DENOMINATOR
            || fec_num > fec_den
            || !(MIN_HUB_MTU..=MAX_HUB_DEVICE_MTU).contains(&device_mtu)
            || !(MIN_HUB_MTU..=MAX_HUB_PATH_MTU).contains(&path_mtu)
            || rate_budget_bps > MAX_HUB_RATE_BUDGET_BPS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid live tuning parameters",
            ));
        }
        prof.fec_numerator = fec_num;
        prof.fec_denominator = fec_den;
        prof.compression = compression;
        prof.device_mtu = device_mtu;
        prof.path_mtu = path_mtu;
        prof.rate_budget_bps = rate_budget_bps;
        prof.receive_rate_budget_bps = rate_budget_bps;
        self.install_tuning_local(now_micros, prof);
        self.queue_control(&HubControlMsg::LiveTuneRequest {
            req_id,
            fec_num,
            fec_den,
            compression,
            device_mtu,
            path_mtu,
            rate_budget_bps,
        });
        Ok(prof)
    }

    fn install_tuning_local(&mut self, now_micros: u64, prof: HubNegotiatedProfile) {
        self.negotiated = Some(prof);
        self.metrics.fec_numerator = prof.fec_numerator;
        self.metrics.fec_denominator = prof.fec_denominator;
        self.metrics.device_mtu = prof.device_mtu;
        self.metrics.path_mtu = prof.path_mtu;
        self.install_rate_budgets_local(now_micros, prof);
        if let Some(s) = &mut self.swift_sender {
            let _ = s.set_repair_ratio(
                u32::from(prof.fec_numerator),
                u32::from(prof.fec_denominator),
            );
        }
        if let Some(r) = &mut self.swift_receiver {
            let _ = r.set_repair_ratio(
                u32::from(prof.fec_numerator),
                u32::from(prof.fec_denominator),
            );
        }
    }

    /// Current queued outbound frame count in `Direct` mode.
    pub fn direct_out_len(&self) -> usize {
        self.direct_out.len()
    }

    /// True if at least one authenticated control or keepalive frame is queued.
    pub fn has_control_outbound(&self) -> bool {
        !self.ctrl_out.is_empty()
    }

    /// Lower the local outer path MTU / fragment ceiling after a raw socket `EMSGSIZE`.
    ///
    /// In `Direct` mode this immediately shrinks outbound fragments without resetting keys;
    /// in Swift mode it updates reported `path_mtu` while keeping fixed symbol width intact.
    pub fn clamp_path_mtu_on_emsgsize(&mut self, observed_ip_mtu: u16, overhead_bytes: u16) {
        let Some(prof) = self.negotiated.as_mut() else {
            return;
        };
        let clamped_mtu = observed_ip_mtu.clamp(MIN_HUB_MTU, prof.path_mtu);
        if clamped_mtu < prof.path_mtu {
            prof.path_mtu = clamped_mtu;
            self.metrics.path_mtu = clamped_mtu;
        }
        if self.swift_sender.is_none() {
            let new_dg = clamped_mtu.saturating_sub(overhead_bytes).max(512);
            if new_dg < prof.max_datagram_payload {
                prof.max_datagram_payload = new_dg;
            }
        }
    }

    fn handle_fragment(
        &mut self,
        now_micros: u64,
        body: &[u8],
        delivered_packets: &mut Vec<Vec<u8>>,
    ) {
        if body.len() <= FRAG_HEADER_BYTES {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        let msg_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let idx = usize::from(body[4]);
        let total = usize::from(body[5]);
        let lz4 = (body[6] & 1) != 0;
        if total == 0 || total > MAX_FRAGMENTS_PER_PACKET || idx >= total {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        let data = &body[FRAG_HEADER_BYTES..];
        if !self.reassembly.contains_key(&msg_id) && self.reassembly.len() >= MAX_REASSEMBLY_ENTRIES
        {
            // Evict oldest incomplete entry.
            if let Some(oldest) = self
                .reassembly
                .iter()
                .min_by_key(|(_, e)| e.created_micros)
                .map(|(k, _)| *k)
            {
                self.reassembly.remove(&oldest);
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            }
        }
        let entry = self
            .reassembly
            .entry(msg_id)
            .or_insert_with(|| ReassemblyEntry {
                created_micros: now_micros,
                total,
                received: 0,
                lz4,
                parts: vec![None; total],
            });
        if entry.total != total || entry.lz4 != lz4 {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        if entry.parts[idx].is_none() {
            entry.parts[idx] = Some(data.to_vec());
            entry.received += 1;
        }
        if entry.received == entry.total
            && let Some(done) = self.reassembly.remove(&msg_id)
        {
            let total_len: usize = done.parts.iter().flatten().map(Vec::len).sum();
            if total_len == 0 || total_len > MAX_HUB_INNER_PACKET + 32 {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                return;
            }
            let mut full = Vec::with_capacity(total_len);
            for part in done.parts.into_iter().flatten() {
                full.extend_from_slice(&part);
            }
            if done.lz4 {
                if let Ok(n) = self.codec_lz4.decode(&full, &mut self.codec_scratch)
                    && n > 0
                    && n <= MAX_HUB_INNER_PACKET
                {
                    self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                    self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(n as u64);
                    delivered_packets.push(self.codec_scratch[..n].to_vec());
                } else {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                }
            } else if full.len() <= MAX_HUB_INNER_PACKET {
                self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
                self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(full.len() as u64);
                delivered_packets.push(full);
            } else {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            }
        }
    }

    fn handle_control_msg(
        &mut self,
        now_micros: u64,
        msg: HubControlMsg,
        events: &mut Vec<HubPipelineEvent>,
    ) {
        match msg {
            HubControlMsg::KeepalivePing { seq, tx_micros } => {
                self.queue_control(&HubControlMsg::KeepalivePong {
                    seq,
                    echo_tx_micros: tx_micros,
                });
            }
            HubControlMsg::KeepalivePong { echo_tx_micros, .. } => {
                let rtt = now_micros.saturating_sub(echo_tx_micros).max(1);
                self.metrics.rtt_micros = if self.metrics.rtt_micros == 0 {
                    rtt
                } else {
                    (self.metrics.rtt_micros * 7 + rtt) / 8
                };
            }
            HubControlMsg::CreditUpdate { drain_bps, .. } => {
                if let Some(prof) = self.negotiated
                    && (prof.capabilities & capabilities::L2CR_CREDIT) != 0
                    && drain_bps > 0
                {
                    let eff = if prof.rate_budget_bps > 0 {
                        prof.rate_budget_bps.min(drain_bps)
                    } else {
                        drain_bps
                    };
                    self.pacer.set_rate(eff, now_micros);
                }
            }
            HubControlMsg::LiveTuneRequest {
                req_id,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                if let Some(mut prof) = self.negotiated {
                    let valid = fec_den > 0
                        && fec_den <= MAX_HUB_FEC_DENOMINATOR
                        && fec_num <= fec_den
                        && (MIN_HUB_MTU..=MAX_HUB_DEVICE_MTU).contains(&device_mtu)
                        && (MIN_HUB_MTU..=MAX_HUB_PATH_MTU).contains(&path_mtu)
                        && rate_budget_bps <= MAX_HUB_RATE_BUDGET_BPS;
                    if valid {
                        prof.fec_numerator = fec_num;
                        prof.fec_denominator = fec_den;
                        prof.compression = compression;
                        prof.device_mtu = device_mtu;
                        prof.path_mtu = path_mtu;
                        prof.rate_budget_bps = rate_budget_bps;
                        prof.receive_rate_budget_bps = rate_budget_bps;
                        self.install_tuning_local(now_micros, prof);
                        events.push(HubPipelineEvent::TuningUpdated(prof));
                    }
                    self.queue_control(&HubControlMsg::LiveTuneAck {
                        req_id,
                        accepted: valid,
                        fec_num: prof.fec_numerator,
                        fec_den: prof.fec_denominator,
                        compression: prof.compression,
                        device_mtu: prof.device_mtu,
                        path_mtu: prof.path_mtu,
                        rate_budget_bps: prof.rate_budget_bps,
                    });
                }
            }
            HubControlMsg::LiveTuneAck {
                accepted,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                ..
            } => {
                if accepted && let Some(mut prof) = self.negotiated {
                    prof.fec_numerator = fec_num;
                    prof.fec_denominator = fec_den;
                    prof.compression = compression;
                    prof.device_mtu = device_mtu;
                    prof.path_mtu = path_mtu;
                    prof.rate_budget_bps = rate_budget_bps;
                    prof.receive_rate_budget_bps = rate_budget_bps;
                    self.install_tuning_local(now_micros, prof);
                    events.push(HubPipelineEvent::TuningUpdated(prof));
                }
            }
            HubControlMsg::MetersRequest { req_id } => {
                let snap = self.metrics();
                self.queue_control(&HubControlMsg::MetersResponse {
                    req_id,
                    metrics: snap,
                });
            }
            HubControlMsg::MetersResponse { req_id, metrics } => {
                events.push(HubPipelineEvent::RemoteMeters { req_id, metrics });
            }
            HubControlMsg::CoverSwitchRequest { req_id, appearance } => {
                events.push(HubPipelineEvent::CoverSwitch {
                    req_id,
                    appearance,
                    is_request: true,
                    accepted: true,
                });
            }
            HubControlMsg::CoverSwitchAck {
                req_id,
                accepted,
                appearance,
            } => {
                events.push(HubPipelineEvent::CoverSwitch {
                    req_id,
                    appearance,
                    is_request: false,
                    accepted,
                });
            }
            HubControlMsg::TunnelTest {
                test_id,
                kind,
                seq,
                value,
                payload,
            } => {
                // Auto-reply to ping requests (`kind == 1`) directly inside the pipeline!
                if kind == 1 {
                    self.queue_control(&HubControlMsg::TunnelTest {
                        test_id,
                        kind: 2,
                        seq,
                        value,
                        payload,
                    });
                } else {
                    events.push(HubPipelineEvent::TunnelTest {
                        test_id,
                        kind,
                        seq,
                        value,
                        payload,
                    });
                }
            }
            HubControlMsg::RateBudgetRequest {
                req_id,
                send_rate_bps,
                receive_rate_bps,
            } => {
                if let Some(mut prof) = self.negotiated {
                    let valid = (prof.capabilities & capabilities::ASYMMETRIC_RATE_BUDGET) != 0
                        && send_rate_bps <= MAX_HUB_RATE_BUDGET_BPS
                        && receive_rate_bps <= MAX_HUB_RATE_BUDGET_BPS;
                    if valid {
                        let eff_send = self.clamp_to_peer_quota(send_rate_bps);
                        let eff_recv = self.clamp_to_peer_quota(receive_rate_bps);
                        prof.rate_budget_bps = eff_send;
                        prof.receive_rate_budget_bps = eff_recv;
                        self.install_rate_budgets_local(now_micros, prof);
                        events.push(HubPipelineEvent::RateBudgetUpdated {
                            req_id,
                            accepted: true,
                            send_rate_bps: eff_send,
                            receive_rate_bps: eff_recv,
                            profile: prof,
                        });
                        self.queue_control(&HubControlMsg::RateBudgetAck {
                            req_id,
                            accepted: true,
                            effective_send_rate_bps: eff_send,
                            effective_receive_rate_bps: eff_recv,
                        });
                    } else {
                        self.queue_control(&HubControlMsg::RateBudgetAck {
                            req_id,
                            accepted: false,
                            effective_send_rate_bps: prof.rate_budget_bps,
                            effective_receive_rate_bps: prof.receive_rate_budget_bps,
                        });
                    }
                }
            }
            HubControlMsg::RateBudgetAck {
                req_id,
                accepted,
                effective_send_rate_bps,
                effective_receive_rate_bps,
            } => {
                if let Some(mut prof) = self.negotiated {
                    if accepted
                        && effective_send_rate_bps <= MAX_HUB_RATE_BUDGET_BPS
                        && effective_receive_rate_bps <= MAX_HUB_RATE_BUDGET_BPS
                    {
                        prof.rate_budget_bps = effective_send_rate_bps;
                        prof.receive_rate_budget_bps = effective_receive_rate_bps;
                        self.install_rate_budgets_local(now_micros, prof);
                        events.push(HubPipelineEvent::RateBudgetUpdated {
                            req_id,
                            accepted: true,
                            send_rate_bps: effective_send_rate_bps,
                            receive_rate_bps: effective_receive_rate_bps,
                            profile: prof,
                        });
                    } else {
                        events.push(HubPipelineEvent::RateBudgetUpdated {
                            req_id,
                            accepted: false,
                            send_rate_bps: prof.rate_budget_bps,
                            receive_rate_bps: prof.receive_rate_budget_bps,
                            profile: prof,
                        });
                    }
                }
            }
            HubControlMsg::RecordSwitchPrepare {
                req_id,
                next_epoch,
                mode,
                tx_mux_channels,
                rx_mux_channels,
                mux_mapping,
                fec_num,
                fec_den,
                compression,
                config_digest,
            } => {
                let Some(prof) = self.negotiated else {
                    return;
                };
                // Idempotent duplicate PREPARE while already staged for the exact same transaction.
                if let Some(PendingRecordSwitch::ResponderPrepared {
                    req_id: cur_req,
                    next_epoch: cur_next,
                    config_digest: cur_dig,
                    ..
                }) = &self.pending_switch
                    && *cur_req == req_id
                    && *cur_next == next_epoch
                    && *cur_dig == config_digest
                {
                    self.queue_control(&HubControlMsg::RecordSwitchReady {
                        req_id,
                        next_epoch,
                        accepted: true,
                        config_digest,
                    });
                    return;
                }
                let spec = HubRecordProfileSpec {
                    mode,
                    tx_mux_channels,
                    rx_mux_channels,
                    mux_mapping,
                    fec_numerator: fec_num,
                    fec_denominator: fec_den,
                    compression,
                };
                let expected_digest = spec.config_digest(
                    self.layer,
                    prof.device_mtu,
                    prof.path_mtu,
                    prof.max_datagram_payload,
                );
                let ok = (prof.capabilities & capabilities::LOGICAL_MUX_CATALOG) != 0
                    && self.pending_switch.is_none()
                    && next_epoch == self.record_epoch.saturating_add(1)
                    && config_digest == expected_digest
                    && spec.validate().is_ok();
                if ok {
                    let target_profile = profile_with_record_spec(prof, spec);
                    if let Ok(staged) =
                        build_epoch_state(self.layer, &target_profile, next_epoch, self.is_client)
                    {
                        self.pending_switch = Some(PendingRecordSwitch::ResponderPrepared {
                            req_id,
                            next_epoch,
                            config_digest,
                            staged: Box::new(staged),
                        });
                        self.queue_control(&HubControlMsg::RecordSwitchReady {
                            req_id,
                            next_epoch,
                            accepted: true,
                            config_digest,
                        });
                        return;
                    }
                }
                self.queue_control(&HubControlMsg::RecordSwitchReady {
                    req_id,
                    next_epoch,
                    accepted: false,
                    config_digest,
                });
            }
            HubControlMsg::RecordSwitchReady {
                req_id,
                next_epoch,
                accepted,
                config_digest,
            } => {
                let matches_pending = matches!(
                    &self.pending_switch,
                    Some(PendingRecordSwitch::InitiatorPreparing {
                        req_id: r,
                        next_epoch: e,
                        config_digest: d,
                        ..
                    }) if *r == req_id && *e == next_epoch && *d == config_digest
                );
                if !matches_pending {
                    return;
                }
                let Some(PendingRecordSwitch::InitiatorPreparing {
                    staged,
                    started_micros,
                    ..
                }) = self.pending_switch.take()
                else {
                    return;
                };
                if !accepted {
                    let held = std::mem::take(&mut self.switch_hold_queue);
                    for pkt in held {
                        let _ = self.enqueue_inner_packet(now_micros, &pkt);
                    }
                    if let Some(prof) = self.negotiated {
                        events.push(HubPipelineEvent::RecordSwitched {
                            req_id,
                            accepted: false,
                            epoch: self.record_epoch,
                            profile: prof,
                        });
                    }
                    return;
                }
                self.install_staged_epoch(now_micros, next_epoch, config_digest, *staged);
                self.pending_switch = Some(PendingRecordSwitch::InitiatorCommitting {
                    req_id,
                    next_epoch,
                    config_digest,
                    started_micros,
                    last_tx_micros: now_micros,
                });
                self.queue_control(&HubControlMsg::RecordSwitchCommit {
                    req_id,
                    next_epoch,
                    config_digest,
                });
                let held = std::mem::take(&mut self.switch_hold_queue);
                for pkt in held {
                    let _ = self.enqueue_inner_packet(now_micros, &pkt);
                }
            }
            HubControlMsg::RecordSwitchCommit {
                req_id,
                next_epoch,
                config_digest,
            } => {
                // Idempotent COMMIT retry when already installed at `next_epoch`.
                if self.record_epoch == next_epoch
                    && self.last_committed_digest == Some(config_digest)
                {
                    self.queue_control(&HubControlMsg::RecordSwitchCommitAck {
                        req_id,
                        next_epoch,
                        applied: true,
                        config_digest,
                    });
                    return;
                }
                let matches_prepared = matches!(
                    &self.pending_switch,
                    Some(PendingRecordSwitch::ResponderPrepared {
                        req_id: r,
                        next_epoch: e,
                        config_digest: d,
                        ..
                    }) if *r == req_id && *e == next_epoch && *d == config_digest
                );
                if !matches_prepared {
                    self.queue_control(&HubControlMsg::RecordSwitchCommitAck {
                        req_id,
                        next_epoch,
                        applied: false,
                        config_digest,
                    });
                    return;
                }
                if let Some(PendingRecordSwitch::ResponderPrepared { staged, .. }) =
                    self.pending_switch.take()
                {
                    let installed_prof = staged.profile;
                    self.install_staged_epoch(now_micros, next_epoch, config_digest, *staged);
                    events.push(HubPipelineEvent::RecordSwitched {
                        req_id,
                        accepted: true,
                        epoch: next_epoch,
                        profile: installed_prof,
                    });
                    self.queue_control(&HubControlMsg::RecordSwitchCommitAck {
                        req_id,
                        next_epoch,
                        applied: true,
                        config_digest,
                    });
                }
            }
            HubControlMsg::RecordSwitchCommitAck {
                req_id,
                next_epoch,
                applied,
                config_digest,
            } => {
                let matches_commit = matches!(
                    &self.pending_switch,
                    Some(PendingRecordSwitch::InitiatorCommitting {
                        req_id: r,
                        next_epoch: e,
                        config_digest: d,
                        ..
                    }) if *r == req_id && *e == next_epoch && *d == config_digest
                );
                if matches_commit {
                    self.pending_switch = None;
                    if let Some(prof) = self.negotiated {
                        events.push(HubPipelineEvent::RecordSwitched {
                            req_id,
                            accepted: applied,
                            epoch: self.record_epoch,
                            profile: prof,
                        });
                    }
                }
            }
        }
    }

    fn maintenance_tick(&mut self, now_micros: u64) {
        // Retire draining prior epoch after bounded drain window.
        if self
            .draining
            .as_ref()
            .is_some_and(|d| now_micros >= d.expires_micros)
        {
            self.draining = None;
        }

        // Drive bounded idempotent retries for in-flight record-profile switch control messages.
        let mut retry_msg: Option<HubControlMsg> = None;
        let mut abort_preparing = false;
        if let Some(pending) = self.pending_switch.as_mut() {
            match pending {
                PendingRecordSwitch::InitiatorPreparing {
                    req_id,
                    next_epoch,
                    spec,
                    config_digest,
                    started_micros,
                    last_tx_micros,
                    ..
                } => {
                    if now_micros.saturating_sub(*started_micros) >= RECORD_SWITCH_TIMEOUT_MICROS {
                        abort_preparing = true;
                    } else if now_micros.saturating_sub(*last_tx_micros)
                        >= RECORD_SWITCH_RETRY_MICROS
                    {
                        *last_tx_micros = now_micros;
                        retry_msg = Some(HubControlMsg::RecordSwitchPrepare {
                            req_id: *req_id,
                            next_epoch: *next_epoch,
                            mode: spec.mode,
                            tx_mux_channels: spec.tx_mux_channels,
                            rx_mux_channels: spec.rx_mux_channels,
                            mux_mapping: spec.mux_mapping,
                            fec_num: spec.fec_numerator,
                            fec_den: spec.fec_denominator,
                            compression: spec.compression,
                            config_digest: *config_digest,
                        });
                    }
                }
                PendingRecordSwitch::InitiatorCommitting {
                    req_id,
                    next_epoch,
                    config_digest,
                    started_micros,
                    last_tx_micros,
                } => {
                    if now_micros.saturating_sub(*started_micros) >= RECORD_SWITCH_TIMEOUT_MICROS {
                        self.pending_switch = None;
                    } else if now_micros.saturating_sub(*last_tx_micros)
                        >= RECORD_SWITCH_RETRY_MICROS
                    {
                        *last_tx_micros = now_micros;
                        retry_msg = Some(HubControlMsg::RecordSwitchCommit {
                            req_id: *req_id,
                            next_epoch: *next_epoch,
                            config_digest: *config_digest,
                        });
                    }
                }
                PendingRecordSwitch::ResponderPrepared { .. } => {}
            }
        }
        if abort_preparing {
            self.pending_switch = None;
            let held = std::mem::take(&mut self.switch_hold_queue);
            for pkt in held {
                let _ = self.enqueue_inner_packet(now_micros, &pkt);
            }
        } else if let Some(msg) = retry_msg {
            self.queue_control(&msg);
        }

        // Expire stale direct-mode reassembly entries.
        if !self.reassembly.is_empty() {
            let before = self.reassembly.len();
            self.reassembly.retain(|_, e| {
                now_micros.saturating_sub(e.created_micros) < REASSEMBLY_TIMEOUT_MICROS
            });
            let expired = before.saturating_sub(self.reassembly.len());
            if expired > 0 {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(expired as u64);
            }
        }

        let Some(prof) = self.negotiated else {
            return;
        };

        // Periodic keepalive Ping for RTT tracking & NAT pinhole maintenance.
        if prof.keepalive_secs > 0 {
            let interval = u64::from(prof.keepalive_secs) * 1_000_000;
            if now_micros.saturating_sub(self.last_keepalive_tx_micros) >= interval {
                self.last_keepalive_tx_micros = now_micros;
                self.keepalive_seq = self.keepalive_seq.saturating_add(1);
                let seq = self.keepalive_seq;
                self.queue_control(&HubControlMsg::KeepalivePing {
                    seq,
                    tx_micros: now_micros,
                });
            }
        }

        // Loss-driven adaptive FEC scaling (only when ADAPTIVE_FEC is enabled and mode == SwiftFec).
        // Respects the negotiated (fec_numerator, fec_denominator) as the floor (which defaults to
        // 0/8 on QUIC so clean links carry zero repair overhead, while ramping up immediately on
        // genuine loss and stepping down gently with hysteresis once loss clears).
        let check_interval = if self.metrics.fec_numerator == 0 {
            50_000
        } else {
            250_000
        };
        if prof.mode == HubDataPlaneMode::SwiftFec
            && (prof.capabilities & capabilities::ADAPTIVE_FEC) != 0
            && now_micros.saturating_sub(self.adaptive_last_check_micros) >= check_interval
            && let Some(sender) = &mut self.swift_sender
        {
            self.adaptive_last_check_micros = now_micros;
            let st = sender.stats();
            let d_src = st.sources.saturating_sub(self.adaptive_last_sources);
            let d_retx = st
                .retransmits
                .saturating_sub(self.adaptive_last_retransmits);
            let min_samples = if self.metrics.fec_numerator == 0 {
                48
            } else {
                256
            };
            if d_src >= min_samples {
                self.adaptive_last_sources = st.sources;
                self.adaptive_last_retransmits = st.retransmits;
                let residual_permille = (d_retx.saturating_mul(1000)) / d_src.max(1);
                let base_num = prof.fec_numerator;
                let base_den = prof.fec_denominator.max(1);
                let cur_num = self.metrics.fec_numerator;
                let cur_den = self.metrics.fec_denominator.max(1);
                // Require at least 3 retransmits before leaving 0/8 so an isolated stray drop
                // on a clean policed LAN does not engage persistent FEC overhead. On low-RTT
                // LANs (<15 ms), also require two consecutive lossy windows so a brief Startup
                // burst against a hard policer never locks in repair overhead, and cap the
                // initial jump from 0/8 at 1/4 until sustained loss is confirmed over 250 ms.
                let low_rtt_lan = st.smoothed_rtt_micros > 0 && st.smoothed_rtt_micros < 15_000;
                let from_zero_noise = cur_num == 0 && (d_retx < 3 || residual_permille < 20);
                let (new_num, new_den): (u16, u16) = if from_zero_noise {
                    self.adaptive_lossy_windows = 0;
                    self.adaptive_clean_windows = self.adaptive_clean_windows.saturating_add(1);
                    (0, base_den)
                } else if cur_num == 0 {
                    self.adaptive_clean_windows = 0;
                    self.adaptive_lossy_windows = self.adaptive_lossy_windows.saturating_add(1);
                    if low_rtt_lan && self.adaptive_lossy_windows < 2 {
                        (0, base_den)
                    } else if residual_permille >= 35 {
                        (1, 4)
                    } else {
                        (1, 6)
                    }
                } else if residual_permille >= 250 {
                    self.adaptive_clean_windows = 0;
                    (1, 2) // >=25% sustained residual ARQ loss -> 50% FEC
                } else if residual_permille >= 150 {
                    self.adaptive_clean_windows = 0;
                    (1, 3) // >=15% sustained residual ARQ loss -> 33% FEC
                } else if residual_permille >= 35 {
                    self.adaptive_clean_windows = 0;
                    (1, 4) // 3.5..15% residual ARQ loss -> 25% FEC
                } else if residual_permille >= 12 {
                    self.adaptive_clean_windows = 0;
                    // Keep current ratio if already stronger than 1/6 (FEC is actively absorbing loss).
                    if u32::from(cur_num) * 6 >= u32::from(cur_den) {
                        (cur_num, cur_den)
                    } else {
                        (1, 6)
                    }
                } else if residual_permille >= 5 {
                    self.adaptive_clean_windows = 0;
                    if u32::from(cur_num) * 8 >= u32::from(cur_den) {
                        (cur_num, cur_den)
                    } else {
                        (1, 8)
                    }
                } else {
                    self.adaptive_lossy_windows = 0;
                    self.adaptive_clean_windows = self.adaptive_clean_windows.saturating_add(1);
                    if self.adaptive_clean_windows >= self.adaptive_downstep_threshold {
                        self.adaptive_clean_windows = 0;
                        // Step down one tier at a time so lossy links where FEC absorbed loss
                        // do not oscillate sharply to 0%.
                        match (cur_num, cur_den) {
                            (1, 2) => (1, 3),
                            (1, 3) => (1, 4),
                            (1, 4) => (1, 6),
                            (1, 6) => (1, 8),
                            _ => (base_num, base_den),
                        }
                    } else {
                        (cur_num, cur_den)
                    }
                };
                // If stepping down caused loss to reappear immediately, lengthen future cooldown.
                let stepping_up = u32::from(new_num) * u32::from(cur_den)
                    > u32::from(cur_num) * u32::from(new_den);
                if stepping_up && cur_num > 0 {
                    self.adaptive_downstep_threshold =
                        self.adaptive_downstep_threshold.saturating_mul(2).min(64);
                }
                // Never go below the negotiated baseline ratio (cross-multiply to compare).
                let (new_num, new_den) = if u32::from(new_num) * u32::from(base_den)
                    >= u32::from(base_num) * u32::from(new_den)
                {
                    (new_num, new_den)
                } else {
                    (base_num, base_den)
                };
                if new_num != self.metrics.fec_numerator || new_den != self.metrics.fec_denominator
                {
                    let _ = sender.set_repair_ratio(u32::from(new_num), u32::from(new_den));
                    self.metrics.fec_numerator = new_num;
                    self.metrics.fec_denominator = new_den;
                }
            }
        }
    }

    /// Unused helper accessor for layer.
    pub const fn layer(&self) -> PacketLayer {
        self.layer
    }
}

fn swift_config_for(prof: &HubNegotiatedProfile) -> io::Result<SwiftConfig> {
    // Reserve 9 bytes inside outer max_datagram_payload for TAG_SWIFT_DATA(1) + seed(8).
    let datagram_bytes = usize::from(prof.max_datagram_payload)
        .saturating_sub(9)
        .clamp(256, 8900);
    let max_packet = usize::from(prof.device_mtu.max(1518))
        .saturating_add(64)
        .min(MAX_HUB_INNER_PACKET);
    let (repair_numerator, repair_denominator) = match prof.mode {
        HubDataPlaneMode::SwiftFec => (
            u32::from(prof.fec_numerator),
            u32::from(prof.fec_denominator.max(1)),
        ),
        _ => (0, 8),
    };
    let cfg = SwiftConfig {
        datagram_bytes,
        window: usize::from(prof.swift_window.clamp(4, 64)),
        repair_numerator,
        repair_denominator,
        flow_sources: 4096,
        queue_bytes: 2 * 1024 * 1024,
        max_packet,
        flush_micros: 250,
        feedback_micros: 1_000,
        tail_micros: 2_000,
        min_rto_micros: 8_000,
        max_rto_micros: 1_000_000,
    };
    cfg.validate().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hub swift config: {e}"),
        )
    })?;
    Ok(cfg)
}

fn profile_with_record_spec(
    mut base: HubNegotiatedProfile,
    spec: HubRecordProfileSpec,
) -> HubNegotiatedProfile {
    base.mode = spec.mode;
    base.tx_mux_channels = spec.tx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
    base.rx_mux_channels = spec.rx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
    base.mux_mapping = spec.mux_mapping;
    base.fec_numerator = match spec.mode {
        HubDataPlaneMode::Direct | HubDataPlaneMode::SwiftArq => 0,
        HubDataPlaneMode::SwiftFec | HubDataPlaneMode::Aligned | HubDataPlaneMode::Packed => {
            spec.fec_numerator
        }
    };
    base.fec_denominator = spec.fec_denominator.max(1);
    base.compression = match spec.mode {
        HubDataPlaneMode::Aligned | HubDataPlaneMode::Packed => HubCompression::None,
        _ => spec.compression,
    };
    base
}

fn build_epoch_state(
    layer: PacketLayer,
    prof: &HubNegotiatedProfile,
    epoch: u32,
    is_client: bool,
) -> io::Result<StagedEpochState> {
    let (swift_sender, swift_receiver) = if matches!(
        prof.mode,
        HubDataPlaneMode::SwiftArq | HubDataPlaneMode::SwiftFec
    ) {
        let scfg = swift_config_for(prof)?;
        let s = SwiftSender::new(scfg)
            .map_err(|e| io::Error::other(format!("hub swift sender: {e}")))?;
        let r = SwiftReceiver::new(scfg)
            .map_err(|e| io::Error::other(format!("hub swift receiver: {e}")))?;
        (Some(s), Some(r))
    } else {
        (None, None)
    };
    let record_owner = HubRecordOwner::new(prof.mode, layer, prof, epoch, is_client)?;
    let local_tx_ch = if is_client {
        prof.tx_mux_channels
    } else {
        prof.rx_mux_channels
    };
    let need_mux = local_tx_ch > 1 || record_owner.is_some();
    let mux_scheduler = if need_mux {
        Some(LogicalMuxScheduler::new(
            layer,
            local_tx_ch,
            prof.mux_mapping,
        )?)
    } else {
        None
    };
    Ok(StagedEpochState {
        profile: *prof,
        swift_sender,
        swift_receiver,
        record_owner,
        mux_scheduler,
    })
}

fn build_aligned_config(
    layer: PacketLayer,
    prof: &HubNegotiatedProfile,
    channels: u8,
    for_packed: bool,
) -> io::Result<AlignedConfig> {
    let native_policy = match layer {
        PacketLayer::Ethernet => AlignedNativePolicy::RawEthernet,
        PacketLayer::Ip => AlignedNativePolicy::RawIp,
    };
    let max_dg = usize::from(prof.max_datagram_payload);
    let symbol = if for_packed {
        max_dg.saturating_sub(220).clamp(128, 1152)
    } else {
        max_dg.saturating_sub(176).clamp(128, 1200)
    };
    let max_frame_bytes = usize::from(prof.device_mtu.max(1518))
        .saturating_add(64)
        .min(MAX_HUB_INNER_PACKET);
    let largest_body = (max_frame_bytes + 29).clamp(69, 65_535);
    let max_fragments_per_record = largest_body.div_ceil(symbol.saturating_sub(8).max(64));
    let maximum_record = max_fragments_per_record
        .saturating_mul(symbol.saturating_sub(8))
        .min(65_535)
        .max(symbol.saturating_sub(3));
    let original = if for_packed {
        56 + 8 * 4 + symbol
    } else {
        aligned_envelope::HEADER_BYTES + symbol
    };
    let max_sources = 4usize;
    let fec_src_bytes = 44 + original;
    let fec_pkt_bytes = 56 + max_sources + 2 + fec_src_bytes;
    let repair_symbols = if prof.fec_numerator == 0 {
        0usize
    } else {
        let ratio = (usize::from(prof.fec_numerator) * max_sources)
            .div_ceil(usize::from(prof.fec_denominator.max(1)));
        ratio.clamp(1, 4)
    };
    let send_records = 32usize;
    let receive_records = 32usize;
    let max_restored = send_records + max_sources;
    let cfg = AlignedConfig {
        native_policy,
        receiver: aligned_receiver::Limits {
            body: aligned_body::Config {
                max_frame_bytes,
                symbol_bytes: symbol,
                elide_payload_length: false,
                predictive: false,
                timestamp_pair_dictionary: false,
                independent_short_frame_bytes: 0,
            },
            channels: u16::from(channels.clamp(1, MAX_HUB_MUX_CHANNELS)),
            first_record: aligned_receiver::RecordId(0),
            first_source: aligned_receiver::SourceId(0),
            record_window: 64,
            source_window: (receive_records + max_restored).max(64),
            lookahead_records: 8,
            lookahead_bytes: 8 * maximum_record.max(max_frame_bytes),
            lookahead_fragments: 8 * max_fragments_per_record,
            max_fragments_per_record,
            lifetime_ticks: 10_000,
        },
        recovery: ReliableConfig {
            arq: ArqConfig {
                max_source_bytes: original,
                send_bytes: send_records * original,
                receive_bytes: receive_records * original,
                send_records,
                receive_records,
                initial_rto: Duration::from_millis(80),
                maximum_rto: Duration::from_millis(400),
                ack_delay: Duration::from_millis(1),
                max_retries: 8,
            },
            fec: FecDecoderConfig {
                block: FecBlockConfig {
                    max_sources,
                    max_source_bytes: fec_src_bytes,
                    max_packet_bytes: fec_pkt_bytes,
                    max_work_per_symbol: 1_000_000,
                },
                max_generations: 8,
                max_symbols_per_generation: max_sources + repair_symbols,
                max_reserved_bytes: 2 * 1024 * 1024,
                max_lifetime_ticks: 500,
                generation_window: 64,
            },
            repair_symbols,
            flush_after: Duration::from_millis(2),
            max_restored_packets: max_restored,
            max_restored_bytes: max_restored * fec_src_bytes,
            outer_overhead_bytes: 48,
        },
        max_recovery_packet_bytes: 8 + fec_pkt_bytes,
    };
    if !for_packed {
        cfg.validate().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hub aligned config: {e}"),
            )
        })?;
    }
    Ok(cfg)
}

fn build_packed_config(
    layer: PacketLayer,
    prof: &HubNegotiatedProfile,
    channels: u8,
) -> io::Result<aligned_packed::Config> {
    let base = build_aligned_config(layer, prof, channels, true)?;
    let cfg = aligned_packed::Config {
        base,
        hold_micros: 500,
        max_units: 4,
        work_limit: 4,
    };
    cfg.validate().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hub packed config: {e}"),
        )
    })?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

    #[test]
    fn swift_fec_pipeline_recovers_15_percent_loss_and_jumbo_mtu() -> io::Result<()> {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::Quic);
        offer.device_mtu = 9000;
        offer.path_mtu = 1350;
        offer.fec_numerator = 1;
        offer.fec_denominator = 3;
        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::Quic,
            Some(1310),
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;

        let mut tx_pipe = HubSessionPipeline::new(PacketLayer::Ip, Some(neg), 0)?;
        let mut rx_pipe = HubSessionPipeline::new(PacketLayer::Ip, Some(neg), 0)?;

        // Send mix of normal 1400B and jumbo 8500B packets across 15% deterministic loss!
        let mut expected = Vec::new();
        for i in 0u32..40 {
            let len = if i % 5 == 0 { 8500 } else { 1400 };
            let mut pkt = vec![0u8; len];
            pkt[0..4].copy_from_slice(&i.to_be_bytes());
            pkt[len - 1] = (i & 0xff) as u8;
            assert!(tx_pipe.enqueue_inner_packet(u64::from(i) * 1000, &pkt));
            expected.push(pkt);
        }

        let mut received = Vec::new();
        let mut events = Vec::new();
        let mut drop_counter = 0u64;
        for step in 0u64..400 {
            let now = step * 2_000;
            while let Some(frame) = tx_pipe.poll_outbound(now) {
                drop_counter += 1;
                // Deterministic ~15% drop (every 7th datagram).
                if drop_counter.is_multiple_of(7) {
                    continue;
                }
                rx_pipe.on_wire_payload(now, &frame.bytes, true, &mut received, &mut events);
            }
            while let Some(fb) = rx_pipe.poll_outbound(now) {
                tx_pipe.on_wire_payload(now, &fb.bytes, true, &mut Vec::new(), &mut events);
            }
            if received.len() == expected.len() {
                break;
            }
        }

        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        assert!(rx_pipe.metrics().swift_recovered > 0);
        Ok(())
    }

    #[test]
    fn direct_pipeline_handles_jumbo_fragmentation_lz4_and_inband_control() -> io::Result<()> {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
        offer.preferred_mode = HubDataPlaneMode::Direct;
        offer.preferred_compression = HubCompression::Lz4;
        offer.device_mtu = 9000;
        offer.path_mtu = 1280;
        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;

        let mut a = HubSessionPipeline::new(PacketLayer::Ethernet, Some(neg), 0)?;
        let mut b = HubSessionPipeline::new(PacketLayer::Ethernet, Some(neg), 0)?;

        // Incompressible jumbo 4500B Ethernet frame -> forces multi-fragment path.
        let jumbo: Vec<u8> = (0..4500u32)
            .map(|i| ((i * 131 + 17) & 0xff) as u8)
            .collect();
        // Compressible 2000B frame -> exercises LZ4 compression.
        let compressible = vec![0x42u8; 2000];
        assert!(a.enqueue_inner_packet(1000, &jumbo));
        assert!(a.enqueue_inner_packet(2000, &compressible));

        // Request live tuning & remote meters & tunnel ping.
        a.apply_live_tune(3000, 7, 1, 8, HubCompression::Lz4, 9000, 1280, 100_000_000)?;
        a.queue_control(&HubControlMsg::MetersRequest { req_id: 99 });
        a.queue_control(&HubControlMsg::TunnelTest {
            test_id: 5,
            kind: 1,
            seq: 1,
            value: 3000,
            payload: b"ping".to_vec(),
        });

        let mut b_pkts = Vec::new();
        let mut b_events = Vec::new();
        let mut a_pkts = Vec::new();
        let mut a_events = Vec::new();

        for step in 0..20u64 {
            let now = 4000 + step * 1000;
            while let Some(f) = a.poll_outbound(now) {
                b.on_wire_payload(now, &f.bytes, true, &mut b_pkts, &mut b_events);
            }
            while let Some(f) = b.poll_outbound(now) {
                a.on_wire_payload(now, &f.bytes, true, &mut a_pkts, &mut a_events);
            }
        }

        assert_eq!(b_pkts.len(), 2);
        assert_eq!(b_pkts[0], jumbo);
        assert_eq!(b_pkts[1], compressible);
        assert!(
            a_events
                .iter()
                .any(|e| matches!(e, HubPipelineEvent::RemoteMeters { req_id: 99, .. }))
        );
        assert!(a_events.iter().any(|e| matches!(
            e,
            HubPipelineEvent::TunnelTest {
                test_id: 5,
                kind: 2,
                ..
            }
        )));
        Ok(())
    }

    #[test]
    fn asymmetric_rate_budget_and_record_family_transitions_with_directional_mux() -> io::Result<()>
    {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
        offer.tx_mux_channels = 4;
        offer.rx_mux_channels = 2;
        offer.mux_mapping = HubMuxMapping::ConnectionRoundRobin;
        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;

        let mut client = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(neg), 0, true, 0)?;
        let mut server =
            HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(neg), 0, false, 0)?;

        let pump = |now_base: u64,
                    c: &mut HubSessionPipeline,
                    s: &mut HubSessionPipeline,
                    c_pkts: &mut Vec<Vec<u8>>,
                    s_pkts: &mut Vec<Vec<u8>>,
                    c_evs: &mut Vec<HubPipelineEvent>,
                    s_evs: &mut Vec<HubPipelineEvent>| {
            for step in 0..40u64 {
                let now = now_base + step * 1_000;
                while let Some(f) = c.poll_outbound(now) {
                    s.on_wire_payload(now, &f.bytes, true, s_pkts, s_evs);
                }
                while let Some(f) = s.poll_outbound(now) {
                    c.on_wire_payload(now, &f.bytes, true, c_pkts, c_evs);
                }
            }
        };

        // 1. Asymmetric live send/receive rate budgets apply independently on both peers.
        client.apply_rate_budget(1_000, 1, 20_000_000, 60_000_000)?;
        let (mut c_pkts, mut s_pkts, mut c_evs, mut s_evs) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        pump(
            2_000,
            &mut client,
            &mut server,
            &mut c_pkts,
            &mut s_pkts,
            &mut c_evs,
            &mut s_evs,
        );
        assert_eq!(client.metrics().rate_budget_bps, 20_000_000);
        assert_eq!(client.metrics().receive_rate_budget_bps, 60_000_000);
        assert_eq!(server.metrics().rate_budget_bps, 60_000_000);
        assert_eq!(server.metrics().receive_rate_budget_bps, 20_000_000);

        // 2. Switch across Aligned, Packed, Direct, SwiftArq, SwiftFec with directional MUX and verify payload delivery each time!
        let specs = [
            HubRecordProfileSpec {
                mode: HubDataPlaneMode::Aligned,
                tx_mux_channels: 4,
                rx_mux_channels: 2,
                mux_mapping: HubMuxMapping::ConnectionRoundRobin,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
            HubRecordProfileSpec {
                mode: HubDataPlaneMode::Packed,
                tx_mux_channels: 3,
                rx_mux_channels: 5,
                mux_mapping: HubMuxMapping::Crc32,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
            HubRecordProfileSpec {
                mode: HubDataPlaneMode::Direct,
                tx_mux_channels: 2,
                rx_mux_channels: 1,
                mux_mapping: HubMuxMapping::Crc32,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: HubCompression::None,
            },
            HubRecordProfileSpec {
                mode: HubDataPlaneMode::SwiftArq,
                tx_mux_channels: 1,
                rx_mux_channels: 2,
                mux_mapping: HubMuxMapping::Crc32,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: HubCompression::None,
            },
        ];

        let mut clock = 100_000u64;
        for (idx, spec) in specs.into_iter().enumerate() {
            let req_id = (idx as u32) + 10;
            client.begin_record_switch(clock, req_id, spec)?;
            c_evs.clear();
            s_evs.clear();
            pump(
                clock + 1_000,
                &mut client,
                &mut server,
                &mut c_pkts,
                &mut s_pkts,
                &mut c_evs,
                &mut s_evs,
            );
            clock += 60_000;
            let expected_epoch = (idx as u32) + 2;
            assert_eq!(client.record_epoch(), expected_epoch);
            assert_eq!(server.record_epoch(), expected_epoch);
            assert_eq!(
                client
                    .negotiated()
                    .map(|p| (p.mode, p.tx_mux_channels, p.rx_mux_channels)),
                Some((spec.mode, spec.tx_mux_channels, spec.rx_mux_channels))
            );
            assert_eq!(
                server
                    .negotiated()
                    .map(|p| (p.mode, p.tx_mux_channels, p.rx_mux_channels)),
                Some((spec.mode, spec.tx_mux_channels, spec.rx_mux_channels))
            );

            // Verify bidirectional payload delivery after each record-family switch!
            c_pkts.clear();
            s_pkts.clear();
            let up_payload = format!("uplink-epoch-{expected_epoch}-payload").into_bytes();
            let dn_payload = format!("downlink-epoch-{expected_epoch}-payload").into_bytes();
            assert!(client.enqueue_inner_packet(clock, &up_payload));
            assert!(server.enqueue_inner_packet(clock, &dn_payload));
            pump(
                clock + 1_000,
                &mut client,
                &mut server,
                &mut c_pkts,
                &mut s_pkts,
                &mut c_evs,
                &mut s_evs,
            );
            clock += 60_000;
            assert_eq!(s_pkts, vec![up_payload]);
            assert_eq!(c_pkts, vec![dn_payload]);
        }

        // 3. Unequal rate budgets against a peer without ASYMMETRIC_RATE_BUDGET must fail closed!
        let mut legacy_neg = neg;
        legacy_neg.capabilities &= !capabilities::ASYMMETRIC_RATE_BUDGET;
        let mut legacy_client =
            HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(legacy_neg), 0, true, 0)?;
        let err = match legacy_client.apply_rate_budget(1_000, 1, 10_000_000, 20_000_000) {
            Err(err) => err,
            Ok(_) => {
                return Err(io::Error::other(
                    "asymmetric budget without capability must fail",
                ));
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        Ok(())
    }
}
