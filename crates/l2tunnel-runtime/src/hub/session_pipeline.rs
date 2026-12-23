//! Per-peer high-speed Hub v2 data & control plane pipeline.
//!
//! Owns Hub framing, scheduling and per-lane state. The portable Hub crate
//! owns the control wire format. The selected record profile determines data framing.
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

use crate::bundle::Order as DeliveryOrder;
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
pub use l2tunnel_hub::control::{HubControlMsg, HubPeerMetrics, TAG_CONTROL};
use l2tunnel_hub::{
    HubCompression, HubDataPlaneMode, HubLaneRole, HubMuxMapping, HubNegotiatedProfile,
    HubProtectionSuite, MAX_HUB_FEC_DENOMINATOR, MAX_HUB_MUX_CHANNELS, MAX_HUB_RATE_BUDGET_BPS,
    MIN_HUB_MTU, capabilities,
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
use l2tunnel_swift::{
    AdaptiveFec, Config as SwiftConfig, Receiver as SwiftReceiver, Sender as SwiftSender,
};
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
/// Epoch-tagged Common-family record data (`epoch[4] || aligned_or_packed_body`).
pub const TAG_RECORD_EPOCH_DATA: u8 = 0x07;
/// Epoch-tagged Common-family record feedback (`epoch[4] || feedback_body`, strongly authenticated).
pub const TAG_RECORD_EPOCH_FEEDBACK: u8 = 0x08;

const FRAG_HEADER_BYTES: usize = 8;
const MAX_FRAGMENTS_PER_PACKET: usize = 32;
const MAX_REASSEMBLY_ENTRIES: usize = 64;
const REASSEMBLY_TIMEOUT_MICROS: u64 = 5_000_000;
const MAX_HUB_INNER_PACKET: usize = 9_216;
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

/// Keep Linux TCP buffer autotuning active on both accepted and connected Hub streams.
/// The TLS and HTTPS owners apply `TCP_NOTSENT_LOWAT` separately.
pub fn tune_tcp_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    // Explicit SO_RCVBUF/SO_SNDBUF disable Linux autotuning even when the
    // kernel clamps the request below the path's bandwidth-delay product.
    #[cfg(not(target_os = "linux"))]
    {
        let sock_ref = socket2::SockRef::from(stream);
        let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
    }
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

mod bundle_order;
mod record_profile;
pub use record_profile::HubRecordProfileSpec;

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
    advanced_micros: u64,
    allowance_micros: u64,
    bytes: usize,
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
        // 2 ms pacing burst (floor 8 KiB, cap 2 MiB): absorbs OS timer wakeup
        // jitter across 10 Mbps..10 Gbps without blasting 10 ms / 100-packet
        // micro-bursts into transit policers or tight wire shapers.
        (bytes_per_sec * 0.002).clamp(8_192.0, 2.0 * 1024.0 * 1024.0)
    }

    fn set_rate(&mut self, rate_bps: u64, now_micros: u64) {
        self.refill(now_micros);
        self.last_micros = now_micros;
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
    /// The peer requested a profile update. Never resolves a local request.
    TuningUpdated(HubNegotiatedProfile),
    /// Correlated reply to a local LiveTune, including legacy symmetric budgets.
    TuningReply {
        /// Request ID.
        req_id: u32,
        /// Whether this proposal was accepted.
        accepted: bool,
        /// Current effective profile.
        profile: HubNegotiatedProfile,
    },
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transfer {
    Accepted,
    Retry,
    Dropped,
}

/// Real per-direction logical MUX scheduler (`l2tunnel-packet` classification + `l2tunnel-mux`
/// bounded FIFO-per-channel round-robin admission), completely independent of outer carrier lanes.
struct LogicalMuxScheduler {
    layer: FlowPacketLayer,
    channels: u8,
    flows: FlowTable,
    mux: LogicalMux,
    parse_limits: ParseLimits,
    retry_at: u64,
    queued_frames: usize,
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
            retry_at: 0,
            queued_frames: 0,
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
        self.admit(ch, packet, false)
    }

    fn admit(&mut self, ch: u16, packet: &[u8], probe: bool) -> bool {
        // This discriminator is local metadata, always added after classification.
        // Packet bytes can never select authenticated test framing.
        let mut tagged = Vec::with_capacity(1 + packet.len());
        tagged.push(u8::from(probe));
        tagged.extend_from_slice(packet);
        if self.mux.push(ch, tagged).is_err() {
            return false;
        }
        self.queued_frames += 1;
        true
    }

    fn is_empty(&self) -> bool {
        self.mux.queued_bytes() == 0
    }
}

mod record_owner;
use record_owner::HubRecordOwner;

struct StagedEpochState {
    profile: HubNegotiatedProfile,
    swift_sender: Option<SwiftSender>,
    swift_receiver: Option<SwiftReceiver>,
    record_owner: Option<HubRecordOwner>,
    mux_scheduler: Option<LogicalMuxScheduler>,
}

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod owner_parity;
mod paired;
mod record_switch;
pub use paired::PairCommand;
pub(in crate::hub) use paired::{ClientPair, Decision, PeerLink};
mod tuning;

// The high bit only extends Direct/Swift frames after both peers agreed to switch.
// Management and Aligned/Packed have independent, unchanged framing.
const EPOCH_FLAG: u8 = 0x80;
fn epoch_overhead(epoch: u32) -> usize {
    if epoch == 1 { 0 } else { 4 }
}

fn record_frame(tag: u8, epoch: u32, body_len: usize) -> Vec<u8> {
    let mut frame = Vec::with_capacity(1 + epoch_overhead(epoch) + body_len);
    if epoch == 1 {
        frame.push(tag);
    } else {
        frame.push(tag | EPOCH_FLAG);
        frame.extend_from_slice(&epoch.to_be_bytes());
    }
    frame
}

const MAX_SWITCH_HOLD_PACKETS: usize = 256;

fn adaptive_fec(
    now: u64,
    profile: Option<HubNegotiatedProfile>,
    sender: Option<&SwiftSender>,
) -> Option<AdaptiveFec> {
    let profile = profile?;
    if profile.mode == HubDataPlaneMode::SwiftFec
        && profile.capabilities & capabilities::ADAPTIVE_FEC != 0
    {
        Some(AdaptiveFec::new(now, sender?))
    } else {
        None
    }
}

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
    raw_recovery: bool,
    swift_sender: Option<SwiftSender>,
    swift_receiver: Option<SwiftReceiver>,
    swift_seed: u64,
    swift_scratch: Vec<u8>,
    record_owner: Option<HubRecordOwner>,
    record_scratch: Vec<u8>,
    mux_scheduler: Option<LogicalMuxScheduler>,
    early_records: VecDeque<(Vec<u8>, bool)>,
    switch: record_switch::SwitchState,
    pending_update: Option<tuning::PendingUpdate>,
    pair: paired::PairState,
    last_update: Option<(u32, HubControlMsg, HubControlMsg)>,
    update_uncertain: bool,
    mux_failed: bool,
    switch_hold_queue: VecDeque<Vec<u8>>,
    codec_lz4: FrameCodec,
    codec_scratch: Vec<u8>,
    next_frag_id: u32,
    reassembly: BTreeMap<u32, ReassemblyEntry>,
    bundle: bundle_order::TransportOrder,
    stream_direct_limit: usize,
    // Keep the original fragment-slot budget even when one stream record
    // carries all bytes. The third field holds the additional slots charged.
    direct_extra_slots: usize,
    direct_out: VecDeque<(Vec<u8>, DeliveryOrder, usize)>,
    ctrl_out: VecDeque<(Vec<u8>, DeliveryOrder)>,
    probe_out: VecDeque<(Vec<u8>, DeliveryOrder)>,
    pending_probes: usize,
    probe_turn: bool,
    pacer: RatePacer,
    pacing: Option<l2tunnel_swift::pacing::Controller>,
    drain_limit_bps: u64,
    metrics: HubPeerMetrics,
    port_counters: Option<std::sync::Arc<super::VirtualPortCounters>>,
    last_rx_micros: u64,
    last_keepalive_tx_micros: u64,
    keepalive_seq: u64,
    adaptive_fec: Option<AdaptiveFec>,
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
                let m = HubPeerMetrics {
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
            raw_recovery: false,
            adaptive_fec: adaptive_fec(now_micros, negotiated, swift_sender.as_ref()),
            swift_sender,
            swift_receiver,
            swift_seed: 1,
            swift_scratch: Vec::with_capacity(2048),
            record_owner,
            record_scratch: vec![0u8; 4096],
            mux_scheduler,
            early_records: VecDeque::new(),
            switch: record_switch::SwitchState::default(),
            pending_update: None,
            pair: paired::PairState::default(),
            last_update: None,
            update_uncertain: false,
            mux_failed: false,
            switch_hold_queue: VecDeque::with_capacity(32),
            codec_lz4,
            codec_scratch: vec![0u8; MAX_HUB_INNER_PACKET + 32],
            next_frag_id: 1,
            reassembly: BTreeMap::new(),
            bundle: bundle_order::TransportOrder::Unbundled,
            stream_direct_limit: 0,
            direct_extra_slots: 0,
            direct_out: VecDeque::with_capacity(128),
            ctrl_out: VecDeque::with_capacity(32),
            probe_out: VecDeque::new(),
            pending_probes: 0,
            probe_turn: true,
            pacer: RatePacer::new(rate_budget, now_micros),
            pacing: crate::swift_pacing_enabled()
                .then(|| l2tunnel_swift::pacing::Controller::new(now_micros, rate_budget)),
            drain_limit_bps: 0,
            metrics,
            port_counters: None,
            last_rx_micros: now_micros,
            last_keepalive_tx_micros: now_micros,
            keepalive_seq: 0,
        })
    }

    /// Active negotiated profile (`None` for legacy v0.3.0 clients).
    pub fn negotiated(&self) -> Option<HubNegotiatedProfile> {
        self.pair
            .committed()
            .map(|(profile, _)| profile)
            .or(self.negotiated)
    }

    /// Current authenticated record-profile epoch (starts at `1`).
    pub fn record_epoch(&self) -> u32 {
        self.pair
            .committed()
            .map_or(self.record_epoch, |(_, epoch)| epoch)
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

    // Only built-in delivery paths guarantee that every packet crosses this port.
    pub(super) fn bind_port_counters(
        &mut self,
        counters: std::sync::Arc<super::VirtualPortCounters>,
    ) {
        self.port_counters = Some(counters);
    }

    /// Local sender state for this lane only. Never aggregate sequence numbers.
    pub(super) fn swift_observation(&self) -> Option<l2tunnel_swift::SenderObservation> {
        let mut sample = self.swift_sender.as_ref()?.observation();
        sample.adaptation = self.adaptive_fec.as_ref().map(AdaptiveFec::observation);
        sample.pacing = self
            .pacing
            .as_ref()
            .map(l2tunnel_swift::pacing::Controller::observation);
        Some(sample)
    }

    /// Snapshot of all per-peer runtime metrics (including Swift FEC/ARQ counters).
    pub fn metrics(&self) -> HubPeerMetrics {
        let mut m = self.metrics;
        if let Some(counters) = &self.port_counters {
            // Decode succeeds before delivery. Count only accepted packets and
            // fold cumulative drops into the snapshot once, never into the base.
            let port = counters.snapshot();
            m.rx_packets = port.rx_from_client_packets;
            m.rx_bytes = port.rx_from_client_bytes;
            m.rx_drops = m.rx_drops.saturating_add(port.dropped_ingress_full);
            m.tx_drops = m.tx_drops.saturating_add(port.dropped_egress_full);
        }
        if let Some(s) = &self.swift_sender {
            let st = s.stats();
            // Hub floors fit in u16. The adaptive tiers are smaller still.
            let (num, den) = s.repair_ratio();
            m.fec_numerator = num as u16;
            m.fec_denominator = den as u16;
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
        m.record_epoch = self.record_epoch;
        if let Some((p, epoch)) = self.pair.committed() {
            m.record_epoch = epoch;
            m.fec_numerator = p.fec_numerator;
            m.fec_denominator = p.fec_denominator;
            m.device_mtu = p.device_mtu;
            m.path_mtu = p.path_mtu;
            m.tx_mux_channels = p.tx_mux_channels;
            m.rx_mux_channels = p.rx_mux_channels;
            (m.rate_budget_bps, m.receive_rate_budget_bps) = self.local_rates(p);
        }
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

    /// Queue authenticated management. Test messages keep their wire format
    /// and strong protection but always enter paced MUX admission.
    pub fn queue_control(&mut self, msg: &HubControlMsg) {
        if !self.try_queue_control(msg) {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
        }
    }

    pub(crate) fn test_chunk_size(&self) -> usize {
        self.negotiated.map_or(0, |p| {
            HubControlMsg::test_payload_limit(usize::from(p.max_datagram_payload)).min(1024)
        })
    }

    pub(crate) fn try_queue_control(&mut self, msg: &HubControlMsg) -> bool {
        let Some(profile) = self.negotiated else {
            return false;
        };
        if let HubControlMsg::TunnelTest { test_id, .. } = msg {
            if self.pending_probes >= 32
                || self.switching()
                || self.requires_reconnect()
                || profile.capabilities & capabilities::INBAND_CONTROL == 0
            {
                return false;
            }
            let Some(mux) = self.mux_scheduler.as_mut() else {
                return false;
            };
            let Ok(bytes) = msg.encode_frame(usize::from(profile.max_datagram_payload)) else {
                return false;
            };
            let ch = mux.classify_channel(0, &test_id.to_be_bytes());
            if !mux.admit(ch, &bytes, true) {
                return false;
            }
            self.pending_probes += 1;
            self.metrics.mux_admitted_packets = self.metrics.mux_admitted_packets.saturating_add(1);
            return true;
        }
        if self.ctrl_out.len() >= 128 {
            return false;
        }
        let Ok(bytes) = msg.encode_frame(usize::from(profile.max_datagram_payload)) else {
            return false;
        };
        let order = self.control_order(msg);
        self.ctrl_out.push_back((bytes, order));
        true
    }

    /// Bytes in the negotiated per-peer MUX that have not crossed to a record owner.
    pub fn queued_mux_bytes(&self) -> usize {
        self.mux_scheduler
            .as_ref()
            .map_or(0, |m| m.mux.queued_bytes().saturating_sub(m.queued_frames))
    }

    /// True transfers custody to bounded local storage. It does not prove wire transmission.
    /// False reports a counted peer-local drop, including exhausted admission capacity.
    pub fn enqueue_inner_packet(&mut self, now_micros: u64, packet: &[u8]) -> bool {
        if self.pair.pending() {
            self.advance_pair(now_micros);
        }
        if packet.is_empty()
            || packet.len() > MAX_HUB_INNER_PACKET
            || (self.swift_sender.is_some()
                && self.negotiated.is_some_and(|p| {
                    p.capabilities & capabilities::SWIFT_DEVICE_MTU != 0
                        && packet.len() > swift_packet_bound(p.device_mtu)
                }))
        {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
            return false;
        }
        if !self.allows_outbound_user_data() {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
            return false;
        }
        if self.requires_reconnect() {
            self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
            return false;
        }
        // Both sides fence new input until the peer confirms the switch.
        if self.switching() {
            if self.switch_hold_queue.len() >= MAX_SWITCH_HOLD_PACKETS {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            self.switch_hold_queue.push_back(packet.to_vec());
            return true;
        }
        if let Some(mux) = &mut self.mux_scheduler {
            let was_empty = mux.is_empty();
            if !mux.enqueue(now_micros, packet) {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return false;
            }
            self.metrics.mux_admitted_packets = self.metrics.mux_admitted_packets.saturating_add(1);
            // If older frames own the head, the new packet stays in bounded custody.
            return !was_empty || self.drain_mux_to_owner(now_micros) != Transfer::Dropped;
        }
        // Exact legacy passthrough has no negotiated MUX or record owner.
        self.enqueue_classified_packet(now_micros, 0, packet) == Transfer::Accepted
    }

    /// Offer only the actual round-robin head. A retry keeps its bytes, channel,
    /// cursor and budget. Only an explicit permanent failure releases a dropped head.
    fn drain_mux_to_owner(&mut self, now: u64) -> Transfer {
        let Some(mut scheduler) = self.mux_scheduler.take() else {
            return Transfer::Retry;
        };
        let mut result = Transfer::Retry;
        if now >= scheduler.retry_at {
            for _ in 0..64 {
                if scheduler.is_empty() || self.requires_reconnect() {
                    break;
                }
                let offered = scheduler.mux.offer_front_borrowed(|channel, packet| {
                    let status = match packet.split_first() {
                        Some((0, frame)) => {
                            self.enqueue_classified_packet(now, channel as u8, frame)
                        }
                        Some((1, bytes)) => {
                            // Tunnel tests already paid the ordinary user MUX.
                            let order = self.probe_order(channel);
                            self.probe_out.push_back((bytes.to_vec(), order));
                            Transfer::Accepted
                        }
                        _ => return Err(()),
                    };
                    Ok((status != Transfer::Retry).then_some(status))
                });
                match offered {
                    Ok(Some((_, status))) => {
                        scheduler.queued_frames -= 1;
                        result = status;
                        scheduler.retry_at = 0;
                    }
                    Ok(None) => {
                        scheduler.retry_at = now.saturating_add(1_000);
                        break;
                    }
                    Err(_) => {
                        // A MUX invariant failure cannot be retried as a peer packet.
                        self.mux_failed = true;
                        break;
                    }
                }
            }
        }
        self.mux_scheduler = Some(scheduler);
        result
    }

    fn enqueue_classified_packet(
        &mut self,
        now_micros: u64,
        channel: u8,
        packet: &[u8],
    ) -> Transfer {
        let Some(prof) = self.negotiated else {
            // Legacy v0.3.0 passthrough: raw packet bytes with no tag.
            if self.direct_out.len() >= 1024 {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return Transfer::Dropped;
            }
            self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
            self.metrics.tx_bytes = self.metrics.tx_bytes.saturating_add(packet.len() as u64);
            self.direct_out
                .push_back((packet.to_vec(), DeliveryOrder::Fence, 0));
            return Transfer::Accepted;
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
                    Transfer::Accepted
                }
                Err(error) if error.is_backpressure() => Transfer::Retry,
                Err(_) => {
                    self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                    Transfer::Dropped
                }
            };
        }

        // Preserve the post-MUX ordering key before compression or fragmentation.
        let order = self.direct_order(channel, packet);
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
                    Transfer::Accepted
                }
                Ok(false) => Transfer::Retry,
                Err(_) => {
                    self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                    Transfer::Dropped
                }
            }
        } else {
            // Direct mode with optional LZ4 + inner MTU fragmentation when packet exceeds max_datagram_payload.
            let max_dg = usize::from(prof.max_datagram_payload)
                .saturating_sub(epoch_overhead(self.record_epoch));
            let occupied = self.direct_out.len() + self.direct_extra_slots;
            if occupied >= 1024 {
                return Transfer::Retry;
            }
            let fragment = encoded_slice.len() >= max_dg
                && (prof.capabilities & capabilities::INNER_FRAGMENTATION) != 0;
            let chunk_cap = max_dg.saturating_sub(1 + FRAG_HEADER_BYTES).max(256);
            let total = if fragment {
                encoded_slice.len().div_ceil(chunk_cap)
            } else {
                1
            };
            if total > MAX_FRAGMENTS_PER_PACKET {
                self.metrics.tx_drops = self.metrics.tx_drops.saturating_add(1);
                return Transfer::Dropped;
            }
            if total > 1024 - occupied {
                return Transfer::Retry;
            }
            // The path payload cap applies to outer datagrams. An actual
            // Direct TLS bundle can carry its existing whole stream frame.
            // Keep the same MUX, pacing, queue and device limits.
            let framed = 1 + epoch_overhead(self.record_epoch) + encoded_slice.len();
            let whole = packet.len() <= self.stream_direct_limit.min(usize::from(prof.device_mtu))
                && matches!(order, DeliveryOrder::Data(_))
                && !prof.use_quic_datagram
                && framed <= super::session_runner::MAX_HUB_FRAME_BYTES
                && framed + 4 <= crate::bundle::CHUNK
                && (self.pacer_wire_bytes(framed) as f64) <= self.pacer.burst_bytes;
            if fragment && !whole {
                let msg_id = self.next_frag_id;
                self.next_frag_id = self.next_frag_id.wrapping_add(1).max(1);
                for (idx, chunk) in encoded_slice.chunks(chunk_cap).enumerate() {
                    let mut frame = record_frame(
                        TAG_DIRECT_FRAG,
                        self.record_epoch,
                        FRAG_HEADER_BYTES + chunk.len(),
                    );
                    frame.extend_from_slice(&msg_id.to_be_bytes());
                    frame.push(idx as u8);
                    frame.push(total as u8);
                    frame.push(u8::from(is_lz4));
                    frame.push(0);
                    frame.extend_from_slice(chunk);
                    self.direct_out.push_back((frame, order, 0));
                }
            } else {
                // Stream carrier or peer without fragmentation: send directly.
                let tag = if is_lz4 {
                    TAG_DIRECT_LZ4
                } else {
                    TAG_DIRECT_RAW
                };
                let mut frame = record_frame(tag, self.record_epoch, encoded_slice.len());
                frame.extend_from_slice(encoded_slice);
                self.direct_extra_slots += total - 1;
                self.direct_out.push_back((frame, order, total - 1));
            }
            self.metrics.tx_packets = self.metrics.tx_packets.saturating_add(1);
            self.metrics.tx_bytes = self.metrics.tx_bytes.saturating_add(packet.len() as u64);
            Transfer::Accepted
        }
    }

    /// Drive periodic timers (keepalive ping, adaptive FEC ratio check, stale reassembly cleanup)
    /// and poll the next outbound wire frame (prioritizing control -> recovery feedback -> data).
    pub fn poll_outbound(&mut self, now_micros: u64) -> Option<OutboundWireFrame> {
        self.poll_ordered(now_micros).map(|(frame, _)| frame)
    }

    /// Keep the original MUX, pacing and control priority in charge of admission.
    /// Only the replaceable TLS writer consumes the attached ordering key.
    pub(super) fn poll_ordered(
        &mut self,
        now_micros: u64,
    ) -> Option<(OutboundWireFrame, DeliveryOrder)> {
        self.poll_for_stream(now_micros, false)
    }

    /// The last bundle staging slot may poll management only. Keep timer
    /// generation and transaction priority here, so the writer cannot skip
    /// a pending epoch boundary or turn a paced probe into control traffic.
    pub(super) fn poll_for_stream(
        &mut self,
        now_micros: u64,
        control_only: bool,
    ) -> Option<(OutboundWireFrame, DeliveryOrder)> {
        self.expire_switch(now_micros);
        if self.requires_reconnect() {
            return None;
        }
        self.maintenance_tick(now_micros);
        if let Some(msg) = self
            .poll_pair(now_micros)
            .or_else(|| self.poll_switch(now_micros))
            .or_else(|| self.poll_update())
        {
            let bytes = msg
                .encode_frame(usize::from(self.negotiated?.max_datagram_payload))
                .ok()?;
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(bytes.len() as u64);
            return Some((
                OutboundWireFrame {
                    bytes,
                    strong_control: true,
                },
                DeliveryOrder::Fence,
            ));
        }

        // 1. Control frames always bypass data pacing so keepalives/tuning/acks/switches stay responsive.
        if let Some((bytes, order)) = self.ctrl_out.pop_front() {
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(bytes.len() as u64);
            return Some((
                OutboundWireFrame {
                    bytes,
                    strong_control: true,
                },
                order,
            ));
        }

        if control_only {
            return None;
        }

        // 2. Recovery feedback (Swift or Aligned/Packed) goes before bulk data so peer ARQ/RTT stays tight!
        if let Some(receiver) = &mut self.swift_receiver
            && receiver.feedback(now_micros, &mut self.swift_scratch)
        {
            let mut frame = record_frame(
                TAG_SWIFT_FEEDBACK,
                self.record_epoch,
                self.swift_scratch.len(),
            );
            frame.extend_from_slice(&self.swift_scratch);
            self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
            self.metrics.wire_tx_bytes = self
                .metrics
                .wire_tx_bytes
                .saturating_add(frame.len() as u64);
            return Some((
                OutboundWireFrame {
                    bytes: frame,
                    strong_control: true,
                },
                DeliveryOrder::Fence,
            ));
        }

        if let Some(owner) = &mut self.record_owner {
            let need = owner.max_packet_bytes().max(256);
            if self.record_scratch.len() < need {
                self.record_scratch.resize(need, 0);
            }
            let now = Duration::from_micros(now_micros);
            // Stop this turn on error. Sticky causes remain on the endpoint
            // for requires_reconnect(), even when there is no frame to send.
            owner.tick(now).ok()?;
            if let Some(n) = owner
                .poll_feedback(now, &mut self.record_scratch[..need])
                .ok()?
            {
                let mut frame = Vec::with_capacity(5 + n);
                frame.push(TAG_RECORD_EPOCH_FEEDBACK);
                frame.extend_from_slice(&self.record_epoch.to_be_bytes());
                frame.extend_from_slice(&self.record_scratch[..n]);
                self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
                self.metrics.wire_tx_bytes = self
                    .metrics
                    .wire_tx_bytes
                    .saturating_add(frame.len() as u64);
                return Some((
                    OutboundWireFrame {
                        bytes: frame,
                        strong_control: true,
                    },
                    DeliveryOrder::Fence,
                ));
            }
        }

        // Also flush any queued logical MUX packets into the active owner.
        if self
            .mux_scheduler
            .as_ref()
            .is_some_and(|m| !m.is_empty() && now_micros >= m.retry_at)
        {
            self.drain_mux_to_owner(now_micros);
            if self.requires_reconnect() {
                return None;
            }
        }

        // 3. Paced user data (Aligned/Packed, Swift sources/repairs/retransmits, or Direct frames).
        if !self.pacer.can_send(now_micros) {
            return None;
        }

        let probe = |(bytes, order)| {
            (
                OutboundWireFrame {
                    bytes,
                    strong_control: true,
                },
                order,
            )
        };
        let (frame, order) = if self.probe_turn && !self.probe_out.is_empty() {
            self.probe_out.pop_front().map(probe)
        } else {
            match self.poll_user_frame(now_micros) {
                None if self.requires_reconnect() => return None,
                None => self.probe_out.pop_front().map(probe),
                frame => frame,
            }
        }?;
        // Only test traffic among paced frames uses strong control protection.
        self.probe_turn = !frame.strong_control;
        if frame.strong_control {
            self.pending_probes = self.pending_probes.saturating_sub(1);
        }
        self.pacer
            .charge(now_micros, self.pacer_wire_bytes(frame.bytes.len()));
        self.metrics.wire_tx_packets = self.metrics.wire_tx_packets.saturating_add(1);
        self.metrics.wire_tx_bytes = self
            .metrics
            .wire_tx_bytes
            .saturating_add(frame.bytes.len() as u64);
        Some((frame, order))
    }

    fn poll_user_frame(&mut self, now_micros: u64) -> Option<(OutboundWireFrame, DeliveryOrder)> {
        if let Some(owner) = &mut self.record_owner {
            let need = owner.max_packet_bytes().max(256);
            if self.record_scratch.len() < need {
                self.record_scratch.resize(need, 0);
            }
            let now = Duration::from_micros(now_micros);
            if let Some(n) = owner
                .poll_data(now, &mut self.record_scratch[..need])
                .ok()?
            {
                let mut frame = Vec::with_capacity(5 + n);
                frame.push(TAG_RECORD_EPOCH_DATA);
                frame.extend_from_slice(&self.record_epoch.to_be_bytes());
                frame.extend_from_slice(&self.record_scratch[..n]);
                return Some((
                    OutboundWireFrame {
                        bytes: frame,
                        strong_control: false,
                    },
                    DeliveryOrder::Fence,
                ));
            }
        }

        if let Some(sender) = &mut self.swift_sender {
            let seed = self.swift_seed;
            if let Ok(true) = sender.poll(now_micros, seed, &mut self.swift_scratch) {
                self.swift_seed = self.swift_seed.wrapping_add(1).max(1);
                let mut frame = record_frame(
                    TAG_SWIFT_DATA,
                    self.record_epoch,
                    8 + self.swift_scratch.len(),
                );
                frame.extend_from_slice(&seed.to_be_bytes());
                frame.extend_from_slice(&self.swift_scratch);
                return Some((
                    OutboundWireFrame {
                        bytes: frame,
                        strong_control: false,
                    },
                    DeliveryOrder::Fence,
                ));
            }
        }

        self.direct_out
            .pop_front()
            .map(|(bytes, order, extra_slots)| {
                self.direct_extra_slots -= extra_slots;
                (
                    OutboundWireFrame {
                        bytes,
                        strong_control: false,
                    },
                    order,
                )
            })
    }

    /// Returns `true` when [`Self::poll_outbound`] has at least one ready frame right now.
    pub fn has_immediate_outbound(&self, now_micros: u64) -> bool {
        if self.has_control_outbound() {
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
        if self
            .mux_scheduler
            .as_ref()
            .is_some_and(|m| !m.is_empty() && now_micros >= m.retry_at)
        {
            return true;
        }
        if !self.direct_out.is_empty() || !self.probe_out.is_empty() {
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
        if let Some(mux) = &self.mux_scheduler
            && !mux.is_empty()
            && mux.retry_at > now_micros
        {
            consider(mux.retry_at);
        }
        if let Some(at) = self.pair.deadline(now_micros) {
            consider(at);
        }
        if let Some(at) = self.switch_deadline(now_micros) {
            consider(at);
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
        self.expire_switch(now_micros);
        if self.requires_reconnect() || payload.is_empty() {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        self.last_rx_micros = now_micros;
        self.metrics.wire_rx_packets = self.metrics.wire_rx_packets.saturating_add(1);
        self.metrics.wire_rx_bytes = self
            .metrics
            .wire_rx_bytes
            .saturating_add(payload.len() as u64);

        self.dispatch_payload(
            now_micros,
            payload,
            strongly_authenticated,
            delivered_packets,
            events,
        );
        // Authenticated data can overtake COMMIT_ACK. Release only after installation,
        // without counting wire bytes twice or replaying management.
        if !self.switching() && !self.requires_reconnect() {
            while let Some((bytes, strong)) = self.early_records.pop_front() {
                self.dispatch_payload(now_micros, &bytes, strong, delivered_packets, events);
            }
        }
    }

    fn dispatch_payload(
        &mut self,
        now_micros: u64,
        payload: &[u8],
        strongly_authenticated: bool,
        delivered_packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<HubPipelineEvent>,
    ) {
        let Some(prof) = self.negotiated else {
            // Legacy v0.3.0 client: raw packet directly.
            self.metrics.rx_packets = self.metrics.rx_packets.saturating_add(1);
            self.metrics.rx_bytes = self.metrics.rx_bytes.saturating_add(payload.len() as u64);
            delivered_packets.push(payload.to_vec());
            return;
        };

        let mut tag = payload[0];
        let mut body = &payload[1..];
        let extended = tag & EPOCH_FLAG != 0;
        if extended {
            tag &= !EPOCH_FLAG;
        }
        let simple = matches!(
            tag,
            TAG_DIRECT_RAW | TAG_DIRECT_LZ4 | TAG_DIRECT_FRAG | TAG_SWIFT_DATA | TAG_SWIFT_FEEDBACK
        );
        let records = matches!(tag, TAG_RECORD_EPOCH_DATA | TAG_RECORD_EPOCH_FEEDBACK);
        if extended && !simple {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
        if extended || records {
            let Some((encoded, rest)) = body.split_first_chunk::<4>() else {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                return;
            };
            let epoch = u32::from_be_bytes(*encoded);
            if epoch != self.record_epoch {
                if self.awaiting_commit_ack(epoch)
                    && self.early_records.len() < 64
                    && payload.len() <= MAX_HUB_INNER_PACKET + 64
                {
                    self.early_records
                        .push_back((payload.to_vec(), strongly_authenticated));
                } else {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                }
                return;
            }
            if extended {
                body = rest;
            }
        }
        if (simple && extended != (self.record_epoch > 1))
            || (matches!(tag, TAG_DIRECT_RAW | TAG_DIRECT_LZ4 | TAG_DIRECT_FRAG)
                && prof.mode != HubDataPlaneMode::Direct)
            || (matches!(tag, TAG_SWIFT_DATA | TAG_SWIFT_FEEDBACK) && self.swift_receiver.is_none())
        {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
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
                let Some(receiver) = self.swift_receiver.as_mut() else {
                    self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                    return;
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
                let rec_body = &body[4..];
                let now = Duration::from_micros(now_micros);
                let before = delivered_packets.len();
                let recv_ch = self.local_rx_channels();
                let handled = self.record_owner.as_mut().is_some_and(|owner| {
                    owner.receive_authenticated(rec_body, now, recv_ch, delivered_packets)
                });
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

    fn install_rate_budgets_local(&mut self, now_micros: u64, prof: HubNegotiatedProfile) {
        self.negotiated = Some(prof);
        (
            self.metrics.rate_budget_bps,
            self.metrics.receive_rate_budget_bps,
        ) = self.local_rates(prof);
        self.refresh_pacing_limit(now_micros, false);
    }

    fn local_rates(&self, prof: HubNegotiatedProfile) -> (u64, u64) {
        if self.is_client {
            (prof.rate_budget_bps, prof.receive_rate_budget_bps)
        } else {
            (prof.receive_rate_budget_bps, prof.rate_budget_bps)
        }
    }

    fn refresh_pacing_limit(&mut self, now: u64, reset: bool) {
        // The negotiated profile uses client orientation. Metrics already
        // contain the local sending direction on either side of the tunnel.
        let ceiling = match (self.metrics.rate_budget_bps, self.drain_limit_bps) {
            (0, b) | (b, 0) => b,
            (a, b) => a.min(b),
        };
        let mut rate = ceiling;
        if let Some(policy) = &mut self.pacing {
            if reset {
                *policy = l2tunnel_swift::pacing::Controller::new(now, ceiling);
            } else {
                policy.set_ceiling(now, ceiling);
            }
            rate = policy.observation().effective_bps;
        }
        if rate != self.pacer.rate_bps {
            self.pacer.set_rate(rate, now);
        }
    }

    pub(super) fn enable_raw_recovery(&mut self) {
        self.raw_recovery = true;
        if let Some(sender) = &mut self.swift_sender {
            sender.enable_raw_recovery();
        }
    }

    fn install_staged_epoch(&mut self, now_micros: u64, next_epoch: u32, staged: StagedEpochState) {
        self.record_epoch = next_epoch;
        self.swift_sender = staged.swift_sender;
        if self.raw_recovery {
            self.enable_raw_recovery();
        }
        self.swift_receiver = staged.swift_receiver;
        self.record_owner = staged.record_owner;
        self.mux_scheduler = staged.mux_scheduler;
        self.negotiated = Some(staged.profile);
        self.metrics.fec_numerator = staged.profile.fec_numerator;
        self.metrics.fec_denominator = staged.profile.fec_denominator;
        self.metrics.tx_mux_channels = staged.profile.tx_mux_channels;
        self.metrics.rx_mux_channels = staged.profile.rx_mux_channels;
        self.metrics.record_epoch = next_epoch;
        self.adaptive_fec = adaptive_fec(now_micros, self.negotiated, self.swift_sender.as_ref());
        if staged.profile.capabilities & capabilities::L2CR_CREDIT == 0 {
            self.drain_limit_bps = 0;
        }
        self.install_rate_budgets_local(now_micros, staged.profile);
        self.refresh_pacing_limit(now_micros, true);
    }

    fn pacer_wire_bytes(&self, frame_len: usize) -> usize {
        let overhead = self.negotiated.map_or(0, |prof| {
            usize::from(prof.path_mtu.saturating_sub(prof.max_datagram_payload)).min(128)
        });
        frame_len.saturating_add(overhead)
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

    fn install_tuning_local(&mut self, now_micros: u64, prof: HubNegotiatedProfile) {
        let previous = self.negotiated;
        self.metrics.fec_numerator = prof.fec_numerator;
        self.metrics.fec_denominator = prof.fec_denominator;
        self.metrics.device_mtu = prof.device_mtu;
        self.metrics.path_mtu = prof.path_mtu;
        self.install_rate_budgets_local(now_micros, prof);
        if previous.is_some_and(|p| {
            (p.fec_numerator, p.fec_denominator) == (prof.fec_numerator, prof.fec_denominator)
        }) {
            return;
        }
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
        self.adaptive_fec = adaptive_fec(now_micros, self.negotiated, self.swift_sender.as_ref());
    }

    /// Current queued outbound frame slots in `Direct` mode.
    pub fn direct_out_len(&self) -> usize {
        self.direct_out.len() + self.direct_extra_slots
    }

    /// True if at least one authenticated control or keepalive frame is queued.
    pub fn has_control_outbound(&self) -> bool {
        !self.ctrl_out.is_empty() || self.pending_update.as_ref().is_some_and(|u| !u.sent)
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

    // A retained sender can owe a full wire packet to the pacer before
    // the next fragment even reaches the transport. At most one paced
    // probe can alternate with it. Budgets are local-direction metrics.
    fn fragment_allowance_micros(&self) -> u64 {
        let rate = self.metrics.receive_rate_budget_bps;
        if rate == 0 || self.bundle == bundle_order::TransportOrder::Unbundled {
            return 0;
        }
        self.negotiated.map_or(0, |p| {
            (2 * u64::from(p.path_mtu) * 8_000_000).div_ceil(rate)
        })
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
        // Apply the final assembled-size bound before reserving an entry
        // or retaining another part, including during a retained outage.
        if data.len() > MAX_HUB_INNER_PACKET + 32 {
            self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
            return;
        }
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
        let allowance = self.fragment_allowance_micros();
        let entry = self
            .reassembly
            .entry(msg_id)
            .or_insert_with(|| ReassemblyEntry {
                created_micros: now_micros,
                advanced_micros: now_micros,
                allowance_micros: 0,
                bytes: 0,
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
            if data.len() > (MAX_HUB_INNER_PACKET + 32).saturating_sub(entry.bytes) {
                self.metrics.rx_drops = self.metrics.rx_drops.saturating_add(1);
                return;
            }
            entry.bytes += data.len();
            entry.advanced_micros = now_micros;
            entry.allowance_micros = allowance;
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
                    self.drain_limit_bps = drain_bps;
                    self.refresh_pacing_limit(now_micros, false);
                }
            }
            msg @ (HubControlMsg::LiveTuneRequest { .. }
            | HubControlMsg::LiveTuneAck { .. }
            | HubControlMsg::RateBudgetRequest { .. }
            | HubControlMsg::RateBudgetAck { .. }) => {
                self.handle_update(now_micros, msg, events);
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
            HubControlMsg::Paired(frame) => self.receive_pair(now_micros, frame),
            msg @ (HubControlMsg::RecordSwitchPrepare { .. }
            | HubControlMsg::RecordSwitchReady { .. }
            | HubControlMsg::RecordSwitchCommit { .. }
            | HubControlMsg::RecordSwitchCommitAck { .. }) => {
                self.handle_switch(now_micros, msg, events);
            }
        }
    }

    fn maintenance_tick(&mut self, now_micros: u64) {
        // Expire stale direct-mode reassembly entries.
        if !self.reassembly.is_empty() {
            let before = self.reassembly.len();
            // Consumed fragments have already left the scheduler's repair
            // window. The next ordered part can wait through a retained TLS
            // outage. Only a new fragment buys another bounded interval.
            let retained = self.bundle != bundle_order::TransportOrder::Unbundled;
            let allowance = self.fragment_allowance_micros();
            self.reassembly.retain(|_, e| {
                if retained {
                    // A rate change cannot revoke time already allowed.
                    e.allowance_micros = e.allowance_micros.max(allowance);
                    now_micros.saturating_sub(e.advanced_micros)
                        < crate::bundle::RETAIN_MICROS
                            + REASSEMBLY_TIMEOUT_MICROS
                            + e.allowance_micros
                } else {
                    now_micros.saturating_sub(e.created_micros) < REASSEMBLY_TIMEOUT_MICROS
                }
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

        if let (Some(policy), Some(sender)) = (&mut self.pacing, &self.swift_sender)
            && policy.due(now_micros)
        {
            let mut sample = l2tunnel_swift::pacing::Sample::default();
            sample.add(&sender.observation());
            if let Some(rate) = policy.update(now_micros, sample) {
                self.pacer.set_rate(rate, now_micros);
            }
        }
        if let (Some(policy), Some(sender)) = (&mut self.adaptive_fec, &mut self.swift_sender) {
            policy.update(now_micros, sender);
        }
    }

    /// Unused helper accessor for layer.
    pub const fn layer(&self) -> PacketLayer {
        self.layer
    }
}

fn swift_packet_bound(device_mtu: u16) -> usize {
    usize::from(device_mtu.max(1518))
        .saturating_add(64)
        .min(MAX_HUB_INNER_PACKET)
}

fn swift_config_for(prof: &HubNegotiatedProfile, epoch: u32) -> io::Result<SwiftConfig> {
    // Reserve 9 bytes inside outer max_datagram_payload for TAG_SWIFT_DATA(1) + seed(8).
    let datagram_bytes = usize::from(prof.max_datagram_payload)
        .saturating_sub(9 + epoch_overhead(epoch))
        .clamp(256, 8900);
    // Reserve once so an MTU change cannot discard queued bytes or invalidate
    // a partial packet at the receiver. Admission follows the confirmed MTU.
    let max_packet = if prof.capabilities & capabilities::SWIFT_DEVICE_MTU != 0 {
        swift_packet_bound(l2tunnel_hub::MAX_HUB_DEVICE_MTU) + 1 // optional LZ4 tag
    } else {
        swift_packet_bound(prof.device_mtu)
    };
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
        let scfg = swift_config_for(prof, epoch)?;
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
    let mux_scheduler = Some(LogicalMuxScheduler::new(
        layer,
        local_tx_ch,
        prof.mux_mapping,
    )?);
    Ok(StagedEpochState {
        profile: *prof,
        swift_sender,
        swift_receiver,
        record_owner,
        mux_scheduler,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_tuning_preserves_linux_buffer_policy() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        for stream in [&client, &server] {
            let socket = socket2::SockRef::from(stream);
            let recv = socket.recv_buffer_size()?;
            let send = socket.send_buffer_size()?;

            tune_tcp_stream(stream);

            assert!(stream.nodelay()?);
            assert_eq!(socket.recv_buffer_size()?, recv);
            assert_eq!(socket.send_buffer_size()?, send);
        }
        Ok(())
    }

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
    fn oversized_fragments_neither_evict_nor_refresh_partial_packets() -> io::Result<()> {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::RawPacket);
        offer.preferred_mode = HubDataPlaneMode::Direct;
        let profile = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::RawPacket,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;
        assert_eq!(profile.mode, HubDataPlaneMode::Direct);
        let mut receiver = HubSessionPipeline::new(PacketLayer::Ip, Some(profile), 0)?;
        let mut delivered = Vec::new();
        let mut body = vec![0; FRAG_HEADER_BYTES + 1];
        body[5] = 2;
        let capacity = u8::try_from(MAX_REASSEMBLY_ENTRIES).map_err(io::Error::other)?;
        for id in 0..capacity {
            body[3] = id;
            receiver.handle_fragment(1001 + u64::from(id), &body, &mut delivered);
        }
        body[3] = capacity;
        body.resize(FRAG_HEADER_BYTES + MAX_HUB_INNER_PACKET + 33, 0);
        receiver.handle_fragment(2000, &body, &mut delivered);
        assert!(!receiver.reassembly.contains_key(&u32::from(capacity)));
        body[3] = 0;
        body[4] = 1;
        body.pop();
        receiver.handle_fragment(3000, &body, &mut delivered);
        let first = receiver
            .reassembly
            .get(&0)
            .ok_or_else(|| io::Error::other("evicted"))?;
        assert_eq!(
            (first.received, first.bytes, first.created_micros),
            (1, 1, 1001)
        );
        assert_eq!(receiver.metrics().rx_drops, 2);
        body.truncate(FRAG_HEADER_BYTES + 1);
        receiver.handle_fragment(4000, &body, &mut delivered);
        assert_eq!(delivered, [vec![0, 0]]);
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
        a.apply_live_tune(3000, 7, 0, 8, HubCompression::Lz4, 9000, 1280, 100_000_000)?;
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
    fn pacing_retains_directional_and_credit_limits_on_live_updates() -> io::Result<()> {
        let offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
        let mut profile = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;
        profile.capabilities |= capabilities::L2CR_CREDIT;
        profile.rate_budget_bps = 20_000_000;
        profile.receive_rate_budget_bps = 60_000_000;
        for client in [true, false] {
            let mut p =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, client, 0)?;
            p.pacing = Some(l2tunnel_swift::pacing::Controller::new(0, p.pacer.rate_bps));
            p.handle_control_msg(
                10,
                HubControlMsg::CreditUpdate {
                    window_bytes: 4096,
                    drain_bps: 40_000_000,
                },
                &mut Vec::new(),
            );
            let expected = if client { 20_000_000 } else { 40_000_000 };
            assert_eq!(p.pacer.rate_bps, expected);
            let mut updated = profile;
            updated.receive_rate_budget_bps = 100_000_000;
            p.install_rate_budgets_local(20, updated);
            assert_eq!(p.pacer.rate_bps, expected);
            let mut changed = updated;
            changed.receive_rate_budget_bps = 8_000_000;
            p.install_rate_budgets_local(30, changed);
            assert_eq!(
                p.pacer.rate_bps,
                if client { 20_000_000 } else { 8_000_000 }
            );
            assert!(p.pacer.tokens_bytes <= p.pacer.burst_bytes);
        }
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

    #[test]
    fn raw_flight_follows_new_hub_epoch_without_enabling_proportional_fec() -> io::Result<()> {
        let offer = HubClientOffer::for_carrier(ActiveCarrier::RawPacket);
        let mut profile = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::RawPacket,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;
        profile.mode = HubDataPlaneMode::SwiftArq;
        let mut tx =
            HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, false, 0)?;
        assert!(
            tx.swift_observation()
                .is_some_and(|s| s.flight_limit.is_none())
        );
        tx.enable_raw_recovery();
        let next = build_epoch_state(PacketLayer::Ip, &profile, 2, false)?;
        tx.install_staged_epoch(10, 2, next);
        let state = tx
            .swift_observation()
            .ok_or_else(|| io::Error::other("no Swift sender"))?;
        assert_eq!(state.flight_limit, Some(1024));
        assert_eq!(state.repair_ratio.0, 0);
        assert!(state.adaptation.is_none());
        Ok(())
    }

    #[test]
    fn adaptive_fec_climbs_monotonically_under_heavy_loss_and_steps_down_when_clean()
    -> io::Result<()> {
        let above = |a: (u16, u16), b: (u16, u16)| {
            u32::from(a.0) * u32::from(b.1) > u32::from(b.0) * u32::from(a.1)
        };
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::RawPacket);
        offer.fec_numerator = 1;
        offer.fec_denominator = 4;
        offer.device_mtu = 1400;
        offer.path_mtu = 1400;
        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::RawPacket,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;

        let mut tx = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(neg), 0, false, 0)?;
        let mut rx = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(neg), 0, true, 0)?;

        let mut disabled = neg;
        disabled.capabilities &= !capabilities::ADAPTIVE_FEC;
        assert!(adaptive_fec(0, Some(disabled), tx.swift_sender.as_ref()).is_none());
        let arq = HubNegotiatedProfile {
            mode: HubDataPlaneMode::SwiftArq,
            ..neg
        };
        assert!(adaptive_fec(0, Some(arq), tx.swift_sender.as_ref()).is_none());

        // Phase 1: sustained ~40% forward loss for 3 seconds must climb well past 1/2
        // (fixing both the 1/2 ceiling and the inverted downstep oscillation).
        let payload = vec![0x5Au8; 1350];
        let mut rx_pkts = Vec::new();
        let mut evs = Vec::new();
        let mut drop_seq = 0u64;
        let mut peak_ratio = (1u16, 4u16);
        let mut min_ratio_after_climb = (3u16, 2u16);
        let mut climbed_past_half = false;
        let mut clock = 0u64;
        for step in 0u64..1500 {
            clock = step * 2_000;
            for _ in 0..4 {
                let _ = tx.enqueue_inner_packet(clock, &payload);
            }
            while let Some(frame) = tx.poll_outbound(clock) {
                drop_seq = drop_seq.wrapping_add(1);
                // Deterministic 40% loss: drop 2 out of every 5 data datagrams.
                if !frame.strong_control && (drop_seq.is_multiple_of(5) || drop_seq % 5 == 2) {
                    continue;
                }
                rx.on_wire_payload(clock, &frame.bytes, true, &mut rx_pkts, &mut evs);
            }
            while let Some(fb) = rx.poll_outbound(clock) {
                tx.on_wire_payload(clock, &fb.bytes, true, &mut Vec::new(), &mut evs);
            }
            let cur = (tx.metrics().fec_numerator, tx.metrics().fec_denominator);
            if above(cur, peak_ratio) {
                peak_ratio = cur;
            }
            if above(cur, (1, 2)) {
                climbed_past_half = true;
            }
            if climbed_past_half && above(min_ratio_after_climb, cur) {
                min_ratio_after_climb = cur;
            }
        }
        assert!(
            !above((2, 3), peak_ratio),
            "expected adaptive FEC to climb to >= 2/3 under 40% loss, peak was {}/{}",
            peak_ratio.0,
            peak_ratio.1
        );
        assert!(
            !above((2, 3), min_ratio_after_climb),
            "adaptive FEC oscillated back down under 40% loss to {}/{}",
            min_ratio_after_climb.0,
            min_ratio_after_climb.1
        );

        // A control update unrelated to repairs must preserve the learned ratio.
        let observed = tx
            .swift_observation()
            .and_then(|s| s.adaptation)
            .ok_or_else(|| io::Error::other("missing local policy"))?;
        assert!(observed.sources > 0);
        let active = (tx.metrics().fec_numerator, tx.metrics().fec_denominator);
        let tuned = tx.tune_target(
            neg.fec_numerator,
            neg.fec_denominator,
            neg.compression,
            1390,
            neg.path_mtu,
            neg.rate_budget_bps,
        )?;
        tx.install_tuning_local(clock, tuned);
        assert_eq!(tx.metrics().device_mtu, 1390);
        assert_eq!(
            (tx.metrics().fec_numerator, tx.metrics().fec_denominator),
            active
        );

        // Phase 2: once loss clears to 0%, adaptive FEC must step down cleanly back to 1/4 floor.
        for step in 1u64..20_000 {
            clock += 2_000;
            for _ in 0..4 {
                let _ = tx.enqueue_inner_packet(clock, &payload);
            }
            while let Some(frame) = tx.poll_outbound(clock) {
                rx.on_wire_payload(clock, &frame.bytes, true, &mut rx_pkts, &mut evs);
            }
            while let Some(fb) = rx.poll_outbound(clock) {
                tx.on_wire_payload(clock, &fb.bytes, true, &mut Vec::new(), &mut evs);
            }
            if step > 50 && (tx.metrics().fec_numerator, tx.metrics().fec_denominator) == (1, 4) {
                break;
            }
        }
        assert_eq!(
            (tx.metrics().fec_numerator, tx.metrics().fec_denominator),
            (1, 4),
            "adaptive FEC failed to step back down to baseline floor when path cleared"
        );
        let changed = tx.tune_target(
            1,
            3,
            neg.compression,
            1390,
            neg.path_mtu,
            neg.rate_budget_bps,
        )?;
        tx.install_tuning_local(clock, changed);
        tx.maintenance_tick(clock + 250_000);
        // Retuning clears every observation and restores the initial
        // eight-window threshold, including after earlier reversals.
        assert_eq!(
            tx.swift_observation().and_then(|s| s.adaptation),
            Some(l2tunnel_swift::FecObservation {
                downstep_threshold: 8,
                ..Default::default()
            })
        );
        assert_eq!(
            (tx.metrics().fec_numerator, tx.metrics().fec_denominator),
            (1, 3)
        );
        Ok(())
    }

    #[test]
    fn rate_pacer_bounds_microbursts_and_accounts_for_outer_overhead() -> io::Result<()> {
        // At 100 Mbps, two milliseconds permit a burst of 25,000 bytes.
        assert_eq!(RatePacer::burst_for(100_000_000), 25_000.0);
        assert_eq!(RatePacer::burst_for(10_000_000), 8_192.0);
        assert_eq!(RatePacer::burst_for(1_000_000_000), 250_000.0);

        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::RawPacket);
        offer.device_mtu = 1400;
        offer.path_mtu = 1400;
        offer.rate_budget_bps = 100_000_000;
        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::RawPacket,
            None,
        )
        .ok_or_else(|| io::Error::other("negotiation failed"))?;
        let pipe = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(neg), 0, false, 0)?;
        // RawPacket path_mtu(1400) - max_datagram_payload(1312) = 88 bytes outer overhead.
        assert_eq!(pipe.pacer_wire_bytes(1312), 1400);
        Ok(())
    }
}
