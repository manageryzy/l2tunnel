//! Versioned, backward-compatible Hub v2 client capability offer (`L2HC`) and
//! server-authoritative negotiated transport profile (`L2HP`).
//!
//! Legacy `v0.3.0` clients send no `L2HC` offer in Noise M1 and receive a pure
//! `AssignedDebugInfo` in Noise M2 (`negotiated = None`), keeping 100% wire
//! compatibility. Upgraded clients append `HubClientOffer` to M1 and receive
//! `HubNegotiatedProfile` authenticated inside M2 (`policy_digest = SHA256(M2)`),
//! unlocking QUIC `DATAGRAM` + BBR, per-peer Swift ARQ/SIMD-FEC, inner
//! fragmentation/jumbo MTU, LZ4 compression, single-AEAD TLS/QUIC fast path,
//! `L2CR` session credit/rate budgets, keepalives, and in-band `HubControl`.

use crate::{ActiveCarrier, HubError};

/// Wire magic for client capability offer carried encrypted in Noise M1.
pub const HUB_CLIENT_OFFER_MAGIC: [u8; 4] = *b"L2HC";
/// Wire version for [`HubClientOffer`] v1 (legacy 36-byte fixed layout).
pub const HUB_CLIENT_OFFER_VERSION: u8 = 1;
/// Exact encoded byte length of [`HubClientOffer`] v1.
pub const HUB_CLIENT_OFFER_BYTES: usize = 36;
/// Wire version for [`HubClientOffer`] v2 (52-byte layout with authenticated UTC timestamp & salt).
pub const HUB_CLIENT_OFFER_VERSION_V2: u8 = 2;
/// Exact encoded byte length of [`HubClientOffer`] v2.
pub const HUB_CLIENT_OFFER_V2_BYTES: usize = 52;

/// Wire magic for server-authoritative negotiated profile appended in Noise M2.
pub const HUB_NEGOTIATED_PROFILE_MAGIC: [u8; 4] = *b"L2HP";
/// Wire version for [`HubNegotiatedProfile`].
pub const HUB_NEGOTIATED_PROFILE_VERSION: u8 = 1;
/// Exact encoded byte length of [`HubNegotiatedProfile`].
pub const HUB_NEGOTIATED_PROFILE_BYTES: usize = 40;

/// Minimum allowed inner/path MTU in bytes.
pub const MIN_HUB_MTU: u16 = 576;
/// Maximum allowed inner device MTU in bytes (jumbo frame support).
pub const MAX_HUB_DEVICE_MTU: u16 = 9000;
/// Maximum allowed outer path MTU in bytes.
pub const MAX_HUB_PATH_MTU: u16 = 9000;
/// Maximum allowed FEC denominator.
pub const MAX_HUB_FEC_DENOMINATOR: u16 = 256;
/// Maximum allowed rate budget in bits/s (`10 Gbit/s`).
pub const MAX_HUB_RATE_BUDGET_BPS: u64 = 10_000_000_000;
/// Maximum per-direction logical MUX channels in a Hub session (distinct from outer connections).
pub const MAX_HUB_MUX_CHANNELS: u8 = 16;
/// Maximum simultaneous authenticated outer connections (lanes) for one paired logical Hub peer.
pub const MAX_HUB_LANES_PER_PEER: u8 = 2;

/// Bitmask constants for Hub v2 negotiated transport capabilities.
pub mod capabilities {
    /// Use RFC 9221 QUIC `DATAGRAM` frames for tunnel payloads instead of the reliable control stream.
    pub const QUIC_DATAGRAM: u32 = 1 << 0;
    /// Support inner packet fragmentation/reassembly (`device_mtu > path_mtu`, up to 9000 B).
    pub const INNER_FRAGMENTATION: u32 = 1 << 1;
    /// Support per-peer `l2tunnel-swift` packed-stream ARQ & SIMD GF(2^8) Reed-Solomon FEC.
    pub const SWIFT_ENGINE: u32 = 1 << 2;
    /// Support skipping redundant inner Noise AEAD when outer TLS 1.3 / QUIC already provides AEAD.
    pub const OUTER_AEAD_ONLY: u32 = 1 << 3;
    /// Support optional LZ4 payload compression.
    pub const LZ4_COMPRESSION: u32 = 1 << 4;
    /// Support authenticated in-band `HubControl` (keepalive/RTT, live tuning, meters, tunnel test, cover switch, rekey).
    pub const INBAND_CONTROL: u32 = 1 << 5;
    /// Legacy bit for decoding credit hints. The runtime has no full credit producer.
    pub const L2CR_CREDIT: u32 = 1 << 6;
    /// Support adaptive loss-driven FEC ratio scaling on Swift sessions.
    pub const ADAPTIVE_FEC: u32 = 1 << 7;
    /// Support coalesced batched framing on reliable stream carriers (`tcp`, legacy `quic`).
    pub const COALESCED_STREAM: u32 = 1 << 8;
    /// Support Compact v3 protection suites (`Aes128Ccm4`, `ChaCha20Crc32c`, `HmacSha256`).
    pub const COMPACT_SUITES: u32 = 1 << 9;
    /// Support transitioning an authenticated Hub TCP/TLS 4-tuple into an unreliable raw TCP
    /// capsule (`CAP_NET_RAW` + `SO_ATTACH_FILTER`, inner Noise AEAD) with automatic kernel
    /// TCP/TLS fallback when either peer is unprivileged.
    pub const TCP_RAW_CAPSULE: u32 = 1 << 10;
    /// Support authenticated UTC timestamp replay protection inside Noise M1 (`L2HC` v2).
    pub const REPLAY_TIMESTAMP: u32 = 1 << 11;
    /// Support opt-in paired half-duplex outer connections (2 authenticated outer flows for 1 peer).
    pub const PAIRED_LANES: u32 = 1 << 12;
    /// Support independent live send and receive wire rate budgets (`RateBudgetRequest`/`Ack`).
    pub const ASYMMETRIC_RATE_BUDGET: u32 = 1 << 13;
    /// Support per-direction logical MUX channel layouts and live cataloged record-family switching.
    pub const LOGICAL_MUX_CATALOG: u32 = 1 << 14;

    /// LiveTune preserves an independent receive rate when the send rate is unchanged.
    pub const DIRECTIONAL_TUNING: u32 = 1 << 15;

    /// Direct/Swift data and Swift feedback bind to the negotiated record epoch
    /// after switching. The initial record wire format remains unchanged.
    pub const RECORD_EPOCH_FRAMING: u32 = 1 << 16;

    /// Swift receivers reserve space for any permitted Hub device MTU.
    pub const SWIFT_DEVICE_MTU: u32 = 1 << 17;

    /// Both authenticated lanes share a single commit decision for profile changes.
    pub const ATOMIC_PAIR: u32 = 1 << 18;

    /// All capabilities supported by this Hub v2 release.
    pub const ALL: u32 = QUIC_DATAGRAM
        | INNER_FRAGMENTATION
        | SWIFT_ENGINE
        | OUTER_AEAD_ONLY
        | LZ4_COMPRESSION
        | INBAND_CONTROL
        | ADAPTIVE_FEC
        | COALESCED_STREAM
        | COMPACT_SUITES
        | TCP_RAW_CAPSULE
        | REPLAY_TIMESTAMP
        | PAIRED_LANES
        | ASYMMETRIC_RATE_BUDGET
        | LOGICAL_MUX_CATALOG
        | DIRECTIONAL_TUNING
        | RECORD_EPOCH_FRAMING
        | SWIFT_DEVICE_MTU
        | ATOMIC_PAIR;
}

/// Authenticated outer-connection lane role for one Hub peer.
///
/// Ordinary single-connection peers use [`Self::FullDuplex`] (lane 0), preserving atomic
/// reconnect/replacement. Opt-in paired peers bind two authenticated outer connections to
/// one logical peer identity: [`Self::PairedUplink`] (lane 0: primary control + client->hub
/// data) and [`Self::PairedDownlink`] (lane 1: hub->client data).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum HubLaneRole {
    /// Single outer connection carrying bidirectional data and in-band control (default).
    #[default]
    FullDuplex = 0,
    /// Opt-in paired primary outer connection carrying in-band control and client->hub data (lane 0).
    PairedUplink = 1,
    /// Opt-in paired secondary outer connection carrying hub->client data (lane 1).
    PairedDownlink = 2,
}

impl HubLaneRole {
    /// Decode wire tag byte.
    pub fn from_wire(byte: u8) -> Result<Self, HubError> {
        match byte {
            0 => Ok(Self::FullDuplex),
            1 => Ok(Self::PairedUplink),
            2 => Ok(Self::PairedDownlink),
            _ => Err(HubError::MalformedMetadata),
        }
    }

    /// Canonical CLI/API string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullDuplex => "full-duplex",
            Self::PairedUplink => "paired-uplink",
            Self::PairedDownlink => "paired-downlink",
        }
    }

    /// Parse canonical CLI/API string label.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full-duplex" | "full" | "single" => Ok(Self::FullDuplex),
            "paired-uplink" | "uplink" | "primary" => Ok(Self::PairedUplink),
            "paired-downlink" | "downlink" | "secondary" => Ok(Self::PairedDownlink),
            _ => Err(HubError::InvalidConfig),
        }
    }

    /// Numeric lane slot owned by this role (`0` for primary/full-duplex, `1` for paired downlink).
    pub const fn lane_id(self) -> crate::HubLaneId {
        match self {
            Self::FullDuplex | Self::PairedUplink => crate::HubLaneId::PRIMARY,
            Self::PairedDownlink => crate::HubLaneId::SECONDARY,
        }
    }

    /// Whether this role participates in opt-in two-connection peer pairing.
    pub const fn is_paired(self) -> bool {
        matches!(self, Self::PairedUplink | Self::PairedDownlink)
    }

    /// Whether this outer connection is the peer's primary in-band control lane.
    pub const fn carries_control(self) -> bool {
        matches!(self, Self::FullDuplex | Self::PairedUplink)
    }

    /// Whether this outer connection carries client->hub payload data.
    pub const fn carries_uplink_data(self) -> bool {
        matches!(self, Self::FullDuplex | Self::PairedUplink)
    }

    /// Whether this outer connection carries hub->client payload data.
    pub const fn carries_downlink_data(self) -> bool {
        matches!(self, Self::FullDuplex | Self::PairedDownlink)
    }
}

/// Flow-to-logical-MUX-channel mapping policy (distinct from outer carrier lanes).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum HubMuxMapping {
    /// Deterministic CRC32 normalized-tuple hash into `0..channels`.
    #[default]
    Crc32 = 0,
    /// Connection round-robin assignment across logical MUX channels.
    ConnectionRoundRobin = 1,
}

impl HubMuxMapping {
    /// Decode wire tag byte.
    pub fn from_wire(byte: u8) -> Result<Self, HubError> {
        match byte {
            0 => Ok(Self::Crc32),
            1 => Ok(Self::ConnectionRoundRobin),
            _ => Err(HubError::MalformedMetadata),
        }
    }

    /// Canonical CLI/API string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crc32 => "crc32",
            Self::ConnectionRoundRobin => "connection-rr",
        }
    }

    /// Parse canonical CLI/API string label.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "crc32" | "hash" => Ok(Self::Crc32),
            "connection-rr" | "connection_round_robin" | "rr" => Ok(Self::ConnectionRoundRobin),
            _ => Err(HubError::InvalidConfig),
        }
    }
}

/// Policy controlling single-connection raw TCP capsule takeover on `--carrier tcp`.
///
/// Auto-upgrading a real kernel TCP/TLS 4-tuple to option-free raw TCP packets helps on
/// lossy direct L3 paths, but can conflict with strict stateful NAT/CGNAT paths.
/// Set `Off` in strict-TCP profiles to keep `--carrier tcp` on kernel TCP/TLS 1.3.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TcpRawCapsuleMode {
    /// Negotiate raw TCP capsule automatically when both peers have `CAP_NET_RAW` on Linux/Android IPv4.
    #[default]
    Auto,
    /// Require/enable raw TCP capsule when locally available (falls back only if peer declines).
    On,
    /// Disable raw TCP capsule; always remain on standard kernel TCP/TLS 1.3.
    Off,
}

impl TcpRawCapsuleMode {
    /// Canonical CLI/config string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// Parse canonical CLI/config string name.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "1" | "enabled" => Ok(Self::On),
            "off" | "false" | "0" | "disabled" => Ok(Self::Off),
            _ => Err(HubError::InvalidConfig),
        }
    }
}

/// Selected per-peer Hub data-plane engine mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum HubDataPlaneMode {
    /// Direct packet framing with optional fragmentation, compression, coalescing, and control.
    Direct = 0,
    /// `l2tunnel-swift` packed-stream selective-repeat ARQ (`repair_numerator = 0`).
    SwiftArq = 1,
    /// `l2tunnel-swift` packed-stream ARQ + SIMD GF(2^8) Reed-Solomon FEC (default for lossy/high-BDP datagrams).
    #[default]
    SwiftFec = 2,
    /// Common-style aligned-record endpoint (`l2tunnel-aligned::Endpoint`) with per-direction logical MUX + Cauchy FEC/ARQ.
    Aligned = 3,
    /// Common-style packed-record endpoint (`l2tunnel-aligned::packed::Endpoint`) with unit aggregation + per-direction logical MUX + Cauchy FEC/ARQ.
    Packed = 4,
}

impl HubDataPlaneMode {
    const fn allowed_by(self, caps: u32) -> bool {
        match self {
            Self::Direct => true,
            Self::SwiftArq | Self::SwiftFec => caps & capabilities::SWIFT_ENGINE != 0,
            Self::Aligned | Self::Packed => caps & capabilities::LOGICAL_MUX_CATALOG != 0,
        }
    }

    const fn allows_compression(self, compression: HubCompression, caps: u32) -> bool {
        match compression {
            HubCompression::None => true,
            HubCompression::Lz4 => {
                !matches!(self, Self::Aligned | Self::Packed)
                    && caps & capabilities::LZ4_COMPRESSION != 0
            }
        }
    }

    /// Decode wire tag byte.
    pub fn from_wire(byte: u8) -> Result<Self, HubError> {
        match byte {
            0 => Ok(Self::Direct),
            1 => Ok(Self::SwiftArq),
            2 => Ok(Self::SwiftFec),
            3 => Ok(Self::Aligned),
            4 => Ok(Self::Packed),
            _ => Err(HubError::MalformedMetadata),
        }
    }

    /// Canonical CLI/config string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::SwiftArq => "swift-arq",
            Self::SwiftFec => "swift-fec",
            Self::Aligned => "aligned",
            Self::Packed => "packed",
        }
    }

    /// Parse canonical CLI/config string name.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s {
            "direct" => Ok(Self::Direct),
            "swift-arq" | "arq" => Ok(Self::SwiftArq),
            "swift-fec" | "swift" | "fec" => Ok(Self::SwiftFec),
            "aligned" | "aligned-fec" => Ok(Self::Aligned),
            "packed" | "packed-fec" => Ok(Self::Packed),
            _ => Err(HubError::InvalidConfig),
        }
    }
}

/// Selected per-peer Hub data protection suite.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum HubProtectionSuite {
    /// Noise ChaCha20-Poly1305 (default for UDP / raw-packet).
    #[default]
    ChaCha20Poly1305 = 0,
    /// Rely directly on outer TLS 1.3 / QUIC AEAD (only valid on `TcpTls` / `Quic`).
    OuterTransportOnly = 1,
    /// Compact v3 AES-128-CCM-4 (8-byte overhead).
    Aes128Ccm4 = 2,
    /// Compact v3 ChaCha20 + CRC32C (8-byte overhead).
    ChaCha20Crc32c = 3,
    /// Integrity-only HMAC-SHA256 (no payload confidentiality).
    HmacSha256 = 4,
}

impl HubProtectionSuite {
    /// Decode wire tag byte.
    pub fn from_wire(byte: u8) -> Result<Self, HubError> {
        match byte {
            0 => Ok(Self::ChaCha20Poly1305),
            1 => Ok(Self::OuterTransportOnly),
            2 => Ok(Self::Aes128Ccm4),
            3 => Ok(Self::ChaCha20Crc32c),
            4 => Ok(Self::HmacSha256),
            _ => Err(HubError::MalformedMetadata),
        }
    }

    /// Canonical CLI/config string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::OuterTransportOnly => "outer-tls",
            Self::Aes128Ccm4 => "aes128-ccm4",
            Self::ChaCha20Crc32c => "chacha20-crc32c",
            Self::HmacSha256 => "hmac-sha256",
        }
    }

    /// Parse canonical CLI/config string name.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s {
            "chacha20-poly1305" | "aead" => Ok(Self::ChaCha20Poly1305),
            "outer-tls" | "outer" | "single-aead" => Ok(Self::OuterTransportOnly),
            "aes128-ccm4" | "aes-ccm" => Ok(Self::Aes128Ccm4),
            "chacha20-crc32c" | "crc32c" => Ok(Self::ChaCha20Crc32c),
            "hmac-sha256" | "hmac" => Ok(Self::HmacSha256),
            _ => Err(HubError::InvalidConfig),
        }
    }
}

/// Optional inner payload compression.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum HubCompression {
    /// No compression (default).
    #[default]
    None = 0,
    /// LZ4 block compression when it shrinks the frame.
    Lz4 = 1,
}

impl HubCompression {
    /// Decode wire tag byte.
    pub fn from_wire(byte: u8) -> Result<Self, HubError> {
        match byte {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4),
            _ => Err(HubError::MalformedMetadata),
        }
    }

    /// Canonical CLI/config string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "lz4",
        }
    }

    /// Parse canonical CLI/config string name.
    pub fn parse_str(s: &str) -> Result<Self, HubError> {
        match s {
            "none" | "off" => Ok(Self::None),
            "lz4" => Ok(Self::Lz4),
            _ => Err(HubError::InvalidConfig),
        }
    }
}

/// Client transport capability offer encrypted inside Noise M1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubClientOffer {
    /// Bitmask of supported capabilities ([`capabilities`]).
    pub capabilities: u32,
    /// Preferred data-plane engine mode.
    pub preferred_mode: HubDataPlaneMode,
    /// Preferred data protection suite.
    pub preferred_protection: HubProtectionSuite,
    /// Preferred compression mode.
    pub preferred_compression: HubCompression,
    /// Requested FEC repair numerator (`0..=fec_denominator`, e.g. `1` for 1/4 or `0` for ARQ).
    pub fec_numerator: u16,
    /// Requested FEC repair denominator (`1..=256`, e.g. `4` or `8`).
    pub fec_denominator: u16,
    /// Requested Swift coding window (`1..=255`, default `24`).
    pub swift_window: u8,
    /// Requested inner device MTU (`576..=9000`, default `1500`).
    pub device_mtu: u16,
    /// Requested outer path MTU (`576..=9000`, default `1350`).
    pub path_mtu: u16,
    /// Requested wire rate budget in bits/s (`0` = server default / peer quota).
    pub rate_budget_bps: u64,
    /// Requested keepalive interval in seconds (`0` = disabled, default `15`).
    pub keepalive_secs: u16,
    /// Requested idle timeout in seconds (`0` = server default, default `90`).
    pub idle_timeout_secs: u16,
    /// Optional client UTC Unix timestamp in seconds for M1 replay protection (`0` = v1 legacy).
    pub timestamp_secs: u64,
    /// Optional 64-bit random client handshake salt paired with `timestamp_secs` (`L2HC` v2).
    pub handshake_salt: [u8; 8],
    /// Requested outer-connection lane role (`FullDuplex` default, or opt-in `PairedUplink`/`PairedDownlink`).
    pub lane_role: HubLaneRole,
    /// Requested client->hub logical MUX channel count (`1..=16`, distinct from outer connections).
    pub tx_mux_channels: u8,
    /// Requested hub->client logical MUX channel count (`1..=16`, distinct from outer connections).
    pub rx_mux_channels: u8,
    /// Requested logical MUX flow-to-channel mapping policy.
    pub mux_mapping: HubMuxMapping,
}

impl Default for HubClientOffer {
    fn default() -> Self {
        Self {
            capabilities: capabilities::ALL,
            preferred_mode: HubDataPlaneMode::SwiftFec,
            preferred_protection: HubProtectionSuite::ChaCha20Poly1305,
            preferred_compression: HubCompression::None,
            fec_numerator: 1,
            fec_denominator: 4,
            swift_window: 64,
            device_mtu: 1500,
            path_mtu: 1350,
            rate_budget_bps: 0,
            keepalive_secs: 15,
            idle_timeout_secs: 90,
            timestamp_secs: 0,
            handshake_salt: [0; 8],
            lane_role: HubLaneRole::FullDuplex,
            tx_mux_channels: 1,
            rx_mux_channels: 1,
            mux_mapping: HubMuxMapping::Crc32,
        }
    }
}

impl HubClientOffer {
    /// Default high-speed offer tailored to `carrier` (e.g. `OuterTransportOnly` on TLS/QUIC,
    /// `SwiftFec` on datagram carriers, `Direct` + coalescing on TCP/TLS).
    pub fn for_carrier(carrier: ActiveCarrier) -> Self {
        match carrier {
            ActiveCarrier::TcpTls => Self {
                preferred_mode: HubDataPlaneMode::SwiftFec,
                preferred_protection: HubProtectionSuite::OuterTransportOnly,
                fec_numerator: 1,
                fec_denominator: 4,
                swift_window: 64,
                path_mtu: 1450,
                ..Self::default()
            },
            ActiveCarrier::Quic => Self {
                preferred_mode: HubDataPlaneMode::SwiftFec,
                preferred_protection: HubProtectionSuite::OuterTransportOnly,
                fec_numerator: 0,
                fec_denominator: 8,
                swift_window: 64,
                path_mtu: 1400,
                ..Self::default()
            },
            ActiveCarrier::HttpsH2 => Self {
                capabilities: capabilities::ALL & !capabilities::TCP_RAW_CAPSULE,
                preferred_mode: HubDataPlaneMode::Direct,
                preferred_protection: HubProtectionSuite::OuterTransportOnly,
                path_mtu: 1450,
                ..Self::default()
            },
            ActiveCarrier::QuicLike
            | ActiveCarrier::MediaLike
            | ActiveCarrier::TlsLike
            | ActiveCarrier::StunLike
            | ActiveCarrier::OpenVpnLike
            | ActiveCarrier::UdpObfs
            | ActiveCarrier::RawPacket => Self {
                preferred_mode: HubDataPlaneMode::SwiftFec,
                preferred_protection: HubProtectionSuite::ChaCha20Poly1305,
                fec_numerator: 1,
                fec_denominator: 4,
                swift_window: 64,
                path_mtu: 1350,
                ..Self::default()
            },
        }
    }

    /// Validate all bounded scalar fields.
    pub fn validate(&self) -> Result<(), HubError> {
        if self.fec_denominator == 0
            || self.fec_denominator > MAX_HUB_FEC_DENOMINATOR
            || self.fec_numerator > self.fec_denominator
            || self.swift_window == 0
            || !(MIN_HUB_MTU..=MAX_HUB_DEVICE_MTU).contains(&self.device_mtu)
            || !(MIN_HUB_MTU..=MAX_HUB_PATH_MTU).contains(&self.path_mtu)
            || self.rate_budget_bps > MAX_HUB_RATE_BUDGET_BPS
            || self.keepalive_secs > 300
            || self.idle_timeout_secs > 3600
            || self.tx_mux_channels == 0
            || self.tx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.rx_mux_channels == 0
            || self.rx_mux_channels > MAX_HUB_MUX_CHANNELS
        {
            return Err(HubError::InvalidConfig);
        }
        Ok(())
    }

    /// Encode into an exact 36-byte big-endian wire payload.
    pub fn encode(&self) -> Result<[u8; HUB_CLIENT_OFFER_BYTES], HubError> {
        self.validate()?;
        let mut out = [0u8; HUB_CLIENT_OFFER_BYTES];
        out[0..4].copy_from_slice(&HUB_CLIENT_OFFER_MAGIC);
        out[4] = HUB_CLIENT_OFFER_VERSION;
        out[5] = self.preferred_mode as u8;
        out[6] = self.preferred_protection as u8;
        out[7] = self.preferred_compression as u8;
        out[8..12].copy_from_slice(&self.capabilities.to_be_bytes());
        out[12..14].copy_from_slice(&self.fec_numerator.to_be_bytes());
        out[14..16].copy_from_slice(&self.fec_denominator.to_be_bytes());
        out[16] = self.swift_window;
        out[17] = (self.lane_role as u8) | ((self.mux_mapping as u8) << 4);
        out[18..20].copy_from_slice(&self.device_mtu.to_be_bytes());
        out[20..22].copy_from_slice(&self.path_mtu.to_be_bytes());
        out[22..24].copy_from_slice(&self.keepalive_secs.to_be_bytes());
        out[24..26].copy_from_slice(&self.idle_timeout_secs.to_be_bytes());
        out[26] = if self.tx_mux_channels <= 1 {
            0
        } else {
            self.tx_mux_channels
        };
        out[27] = if self.rx_mux_channels <= 1 {
            0
        } else {
            self.rx_mux_channels
        };
        out[28..36].copy_from_slice(&self.rate_budget_bps.to_be_bytes());
        Ok(out)
    }

    /// Encode into an exact 52-byte big-endian `L2HC` v2 wire payload carrying `timestamp_secs`
    /// and `handshake_salt` inside the encrypted Noise `M1` payload.
    pub fn encode_v2(&self) -> Result<[u8; HUB_CLIENT_OFFER_V2_BYTES], HubError> {
        if self.timestamp_secs == 0 {
            return Err(HubError::InvalidConfig);
        }
        let v1 = self.encode()?;
        let mut out = [0u8; HUB_CLIENT_OFFER_V2_BYTES];
        out[..HUB_CLIENT_OFFER_BYTES].copy_from_slice(&v1);
        out[4] = HUB_CLIENT_OFFER_VERSION_V2;
        out[36..44].copy_from_slice(&self.timestamp_secs.to_be_bytes());
        out[44..52].copy_from_slice(&self.handshake_salt);
        Ok(out)
    }

    /// Encode as 52-byte `L2HC` v2 when `timestamp_secs != 0`, otherwise 36-byte `L2HC` v1.
    pub fn encode_wire(&self) -> Result<Vec<u8>, HubError> {
        if self.timestamp_secs != 0 {
            Ok(self.encode_v2()?.to_vec())
        } else {
            Ok(self.encode()?.to_vec())
        }
    }

    /// Decode either a 36-byte `L2HC` v1 or 52-byte `L2HC` v2 [`HubClientOffer`].
    pub fn decode(input: &[u8]) -> Result<Self, HubError> {
        if input.len() < HUB_CLIENT_OFFER_BYTES || input[0..4] != HUB_CLIENT_OFFER_MAGIC {
            return Err(HubError::MalformedMetadata);
        }
        let (timestamp_secs, handshake_salt) = match (input[4], input.len()) {
            (HUB_CLIENT_OFFER_VERSION, HUB_CLIENT_OFFER_BYTES) => (0u64, [0u8; 8]),
            (HUB_CLIENT_OFFER_VERSION_V2, HUB_CLIENT_OFFER_V2_BYTES) => {
                let ts = u64::from_be_bytes([
                    input[36], input[37], input[38], input[39], input[40], input[41], input[42],
                    input[43],
                ]);
                if ts == 0 {
                    return Err(HubError::MalformedMetadata);
                }
                let mut salt = [0u8; 8];
                salt.copy_from_slice(&input[44..52]);
                (ts, salt)
            }
            _ => return Err(HubError::MalformedMetadata),
        };
        let lane_role = HubLaneRole::from_wire(input[17] & 0x0f)?;
        let mux_mapping = HubMuxMapping::from_wire(input[17] >> 4)?;
        let tx_mux_channels = if input[26] == 0 { 1 } else { input[26] };
        let rx_mux_channels = if input[27] == 0 { 1 } else { input[27] };
        let offer = Self {
            preferred_mode: HubDataPlaneMode::from_wire(input[5])?,
            preferred_protection: HubProtectionSuite::from_wire(input[6])?,
            preferred_compression: HubCompression::from_wire(input[7])?,
            capabilities: u32::from_be_bytes([input[8], input[9], input[10], input[11]]),
            fec_numerator: u16::from_be_bytes([input[12], input[13]]),
            fec_denominator: u16::from_be_bytes([input[14], input[15]]),
            swift_window: input[16],
            device_mtu: u16::from_be_bytes([input[18], input[19]]),
            path_mtu: u16::from_be_bytes([input[20], input[21]]),
            keepalive_secs: u16::from_be_bytes([input[22], input[23]]),
            idle_timeout_secs: u16::from_be_bytes([input[24], input[25]]),
            rate_budget_bps: u64::from_be_bytes([
                input[28], input[29], input[30], input[31], input[32], input[33], input[34],
                input[35],
            ]),
            timestamp_secs,
            handshake_salt,
            lane_role,
            tx_mux_channels,
            rx_mux_channels,
            mux_mapping,
        };
        offer.validate().map_err(|_| HubError::MalformedMetadata)?;
        Ok(offer)
    }
}

/// Server-side transport policy ceilings used when negotiating [`HubNegotiatedProfile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubServerTransportPolicy {
    /// Allowed capability bitmask advertised/accepted by the server.
    pub allowed_capabilities: u32,
    /// Allow clients to skip redundant inner AEAD on TLS 1.3 / QUIC carriers.
    pub allow_outer_aead_only: bool,
    /// Allow clients to use QUIC `DATAGRAM` frames for tunnel data.
    pub allow_quic_datagram: bool,
    /// Allow clients to select `SwiftArq` / `SwiftFec` per-peer engines.
    pub allow_swift: bool,
    /// Allow optional LZ4 compression.
    pub allow_lz4: bool,
    /// Maximum device MTU permitted by the server (`576..=9000`).
    pub max_device_mtu: u16,
    /// Maximum outer path MTU permitted by the server (`576..=9000`).
    pub max_path_mtu: u16,
    /// Default rate budget cap in bits/s (`0` = peer quota ceiling).
    pub default_rate_budget_bps: u64,
    /// Default keepalive interval in seconds.
    pub default_keepalive_secs: u16,
    /// Default dead-peer idle timeout in seconds.
    pub default_idle_timeout_secs: u16,
    /// Maximum accepted UTC clock skew in seconds for UDP `M1` `L2HC` v2 replay filtering (`0` = disabled, default `120`).
    pub udp_replay_window_secs: u64,
    /// Reject UDP `M1` handshakes lacking a valid `L2HC` v2 timestamp (default `false` for v0.3.0/v1 compatibility).
    pub require_m1_timestamp: bool,
    /// Controls single-connection raw TCP capsule takeover on `--carrier tcp` (default `Off`).
    pub tcp_raw_capsule: TcpRawCapsuleMode,
    /// Allow clients to opt into two paired directional outer connections for one logical peer.
    pub allow_paired_lanes: bool,
    /// Allow clients to negotiate per-direction logical MUX channel counts and switch cataloged record families (`Aligned`/`Packed`).
    pub allow_record_catalog: bool,
}

impl Default for HubServerTransportPolicy {
    fn default() -> Self {
        Self {
            allowed_capabilities: capabilities::ALL,
            allow_outer_aead_only: true,
            allow_quic_datagram: true,
            allow_swift: true,
            allow_lz4: true,
            max_device_mtu: MAX_HUB_DEVICE_MTU,
            max_path_mtu: 1450,
            default_rate_budget_bps: 0,
            default_keepalive_secs: 15,
            default_idle_timeout_secs: 90,
            udp_replay_window_secs: 120,
            require_m1_timestamp: false,
            tcp_raw_capsule: TcpRawCapsuleMode::Off,
            allow_paired_lanes: true,
            allow_record_catalog: true,
        }
    }
}

/// Server-authoritative negotiated transport profile encrypted inside Noise M2
/// and authenticated into both `C_CONF` and `S_CONF` via `policy_digest`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubNegotiatedProfile {
    /// Intersection of client & server capabilities actually enabled for this session.
    pub capabilities: u32,
    /// Effective per-peer data-plane engine mode.
    pub mode: HubDataPlaneMode,
    /// Effective inner protection suite.
    pub protection: HubProtectionSuite,
    /// Effective compression mode.
    pub compression: HubCompression,
    /// Effective FEC repair numerator (`0..=fec_denominator`).
    pub fec_numerator: u16,
    /// Effective FEC repair denominator (`1..=256`).
    pub fec_denominator: u16,
    /// Effective Swift coding window (`1..=255`).
    pub swift_window: u8,
    /// Whether QUIC tunnel payloads use RFC 9221 `DATAGRAM`s (`true`) or reliable stream (`false`).
    pub use_quic_datagram: bool,
    /// Effective inner device MTU (`576..=9000`).
    pub device_mtu: u16,
    /// Effective outer path MTU (`576..=9000`).
    pub path_mtu: u16,
    /// Effective max payload bytes per outer datagram (`512..=9000`).
    pub max_datagram_payload: u16,
    /// Effective client->hub (uplink) wire rate budget in bits/s (`0` = uncapped).
    pub rate_budget_bps: u64,
    /// Effective hub->client (downlink) wire rate budget in bits/s (`0` = uncapped).
    pub receive_rate_budget_bps: u64,
    /// Effective keepalive interval in seconds (`0` = disabled).
    pub keepalive_secs: u16,
    /// Effective dead-peer idle timeout in seconds (`0` = disabled).
    pub idle_timeout_secs: u16,
    /// Effective outer-connection lane role (`FullDuplex`, `PairedUplink`, or `PairedDownlink`).
    pub lane_role: HubLaneRole,
    /// Effective client->hub logical MUX channel count (`1..=16`, distinct from outer connections).
    pub tx_mux_channels: u8,
    /// Effective hub->client logical MUX channel count (`1..=16`, distinct from outer connections).
    pub rx_mux_channels: u8,
    /// Effective logical MUX flow-to-channel mapping policy.
    pub mux_mapping: HubMuxMapping,
}

impl HubNegotiatedProfile {
    /// Whether a live tune may enable this compression on the active record family.
    pub const fn allows_tuning_compression(&self, compression: HubCompression) -> bool {
        // Swift compression changes the stream prefix, including for packets
        // already in flight. Direct frames carry their own compression tag.
        self.mode.allows_compression(compression, self.capabilities)
            && (matches!(self.mode, HubDataPlaneMode::Direct)
                || self.compression as u8 == compression as u8)
    }

    /// Whether the current owners can install this change without replacing an
    /// epoch. Scalar bounds are validated separately on the proposed profile.
    pub fn allows_live_tune(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate: u64,
    ) -> bool {
        let independent = self.rate_budget_bps != self.receive_rate_budget_bps;
        let swift = matches!(
            self.mode,
            HubDataPlaneMode::SwiftArq | HubDataPlaneMode::SwiftFec
        );
        self.capabilities & capabilities::INBAND_CONTROL != 0
            && (!independent
                || (self.capabilities & capabilities::DIRECTIONAL_TUNING != 0
                    && rate == self.rate_budget_bps))
            && self.allows_tuning_compression(compression)
            && path_mtu == self.path_mtu
            && (device_mtu == self.device_mtu
                || (swift && self.capabilities & capabilities::SWIFT_DEVICE_MTU != 0))
            && (self.mode == HubDataPlaneMode::SwiftFec
                || (fec_num, fec_den) == (self.fec_numerator, self.fec_denominator))
    }

    /// Whether this session negotiated the control path and the target record features.
    pub const fn allows_record_switch(
        &self,
        mode: HubDataPlaneMode,
        compression: HubCompression,
    ) -> bool {
        let required = capabilities::LOGICAL_MUX_CATALOG
            | capabilities::INBAND_CONTROL
            | capabilities::RECORD_EPOCH_FRAMING;
        self.capabilities & required == required
            && mode.allowed_by(self.capabilities)
            && mode.allows_compression(compression, self.capabilities)
            && (!self.lane_role.is_paired() || self.capabilities & capabilities::PAIRED_LANES != 0)
    }

    /// Deterministically negotiate an authoritative session profile from an optional
    /// client offer, server policy, peer quota cap, and active carrier.
    ///
    /// Returns `None` for legacy `v0.3.0` clients that sent no [`HubClientOffer`].
    pub fn negotiate(
        offer: Option<&HubClientOffer>,
        policy: &HubServerTransportPolicy,
        peer_max_bps: u64,
        carrier: ActiveCarrier,
        quic_max_datagram: Option<usize>,
    ) -> Option<Self> {
        let offer = offer?;
        if offer.validate().is_err() {
            return None;
        }
        let mut caps = offer.capabilities & policy.allowed_capabilities & capabilities::ALL;
        // No peer-specific MTU bound fits in LiveTune. A lower server cap
        // therefore pins the device MTU to the authenticated assignment.
        if policy.max_device_mtu < MAX_HUB_DEVICE_MTU {
            caps &= !capabilities::SWIFT_DEVICE_MTU;
        }
        if !policy.allow_quic_datagram || carrier != ActiveCarrier::Quic {
            caps &= !capabilities::QUIC_DATAGRAM;
        }
        if !policy.allow_swift {
            caps &= !(capabilities::SWIFT_ENGINE | capabilities::ADAPTIVE_FEC);
        }
        if !policy.allow_outer_aead_only
            || !matches!(
                carrier,
                ActiveCarrier::TcpTls | ActiveCarrier::Quic | ActiveCarrier::HttpsH2
            )
        {
            caps &= !capabilities::OUTER_AEAD_ONLY;
        }
        if !policy.allow_lz4 {
            caps &= !capabilities::LZ4_COMPRESSION;
        }
        if policy.tcp_raw_capsule == TcpRawCapsuleMode::Off {
            caps &= !capabilities::TCP_RAW_CAPSULE;
        }
        if !policy.allow_paired_lanes {
            caps &= !capabilities::PAIRED_LANES;
        }
        if !policy.allow_record_catalog {
            caps &= !capabilities::LOGICAL_MUX_CATALOG;
        }
        // Fail closed when a client explicitly requests a paired directional lane
        // and either side has not enabled `PAIRED_LANES`.
        if offer.lane_role.is_paired() && (caps & capabilities::PAIRED_LANES) == 0 {
            return None;
        }
        let lane_role = offer.lane_role;
        if !lane_role.is_paired() || caps & capabilities::INBAND_CONTROL == 0 {
            caps &= !capabilities::ATOMIC_PAIR;
        }

        let use_quic_datagram =
            carrier == ActiveCarrier::Quic && (caps & capabilities::QUIC_DATAGRAM) != 0;

        let use_tcp_raw_capsule = carrier == ActiveCarrier::TcpTls
            && (caps & capabilities::TCP_RAW_CAPSULE) != 0
            && (caps & capabilities::SWIFT_ENGINE) != 0
            && !matches!(
                offer.preferred_mode,
                HubDataPlaneMode::Direct | HubDataPlaneMode::Aligned | HubDataPlaneMode::Packed
            );
        if !use_tcp_raw_capsule {
            caps &= !capabilities::TCP_RAW_CAPSULE;
        } else {
            // Raw TCP capsule datagrams bypass outer TLS 1.3 record encryption after the
            // handshake, so inner Noise AEAD is mandatory and OuterTransportOnly is forbidden.
            caps &= !capabilities::OUTER_AEAD_ONLY;
        }

        let protection = match offer.preferred_protection {
            HubProtectionSuite::OuterTransportOnly
                if (caps & capabilities::OUTER_AEAD_ONLY) != 0 =>
            {
                HubProtectionSuite::OuterTransportOnly
            }
            HubProtectionSuite::Aes128Ccm4 | HubProtectionSuite::ChaCha20Crc32c
                if (caps & capabilities::COMPACT_SUITES) != 0 =>
            {
                offer.preferred_protection
            }
            HubProtectionSuite::HmacSha256 if (caps & capabilities::COMPACT_SUITES) != 0 => {
                HubProtectionSuite::HmacSha256
            }
            _ => HubProtectionSuite::ChaCha20Poly1305,
        };

        // Swift ARQ/FEC belongs on unreliable datagram carriers (UDP, RawPacket,
        // QUIC DATAGRAM, and raw TCP capsule after TLS handshake).
        let supports_swift_carrier = match carrier {
            ActiveCarrier::TcpTls => use_tcp_raw_capsule,
            ActiveCarrier::Quic => use_quic_datagram,
            ActiveCarrier::HttpsH2 => false,
            ActiveCarrier::QuicLike
            | ActiveCarrier::MediaLike
            | ActiveCarrier::TlsLike
            | ActiveCarrier::StunLike
            | ActiveCarrier::OpenVpnLike
            | ActiveCarrier::UdpObfs
            | ActiveCarrier::RawPacket => true,
        };

        // The negotiated mask also governs future record transitions on this carrier.
        if !supports_swift_carrier || caps & capabilities::SWIFT_ENGINE == 0 {
            caps &= !(capabilities::SWIFT_ENGINE
                | capabilities::ADAPTIVE_FEC
                | capabilities::SWIFT_DEVICE_MTU);
        }
        let mode = if offer.preferred_mode.allowed_by(caps) {
            offer.preferred_mode
        } else {
            HubDataPlaneMode::Direct
        };

        let (tx_mux_channels, rx_mux_channels, mux_mapping) =
            if (caps & capabilities::LOGICAL_MUX_CATALOG) != 0 {
                (
                    offer.tx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS),
                    offer.rx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS),
                    offer.mux_mapping,
                )
            } else {
                (1, 1, HubMuxMapping::Crc32)
            };

        let compression = if mode.allows_compression(offer.preferred_compression, caps) {
            offer.preferred_compression
        } else {
            HubCompression::None
        };

        let (fec_numerator, fec_denominator) = match mode {
            HubDataPlaneMode::SwiftFec | HubDataPlaneMode::Aligned | HubDataPlaneMode::Packed => {
                (offer.fec_numerator, offer.fec_denominator.max(1))
            }
            HubDataPlaneMode::SwiftArq | HubDataPlaneMode::Direct => (0, 8),
        };

        let device_mtu = offer
            .device_mtu
            .clamp(MIN_HUB_MTU, policy.max_device_mtu.max(MIN_HUB_MTU));
        let path_mtu = offer
            .path_mtu
            .clamp(MIN_HUB_MTU, policy.max_path_mtu.max(MIN_HUB_MTU));

        // Compute safe max payload per outer datagram, honoring QUIC's negotiated max_datagram_size.
        let carrier_overhead: usize = match carrier {
            ActiveCarrier::Quic => 0, // Quinn max_datagram_size already excludes QUIC header
            ActiveCarrier::TcpTls => {
                if use_tcp_raw_capsule {
                    88 // IPv4(20) + TCP(20) + TLS-cover(5) + AEAD/HMAC(<=42) + framing
                } else {
                    16
                }
            }
            ActiveCarrier::HttpsH2 => 24,
            ActiveCarrier::RawPacket => 88,
            ActiveCarrier::UdpObfs => 104, // IP(20/40)+UDP(8)+ObfsSalt(8)+InnerCid(9)+AEAD(<=26)+headroom
            ActiveCarrier::StunLike => 116, // IP(20/40)+UDP(8)+STUN(<=35)+AEAD(<=26)+Ctrl(2)+headroom
            ActiveCarrier::QuicLike
            | ActiveCarrier::MediaLike
            | ActiveCarrier::TlsLike
            | ActiveCarrier::OpenVpnLike => 96, // IP(20/40)+UDP(8)+Cover(<=24)+AEAD(<=26)+Ctrl(2)
        };
        let mut max_dg = usize::from(path_mtu).saturating_sub(carrier_overhead);
        if let Some(qmax) = quic_max_datagram
            && use_quic_datagram
        {
            // Reserve 28 bytes when inner AEAD is enabled on QUIC DATAGRAM, 4 bytes for header when OuterTransportOnly.
            let inner_overhead = if protection == HubProtectionSuite::OuterTransportOnly {
                4
            } else {
                32
            };
            max_dg = max_dg.min(qmax.saturating_sub(inner_overhead));
        }
        let max_datagram_payload =
            u16::try_from(max_dg.clamp(512, usize::from(MAX_HUB_PATH_MTU))).unwrap_or(1200);

        let requested_rate = if offer.rate_budget_bps > 0 {
            offer.rate_budget_bps
        } else {
            policy.default_rate_budget_bps
        };
        let effective_peer_cap = if peer_max_bps >= MAX_HUB_RATE_BUDGET_BPS {
            0
        } else {
            peer_max_bps
        };
        let rate_budget_bps = match (requested_rate, effective_peer_cap) {
            (0, 0) => 0,
            (0, q) => q,
            (r, 0) => r,
            (r, q) => r.min(q),
        };

        let keepalive_secs = if (caps & capabilities::INBAND_CONTROL) != 0 {
            if offer.keepalive_secs > 0 {
                offer.keepalive_secs
            } else {
                policy.default_keepalive_secs
            }
        } else {
            0
        };
        let idle_timeout_secs = if (caps & capabilities::INBAND_CONTROL) != 0 {
            let candidate = if offer.idle_timeout_secs > 0 {
                offer.idle_timeout_secs
            } else {
                policy.default_idle_timeout_secs
            };
            candidate.max(keepalive_secs.saturating_mul(3))
        } else {
            0
        };

        Some(Self {
            capabilities: caps,
            mode,
            protection,
            compression,
            fec_numerator,
            fec_denominator,
            swift_window: offer.swift_window,
            use_quic_datagram,
            device_mtu,
            path_mtu,
            max_datagram_payload,
            rate_budget_bps,
            receive_rate_budget_bps: rate_budget_bps,
            keepalive_secs,
            idle_timeout_secs,
            lane_role,
            tx_mux_channels,
            rx_mux_channels,
            mux_mapping,
        })
    }

    /// Validate all bounded fields.
    pub fn validate(&self) -> Result<(), HubError> {
        if self.fec_denominator == 0
            || self.fec_denominator > MAX_HUB_FEC_DENOMINATOR
            || self.fec_numerator > self.fec_denominator
            || self.swift_window == 0
            || !(MIN_HUB_MTU..=MAX_HUB_DEVICE_MTU).contains(&self.device_mtu)
            || !(MIN_HUB_MTU..=MAX_HUB_PATH_MTU).contains(&self.path_mtu)
            || !(512..=MAX_HUB_PATH_MTU).contains(&self.max_datagram_payload)
            || self.rate_budget_bps > MAX_HUB_RATE_BUDGET_BPS
            || self.receive_rate_budget_bps > MAX_HUB_RATE_BUDGET_BPS
            || self.keepalive_secs > 300
            || self.idle_timeout_secs > 3600
            || self.tx_mux_channels == 0
            || self.tx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.rx_mux_channels == 0
            || self.rx_mux_channels > MAX_HUB_MUX_CHANNELS
        {
            return Err(HubError::MalformedMetadata);
        }
        Ok(())
    }

    /// Encode into an exact 40-byte big-endian wire payload.
    pub fn encode(&self) -> Result<[u8; HUB_NEGOTIATED_PROFILE_BYTES], HubError> {
        self.validate()?;
        let mut out = [0u8; HUB_NEGOTIATED_PROFILE_BYTES];
        out[0..4].copy_from_slice(&HUB_NEGOTIATED_PROFILE_MAGIC);
        out[4] = HUB_NEGOTIATED_PROFILE_VERSION;
        out[5] = self.mode as u8;
        out[6] = self.protection as u8;
        out[7] = self.compression as u8;
        out[8..12].copy_from_slice(&self.capabilities.to_be_bytes());
        out[12..14].copy_from_slice(&self.fec_numerator.to_be_bytes());
        out[14..16].copy_from_slice(&self.fec_denominator.to_be_bytes());
        out[16] = self.swift_window;
        out[17] = u8::from(self.use_quic_datagram);
        out[18..20].copy_from_slice(&self.device_mtu.to_be_bytes());
        out[20..22].copy_from_slice(&self.path_mtu.to_be_bytes());
        out[22..24].copy_from_slice(&self.max_datagram_payload.to_be_bytes());
        out[24..26].copy_from_slice(&self.keepalive_secs.to_be_bytes());
        out[26..28].copy_from_slice(&self.idle_timeout_secs.to_be_bytes());
        out[28..36].copy_from_slice(&self.rate_budget_bps.to_be_bytes());
        out[36] = self.lane_role as u8;
        out[37] = if self.tx_mux_channels <= 1 {
            0
        } else {
            self.tx_mux_channels
        };
        out[38] = if self.rx_mux_channels <= 1 {
            0
        } else {
            self.rx_mux_channels
        };
        out[39] = self.mux_mapping as u8;
        Ok(out)
    }

    /// Decode an exact 40-byte [`HubNegotiatedProfile`].
    pub fn decode(input: &[u8]) -> Result<Self, HubError> {
        if input.len() != HUB_NEGOTIATED_PROFILE_BYTES
            || input[0..4] != HUB_NEGOTIATED_PROFILE_MAGIC
            || input[4] != HUB_NEGOTIATED_PROFILE_VERSION
            || input[17] > 1
        {
            return Err(HubError::MalformedMetadata);
        }
        let rate_budget_bps = u64::from_be_bytes([
            input[28], input[29], input[30], input[31], input[32], input[33], input[34], input[35],
        ]);
        let lane_role = HubLaneRole::from_wire(input[36])?;
        let tx_mux_channels = if input[37] == 0 { 1 } else { input[37] };
        let rx_mux_channels = if input[38] == 0 { 1 } else { input[38] };
        let mux_mapping = HubMuxMapping::from_wire(input[39])?;
        let prof = Self {
            mode: HubDataPlaneMode::from_wire(input[5])?,
            protection: HubProtectionSuite::from_wire(input[6])?,
            compression: HubCompression::from_wire(input[7])?,
            capabilities: u32::from_be_bytes([input[8], input[9], input[10], input[11]]),
            fec_numerator: u16::from_be_bytes([input[12], input[13]]),
            fec_denominator: u16::from_be_bytes([input[14], input[15]]),
            swift_window: input[16],
            use_quic_datagram: input[17] == 1,
            device_mtu: u16::from_be_bytes([input[18], input[19]]),
            path_mtu: u16::from_be_bytes([input[20], input[21]]),
            max_datagram_payload: u16::from_be_bytes([input[22], input[23]]),
            keepalive_secs: u16::from_be_bytes([input[24], input[25]]),
            idle_timeout_secs: u16::from_be_bytes([input[26], input[27]]),
            rate_budget_bps,
            receive_rate_budget_bps: rate_budget_bps,
            lane_role,
            tx_mux_channels,
            rx_mux_channels,
            mux_mapping,
        };
        prof.validate()?;
        Ok(prof)
    }
}
