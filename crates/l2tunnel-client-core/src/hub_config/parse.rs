//! Shared scalar and policy parsers.
use super::invalid;
use crate::carriers::{CARRIER_IDS, Carrier};
use l2tunnel_handshake::Profile as NoiseProfile;
use l2tunnel_hub::{
    ActiveCarrier, HubCompression, HubDataPlaneMode, HubMuxMapping, HubProtectionSuite, IpPrefix,
    TcpRawCapsuleMode,
};
use l2tunnel_quic::CongestionControl as QuicCongestionControl;
use l2tunnel_router::ClientToClientMode;
use l2tunnel_runtime::hub::HubFabricMode;
use l2tunnel_switch::SwitchStpPolicy;
use l2tunnel_vxlan::vtep::Mac;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

/// Encode raw bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Decode a hexadecimal string of arbitrary even length.
pub fn decode_hex(text: &str) -> io::Result<Vec<u8>> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(invalid("hex string must have even nonzero length"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode a fixed 32-byte hexadecimal string.
pub fn decode_hex_32(text: &str, field: &str) -> io::Result<[u8; 32]> {
    let bytes = decode_hex(text).map_err(|_| invalid(format!("invalid hex for {field}")))?;
    bytes
        .try_into()
        .map_err(|_| invalid(format!("{field} must be exact 32 bytes (64 hex chars)")))
}

fn hex_nibble(byte: u8) -> io::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(invalid("invalid hex character")),
    }
}

/// Parse a colon-separated Ethernet MAC address (`aa:bb:cc:dd:ee:ff`).
pub fn parse_mac(text: &str) -> io::Result<Mac> {
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return Err(invalid(format!(
            "invalid MAC address '{text}' (expected aa:bb:cc:dd:ee:ff)"
        )));
    }
    let mut bytes = [0u8; 6];
    for (slot, part) in bytes.iter_mut().zip(parts) {
        let b = part.as_bytes();
        *slot = (hex_nibble(b[0])? << 4) | hex_nibble(b[1])?;
    }
    Ok(Mac(bytes))
}

/// Parse a CIDR prefix string (IPv4 or IPv6) into [`IpPrefix`].
pub fn parse_cidr(text: &str) -> io::Result<IpPrefix> {
    let (ip_str, len_str) = text
        .trim()
        .split_once('/')
        .ok_or_else(|| invalid(format!("invalid CIDR '{text}' (expected IP/PREFIX)")))?;
    let prefix_len: u8 = len_str
        .parse()
        .map_err(|_| invalid(format!("invalid prefix length in '{text}'")))?;
    if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
        return IpPrefix::v4(v4, prefix_len)
            .map_err(|e| invalid(format!("invalid IPv4 CIDR '{text}': {e:?}")));
    }
    if let Ok(v6) = ip_str.parse::<Ipv6Addr>() {
        return IpPrefix::v6(v6, prefix_len)
            .map_err(|e| invalid(format!("invalid IPv6 CIDR '{text}': {e:?}")));
    }
    Err(invalid(format!("invalid IP address in CIDR '{text}'")))
}

pub(super) fn parse_c2c(mode: &str) -> io::Result<ClientToClientMode> {
    match mode {
        "disabled" => Ok(ClientToClientMode::Disabled),
        "kernel" => Ok(ClientToClientMode::Kernel),
        "hairpin" | "userspace-hairpin" => Ok(ClientToClientMode::UserspaceHairpin),
        other => Err(invalid(format!(
            "invalid client_to_client '{other}' (expected disabled|kernel|hairpin)"
        ))),
    }
}

pub(super) fn parse_fabric_mode(mode: &str, c2c: ClientToClientMode) -> io::Result<HubFabricMode> {
    match mode {
        "l2-switch" => Ok(HubFabricMode::L2Switch),
        "l2-vxlan" => Ok(HubFabricMode::L2Vxlan),
        "l2-per-peer-tap" => Ok(HubFabricMode::L2PerPeerTap),
        "l3-shared-tun" => Ok(HubFabricMode::L3SharedTun(c2c)),
        "l3-per-peer-tun" => Ok(HubFabricMode::L3PerPeerTun),
        other => Err(invalid(format!(
            "invalid hub mode '{other}' (expected l2-switch|l2-vxlan|l2-per-peer-tap|l3-shared-tun|l3-per-peer-tun)"
        ))),
    }
}

pub(super) fn parse_noise_profile(profile: &str) -> io::Result<NoiseProfile> {
    match profile {
        "ik" => Ok(NoiseProfile::Ik),
        "ikpsk2" => Ok(NoiseProfile::IkPsk2),
        other => Err(invalid(format!(
            "invalid noise_profile '{other}' (expected ik|ikpsk2)"
        ))),
    }
}

pub(super) fn parse_stp_policy(stp: &str) -> io::Result<SwitchStpPolicy> {
    match stp {
        "bpdu-guard" => Ok(SwitchStpPolicy::BpduGuard),
        "transparent" | "pseudowire-transparent" => Ok(SwitchStpPolicy::PseudowireTransparent),
        other => Err(invalid(format!(
            "invalid stp policy '{other}' (expected bpdu-guard|transparent)"
        ))),
    }
}

/// Parse a QUIC congestion controller label (`"bbr"` or `"cubic"`).
pub fn parse_quic_cc(cc: &str) -> io::Result<QuicCongestionControl> {
    match cc.trim().to_ascii_lowercase().as_str() {
        "" | "bbr" => Ok(QuicCongestionControl::Bbr),
        "cubic" => Ok(QuicCongestionControl::Cubic),
        other => Err(invalid(format!(
            "invalid quic_cc '{other}' (expected bbr|cubic)"
        ))),
    }
}

/// Canonical Hub engine identifiers in editor order. Legacy sends no v2 offer.
pub const HUB_ENGINES: [&str; 6] = [
    HubDataPlaneMode::SwiftFec.as_str(),
    HubDataPlaneMode::SwiftArq.as_str(),
    HubDataPlaneMode::Direct.as_str(),
    HubDataPlaneMode::Aligned.as_str(),
    HubDataPlaneMode::Packed.as_str(),
    "legacy",
];

/// Parse a file, share or editor engine. Keep protocol-only aliases out of
/// the persisted profile vocabulary. Empty v1 fields use the original default.
pub fn parse_hub_engine(text: &str) -> io::Result<Option<HubDataPlaneMode>> {
    let id = text.trim().to_ascii_lowercase();
    match id.as_str() {
        "legacy" => Ok(None),
        "" => Ok(Some(HubDataPlaneMode::SwiftFec)),
        "proxy" | "tcp-proxy" | "measured-proxy" | "new_proxy" => Err(invalid(
            "Common TCP-proxy record profiles are intentionally out of scope for Multi-Client Hub",
        )),
        name => HubDataPlaneMode::parse_str(name)
            .ok()
            .filter(|mode| mode.as_str() == name)
            .map(Some)
            .ok_or_else(|| {
                invalid(format!(
                    "invalid engine '{text}' (expected {})",
                    HUB_ENGINES.join("|")
                ))
            }),
    }
}

/// Inclusive device MTU range for Hub v1 client files and links.
pub const HUB_DEVICE_MTU: std::ops::RangeInclusive<u16> = 1280..=9000;
/// Inclusive path MTU range for Hub v1 client files and links.
pub const HUB_PATH_MTU: std::ops::RangeInclusive<u16> = 1200..=1500;

pub(crate) fn validate_hub_mtu(device: Option<u16>, path: Option<u16>) -> io::Result<()> {
    if device.is_some_and(|mtu| !HUB_DEVICE_MTU.contains(&mtu)) {
        return Err(invalid(format!("device_mtu must be {HUB_DEVICE_MTU:?}")));
    }
    if path.is_some_and(|mtu| !HUB_PATH_MTU.contains(&mtu)) {
        return Err(invalid(format!("path_mtu must be {HUB_PATH_MTU:?}")));
    }
    Ok(())
}

/// Parse a Hub carrier string into [`ActiveCarrier`].
pub fn parse_hub_carrier(carrier: &str) -> io::Result<ActiveCarrier> {
    Ok(carrier_profile(carrier)?.hub)
}

pub(super) fn carrier_profile(carrier: &str) -> io::Result<Carrier> {
    Carrier::find(carrier).ok_or_else(|| {
        invalid(format!(
            "invalid carrier '{carrier}' (expected {})",
            CARRIER_IDS.join("|")
        ))
    })
}

/// Parse a `tcp_raw_capsule` setting (`"auto"`, `"on"`, or `"off"`).
pub fn parse_tcp_raw_capsule(text: &str) -> io::Result<TcpRawCapsuleMode> {
    match text.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(TcpRawCapsuleMode::Auto),
        "on" | "true" | "1" => Ok(TcpRawCapsuleMode::On),
        "off" | "false" | "0" => Ok(TcpRawCapsuleMode::Off),
        other => Err(invalid(format!(
            "invalid tcp_raw_capsule '{other}' (expected auto|on|off)"
        ))),
    }
}

/// Parse a `quic_disguise` setting (`"legacy"` or `"h3"`).
pub fn parse_quic_disguise(
    text: &str,
    authority: Option<&str>,
    path: Option<&str>,
) -> io::Result<l2tunnel_quic::QuicDisguise> {
    match text.trim().to_ascii_lowercase().as_str() {
        "" | "legacy" => Ok(l2tunnel_quic::QuicDisguise::Legacy),
        "h3" | "http3" => {
            let auth = authority
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("allowed.example");
            let p = path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/api/v1/stream");
            let h3 = l2tunnel_quic::Http3MasqueradeConfig::new(auth, p)
                .map_err(|e| invalid(format!("invalid HTTP/3 masquerade target: {e}")))?;
            Ok(l2tunnel_quic::QuicDisguise::Http3Masquerade(h3))
        }
        other => Err(invalid(format!(
            "invalid quic_disguise '{other}' (expected legacy|h3)"
        ))),
    }
}

/// Parse a `quic_wire_defense` setting
/// (`"standard"`, `"prelude"`, `"obfs"`, `"stun-prelude"`, `"stun"`, or `"stun-auto"`).
pub fn parse_quic_wire_defense(
    text: &str,
    obfs_key_hex: Option<&str>,
) -> io::Result<l2tunnel_quic::QuicWireDefense> {
    match text.trim().to_ascii_lowercase().as_str() {
        "" | "standard" => Ok(l2tunnel_quic::QuicWireDefense::Standard),
        "prelude" => Ok(l2tunnel_quic::QuicWireDefense::default_prelude()),
        "stun-prelude" => Ok(l2tunnel_quic::QuicWireDefense::StunPrelude),
        "stun" | "stun-cover" => Ok(l2tunnel_quic::QuicWireDefense::StunCover),
        "stun-auto" => Ok(l2tunnel_quic::QuicWireDefense::StunAuto),
        "obfs" => {
            let hex = obfs_key_hex.ok_or_else(|| {
                invalid("quic_wire_defense='obfs' requires a 64-hex obfuscation key")
            })?;
            let key = decode_hex_32(hex, "quic_obfs_key_hex")?;
            if key == [0u8; 32] {
                return Err(invalid("QUIC obfuscation key must not be all-zero"));
            }
            Ok(l2tunnel_quic::QuicWireDefense::KeyedObfs {
                key: Zeroizing::new(key),
            })
        }
        other => Err(invalid(format!(
            "invalid quic_wire_defense '{other}' (expected standard|prelude|obfs|stun-prelude|stun|stun-auto)"
        ))),
    }
}

/// Parse an FEC repair ratio string (`"off"`, `"0"`, `"1/8"`, `"1/4"`, `"1/3"`, etc.).
pub fn parse_fec_ratio(text: &str) -> io::Result<(u16, u16)> {
    let trimmed = text.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "off" || trimmed == "0" || trimmed == "none" {
        return Ok((0, 8));
    }
    let (num_s, den_s) = trimmed.split_once('/').ok_or_else(|| {
        invalid(format!(
            "invalid fec ratio '{text}' (expected off or NUM/DEN)"
        ))
    })?;
    let num: u16 = num_s
        .parse()
        .map_err(|_| invalid(format!("invalid fec numerator in '{text}'")))?;
    let den: u16 = den_s
        .parse()
        .map_err(|_| invalid(format!("invalid fec denominator in '{text}'")))?;
    if den == 0 || num > den || den > 64 {
        return Err(invalid(format!(
            "fec ratio '{text}' out of bounds (expected 0<=num<=den<=64, den>0)"
        )));
    }
    Ok((num, den))
}

/// Parse a Hub compression label (`"none"` or `"lz4"`).
pub fn parse_hub_compression(text: &str) -> io::Result<HubCompression> {
    match text.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "off" => Ok(HubCompression::None),
        "lz4" => Ok(HubCompression::Lz4),
        other => Err(invalid(format!(
            "invalid compression '{other}' (expected none|lz4)"
        ))),
    }
}

/// Parse an optional Hub protection suite label.
pub fn parse_hub_protection(text: &str) -> io::Result<Option<HubProtectionSuite>> {
    match text.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(None),
        "outer-only" | "outer" => Ok(Some(HubProtectionSuite::OuterTransportOnly)),
        "chacha20-poly1305" | "aead" => Ok(Some(HubProtectionSuite::ChaCha20Poly1305)),
        "aes128-ccm4" | "ccm4" => Ok(Some(HubProtectionSuite::Aes128Ccm4)),
        "chacha20-crc32c" | "crc32c" => Ok(Some(HubProtectionSuite::ChaCha20Crc32c)),
        "hmac-sha256" | "hmac" => Ok(Some(HubProtectionSuite::HmacSha256)),
        other => Err(invalid(format!(
            "invalid protection '{other}' (expected auto|outer-only|chacha20-poly1305|aes128-ccm4|chacha20-crc32c|hmac-sha256)"
        ))),
    }
}

pub(crate) fn parse_hub_mux_mapping(raw: &str) -> io::Result<HubMuxMapping> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "crc32" => Ok(HubMuxMapping::Crc32),
        "round-robin" | "connection-round-robin" | "rr" => Ok(HubMuxMapping::ConnectionRoundRobin),
        other => Err(invalid(format!(
            "invalid mux_mapping '{other}' (expected crc32|round-robin|connection-round-robin)"
        ))),
    }
}
