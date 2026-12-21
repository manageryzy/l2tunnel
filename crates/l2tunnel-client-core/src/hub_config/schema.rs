//! Version 1 configuration structures and their field defaults.
use l2tunnel_runtime::hub::DEFAULT_HUB_RAW_MARK;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

fn default_true() -> bool {
    true
}

fn default_c2c() -> String {
    "disabled".to_owned()
}

fn default_noise_profile() -> String {
    "ik".to_owned()
}

pub(super) fn default_max_sessions() -> usize {
    256
}

pub(super) fn default_timeout_secs() -> u64 {
    15
}

fn default_max_macs() -> usize {
    64
}

fn default_stp() -> String {
    "bpdu-guard".to_owned()
}

fn default_max_frame_bytes() -> usize {
    1518
}

pub(super) fn default_raw_mark() -> u32 {
    DEFAULT_HUB_RAW_MARK
}

pub(super) fn default_quic_cc() -> String {
    "bbr".to_owned()
}

pub(super) fn default_max_device_mtu() -> u16 {
    9000
}

pub(super) fn default_max_path_mtu() -> u16 {
    1500
}

pub(super) fn default_engine() -> String {
    l2tunnel_hub::HubDataPlaneMode::SwiftFec.as_str().to_owned()
}

pub(super) fn default_compression() -> String {
    "none".to_owned()
}

pub(super) fn default_device_mtu() -> u16 {
    1500
}

pub(super) fn default_path_mtu() -> u16 {
    1400
}

pub(super) fn default_keepalive_secs() -> u16 {
    15
}

pub(super) fn default_idle_timeout_secs() -> u16 {
    90
}

pub(super) fn default_https_authority() -> String {
    "allowed.example".to_owned()
}

pub(super) fn default_https_path() -> String {
    "/api/v1/stream".to_owned()
}

pub(super) fn default_https_decoy_status() -> u16 {
    404
}

pub(super) fn default_quic_disguise() -> String {
    "legacy".to_owned()
}

pub(super) fn default_quic_wire_defense() -> String {
    "standard".to_owned()
}

pub(super) fn default_tcp_raw_capsule() -> String {
    "off".to_owned()
}

pub(super) fn default_udp_replay_window_secs() -> u64 {
    120
}

fn default_mux_channels() -> u8 {
    1
}

pub(super) fn default_mux_mapping() -> String {
    "crc32".to_owned()
}

/// External remote VTEP entry attached to a server L2/VXLAN domain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubExternalVtepConfig {
    /// Stable VTEP peer identifier (`1..=u32::MAX`).
    pub peer_id: u32,
    /// Remote VTEP UDP endpoint (e.g. `10.0.0.2:4789`).
    pub addr: SocketAddr,
}

/// Server-side L2 / multi-VNI VXLAN bridge domain definition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubDomainConfig {
    /// Logical L2 bridge domain identifier.
    pub domain_id: u32,
    /// Optional 24-bit VXLAN Network Identifier (`0..=16_777_215`).
    #[serde(default)]
    pub vni: Option<u32>,
    /// STP / BPDU policy: `"bpdu-guard"` (default) or `"transparent"`.
    #[serde(default = "default_stp")]
    pub stp: String,
    /// Drop recursive UDP/4789 nested VXLAN frames from clients (default `true`).
    #[serde(default = "default_true")]
    pub reject_recursive_vxlan: bool,
    /// Enable IGMPv2/v3 & MLDv1/v2 multicast snooping (default `false`).
    #[serde(default)]
    pub igmp_mld_snooping: bool,
    /// Maximum Ethernet frame size accepted in this domain.
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    /// Optional Linux host TAP interface bridged into this domain.
    #[serde(default)]
    pub host_tap: Option<String>,
    /// External VXLAN VTEP peers participating in this domain's VNI.
    #[serde(default)]
    pub external_vteps: Vec<HubExternalVtepConfig>,
}

/// Server-side host TUN device attached to a VRF in `l3-shared-tun` mode.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubHostTunConfig {
    /// VRF identifier (default `0`).
    #[serde(default)]
    pub vrf_id: u32,
    /// Linux TUN device name (e.g. `l2t-hub0`).
    pub device: String,
}

mod vlan_map_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub(super) fn serialize<S: Serializer>(
        map: &BTreeMap<u16, (u32, u32)>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let string_map: BTreeMap<String, (u32, u32)> =
            map.iter().map(|(&k, &v)| (k.to_string(), v)).collect();
        string_map.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u16, (u32, u32)>, D::Error> {
        let raw = BTreeMap::<String, (u32, u32)>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let vid = k
                .parse::<u16>()
                .map_err(|_| serde::de::Error::custom(format!("invalid VLAN ID key '{k}'")))?;
            out.insert(vid, v);
        }
        Ok(out)
    }
}

/// Server-enforced L2 placement policy for a peer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum HubPeerPlacementConfig {
    /// Plain L2 bridge domain without external VXLAN encapsulation.
    BridgeDomain {
        /// Domain ID configured in `domains`.
        domain_id: u32,
    },
    /// Server-forced single VNI placement (zero client trust).
    ForcedVni {
        /// Domain ID configured in `domains`.
        domain_id: u32,
        /// Server-forced 24-bit VNI.
        vni: u32,
    },
    /// Server-enforced 802.1Q VLAN-to-VNI trunk mapping.
    VlanTrunkToVni {
        /// Mapping of outer VLAN ID (`1..=4094`) to `(domain_id, vni)`.
        #[serde(with = "vlan_map_serde")]
        vlan_map: BTreeMap<u16, (u32, u32)>,
        /// Strip outer 802.1Q tag on ingress and re-push on egress.
        #[serde(default = "default_true")]
        strip_outer_vlan: bool,
    },
}

/// Per-peer L2 policy in `hub-server.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubPeerL2Config {
    /// Server-enforced bridge domain or forced VNI placement.
    pub placement: HubPeerPlacementConfig,
    /// PVLAN isolation (blocks client-to-client L2 forwarding inside the domain).
    #[serde(default)]
    pub client_isolation: bool,
    /// Maximum learned source MACs for this peer (`1..=1024`).
    #[serde(default = "default_max_macs")]
    pub max_macs: usize,
    /// Optional explicit source MAC allowlist (`aa:bb:cc:dd:ee:ff` strings; empty = unrestricted).
    #[serde(default)]
    pub allowed_macs: Vec<String>,
}

/// Per-peer L3 policy in `hub-server.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubPeerL3Config {
    /// Allowed source/destination CIDRs (e.g. `["10.231.0.10/32"]`).
    pub allowed_ips: Vec<String>,
    /// Optional primary IPv4 echoed inside read-only M2 debug info.
    #[serde(default)]
    pub assigned_ipv4: Option<Ipv4Addr>,
    /// Optional primary IPv6 echoed inside read-only M2 debug info.
    #[serde(default)]
    pub assigned_ipv6: Option<Ipv6Addr>,
    /// VRF identifier (default `0`).
    #[serde(default)]
    pub vrf_id: u32,
    /// Allow routing link-local/multicast (`224.0.0.0/24`, `fe80::/10`, `ff02::/16`) for FRR/BIRD.
    #[serde(default)]
    pub routing_link_local_allow: bool,
}

/// Authorized peer entry in `hub-server.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubPeerFileConfig {
    /// Stable nonzero peer ID (`1..=u32::MAX`).
    pub id: u32,
    /// Human-readable peer label (1..=48 ASCII chars).
    pub name: String,
    /// Client static X25519 public key (64 hex chars).
    pub noise_public_hex: String,
    /// Client Ed25519 member public key (64 hex chars).
    pub member_public_hex: String,
    /// Optional per-peer PSK (64 hex chars; required when `noise_profile == "ikpsk2"`).
    #[serde(default)]
    pub psk_hex: Option<String>,
    /// Server-enforced L2/VXLAN placement policy.
    #[serde(default)]
    pub l2: Option<HubPeerL2Config>,
    /// Server-enforced L3 policy.
    #[serde(default)]
    pub l3: Option<HubPeerL3Config>,
    /// Dedicated per-peer Linux TAP/TUN device (`l2-per-peer-tap` / `l3-per-peer-tun`).
    #[serde(default)]
    pub per_peer_device: Option<String>,
    /// Optional explicit per-peer sustained wire rate cap in bits/sec (`None` = uncapped 10 Gbps default).
    #[serde(default)]
    pub max_bps: Option<u64>,
}

/// Complete multi-client hub server JSON configuration (`hub-server.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubServerFileConfig {
    /// Version 1 by default. Version 2 requires `tcp_bundle_lanes`.
    pub version: u32,
    /// Fabric mode: `"l2-switch"`, `"l2-vxlan"`, `"l2-per-peer-tap"`, `"l3-shared-tun"`, or `"l3-per-peer-tun"`.
    pub mode: String,
    /// L3 shared-TUN client-to-client forwarding: `"disabled"` (default), `"kernel"`, or `"hairpin"`.
    #[serde(default = "default_c2c")]
    pub client_to_client: String,
    /// Noise handshake pattern: `"ik"` (default) or `"ikpsk2"`.
    #[serde(default = "default_noise_profile")]
    pub noise_profile: String,
    /// Server static X25519 secret key (64 hex chars).
    pub server_noise_secret_hex: String,
    /// Optional shared UDP demux bind accepting `quic-like`, `media-like`, and `tls-like` simultaneously.
    #[serde(default)]
    pub udp_bind: Option<SocketAddr>,
    /// Optional TCP/TLS 1.3 bind accepting `tcp` clients into the same fabric.
    #[serde(default)]
    pub tcp_bind: Option<SocketAddr>,
    /// Optional genuine Quinn QUIC bind accepting `quic` clients into the same fabric.
    #[serde(default)]
    pub quic_bind: Option<SocketAddr>,
    /// Optional Fake TCP (`raw-packet`) IPv4 raw-socket bind accepting `raw-packet` clients (Linux/Android).
    #[serde(default)]
    pub raw_bind: Option<SocketAddr>,
    /// `SO_MARK` ownership tag for `raw_bind` (`0` uses `DEFAULT_HUB_RAW_MARK`).
    #[serde(default = "default_raw_mark")]
    pub raw_mark: u32,
    /// Wrap Fake TCP (`raw-packet`) packet-phase payloads in 5-byte `tls-like` Application Data headers.
    #[serde(default)]
    pub raw_tls_like_cover: bool,
    /// Optional full-packet obfuscated UDP (`udp-obfs`) bind address.
    #[serde(default)]
    pub udp_obfs_bind: Option<SocketAddr>,
    /// 32-byte pre-shared obfuscation key (64 hex chars; required when `udp_obfs_bind` is set).
    #[serde(default)]
    pub udp_obfs_key_hex: Option<String>,
    /// Optional genuine HTTPS / HTTP/2 (`https`) bind address.
    #[serde(default)]
    pub https_bind: Option<SocketAddr>,
    /// Canonical HTTPS `:authority` for `https_bind` (default `"allowed.example"`).
    #[serde(default = "default_https_authority")]
    pub https_authority: String,
    /// Canonical HTTPS `:path` for `https_bind` (default `"/api/v1/stream"`).
    #[serde(default = "default_https_path")]
    pub https_path: String,
    /// Optional local/upstream HTTP/1.1 decoy reverse-proxy target for unauthenticated HTTPS probers.
    #[serde(default)]
    pub https_decoy_upstream: Option<SocketAddr>,
    /// Static decoy HTTP status when `https_decoy_upstream` is absent (default `404`).
    #[serde(default = "default_https_decoy_status")]
    pub https_decoy_status: u16,
    /// Static decoy HTTP body when `https_decoy_upstream` is absent.
    #[serde(default)]
    pub https_decoy_body: Option<String>,
    /// QUIC ALPN / framing disguise (`"legacy"` default or `"h3"`).
    #[serde(default = "default_quic_disguise")]
    pub quic_disguise: String,
    /// QUIC outer UDP wire defense (`"standard"` default, `"prelude"`, or `"obfs"`).
    #[serde(default = "default_quic_wire_defense")]
    pub quic_wire_defense: String,
    /// 32-byte QUIC outer obfuscation key (64 hex chars; required when `quic_wire_defense == "obfs"`).
    #[serde(default)]
    pub quic_obfs_key_hex: Option<String>,
    /// TCP raw-capsule mode (`"auto"` default, `"on"`, or `"off"`).
    #[serde(default = "default_tcp_raw_capsule")]
    pub tcp_raw_capsule: String,
    /// Two or four independent physical TCP/TLS connections per session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_bundle_lanes: Option<u8>,
    /// Wall-clock skew window in seconds for timestamped M1 UDP anti-replay (default `120`; `0` disables).
    #[serde(default = "default_udp_replay_window_secs")]
    pub udp_replay_window_secs: u64,
    /// Reject legacy untimestamped v1 UDP M1 offers (default `false` for backward compatibility).
    #[serde(default)]
    pub require_m1_timestamp: bool,
    /// Path to DER-encoded TLS leaf certificate (required when `tcp_bind`, `quic_bind`, `https_bind`, or `raw_bind` is set).
    #[serde(default)]
    pub tls_cert_der: Option<PathBuf>,
    /// Path to DER-encoded TLS private key (required when `tcp_bind`, `quic_bind`, or `raw_bind` is set).
    #[serde(default)]
    pub tls_key_der: Option<PathBuf>,
    /// Optional shared multi-VNI VXLAN VTEP UDP bind (typically `0.0.0.0:4789`).
    #[serde(default)]
    pub vxlan_bind: Option<SocketAddr>,
    /// Maximum concurrent active sessions (`1..=1024`).
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// Handshake completion timeout in seconds (`1..=120`).
    #[serde(default = "default_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// QUIC congestion controller (`"bbr"` default, or `"cubic"`).
    #[serde(default = "default_quic_cc")]
    pub quic_cc: String,
    /// Allow QUIC RFC 9221 `DATAGRAM` data plane for v2 clients (default `true`).
    #[serde(default = "default_true")]
    pub allow_quic_datagram: bool,
    /// Allow Swift ARQ / SIMD GF(2^8) FEC data plane for v2 clients (default `true`).
    #[serde(default = "default_true")]
    pub allow_swift: bool,
    /// Allow single-AEAD `OuterTransportOnly` over authenticated TLS 1.3 / QUIC (default `true`).
    #[serde(default = "default_true")]
    pub allow_outer_aead_only: bool,
    /// Allow optional LZ4 payload compression for v2 clients (default `true`).
    #[serde(default = "default_true")]
    pub allow_lz4: bool,
    /// Allow opt-in paired two-connection directional lanes per peer (default `true`).
    #[serde(default = "default_true")]
    pub allow_paired_lanes: bool,
    /// Allow live cataloged record-family transitions (`Direct`, `SwiftArq`, `SwiftFec`, `Aligned`, `Packed`, default `true`).
    #[serde(default = "default_true")]
    pub allow_record_catalog: bool,
    /// Maximum inner device MTU negotiated with clients (`1280..=9000`, default `9000`).
    #[serde(default = "default_max_device_mtu")]
    pub max_device_mtu: u16,
    /// Maximum outer path MTU negotiated with clients (`1200..=1500`, default `1500`).
    #[serde(default = "default_max_path_mtu")]
    pub max_path_mtu: u16,
    /// Optional default per-peer wire rate budget in bits/sec (`0` = uncapped).
    #[serde(default)]
    pub default_rate_budget_bps: u64,
    /// L2 / VXLAN bridge domains (`l2-switch` / `l2-vxlan`).
    #[serde(default)]
    pub domains: Vec<HubDomainConfig>,
    /// Per-VRF host TUN uplinks (`l3-shared-tun`).
    #[serde(default)]
    pub host_tuns: Vec<HubHostTunConfig>,
    /// Authorized peer list.
    #[serde(default)]
    pub peers: Vec<HubPeerFileConfig>,
}

/// Complete multi-client hub client JSON configuration (`client-<name>.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HubClientFileConfig {
    /// Version 1 by default. Version 2 requires `tcp_bundle_lanes`.
    pub version: u32,
    /// Inner packet layer: `"tap"` (Ethernet) or `"tun"` (IP).
    pub layer: String,
    /// Canonical client carrier from [crate::carriers::CARRIERS].
    pub carrier: String,
    /// Server UDP, TCP/TLS, QUIC, or Fake TCP endpoint.
    pub remote: SocketAddr,
    /// Optional local OS TAP/TUN device name to bridge.
    #[serde(default)]
    pub device: Option<String>,
    /// Noise handshake pattern: `"ik"` or `"ikpsk2"`.
    #[serde(default = "default_noise_profile")]
    pub noise_profile: String,
    /// Client static X25519 secret key (64 hex chars).
    pub client_noise_secret_hex: String,
    /// Pinned server static X25519 public key (64 hex chars).
    pub server_noise_public_hex: String,
    /// Optional per-peer PSK (64 hex chars; required when `noise_profile == "ikpsk2"`).
    #[serde(default)]
    pub psk_hex: Option<String>,
    /// Client Ed25519 PKCS#8 private identity key (hex).
    pub member_pkcs8_hex: String,
    /// DER-encoded server CA/self-signed certificate for TCP, HTTPS, QUIC or raw packets.
    #[serde(default)]
    pub tls_ca_der: Option<PathBuf>,
    /// Expected TLS server name for certificate verification (default `"hub.l2tunnel.internal"`).
    #[serde(default)]
    pub server_name: Option<String>,
    /// Optional decoy SNI presented in TLS ClientHello (e.g. `"google.com"`).
    #[serde(default)]
    pub sni: Option<String>,
    /// Optional SHA-256 leaf certificate pin (64 hex chars).
    #[serde(default)]
    pub server_pin_sha256: Option<String>,
    /// Handshake timeout in seconds (`1..=120`).
    #[serde(default = "default_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// Requested engine from [super::HUB_ENGINES]. Legacy sends no offer.
    #[serde(default = "default_engine")]
    pub engine: String,
    /// Optional FEC repair ratio (e.g. `"1/8"`, `"1/4"`, `"1/3"`, `"off"`). `None` uses carrier default.
    #[serde(default)]
    pub fec: Option<String>,
    /// Optional payload compression: `"none"` (default) or `"lz4"`.
    #[serde(default = "default_compression")]
    pub compression: String,
    /// Optional inner protection suite: `"auto"` (default), `"outer-only"`, `"chacha20-poly1305"`,
    /// `"aes128-ccm4"`, `"chacha20-crc32c"`, or `"hmac-sha256"`.
    #[serde(default)]
    pub protection: Option<String>,
    /// Desired inner device MTU (`1280..=9000`, default `1500`).
    #[serde(default = "default_device_mtu")]
    pub device_mtu: u16,
    /// Desired outer path MTU (`1200..=1500`, default `1400`).
    #[serde(default = "default_path_mtu")]
    pub path_mtu: u16,
    /// Desired wire rate budget in bits/sec (`0` = uncapped).
    #[serde(default)]
    pub rate_budget_bps: u64,
    /// Keepalive probe interval in seconds (`0` disables, default `15`).
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_secs: u16,
    /// Dead-peer idle timeout in seconds (`0` disables, default `90`).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u16,
    /// Enable QUIC RFC 9221 `DATAGRAM` data plane when `carrier == "quic"` (default `true`).
    #[serde(default = "default_true")]
    pub quic_datagram: bool,
    /// QUIC congestion controller when `carrier == "quic"`: `"bbr"` (default) or `"cubic"`.
    #[serde(default = "default_quic_cc")]
    pub quic_cc: String,
    /// Wrap Fake TCP (`raw-packet`) packet-phase payloads in 5-byte `tls-like` Application Data headers.
    #[serde(default)]
    pub raw_tls_like_cover: bool,
    /// `SO_MARK` ownership tag for `raw-packet` (`0` uses `DEFAULT_HUB_RAW_MARK`).
    #[serde(default = "default_raw_mark")]
    pub raw_mark: u32,
    /// Optional driverless client VXLAN local UDP bind (e.g. `127.0.0.1:4789`, works without root/TAP!).
    #[serde(default)]
    pub vxlan_bind: Option<SocketAddr>,
    /// Optional driverless client VXLAN remote VTEP UDP peer address (paired with `vxlan_bind`).
    #[serde(default)]
    pub vxlan_peer: Option<SocketAddr>,
    /// Optional driverless client VXLAN 24-bit VNI (`0..=16_777_215`, paired with `vxlan_bind`).
    #[serde(default)]
    pub vni: Option<u32>,
    /// Reserved for compatibility. Hub rejects a requested SOCKS listener.
    #[serde(default)]
    pub socks_bind: Option<SocketAddr>,
    /// Enable bounded exponential auto-reconnect in standalone `hub-connect` (default `false`).
    #[serde(default)]
    pub auto_reconnect: bool,
    /// 32-byte pre-shared obfuscation key (64 hex chars; required for `carrier == "udp-obfs"` or `quic_wire_defense == "obfs"`).
    #[serde(default)]
    pub obfs_key_hex: Option<String>,
    /// Canonical HTTPS `:authority` for `carrier == "https"` or `quic_disguise == "h3"`.
    #[serde(default)]
    pub https_authority: Option<String>,
    /// Canonical HTTPS `:path` for `carrier == "https"` or `quic_disguise == "h3"`.
    #[serde(default)]
    pub https_path: Option<String>,
    /// Split the outbound TLS `ClientHello` record across the SNI hostname (`tcp` and `https`).
    #[serde(default)]
    pub tls_fragment_hello: bool,
    /// QUIC ALPN / framing disguise (`"legacy"` default or `"h3"`).
    #[serde(default = "default_quic_disguise")]
    pub quic_disguise: String,
    /// QUIC outer UDP wire defense (`"standard"` default, `"prelude"`, or `"obfs"`).
    #[serde(default = "default_quic_wire_defense")]
    pub quic_wire_defense: String,
    /// Prefer client UDP `sport <= dport` on QUIC binds.
    #[serde(default)]
    pub quic_prefer_low_sport: bool,
    /// TCP raw-capsule mode (`"auto"` default, `"on"`, or `"off"`).
    #[serde(default = "default_tcp_raw_capsule")]
    pub tcp_raw_capsule: String,
    /// Two or four independent physical TCP/TLS connections per session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_bundle_lanes: Option<u8>,
    /// Linux outer TCP MSS request for native TCP/TLS and HTTPS lanes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mss: Option<u16>,
    /// Client->hub logical MUX channel count (`1..=16`, distinct from outer connections, default `1`).
    #[serde(default = "default_mux_channels")]
    pub tx_mux_channels: u8,
    /// Hub->client logical MUX channel count (`1..=16`, distinct from outer connections, default `1`).
    #[serde(default = "default_mux_channels")]
    pub rx_mux_channels: u8,
    /// Logical MUX flow-to-channel mapping (`"crc32"` default or `"round-robin"`).
    #[serde(default = "default_mux_mapping")]
    pub mux_mapping: String,
    /// Optional carrier for a paired second outer downlink connection (opt-in two-connection mode).
    #[serde(default)]
    pub paired_downlink_carrier: Option<String>,
    /// Optional remote address for the paired second outer downlink connection (defaults to `remote`).
    #[serde(default)]
    pub paired_downlink_remote: Option<SocketAddr>,
}
