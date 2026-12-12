//! Multi-client hub JSON configuration, strict validation, provisioning helpers
//! (`init_hub_bundle` / `add_hub_peer`), and live Linux `hub-serve` / `hub-connect`
//! runners bridging real kernel TUN/TAP/VXLAN interfaces into [`l2tunnel_runtime::hub`].

use crate::carriers::{CARRIER_IDS, Carrier};
use l2tunnel_auth::{ClientSni, ClientTls, MemberKey, ServerIdentity, ServerTls};
use l2tunnel_cover::Appearance;
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::{LocalSecret, PeerKey, Profile as NoiseProfile};
use l2tunnel_hub::{
    ActiveCarrier, AssignedDebugInfo, HubClientOffer, HubCompression, HubDataPlaneMode,
    HubLaneBinding, HubMuxMapping, HubPeerId, HubProtectionSuite, HubServerTransportPolicy,
    IpPrefix, MAX_HUB_MUX_CHANNELS, NoiseKey, PeerL2Policy, PeerL3Policy, PeerQuotas, PeerRecord,
    PeerRegistry, PeerVxlanPlacement, StpPortMode, TcpRawCapsuleMode,
};
use l2tunnel_identity::MemberPublicKey;
use l2tunnel_platform_vxlan::MultiVniVtepHost;
#[cfg(target_os = "linux")]
use l2tunnel_platform_vxlan::{VxlanConfig, VxlanDevice};
use l2tunnel_quic::{
    ClientConfig as QuicClientConfig, CongestionControl as QuicCongestionControl,
    ServerConfig as QuicServerConfig,
};
use l2tunnel_router::ClientToClientMode;
#[cfg(target_os = "linux")]
use l2tunnel_runtime::hub::HubServer;
use l2tunnel_runtime::hub::{
    DEFAULT_HUB_RAW_MARK, HubClient, HubClientCarrier, HubClientConfig, HubFabric, HubFabricMode,
    HubServerConfig, HubSessionExitReason, HubSessionTermination, HubSnapshot, hub_quic_limits,
    hub_quic_profile, hub_quic_transport_tuning,
};
use l2tunnel_switch::{SwitchDomainConfig, SwitchStpPolicy};
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::{
    BumPolicy, DomainId, FdbConfig, Mac, PeerId as VtepPeerId, UnknownUnicastPolicy, VlanPolicy,
};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Supported schema version for hub server and client JSON configurations.
pub const HUB_CONFIG_VERSION: u32 = 1;
const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CERT_DER_BYTES: usize = 64 * 1024;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn default_true() -> bool {
    true
}

fn default_c2c() -> String {
    "disabled".to_owned()
}

fn default_noise_profile() -> String {
    "ik".to_owned()
}

fn default_max_sessions() -> usize {
    256
}

fn default_timeout_secs() -> u64 {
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

fn default_raw_mark() -> u32 {
    DEFAULT_HUB_RAW_MARK
}

fn default_quic_cc() -> String {
    "bbr".to_owned()
}

fn default_max_device_mtu() -> u16 {
    9000
}

fn default_max_path_mtu() -> u16 {
    1500
}

fn default_engine() -> String {
    "swift-fec".to_owned()
}

fn default_compression() -> String {
    "none".to_owned()
}

fn default_device_mtu() -> u16 {
    1500
}

fn default_path_mtu() -> u16 {
    1400
}

fn default_keepalive_secs() -> u16 {
    15
}

fn default_idle_timeout_secs() -> u16 {
    90
}

fn default_https_authority() -> String {
    "allowed.example".to_owned()
}

fn default_https_path() -> String {
    "/api/v1/stream".to_owned()
}

fn default_https_decoy_status() -> u16 {
    404
}

fn default_quic_disguise() -> String {
    "legacy".to_owned()
}

fn default_quic_wire_defense() -> String {
    "standard".to_owned()
}

fn default_tcp_raw_capsule() -> String {
    "off".to_owned()
}

fn default_udp_replay_window_secs() -> u64 {
    120
}

fn default_mux_channels() -> u8 {
    1
}

fn default_mux_mapping() -> String {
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
    /// Must equal [`HUB_CONFIG_VERSION`] (`1`).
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
    /// Must equal [`HUB_CONFIG_VERSION`] (`1`).
    pub version: u32,
    /// Inner packet layer: `"tap"` (Ethernet) or `"tun"` (IP).
    pub layer: String,
    /// Carrier: `"quic-like"`, `"media-like"`, `"tls-like"`, `"openvpn-like"`, `"tcp"`, `"quic"`, or `"raw-packet"`.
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
    /// DER-encoded server CA/self-signed certificate (required for `"tcp"`, `"quic"`, `"raw-packet"`).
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
    /// Hub v2 data-plane engine: `"swift-fec"` (default), `"swift-arq"`, `"direct"`, or `"legacy"` (exact v0.3.0 wire).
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
    /// Optional local SOCKS5 bind address when bridged via daemon/runner (L3 TUN).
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

fn parse_c2c(mode: &str) -> io::Result<ClientToClientMode> {
    match mode {
        "disabled" => Ok(ClientToClientMode::Disabled),
        "kernel" => Ok(ClientToClientMode::Kernel),
        "hairpin" | "userspace-hairpin" => Ok(ClientToClientMode::UserspaceHairpin),
        other => Err(invalid(format!(
            "invalid client_to_client '{other}' (expected disabled|kernel|hairpin)"
        ))),
    }
}

fn parse_fabric_mode(mode: &str, c2c: ClientToClientMode) -> io::Result<HubFabricMode> {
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

fn parse_noise_profile(profile: &str) -> io::Result<NoiseProfile> {
    match profile {
        "ik" => Ok(NoiseProfile::Ik),
        "ikpsk2" => Ok(NoiseProfile::IkPsk2),
        other => Err(invalid(format!(
            "invalid noise_profile '{other}' (expected ik|ikpsk2)"
        ))),
    }
}

fn parse_stp_policy(stp: &str) -> io::Result<SwitchStpPolicy> {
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

/// Parse a Hub carrier string into [`ActiveCarrier`].
pub fn parse_hub_carrier(carrier: &str) -> io::Result<ActiveCarrier> {
    Ok(carrier_profile(carrier)?.hub)
}

fn carrier_profile(carrier: &str) -> io::Result<Carrier> {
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

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() as usize > limit {
        return Err(invalid(format!(
            "file {} exceeds maximum allowed size ({limit} bytes)",
            path.display()
        )));
    }
    fs::read(path)
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn resolve_path(base_dir: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

impl HubServerFileConfig {
    /// Load and parse a `hub-server.json` file with bounded size checking.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("invalid hub server JSON: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse fabric mode, Noise profile, registry, and domain mappings strictly (no I/O).
    pub fn validate(&self) -> io::Result<(HubFabricMode, NoiseProfile, PeerRegistry)> {
        if self.version != HUB_CONFIG_VERSION {
            return Err(invalid(format!(
                "unsupported hub config version {} (expected {HUB_CONFIG_VERSION})",
                self.version
            )));
        }
        if self.udp_bind.is_none()
            && self.udp_obfs_bind.is_none()
            && self.tcp_bind.is_none()
            && self.https_bind.is_none()
            && self.quic_bind.is_none()
            && self.raw_bind.is_none()
        {
            return Err(invalid(
                "hub requires at least one of udp_bind, udp_obfs_bind, tcp_bind, https_bind, quic_bind, or raw_bind",
            ));
        }
        if (self.tcp_bind.is_some()
            || self.https_bind.is_some()
            || self.quic_bind.is_some()
            || self.raw_bind.is_some())
            && (self.tls_cert_der.is_none() || self.tls_key_der.is_none())
        {
            return Err(invalid(
                "tcp_bind, https_bind, quic_bind, and raw_bind require both tls_cert_der and tls_key_der",
            ));
        }
        if self.udp_obfs_bind.is_some() {
            let key_hex = self
                .udp_obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("udp_obfs_bind requires udp_obfs_key_hex (64 hex chars)"))?;
            let key = decode_hex_32(key_hex, "udp_obfs_key_hex")?;
            if key == [0u8; 32] {
                return Err(invalid("udp_obfs_key_hex must not be all-zero"));
            }
        }
        let _ = parse_quic_cc(&self.quic_cc)?;
        let _ = parse_tcp_raw_capsule(&self.tcp_raw_capsule)?;
        let _ = parse_quic_disguise(
            &self.quic_disguise,
            Some(&self.https_authority),
            Some(&self.https_path),
        )?;
        let _ = parse_quic_wire_defense(
            &self.quic_wire_defense,
            self.quic_obfs_key_hex
                .as_deref()
                .or(self.udp_obfs_key_hex.as_deref()),
        )?;
        if self.https_bind.is_some() {
            l2tunnel_auth::https_request::Request::new(
                &self.https_authority,
                &self.https_path,
                l2tunnel_core::ConfigDigest([0; 32]),
            )
            .map_err(|e| invalid(format!("invalid https_authority/https_path: {e:?}")))?;
        }
        if !(1280..=9000).contains(&self.max_device_mtu) {
            return Err(invalid("max_device_mtu must be 1280..=9000"));
        }
        if !(1200..=1500).contains(&self.max_path_mtu) {
            return Err(invalid("max_path_mtu must be 1200..=1500"));
        }
        if self.max_sessions == 0 || self.max_sessions > 1024 {
            return Err(invalid("max_sessions must be 1..=1024"));
        }
        if self.handshake_timeout_secs == 0 || self.handshake_timeout_secs > 120 {
            return Err(invalid("handshake_timeout_secs must be 1..=120"));
        }
        let c2c = parse_c2c(&self.client_to_client)?;
        let mode = parse_fabric_mode(&self.mode, c2c)?;
        let profile = parse_noise_profile(&self.noise_profile)?;
        let _server_sec = decode_hex_32(&self.server_noise_secret_hex, "server_noise_secret_hex")?;

        let mut domain_vnis: BTreeMap<u32, Option<Vni>> = BTreeMap::new();
        let mut seen_vnis = std::collections::BTreeSet::new();
        for dom in &self.domains {
            let _ = parse_stp_policy(&dom.stp)?;
            let vni = match dom.vni {
                Some(raw) => {
                    let v =
                        Vni::new(raw).map_err(|e| invalid(format!("invalid VNI {raw}: {e:?}")))?;
                    if !seen_vnis.insert(v.get()) {
                        return Err(invalid(format!("duplicate VNI {}", v.get())));
                    }
                    Some(v)
                }
                None => None,
            };
            if domain_vnis.insert(dom.domain_id, vni).is_some() {
                return Err(invalid(format!("duplicate domain_id {}", dom.domain_id)));
            }
        }

        let mut registry = PeerRegistry::new(self.max_sessions.max(self.peers.len()).max(1))
            .map_err(|e| invalid(format!("peer registry: {e:?}")))?;
        for peer in &self.peers {
            let noise_pub = decode_hex_32(&peer.noise_public_hex, "noise_public_hex")?;
            let member_pub = decode_hex_32(&peer.member_public_hex, "member_public_hex")?;
            if matches!(profile, NoiseProfile::IkPsk2) {
                let psk_raw = peer.psk_hex.as_deref().ok_or_else(|| {
                    invalid(format!("peer '{}' missing psk_hex for ikpsk2", peer.name))
                })?;
                let _ = decode_hex_32(psk_raw, "psk_hex")?;
            } else if let Some(psk_raw) = &peer.psk_hex {
                let _ = decode_hex_32(psk_raw, "psk_hex")?;
            }

            let l2 = match &peer.l2 {
                Some(cfg) => {
                    let placement = match &cfg.placement {
                        HubPeerPlacementConfig::BridgeDomain { domain_id } => {
                            if !domain_vnis.contains_key(domain_id)
                                && matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan)
                            {
                                return Err(invalid(format!(
                                    "peer '{}' references unknown domain_id {domain_id}",
                                    peer.name
                                )));
                            }
                            PeerVxlanPlacement::BridgeDomain(DomainId(*domain_id))
                        }
                        HubPeerPlacementConfig::ForcedVni { domain_id, vni } => {
                            let parsed_vni = Vni::new(*vni)
                                .map_err(|e| invalid(format!("invalid forced_vni {vni}: {e:?}")))?;
                            if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan) {
                                match domain_vnis.get(domain_id) {
                                    Some(Some(dv)) if *dv == parsed_vni => {}
                                    _ => {
                                        return Err(invalid(format!(
                                            "peer '{}' forced_vni {vni} does not match configured domain_id {domain_id}",
                                            peer.name
                                        )));
                                    }
                                }
                            }
                            PeerVxlanPlacement::ForcedVni {
                                domain: DomainId(*domain_id),
                                vni: parsed_vni,
                            }
                        }
                        HubPeerPlacementConfig::VlanTrunkToVni {
                            vlan_map,
                            strip_outer_vlan,
                        } => {
                            if vlan_map.is_empty() {
                                return Err(invalid(format!(
                                    "peer '{}' vlan_map must not be empty",
                                    peer.name
                                )));
                            }
                            let mut mapped = BTreeMap::new();
                            for (&vid, &(dom_id, raw_vni)) in vlan_map {
                                if vid == 0 || vid >= 4095 {
                                    return Err(invalid(format!(
                                        "peer '{}' invalid VLAN ID {vid} (expected 1..=4094)",
                                        peer.name
                                    )));
                                }
                                let v = Vni::new(raw_vni).map_err(|e| {
                                    invalid(format!("invalid trunk VNI {raw_vni}: {e:?}"))
                                })?;
                                if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan)
                                {
                                    match domain_vnis.get(&dom_id) {
                                        Some(Some(dv)) if *dv == v => {}
                                        _ => {
                                            return Err(invalid(format!(
                                                "peer '{}' trunk VLAN {vid} -> (domain {dom_id}, vni {raw_vni}) does not match configured domain",
                                                peer.name
                                            )));
                                        }
                                    }
                                }
                                mapped.insert(vid, (DomainId(dom_id), v));
                            }
                            PeerVxlanPlacement::VlanTrunkToVni {
                                vlan_map: mapped,
                                strip_outer_vlan: *strip_outer_vlan,
                            }
                        }
                    };
                    let allowed_macs = if cfg.allowed_macs.is_empty() {
                        None
                    } else {
                        let mut set = BTreeSet::new();
                        for m in &cfg.allowed_macs {
                            set.insert(parse_mac(m)?);
                        }
                        Some(set)
                    };
                    Some(PeerL2Policy {
                        placement,
                        stp_mode: StpPortMode::BpduGuard,
                        client_isolation: cfg.client_isolation,
                        max_macs: cfg.max_macs,
                        allowed_macs,
                    })
                }
                None => None,
            };

            let l3 = match &peer.l3 {
                Some(cfg) => {
                    let mut prefixes = Vec::with_capacity(cfg.allowed_ips.len());
                    for cidr in &cfg.allowed_ips {
                        prefixes.push(parse_cidr(cidr)?);
                    }
                    Some(PeerL3Policy {
                        allowed_ips: prefixes,
                        assigned_ipv4: cfg.assigned_ipv4,
                        assigned_ipv6: cfg.assigned_ipv6,
                        vrf_id: cfg.vrf_id,
                        routing_link_local_allow: cfg.routing_link_local_allow,
                    })
                }
                None => None,
            };

            match mode {
                HubFabricMode::L2Switch | HubFabricMode::L2Vxlan if l2.is_none() => {
                    return Err(invalid(format!(
                        "peer '{}' requires l2 policy for mode '{}'",
                        peer.name, self.mode
                    )));
                }
                HubFabricMode::L3SharedTun(_) if l3.is_none() => {
                    return Err(invalid(format!(
                        "peer '{}' requires l3 policy for mode '{}'",
                        peer.name, self.mode
                    )));
                }
                _ => {}
            }

            let mut quotas = PeerQuotas::default();
            if let Some(cap) = peer.max_bps
                && cap > 0
            {
                quotas.max_bps = cap;
            }
            registry
                .insert(PeerRecord {
                    id: HubPeerId(peer.id),
                    name: peer.name.clone(),
                    noise_key: NoiseKey(noise_pub),
                    member_key: MemberPublicKey(member_pub),
                    l2,
                    l3,
                    quotas,
                })
                .map_err(|e| invalid(format!("peer '{}': {e:?}", peer.name)))?;
        }

        Ok((mode, profile, registry))
    }

    /// Build a live [`HubServerConfig`] and [`HubFabric`], attaching configured Linux TUN/TAP
    /// devices and shared multi-VNI VXLAN host socket.
    pub fn build_runtime(&self, base_dir: &Path) -> io::Result<(HubServerConfig, HubFabric)> {
        let (mode, noise_profile, registry) = self.validate()?;
        let server_noise_secret = Zeroizing::new(decode_hex_32(
            &self.server_noise_secret_hex,
            "server_noise_secret_hex",
        )?);
        let mut peer_psks = BTreeMap::new();
        for peer in &self.peers {
            if let Some(hex) = &peer.psk_hex {
                peer_psks.insert(
                    HubPeerId(peer.id),
                    Zeroizing::new(decode_hex_32(hex, "psk_hex")?),
                );
            }
        }
        let (server_tls, quic_server_config, https_server_tls) = if self.tcp_bind.is_some()
            || self.https_bind.is_some()
            || self.quic_bind.is_some()
            || self.raw_bind.is_some()
        {
            let cert_path = resolve_path(
                base_dir,
                self.tls_cert_der
                    .as_deref()
                    .ok_or_else(|| invalid("missing tls_cert_der"))?,
            );
            let key_path = resolve_path(
                base_dir,
                self.tls_key_der
                    .as_deref()
                    .ok_or_else(|| invalid("missing tls_key_der"))?,
            );
            let cert_der = read_bounded(&cert_path, MAX_CERT_DER_BYTES)?;
            let key_der = read_bounded(&key_path, MAX_CERT_DER_BYTES)?;
            let tls = if self.tcp_bind.is_some() || self.raw_bind.is_some() {
                Some(
                    ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
                        .map_err(|e| invalid(format!("server TLS credentials: {e:?}")))?,
                )
            } else {
                None
            };
            let quic = if self.quic_bind.is_some() {
                let mut tuning = hub_quic_transport_tuning();
                tuning.congestion_control = parse_quic_cc(&self.quic_cc)?;
                let disguise = parse_quic_disguise(
                    &self.quic_disguise,
                    Some(&self.https_authority),
                    Some(&self.https_path),
                )?;
                let defense = parse_quic_wire_defense(
                    &self.quic_wire_defense,
                    self.quic_obfs_key_hex
                        .as_deref()
                        .or(self.udp_obfs_key_hex.as_deref()),
                )?;
                Some(
                    QuicServerConfig::from_der(
                        std::slice::from_ref(&cert_der),
                        &key_der,
                        hub_quic_profile(),
                        hub_quic_limits(
                            self.max_sessions,
                            Duration::from_secs(self.handshake_timeout_secs),
                        ),
                    )
                    .map_err(|e| invalid(format!("server QUIC credentials: {e}")))?
                    .with_transport_tuning(tuning)
                    .map_err(|e| invalid(format!("server QUIC transport tuning: {e}")))?
                    .with_disguise(disguise)
                    .map_err(|e| invalid(format!("server QUIC disguise: {e}")))?
                    .with_wire_defense(defense)
                    .map_err(|e| invalid(format!("server QUIC wire defense: {e}")))?,
                )
            } else {
                None
            };
            let https_tls = if self.https_bind.is_some() {
                let decoy = if let Some(target) = self.https_decoy_upstream {
                    l2tunnel_https::DecoyPolicy::UpstreamHttp { target }
                } else {
                    l2tunnel_https::DecoyPolicy::Static {
                        status: self.https_decoy_status,
                        content_type: "text/plain; charset=utf-8".to_owned(),
                        body: self
                            .https_decoy_body
                            .as_deref()
                            .unwrap_or("not found\n")
                            .as_bytes()
                            .to_vec(),
                    }
                };
                Some(
                    l2tunnel_https::ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
                        .map_err(|e| invalid(format!("server HTTPS credentials: {e:?}")))?
                        .with_window_size(4 * 1024 * 1024)?
                        .with_decoy(decoy)?,
                )
            } else {
                None
            };
            (tls, quic, https_tls)
        } else {
            (None, None, None)
        };
        let udp_obfs_key = if self.udp_obfs_bind.is_some() {
            let hex = self
                .udp_obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("missing udp_obfs_key_hex"))?;
            Some(Zeroizing::new(decode_hex_32(hex, "udp_obfs_key_hex")?))
        } else {
            None
        };

        let mut fabric = HubFabric::new(mode)?;
        if let Some(vxlan_bind) = self.vxlan_bind {
            let max_frame = self
                .domains
                .iter()
                .map(|d| d.max_frame_bytes)
                .max()
                .unwrap_or(1518);
            let host = MultiVniVtepHost::bind(vxlan_bind, max_frame)?;
            fabric.set_vxlan_host(host)?;
        }

        if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan) {
            for dom in &self.domains {
                let vni = dom
                    .vni
                    .map(|raw| Vni::new(raw).map_err(|e| invalid(format!("vni {raw}: {e:?}"))))
                    .transpose()?;
                fabric.add_l2_domain(SwitchDomainConfig {
                    domain: DomainId(dom.domain_id),
                    vni,
                    vlan: VlanPolicy::PreserveAll,
                    unknown_unicast: UnknownUnicastPolicy::Flood,
                    fdb: FdbConfig {
                        max_entries: 4096,
                        aging_ttl_micros: 300_000_000,
                        move_window_micros: 1_000_000,
                        max_moves_per_window: 8,
                    },
                    bum: BumPolicy {
                        bytes_per_sec: 50_000_000,
                        burst_bytes: 2_000_000,
                        packets_per_sec: 50_000,
                        burst_packets: 2_000,
                        max_replicas_per_frame: 128,
                        per_peer_packets_per_sec: 5_000,
                    },
                    max_frame_bytes: dom.max_frame_bytes,
                    stp: parse_stp_policy(&dom.stp)?,
                    reject_recursive_vxlan: dom.reject_recursive_vxlan,
                    igmp_mld_snooping: dom.igmp_mld_snooping,
                })?;
                for ext in &dom.external_vteps {
                    fabric.add_vxlan_peer(
                        DomainId(dom.domain_id),
                        VtepPeerId(ext.peer_id),
                        ext.addr,
                    )?;
                }
                if let Some(tap_name) = &dom.host_tap {
                    attach_os_host_tap(&mut fabric, DomainId(dom.domain_id), tap_name)?;
                }
            }
        }

        if matches!(mode, HubFabricMode::L3SharedTun(_)) {
            for tun in &self.host_tuns {
                attach_os_host_tun(&mut fabric, tun.vrf_id, &tun.device)?;
            }
        }

        if matches!(
            mode,
            HubFabricMode::L2PerPeerTap | HubFabricMode::L3PerPeerTun
        ) {
            for peer in &self.peers {
                if let Some(dev_name) = &peer.per_peer_device {
                    attach_os_per_peer(
                        &mut fabric,
                        HubPeerId(peer.id),
                        dev_name,
                        mode.packet_layer(),
                    )?;
                }
            }
        }

        let transport_policy = HubServerTransportPolicy {
            allow_quic_datagram: self.allow_quic_datagram,
            allow_swift: self.allow_swift,
            allow_outer_aead_only: self.allow_outer_aead_only,
            allow_lz4: self.allow_lz4,
            allow_paired_lanes: self.allow_paired_lanes,
            allow_record_catalog: self.allow_record_catalog,
            max_device_mtu: self.max_device_mtu,
            max_path_mtu: self.max_path_mtu,
            default_rate_budget_bps: self.default_rate_budget_bps,
            udp_replay_window_secs: self.udp_replay_window_secs,
            require_m1_timestamp: self.require_m1_timestamp,
            tcp_raw_capsule: parse_tcp_raw_capsule(&self.tcp_raw_capsule)?,
            ..HubServerTransportPolicy::default()
        };
        let server_cfg = HubServerConfig {
            mode,
            server_noise_secret,
            noise_profile,
            registry,
            peer_psks,
            udp_bind: self.udp_bind,
            tcp_bind: self.tcp_bind,
            server_tls,
            quic_bind: self.quic_bind,
            quic_server_config,
            raw_bind: self.raw_bind,
            raw_mark: self.raw_mark,
            raw_tls_like_cover: self.raw_tls_like_cover,
            udp_obfs_bind: self.udp_obfs_bind,
            udp_obfs_key,
            https_bind: self.https_bind,
            https_server_tls,
            https_authority: self.https_authority.clone(),
            https_path: self.https_path.clone(),
            max_sessions: self.max_sessions,
            handshake_timeout: Duration::from_secs(self.handshake_timeout_secs),
            transport_policy,
        };
        Ok((server_cfg, fabric))
    }
}

#[cfg(target_os = "linux")]
fn attach_os_host_tap(fabric: &mut HubFabric, domain: DomainId, name: &str) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, PacketLayer::Ethernet)?;
    fabric.attach_host_tap(domain, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_host_tap(_fabric: &mut HubFabric, _domain: DomainId, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS TAP attachment is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn attach_os_host_tun(fabric: &mut HubFabric, vrf_id: u32, name: &str) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, PacketLayer::Ip)?;
    fabric.attach_host_tun(vrf_id, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_host_tun(_fabric: &mut HubFabric, _vrf_id: u32, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS TUN attachment is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn attach_os_per_peer(
    fabric: &mut HubFabric,
    peer_id: HubPeerId,
    name: &str,
    layer: PacketLayer,
) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, layer)?;
    fabric.attach_per_peer_device(peer_id, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_per_peer(
    _fabric: &mut HubFabric,
    _peer_id: HubPeerId,
    _name: &str,
    _layer: PacketLayer,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "per-peer OS TAP/TUN attachment is only supported on Linux",
    ))
}

impl HubClientFileConfig {
    /// Load and validate a `client-<name>.json` file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("invalid hub client JSON: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Strictly validate client config fields without performing I/O.
    pub fn validate(&self) -> io::Result<(PacketLayer, NoiseProfile)> {
        if self.version != HUB_CONFIG_VERSION {
            return Err(invalid(format!(
                "unsupported hub client config version {} (expected {HUB_CONFIG_VERSION})",
                self.version
            )));
        }
        let layer = match self.layer.as_str() {
            "tap" => PacketLayer::Ethernet,
            "tun" => PacketLayer::Ip,
            other => {
                return Err(invalid(format!(
                    "invalid layer '{other}' (expected tap|tun)"
                )));
            }
        };
        let carrier = carrier_profile(&self.carrier)?;
        let profile = parse_noise_profile(&self.noise_profile)?;
        let _ = decode_hex_32(&self.client_noise_secret_hex, "client_noise_secret_hex")?;
        let _ = decode_hex_32(&self.server_noise_public_hex, "server_noise_public_hex")?;
        if matches!(profile, NoiseProfile::IkPsk2) {
            let p = self
                .psk_hex
                .as_deref()
                .ok_or_else(|| invalid("psk_hex required for ikpsk2"))?;
            let _ = decode_hex_32(p, "psk_hex")?;
        }
        let pkcs8 = decode_hex(&self.member_pkcs8_hex)?;
        let _ = MemberKey::from_pkcs8(&pkcs8)
            .map_err(|e| invalid(format!("invalid member_pkcs8_hex: {e:?}")))?;
        if carrier.hub_requires_ca() && self.tls_ca_der.is_none() {
            return Err(invalid(
                "tcp, https, quic, and raw-packet carriers require tls_ca_der",
            ));
        }
        if self.carrier == "udp-obfs" {
            let hex = self
                .obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("udp-obfs carrier requires obfs_key_hex (64 hex chars)"))?;
            let key = decode_hex_32(hex, "obfs_key_hex")?;
            if key == [0u8; 32] {
                return Err(invalid("obfs_key_hex must not be all-zero"));
            }
        }
        let _ = parse_tcp_raw_capsule(&self.tcp_raw_capsule)?;
        let _ = parse_quic_disguise(
            &self.quic_disguise,
            self.https_authority.as_deref(),
            self.https_path.as_deref(),
        )?;
        let _ = parse_quic_wire_defense(&self.quic_wire_defense, self.obfs_key_hex.as_deref())?;
        if self.carrier == "https" {
            let auth = self.https_authority.as_deref().unwrap_or("allowed.example");
            let path = self.https_path.as_deref().unwrap_or("/api/v1/stream");
            l2tunnel_auth::https_request::Request::new(
                auth,
                path,
                l2tunnel_core::ConfigDigest([0; 32]),
            )
            .map_err(|e| invalid(format!("invalid https_authority/https_path: {e:?}")))?;
        }
        if let Some(pin) = &self.server_pin_sha256 {
            let _ = decode_hex_32(pin, "server_pin_sha256")?;
        }
        if self.handshake_timeout_secs == 0 || self.handshake_timeout_secs > 120 {
            return Err(invalid("handshake_timeout_secs must be 1..=120"));
        }
        let engine_lc = self.engine.trim().to_ascii_lowercase();
        if matches!(
            engine_lc.as_str(),
            "proxy" | "tcp-proxy" | "measured-proxy" | "new_proxy"
        ) {
            return Err(invalid(
                "Common TCP-proxy record profiles are intentionally out of scope for Multi-Client Hub; use swift-fec|swift-arq|direct|aligned|packed|legacy",
            ));
        }
        if !matches!(
            engine_lc.as_str(),
            "" | "swift-fec" | "swift-arq" | "direct" | "aligned" | "packed" | "legacy"
        ) {
            return Err(invalid(format!(
                "invalid engine '{}' (expected swift-fec|swift-arq|direct|aligned|packed|legacy)",
                self.engine
            )));
        }
        if !(1..=MAX_HUB_MUX_CHANNELS).contains(&self.tx_mux_channels) {
            return Err(invalid(format!(
                "tx_mux_channels must be 1..={MAX_HUB_MUX_CHANNELS}"
            )));
        }
        if !(1..=MAX_HUB_MUX_CHANNELS).contains(&self.rx_mux_channels) {
            return Err(invalid(format!(
                "rx_mux_channels must be 1..={MAX_HUB_MUX_CHANNELS}"
            )));
        }
        let _ = parse_hub_mux_mapping(&self.mux_mapping)?;
        if self.is_paired() {
            if engine_lc == "legacy" {
                return Err(invalid(
                    "paired two-connection mode requires a Hub v2 engine (not legacy)",
                ));
            }
            if let Some(dn_carrier) = &self.paired_downlink_carrier
                && carrier_profile(dn_carrier)?.hub_requires_ca()
                && self.tls_ca_der.is_none()
            {
                return Err(invalid(
                    "paired_downlink_carrier tcp/https/quic/raw-packet requires tls_ca_der",
                ));
            }
        }
        if let Some(fec) = &self.fec {
            let _ = parse_fec_ratio(fec)?;
        }
        let _ = parse_hub_compression(&self.compression)?;
        if let Some(prot) = &self.protection {
            let _ = parse_hub_protection(prot)?;
        }
        let _ = parse_quic_cc(&self.quic_cc)?;
        if !(1280..=9000).contains(&self.device_mtu) {
            return Err(invalid("device_mtu must be 1280..=9000"));
        }
        if !(1200..=1500).contains(&self.path_mtu) {
            return Err(invalid("path_mtu must be 1200..=1500"));
        }
        if self.vxlan_bind.is_some() || self.vxlan_peer.is_some() || self.vni.is_some() {
            if layer != PacketLayer::Ethernet {
                return Err(invalid("client VXLAN attachment requires layer=tap"));
            }
            if self.vxlan_bind.is_none() || self.vxlan_peer.is_none() || self.vni.is_none() {
                return Err(invalid(
                    "client VXLAN requires vxlan_bind, vxlan_peer, and vni together",
                ));
            }
            if let Some(raw_vni) = self.vni {
                let _ = Vni::new(raw_vni)
                    .map_err(|e| invalid(format!("invalid client VNI {raw_vni}: {e:?}")))?;
            }
        }
        Ok((layer, profile))
    }

    /// Build the Hub v2 [`HubClientOffer`] from this file config (`None` when `engine == "legacy"`).
    pub fn build_transport_offer(&self) -> io::Result<Option<HubClientOffer>> {
        let engine_lc = self.engine.trim().to_ascii_lowercase();
        if engine_lc == "legacy" {
            return Ok(None);
        }
        let active_carrier = parse_hub_carrier(&self.carrier)?;
        let mut offer = HubClientOffer::for_carrier(active_carrier);
        match engine_lc.as_str() {
            "" | "swift-fec" => {
                if !matches!(
                    active_carrier,
                    ActiveCarrier::TcpTls | ActiveCarrier::HttpsH2
                ) {
                    offer.preferred_mode = HubDataPlaneMode::SwiftFec;
                }
            }
            "swift-arq" => {
                offer.preferred_mode = HubDataPlaneMode::SwiftArq;
                offer.fec_numerator = 0;
                offer.fec_denominator = 8;
            }
            "direct" => {
                offer.preferred_mode = HubDataPlaneMode::Direct;
                offer.fec_numerator = 0;
                offer.fec_denominator = 8;
            }
            "aligned" => {
                offer.preferred_mode = HubDataPlaneMode::Aligned;
            }
            "packed" => {
                offer.preferred_mode = HubDataPlaneMode::Packed;
            }
            other => {
                return Err(invalid(format!("invalid engine '{other}'")));
            }
        }
        if let Some(fec_str) = &self.fec {
            let (num, den) = parse_fec_ratio(fec_str)?;
            offer.fec_numerator = num;
            offer.fec_denominator = den;
            if num == 0 && matches!(offer.preferred_mode, HubDataPlaneMode::SwiftFec) {
                offer.preferred_mode = HubDataPlaneMode::SwiftArq;
            }
        }
        offer.preferred_compression = parse_hub_compression(&self.compression)?;
        if let Some(prot_str) = &self.protection
            && let Some(suite) = parse_hub_protection(prot_str)?
        {
            offer.preferred_protection = suite;
        }
        offer.device_mtu = self.device_mtu;
        offer.path_mtu = self.path_mtu;
        offer.rate_budget_bps = self.rate_budget_bps;
        offer.keepalive_secs = self.keepalive_secs;
        offer.idle_timeout_secs = self.idle_timeout_secs;
        offer.tx_mux_channels = self.tx_mux_channels;
        offer.rx_mux_channels = self.rx_mux_channels;
        offer.mux_mapping = parse_hub_mux_mapping(&self.mux_mapping)?;
        if matches!(active_carrier, ActiveCarrier::Quic) && !self.quic_datagram {
            offer.capabilities &= !l2tunnel_hub::capabilities::QUIC_DATAGRAM;
        }
        if matches!(active_carrier, ActiveCarrier::HttpsH2)
            || parse_tcp_raw_capsule(&self.tcp_raw_capsule)? == TcpRawCapsuleMode::Off
        {
            offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        }
        Ok(Some(offer))
    }

    /// Whether opt-in paired two-connection directional mode is configured.
    pub const fn is_paired(&self) -> bool {
        self.paired_downlink_carrier.is_some() || self.paired_downlink_remote.is_some()
    }

    /// Build paired `(uplink, downlink)` [`HubClientConfig`]s ready for [`HubClient::connect_pair`].
    pub fn build_paired_client_configs(
        &self,
        base_dir: &Path,
    ) -> io::Result<(HubClientConfig, HubClientConfig)> {
        if !self.is_paired() {
            return Err(invalid(
                "paired client configs require paired_downlink_carrier or paired_downlink_remote",
            ));
        }
        let uplink = self.build_client_config(base_dir)?;
        let mut dn_file = self.clone();
        if let Some(dn_carrier) = &self.paired_downlink_carrier {
            dn_file.carrier = dn_carrier.clone();
        }
        if let Some(dn_remote) = self.paired_downlink_remote {
            dn_file.remote = dn_remote;
        }
        dn_file.paired_downlink_carrier = None;
        dn_file.paired_downlink_remote = None;
        let downlink = dn_file.build_client_config(base_dir)?;
        Ok((uplink, downlink))
    }

    /// Build a live [`HubClientConfig`] ready for [`HubClient::connect`].
    pub fn build_client_config(&self, base_dir: &Path) -> io::Result<HubClientConfig> {
        let (layer, noise_profile) = self.validate()?;
        let client_noise_secret = Zeroizing::new(decode_hex_32(
            &self.client_noise_secret_hex,
            "client_noise_secret_hex",
        )?);
        let server_noise_public = PeerKey(decode_hex_32(
            &self.server_noise_public_hex,
            "server_noise_public_hex",
        )?);
        let psk = self
            .psk_hex
            .as_deref()
            .map(|h| decode_hex_32(h, "psk_hex").map(Zeroizing::new))
            .transpose()?;
        let member_pkcs8 = Zeroizing::new(decode_hex(&self.member_pkcs8_hex)?);
        let transport_offer = self.build_transport_offer()?;

        let load_tls_parts =
            || -> io::Result<(Vec<u8>, ClientSni, Option<ServerIdentity>, String)> {
                let ca_path = resolve_path(
                    base_dir,
                    self.tls_ca_der
                        .as_deref()
                        .ok_or_else(|| invalid("missing tls_ca_der"))?,
                );
                let ca_der = read_bounded(&ca_path, MAX_CERT_DER_BYTES)?;
                let sni = match &self.sni {
                    Some(name) => ClientSni::named(name)
                        .map_err(|e| invalid(format!("invalid sni '{name}': {e:?}")))?,
                    None => ClientSni::default(),
                };
                let pin = self
                    .server_pin_sha256
                    .as_deref()
                    .map(|h| decode_hex_32(h, "server_pin_sha256").map(ServerIdentity))
                    .transpose()?;
                let server_name = self
                    .server_name
                    .clone()
                    .unwrap_or_else(|| "hub.l2tunnel.internal".to_owned());
                Ok((ca_der, sni, pin, server_name))
            };

        let carrier = match parse_hub_carrier(&self.carrier)? {
            ActiveCarrier::QuicLike => HubClientCarrier::Udp {
                remote: self.remote,
                appearance: Appearance::QuicLike,
            },
            ActiveCarrier::MediaLike => HubClientCarrier::Udp {
                remote: self.remote,
                appearance: Appearance::MediaLike,
            },
            ActiveCarrier::TlsLike => HubClientCarrier::Udp {
                remote: self.remote,
                appearance: Appearance::TlsLike,
            },
            ActiveCarrier::StunLike => HubClientCarrier::Udp {
                remote: self.remote,
                appearance: Appearance::StunLike,
            },
            ActiveCarrier::OpenVpnLike => HubClientCarrier::OpenVpnLike {
                remote: self.remote,
            },
            ActiveCarrier::UdpObfs => {
                let hex = self
                    .obfs_key_hex
                    .as_deref()
                    .ok_or_else(|| invalid("missing obfs_key_hex for udp-obfs"))?;
                let key = Zeroizing::new(decode_hex_32(hex, "obfs_key_hex")?);
                HubClientCarrier::UdpObfs {
                    remote: self.remote,
                    key,
                }
            }
            ActiveCarrier::TcpTls => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = ClientTls::from_der_roots_with_policy(&[ca_der], sni, pin)
                    .map_err(|e| invalid(format!("client TLS config: {e:?}")))?
                    .with_fragment_hello(self.tls_fragment_hello);
                HubClientCarrier::TcpTls {
                    remote: self.remote,
                    tls,
                    server_name,
                }
            }
            ActiveCarrier::HttpsH2 => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = l2tunnel_https::ClientTls::from_der_roots_with_policy(
                    &[ca_der],
                    sni,
                    pin,
                    self.tls_fragment_hello,
                )
                .map_err(|e| invalid(format!("client HTTPS config: {e:?}")))?
                .with_window_size(4 * 1024 * 1024)?;
                let authority = self
                    .https_authority
                    .clone()
                    .unwrap_or_else(default_https_authority);
                let path = self.https_path.clone().unwrap_or_else(default_https_path);
                HubClientCarrier::HttpsH2 {
                    remote: self.remote,
                    tls,
                    server_name,
                    authority,
                    path,
                }
            }
            ActiveCarrier::Quic => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let mut tuning = hub_quic_transport_tuning();
                tuning.congestion_control = parse_quic_cc(&self.quic_cc)?;
                let disguise = parse_quic_disguise(
                    &self.quic_disguise,
                    self.https_authority.as_deref(),
                    self.https_path.as_deref(),
                )?;
                let defense =
                    parse_quic_wire_defense(&self.quic_wire_defense, self.obfs_key_hex.as_deref())?;
                let qcfg = QuicClientConfig::from_der_roots_with_policy(
                    &[ca_der],
                    sni,
                    pin,
                    hub_quic_profile(),
                    hub_quic_limits(4, Duration::from_secs(self.handshake_timeout_secs)),
                )
                .map_err(|e| invalid(format!("client QUIC config: {e}")))?
                .with_transport_tuning(tuning)
                .map_err(|e| invalid(format!("client QUIC transport tuning: {e}")))?
                .with_disguise(disguise)
                .map_err(|e| invalid(format!("client QUIC disguise: {e}")))?
                .with_wire_defense(defense)
                .map_err(|e| invalid(format!("client QUIC wire defense: {e}")))?
                .with_prefer_low_sport(self.quic_prefer_low_sport);
                HubClientCarrier::Quic {
                    remote: self.remote,
                    config: qcfg,
                    server_name,
                }
            }
            ActiveCarrier::RawPacket => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = ClientTls::from_der_roots_with_policy(&[ca_der], sni, pin)
                    .map_err(|e| invalid(format!("client TLS config: {e:?}")))?;
                HubClientCarrier::RawPacket {
                    remote: self.remote,
                    tls,
                    server_name,
                    tls_like_cover: self.raw_tls_like_cover,
                    mark: self.raw_mark,
                }
            }
        };

        Ok(HubClientConfig {
            layer,
            carrier,
            noise_profile,
            client_noise_secret,
            server_noise_public,
            psk,
            member_pkcs8,
            handshake_timeout: Duration::from_secs(self.handshake_timeout_secs),
            transport_offer,
        })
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

/// Format read-only server-assigned debug info as structured JSON for client CLI/GUI visibility.
pub fn assigned_debug_json(info: &AssignedDebugInfo) -> serde_json::Value {
    let negotiated = info.negotiated.map(|n| {
        serde_json::json!({
            "mode": format!("{:?}", n.mode),
            "protection": format!("{:?}", n.protection),
            "compression": format!("{:?}", n.compression),
            "fec_numerator": n.fec_numerator,
            "fec_denominator": n.fec_denominator,
            "device_mtu": n.device_mtu,
            "path_mtu": n.path_mtu,
            "rate_budget_bps": n.rate_budget_bps,
            "receive_rate_budget_bps": n.receive_rate_budget_bps,
            "use_quic_datagram": n.use_quic_datagram,
            "keepalive_secs": n.keepalive_secs,
            "idle_timeout_secs": n.idle_timeout_secs,
            "lane_role": n.lane_role.as_str(),
            "tx_mux_channels": n.tx_mux_channels,
            "rx_mux_channels": n.rx_mux_channels,
            "mux_mapping": match n.mux_mapping {
                HubMuxMapping::Crc32 => "crc32",
                HubMuxMapping::ConnectionRoundRobin => "connection-round-robin",
            },
        })
    });
    serde_json::json!({
        "event": "hub_connected",
        "peer_id": info.peer_id.0,
        "peer_name": info.peer_name,
        "assigned_cid": format!("{:016x}", info.assigned_cid.0),
        "assigned_ssrc": format!("{:08x}", info.assigned_ssrc.0),
        "forced_vni": info.forced_vni.map(Vni::get),
        "domain_id": info.domain_id.map(|d| d.0),
        "vrf_id": info.vrf_id,
        "assigned_ipv4": info.assigned_ipv4.map(|ip| ip.to_string()),
        "assigned_ipv6": info.assigned_ipv6.map(|ip| ip.to_string()),
        "isolated": info.isolated,
        "negotiated": negotiated,
    })
}

fn lane_binding_json(binding: Option<HubLaneBinding>) -> serde_json::Value {
    match binding {
        Some(b) => serde_json::json!({
            "lane_id": b.lane_id.0,
            "role": b.role.as_str(),
            "state": b.state.as_str(),
            "carrier": format!("{:?}", b.carrier),
            "channel": b.channel.as_str(),
            "remote_addr": b.remote_addr.to_string(),
            "generation": b.generation,
            "cid": format!("{:016x}", b.cid.0),
            "ssrc": format!("{:08x}", b.ssrc.0),
            "last_authenticated_micros": b.last_authenticated_micros,
        }),
        None => serde_json::json!({
            "state": "unbound",
        }),
    }
}

/// Format a typed [`HubSessionTermination`] as one structured JSON event (`"hub_disconnected"`).
pub fn hub_termination_json(term: &HubSessionTermination) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "event": "hub_disconnected",
        "reason": term.reason.code(),
        "intentional": term.reason.is_intentional(),
        "since_last_authenticated_rx_micros": term.since_last_authenticated_rx_micros,
        "session_uptime_micros": term.session_uptime_micros,
    });
    if let Some(map) = obj.as_object_mut() {
        match term.reason {
            HubSessionExitReason::IdleTimeout {
                idle_timeout_secs,
                since_last_authenticated_rx_micros,
            } => {
                map.insert(
                    "idle_timeout_secs".to_owned(),
                    serde_json::json!(idle_timeout_secs),
                );
                map.insert(
                    "since_last_authenticated_rx_micros".to_owned(),
                    serde_json::json!(since_last_authenticated_rx_micros),
                );
            }
            HubSessionExitReason::Io { kind, detail } => {
                map.insert("io_kind".to_owned(), serde_json::json!(format!("{kind:?}")));
                map.insert("detail".to_owned(), serde_json::json!(detail));
            }
            _ => {}
        }
    }
    obj
}

/// Map a typed [`HubSessionTermination`] to an `io::Result<()>` (`Ok(())` only on intentional shutdown).
pub fn hub_termination_to_io_result(term: &HubSessionTermination) -> io::Result<()> {
    match term.reason {
        HubSessionExitReason::Shutdown => Ok(()),
        HubSessionExitReason::IdleTimeout {
            idle_timeout_secs,
            since_last_authenticated_rx_micros,
        } => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "hub session idle timeout expired after {idle_timeout_secs}s (since_last_authenticated_rx_micros={since_last_authenticated_rx_micros})"
            ),
        )),
        HubSessionExitReason::DeviceClosed => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "hub local device closed",
        )),
        HubSessionExitReason::PeerClosed => Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "hub peer closed session",
        )),
        HubSessionExitReason::Cancelled => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "hub session cancelled",
        )),
        HubSessionExitReason::Io { kind, detail } => Err(io::Error::new(
            kind,
            format!("hub session I/O error: {detail}"),
        )),
    }
}

/// Serialize a live [`HubSnapshot`] to structured JSON for the hub control API.
pub fn snapshot_to_json(snap: &HubSnapshot) -> serde_json::Value {
    let sessions: Vec<serde_json::Value> = snap
        .active_sessions
        .iter()
        .map(|s| {
            serde_json::json!({
                "peer_id": s.peer_id.0,
                "lane_id": s.lane_id.0,
                "lane_role": s.lane_role.as_str(),
                "generation": s.generation,
                "carrier": format!("{:?}", s.carrier),
                "channel": s.channel.as_str(),
                "remote_addr": s.remote_addr.to_string(),
                "cid": format!("{:016x}", s.cid.0),
                "ssrc": format!("{:08x}", s.ssrc.0),
                "activated_micros": s.activated_micros,
                "last_authenticated_micros": s.last_authenticated_micros,
            })
        })
        .collect();
    let peer_bindings: serde_json::Map<String, serde_json::Value> = snap
        .peer_bindings
        .iter()
        .map(|(pid, b)| {
            (
                pid.0.to_string(),
                serde_json::json!({
                    "peer_id": b.peer_id.0,
                    "paired": b.paired,
                    "active_outer_connections": b.active_outer_connections,
                    "control_shares_data_channel": b.control_shares_data_channel,
                    "control_lane": lane_binding_json(b.control_lane),
                    "uplink_data_lane": lane_binding_json(b.uplink_data_lane),
                    "downlink_data_lane": lane_binding_json(b.downlink_data_lane),
                }),
            )
        })
        .collect();
    let fdb: Vec<serde_json::Value> = snap
        .fabric
        .fdb
        .iter()
        .map(|e| {
            serde_json::json!({
                "domain": e.domain.0,
                "vni": e.vni.map(Vni::get),
                "vlan": e.vlan,
                "mac": format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    e.mac.0[0], e.mac.0[1], e.mac.0[2], e.mac.0[3], e.mac.0[4], e.mac.0[5]
                ),
                "port": format!("{:?}", e.port),
                "last_seen_micros": e.last_seen_micros,
            })
        })
        .collect();
    let l2 = snap.fabric.l2.map(|s| {
        serde_json::json!({
            "forwarded_frames": s.forwarded_frames,
            "unicast_deliveries": s.unicast_deliveries,
            "bum_deliveries": s.bum_deliveries,
            "broadcast_deliveries": s.broadcast_deliveries,
            "multicast_deliveries": s.multicast_deliveries,
            "unknown_unicast_deliveries": s.unknown_unicast_deliveries,
            "bpdu_guard_drops": s.bpdu_guard_drops,
            "recursive_vxlan_drops": s.recursive_vxlan_drops,
            "mac_policy_drops": s.mac_policy_drops,
            "isolation_drops": s.isolation_drops,
            "bum_budget_drops": s.bum_budget_drops,
            "vlan_drops": s.vlan_drops,
            "loop_drops": s.loop_drops,
            "mcast_snooping_pruned": s.mcast_snooping_pruned,
            "flap_quarantines": s.flap_quarantines,
        })
    });
    let l3 = snap.fabric.l3.map(|r| {
        serde_json::json!({
            "routed_to_host": r.forwarded_to_host,
            "routed_to_peer": r.forwarded_to_peer,
            "routed_hairpin": r.hairpinned_client_to_client,
            "dropped_malformed": r.dropped_malformed,
            "dropped_spoofed_source": r.dropped_spoofed_source,
            "dropped_no_route": r.dropped_no_route,
            "dropped_client_to_client": r.dropped_client_to_client,
            "link_local_passed": r.routing_link_local_admitted,
        })
    });
    let udp = serde_json::json!({
        "m1_received": snap.udp.m1_received,
        "m1_rejected": snap.udp.m1_rejected,
        "m1_replayed": snap.udp.m1_replayed,
        "m2_sent": snap.udp.m2_sent,
        "c_conf_received": snap.udp.c_conf_received,
        "c_conf_rejected": snap.udp.c_conf_rejected,
        "s_conf_sent": snap.udp.s_conf_sent,
        "s_conf_replayed": snap.udp.s_conf_replayed,
        "handshakes_expired": snap.udp.handshakes_expired,
        "rx_datagrams": snap.udp.rx_datagrams,
        "rx_peek_rejected": snap.udp.rx_peek_rejected,
        "rx_unknown_session": snap.udp.rx_unknown_session,
        "rx_cover_decode_errors": snap.udp.rx_cover_decode_errors,
        "rx_aead_open_errors": snap.udp.rx_aead_open_errors,
        "rx_forwarded_to_fabric": snap.udp.rx_forwarded_to_fabric,
        "rx_max_datagram_bytes": snap.udp.rx_max_datagram_bytes,
        "tx_datagrams": snap.udp.tx_datagrams,
        "tx_send_errors": snap.udp.tx_send_errors,
        "tx_max_datagram_bytes": snap.udp.tx_max_datagram_bytes,
    });
    let peer_metrics: serde_json::Map<String, serde_json::Value> = snap
        .peer_metrics
        .iter()
        .map(|(pid, m)| {
            (
                pid.0.to_string(),
                serde_json::json!({
                    "tx_packets": m.tx_packets,
                    "tx_bytes": m.tx_bytes,
                    "rx_packets": m.rx_packets,
                    "rx_bytes": m.rx_bytes,
                    "wire_tx_packets": m.wire_tx_packets,
                    "wire_tx_bytes": m.wire_tx_bytes,
                    "wire_rx_packets": m.wire_rx_packets,
                    "wire_rx_bytes": m.wire_rx_bytes,
                    "tx_drops": m.tx_drops,
                    "rx_drops": m.rx_drops,
                    "rtt_micros": m.rtt_micros,
                    "swift_sources": m.swift_sources,
                    "swift_repairs": m.swift_repairs,
                    "swift_retransmits": m.swift_retransmits,
                    "swift_recovered": m.swift_recovered,
                    "swift_duplicates": m.swift_duplicates,
                    "fec_numerator": m.fec_numerator,
                    "fec_denominator": m.fec_denominator,
                    "device_mtu": m.device_mtu,
                    "path_mtu": m.path_mtu,
                    "rate_budget_bps": m.rate_budget_bps,
                    "receive_rate_budget_bps": m.receive_rate_budget_bps,
                    "tx_mux_channels": m.tx_mux_channels,
                    "rx_mux_channels": m.rx_mux_channels,
                    "record_epoch": m.record_epoch,
                    "mux_admitted_packets": m.mux_admitted_packets,
                }),
            )
        })
        .collect();
    serde_json::json!({
        "ok": true,
        "mode": format!("{:?}", snap.mode),
        "udp_addr": snap.udp_addr.map(|a| a.to_string()),
        "udp_obfs_addr": snap.udp_obfs_addr.map(|a| a.to_string()),
        "tcp_addr": snap.tcp_addr.map(|a| a.to_string()),
        "https_addr": snap.https_addr.map(|a| a.to_string()),
        "quic_addr": snap.quic_addr.map(|a| a.to_string()),
        "raw_addr": snap.raw_addr.map(|a| a.to_string()),
        "configured_peers": snap.configured_peers,
        "active_sessions": sessions,
        "peer_bindings": peer_bindings,
        "peer_metrics": peer_metrics,
        "routing_control_packets": snap.fabric.routing_control_packets,
        "udp": udp,
        "l2": l2,
        "l3": l3,
        "fdb": fdb,
    })
}

/// Send one newline-delimited JSON admin command to a running `l2tunneld hub-serve --control-socket`.
#[cfg(unix)]
pub fn hub_control_request(
    socket_path: &Path,
    request: &serde_json::Value,
) -> io::Result<serde_json::Value> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = serde_json::to_string(request).map_err(io::Error::other)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let n = reader.read_line(&mut reply)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "hub control socket closed without reply",
        ));
    }
    serde_json::from_str(&reply).map_err(|e| invalid(format!("invalid hub control reply: {e}")))
}

#[cfg(target_os = "linux")]
fn build_peer_record_from_file(
    peer: &HubPeerFileConfig,
    profile: NoiseProfile,
) -> io::Result<(PeerRecord, Option<Zeroizing<[u8; 32]>>)> {
    let noise_pub = decode_hex_32(&peer.noise_public_hex, "noise_public_hex")?;
    let member_pub = decode_hex_32(&peer.member_public_hex, "member_public_hex")?;
    let psk = if matches!(profile, NoiseProfile::IkPsk2) {
        let psk_raw = peer
            .psk_hex
            .as_deref()
            .ok_or_else(|| invalid(format!("peer '{}' missing psk_hex for ikpsk2", peer.name)))?;
        Some(Zeroizing::new(decode_hex_32(psk_raw, "psk_hex")?))
    } else if let Some(psk_raw) = &peer.psk_hex {
        Some(Zeroizing::new(decode_hex_32(psk_raw, "psk_hex")?))
    } else {
        None
    };

    let l2 = match &peer.l2 {
        Some(cfg) => {
            let placement = match &cfg.placement {
                HubPeerPlacementConfig::BridgeDomain { domain_id } => {
                    PeerVxlanPlacement::BridgeDomain(DomainId(*domain_id))
                }
                HubPeerPlacementConfig::ForcedVni { domain_id, vni } => {
                    let parsed_vni = Vni::new(*vni)
                        .map_err(|e| invalid(format!("invalid forced_vni {vni}: {e:?}")))?;
                    PeerVxlanPlacement::ForcedVni {
                        domain: DomainId(*domain_id),
                        vni: parsed_vni,
                    }
                }
                HubPeerPlacementConfig::VlanTrunkToVni {
                    vlan_map,
                    strip_outer_vlan,
                } => {
                    let mut mapped = BTreeMap::new();
                    for (&vid, &(dom_id, raw_vni)) in vlan_map {
                        let v = Vni::new(raw_vni)
                            .map_err(|e| invalid(format!("invalid trunk VNI {raw_vni}: {e:?}")))?;
                        mapped.insert(vid, (DomainId(dom_id), v));
                    }
                    PeerVxlanPlacement::VlanTrunkToVni {
                        vlan_map: mapped,
                        strip_outer_vlan: *strip_outer_vlan,
                    }
                }
            };
            let allowed_macs = if cfg.allowed_macs.is_empty() {
                None
            } else {
                let mut set = BTreeSet::new();
                for m in &cfg.allowed_macs {
                    set.insert(parse_mac(m)?);
                }
                Some(set)
            };
            Some(PeerL2Policy {
                placement,
                stp_mode: StpPortMode::BpduGuard,
                client_isolation: cfg.client_isolation,
                max_macs: cfg.max_macs,
                allowed_macs,
            })
        }
        None => None,
    };

    let l3 = match &peer.l3 {
        Some(cfg) => {
            let mut prefixes = Vec::with_capacity(cfg.allowed_ips.len());
            for cidr in &cfg.allowed_ips {
                prefixes.push(parse_cidr(cidr)?);
            }
            Some(PeerL3Policy {
                allowed_ips: prefixes,
                assigned_ipv4: cfg.assigned_ipv4,
                assigned_ipv6: cfg.assigned_ipv6,
                vrf_id: cfg.vrf_id,
                routing_link_local_allow: cfg.routing_link_local_allow,
            })
        }
        None => None,
    };

    let mut quotas = PeerQuotas::default();
    if let Some(cap) = peer.max_bps
        && cap > 0
    {
        quotas.max_bps = cap;
    }
    Ok((
        PeerRecord {
            id: HubPeerId(peer.id),
            name: peer.name.clone(),
            noise_key: NoiseKey(noise_pub),
            member_key: MemberPublicKey(member_pub),
            l2,
            l3,
            quotas,
        },
        psk,
    ))
}

/// Run a live multi-client hub server from `config_path` (Linux), with optional Unix control socket.
#[cfg(target_os = "linux")]
pub async fn run_hub_serve(config_path: &Path, control_socket: Option<&Path>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubServerFileConfig::load(config_path)?;
    let (_, noise_profile, _) = file_cfg.validate()?;
    let (server_cfg, fabric) = file_cfg.build_runtime(base_dir)?;
    let server = std::sync::Arc::new(HubServer::start(server_cfg, fabric).await?);

    let ctrl_task = if let Some(sock_path) = control_socket {
        if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
        let srv = std::sync::Arc::clone(&server);
        Some(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let srv = std::sync::Arc::clone(&srv);
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let resp = match serde_json::from_str::<serde_json::Value>(line.trim()) {
                        Ok(val) => match val.get("cmd").and_then(|c| c.as_str()) {
                            Some("status") => match srv.snapshot().await {
                                Ok(snap) => snapshot_to_json(&snap),
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("peers") => match srv.snapshot().await {
                                Ok(snap) => {
                                    let full = snapshot_to_json(&snap);
                                    serde_json::json!({
                                        "ok": true,
                                        "active_sessions": full["active_sessions"],
                                        "peer_bindings": full["peer_bindings"],
                                        "peer_metrics": full["peer_metrics"],
                                    })
                                }
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("fdb") => match srv.snapshot().await {
                                Ok(snap) => {
                                    let full = snapshot_to_json(&snap);
                                    serde_json::json!({
                                        "ok": true,
                                        "fdb": full["fdb"],
                                    })
                                }
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("kick") => match val
                                .get("peer_id")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok())
                            {
                                Some(pid) => match srv.kick_peer(HubPeerId(pid)).await {
                                    Ok(removed) => serde_json::json!({
                                        "ok": true,
                                        "peer_id": pid,
                                        "removed": removed,
                                    }),
                                    Err(e) => {
                                        serde_json::json!({"ok": false, "error": e.to_string()})
                                    }
                                },
                                None => {
                                    serde_json::json!({"ok": false, "error": "missing peer_id"})
                                }
                            },
                            Some("add_peer") => match val.get("peer").cloned() {
                                Some(peer_val) => {
                                    match serde_json::from_value::<HubPeerFileConfig>(peer_val) {
                                        Ok(peer_cfg) => {
                                            match build_peer_record_from_file(
                                                &peer_cfg,
                                                noise_profile,
                                            ) {
                                                Ok((rec, psk)) => {
                                                    let pid = rec.id.0;
                                                    match srv.add_peer_live(rec, psk).await {
                                                        Ok(()) => serde_json::json!({
                                                            "ok": true,
                                                            "peer_id": pid,
                                                            "name": peer_cfg.name,
                                                        }),
                                                        Err(e) => serde_json::json!({
                                                            "ok": false,
                                                            "error": e.to_string(),
                                                        }),
                                                    }
                                                }
                                                Err(e) => serde_json::json!({
                                                    "ok": false,
                                                    "error": e.to_string(),
                                                }),
                                            }
                                        }
                                        Err(e) => serde_json::json!({
                                            "ok": false,
                                            "error": format!("invalid peer object: {e}"),
                                        }),
                                    }
                                }
                                None => serde_json::json!({
                                    "ok": false,
                                    "error": "add_peer requires peer object",
                                }),
                            },
                            Some("revoke_peer") => match val
                                .get("peer_id")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok())
                            {
                                Some(pid) => match srv.revoke_peer_live(HubPeerId(pid)).await {
                                    Ok(removed) => serde_json::json!({
                                        "ok": true,
                                        "peer_id": pid,
                                        "removed": removed,
                                    }),
                                    Err(e) => {
                                        serde_json::json!({"ok": false, "error": e.to_string()})
                                    }
                                },
                                None => {
                                    serde_json::json!({"ok": false, "error": "missing peer_id"})
                                }
                            },
                            Some("unquarantine") => {
                                let domain_id = val
                                    .get("domain_id")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                let peer_id = val
                                    .get("peer_id")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                match (domain_id, peer_id) {
                                    (Some(did), Some(pid)) => {
                                        match srv
                                            .unquarantine_port(DomainId(did), HubPeerId(pid))
                                            .await
                                        {
                                            Ok(cleared) => serde_json::json!({
                                                "ok": true,
                                                "domain_id": did,
                                                "peer_id": pid,
                                                "cleared": cleared,
                                            }),
                                            Err(e) => {
                                                serde_json::json!({"ok": false, "error": e.to_string()})
                                            }
                                        }
                                    }
                                    _ => {
                                        serde_json::json!({"ok": false, "error": "unquarantine requires domain_id and peer_id"})
                                    }
                                }
                            }
                            _ => serde_json::json!({"ok": false, "error": "unknown hub command"}),
                        },
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": format!("bad JSON: {e}")})
                        }
                    };
                    if let Ok(mut encoded) = serde_json::to_string(&resp) {
                        encoded.push('\n');
                        let _ = w.write_all(encoded.as_bytes()).await;
                        let _ = w.flush().await;
                    }
                });
            }
        }))
    } else {
        None
    };

    let ready = serde_json::json!({
        "event": "hub_ready",
        "mode": file_cfg.mode,
        "client_to_client": file_cfg.client_to_client,
        "udp_addr": server.udp_addr().map(|a| a.to_string()),
        "tcp_addr": server.tcp_addr().map(|a| a.to_string()),
        "quic_addr": server.quic_addr().map(|a| a.to_string()),
        "raw_addr": server.raw_addr().map(|a| a.to_string()),
        "control_socket": control_socket.map(|p| p.display().to_string()),
        "configured_peers": file_cfg.peers.len(),
    });
    println!("{ready}");
    let _ = io::stdout().flush();
    std::future::pending::<()>().await;
    if let Some(t) = ctrl_task {
        t.abort();
    }
    Ok(())
}

/// Drive a connected [`HubClient`] session with an optional local packet channel and
/// explicit shutdown watch, returning the exact typed [`HubSessionTermination`], its
/// single structured JSON disconnect event, and the mapped `io::Result<()>` (`Ok(())`
/// only for intentional shutdown).
pub async fn drive_hub_client_session(
    mut client: HubClient,
    mut device_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    device_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> (HubSessionTermination, serde_json::Value, io::Result<()>) {
    let mut pkt_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut local_dev_closed = false;
    let mut intentional_shutdown = false;

    loop {
        if *shutdown.borrow() {
            intentional_shutdown = true;
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    intentional_shutdown = true;
                    break;
                }
            }
            n = client.recv_many_packets(&mut pkt_batch, 64) => {
                if n == 0 {
                    break;
                }
                if let Some(tx) = &device_tx {
                    for pkt in pkt_batch.drain(..) {
                        let _ = tx.try_send(pkt);
                    }
                } else {
                    pkt_batch.clear();
                }
            }
            maybe_pkt = async {
                if let Some(rx) = &mut device_rx {
                    rx.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                match maybe_pkt {
                    Some(pkt) => {
                        let _ = client.send_packet(pkt);
                    }
                    None => {
                        local_dev_closed = true;
                        break;
                    }
                }
            }
        }
    }

    let term = if intentional_shutdown {
        let mut closed = client.close_with_reason().await;
        closed.reason = HubSessionExitReason::Shutdown;
        closed
    } else if local_dev_closed {
        let mut closed = client.close_with_reason().await;
        closed.reason = HubSessionExitReason::DeviceClosed;
        closed
    } else if let Some(existing) = client.termination() {
        let _ = client.close_with_reason().await;
        existing
    } else {
        client.wait_for_termination().await
    };
    let event = hub_termination_json(&term);
    let outcome = hub_termination_to_io_result(&term);
    (term, event, outcome)
}

/// Run a live multi-client hub client from `config_path`, attaching the local Linux TAP/TUN
/// or driverless VXLAN device BEFORE printing the read-only server-assigned debug info
/// (`forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `negotiated`).
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns a non-zero `Err` for idle expiry, local device closure, peer closure,
/// or I/O errors when `auto_reconnect == false`.
#[cfg(target_os = "linux")]
pub async fn run_hub_connect(config_path: &Path) -> io::Result<()> {
    let (_sig_tx, sig_rx) = tokio::sync::watch::channel(false);
    run_hub_connect_with_shutdown(config_path, sig_rx).await
}

/// Run a live multi-client hub client from `config_path` with an explicit shutdown watch.
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns `Ok(())` only on intentional shutdown (returning a non-zero `Err` for
/// idle expiry, local device closure, peer closure, or I/O errors when `auto_reconnect == false`).
#[cfg(target_os = "linux")]
pub async fn run_hub_connect_with_shutdown(
    config_path: &Path,
    mut sig_rx: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    use l2tunnel_device::PacketDevice;

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubClientFileConfig::load(config_path)?;
    let (layer, _) = file_cfg.validate()?;

    enum LocalHubDevice {
        TunTap(tokio::io::unix::AsyncFd<l2tunnel_platform_linux::TunTap>),
        Vxlan(VxlanDevice),
        None,
    }

    let mut local_dev = if let (Some(bind), Some(peer), Some(raw_vni)) =
        (file_cfg.vxlan_bind, file_cfg.vxlan_peer, file_cfg.vni)
    {
        let vni =
            Vni::new(raw_vni).map_err(|e| invalid(format!("invalid vni {raw_vni}: {e:?}")))?;
        let max_frame = usize::from(file_cfg.device_mtu.saturating_add(18)).clamp(1518, 9216);
        let vxlan = VxlanDevice::bind(
            bind,
            VxlanConfig {
                peer,
                vni,
                max_frame_bytes: max_frame,
                receive_budget: 256,
            },
        )?;
        LocalHubDevice::Vxlan(vxlan)
    } else if let Some(dev_name) = &file_cfg.device {
        let dev = l2tunnel_platform_linux::TunTap::attach(dev_name, layer)?;
        LocalHubDevice::TunTap(tokio::io::unix::AsyncFd::with_interest(
            dev,
            tokio::io::Interest::READABLE,
        )?)
    } else {
        LocalHubDevice::None
    };

    let mut backoff = Duration::from_secs(1);
    let mut rx_buf = vec![0u8; l2tunnel_device::READ_BUFFER_BYTES];
    let mut pkt_batch: Vec<Vec<u8>> = Vec::with_capacity(64);

    loop {
        if *sig_rx.borrow() {
            return Ok(());
        }
        let connecting = serde_json::json!({
            "event": "hub_connecting",
            "layer": file_cfg.layer,
            "carrier": file_cfg.carrier,
            "remote": file_cfg.remote.to_string(),
            "paired": file_cfg.is_paired(),
            "tx_mux_channels": file_cfg.tx_mux_channels,
            "rx_mux_channels": file_cfg.rx_mux_channels,
            "noise_profile": file_cfg.noise_profile,
            "engine": file_cfg.engine,
            "handshake_timeout_secs": file_cfg.handshake_timeout_secs,
            "sni_enabled": file_cfg.sni.is_some(),
        });
        eprintln!("{connecting}");
        let _ = io::stderr().flush();
        let connect_res = if file_cfg.is_paired() {
            let (up_cfg, dn_cfg) = file_cfg.build_paired_client_configs(base_dir)?;
            HubClient::connect_pair(up_cfg, dn_cfg).await
        } else {
            let client_cfg = file_cfg.build_client_config(base_dir)?;
            HubClient::connect(client_cfg).await
        };
        let mut client = match connect_res {
            Ok(c) => {
                backoff = Duration::from_secs(1);
                c
            }
            Err(e) => {
                let err_event = serde_json::json!({
                    "event": "hub_error",
                    "carrier": file_cfg.carrier,
                    "remote": file_cfg.remote.to_string(),
                    "error": e.to_string(),
                });
                eprintln!("{err_event}");
                let _ = io::stderr().flush();
                if !file_cfg.auto_reconnect {
                    return Err(e);
                }
                tokio::select! {
                    _ = sig_rx.changed() => {
                        if *sig_rx.borrow() {
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
                continue;
            }
        };

        let banner = assigned_debug_json(client.assigned_debug_info());
        println!("{banner}");
        let _ = io::stdout().flush();

        let mut dev_eof = false;
        let mut intentional_shutdown = false;
        match &mut local_dev {
            LocalHubDevice::None => loop {
                tokio::select! {
                    _ = sig_rx.changed() => {
                        if *sig_rx.borrow() {
                            intentional_shutdown = true;
                            break;
                        }
                    }
                    n = client.recv_many_packets(&mut pkt_batch, 64) => {
                        if n == 0 {
                            break;
                        }
                        pkt_batch.clear();
                    }
                }
            },
            LocalHubDevice::TunTap(dev_async) => loop {
                tokio::select! {
                    _ = sig_rx.changed() => {
                        if *sig_rx.borrow() {
                            intentional_shutdown = true;
                            break;
                        }
                    }
                    n = client.recv_many_packets(&mut pkt_batch, 64) => {
                        if n == 0 {
                            break;
                        }
                        let dev_mut = dev_async.get_mut();
                        for pkt in pkt_batch.drain(..) {
                            let _ = dev_mut.transmit(&pkt);
                        }
                    }
                    ready = dev_async.readable_mut() => {
                        let Ok(mut guard) = ready else {
                            dev_eof = true;
                            break;
                        };
                        for _ in 0..256 {
                            match guard.get_inner_mut().receive(&mut rx_buf) {
                                Ok(Some(n)) => {
                                    let _ = client.send_packet(rx_buf[..n].to_vec());
                                }
                                Ok(None) => {
                                    guard.clear_ready();
                                    break;
                                }
                                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                    dev_eof = true;
                                    break;
                                }
                                Err(_) => {
                                    guard.clear_ready();
                                    break;
                                }
                            }
                        }
                        if dev_eof {
                            break;
                        }
                    }
                }
            },
            LocalHubDevice::Vxlan(vxlan) => {
                let mut poll = tokio::time::interval(Duration::from_micros(250));
                poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = sig_rx.changed() => {
                            if *sig_rx.borrow() {
                                intentional_shutdown = true;
                                break;
                            }
                        }
                        n = client.recv_many_packets(&mut pkt_batch, 64) => {
                            if n == 0 {
                                break;
                            }
                            for pkt in pkt_batch.drain(..) {
                                let _ = vxlan.transmit(&pkt);
                            }
                        }
                        _ = poll.tick() => {
                            for _ in 0..256 {
                                match vxlan.receive(&mut rx_buf) {
                                    Ok(Some(n)) => {
                                        let _ = client.send_packet(rx_buf[..n].to_vec());
                                    }
                                    Ok(None) => break,
                                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                        dev_eof = true;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if dev_eof {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let term = if intentional_shutdown {
            let mut closed = client.close_with_reason().await;
            closed.reason = HubSessionExitReason::Shutdown;
            closed
        } else if dev_eof {
            let mut closed = client.close_with_reason().await;
            closed.reason = HubSessionExitReason::DeviceClosed;
            closed
        } else if let Some(existing) = client.termination() {
            let _ = client.close_with_reason().await;
            existing
        } else {
            client.wait_for_termination().await
        };

        let disconnected = hub_termination_json(&term);
        eprintln!("{disconnected}");
        let _ = io::stderr().flush();

        if intentional_shutdown {
            return Ok(());
        }
        if dev_eof || !file_cfg.auto_reconnect {
            return hub_termination_to_io_result(&term);
        }
        tokio::select! {
            _ = sig_rx.changed() => {
                if *sig_rx.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
    }
}

fn random_32() -> io::Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *out)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    Ok(out)
}

/// Request parameters for `l2tunnelctl hub init`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubInitRequest {
    /// Target directory where `hub-server.json`, `server.cert.der`, and `server.key.der` are written.
    pub output_dir: PathBuf,
    /// Hub mode (`l2-switch`, `l2-vxlan`, `l2-per-peer-tap`, `l3-shared-tun`, `l3-per-peer-tun`).
    pub mode: String,
    /// L3 shared-TUN C2C mode (`disabled` default, `kernel`, or `hairpin`).
    pub client_to_client: String,
    /// Noise pattern (`ik` or `ikpsk2`).
    pub noise_profile: String,
    /// Optional UDP demux bind address.
    pub udp_bind: Option<SocketAddr>,
    /// Optional TCP/TLS 1.3 bind address.
    pub tcp_bind: Option<SocketAddr>,
    /// Optional genuine Quinn QUIC bind address.
    pub quic_bind: Option<SocketAddr>,
    /// Optional Fake TCP (`raw-packet`) IPv4 bind address (Linux/Android).
    pub raw_bind: Option<SocketAddr>,
    /// Optional full-packet obfuscated UDP (`udp-obfs`) bind address.
    pub udp_obfs_bind: Option<SocketAddr>,
    /// Optional genuine HTTPS / HTTP/2 (`https`) bind address.
    pub https_bind: Option<SocketAddr>,
    /// Optional shared VXLAN VTEP bind address.
    pub vxlan_bind: Option<SocketAddr>,
    /// Initial L2/VXLAN domains.
    pub domains: Vec<HubDomainConfig>,
    /// Initial L3 host TUNs.
    pub host_tuns: Vec<HubHostTunConfig>,
}

/// Summary returned by [`init_hub_bundle`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubInitResult {
    /// Path to generated `hub-server.json`.
    pub server_config: PathBuf,
    /// Server static X25519 public key (64 hex chars).
    pub server_noise_public_hex: String,
    /// SHA-256 leaf TLS certificate pin (64 hex chars), if TCP/TLS was generated.
    pub server_pin_sha256: Option<String>,
    /// Hub mode.
    pub mode: String,
    /// Effective L3 client-to-client setting.
    pub client_to_client: String,
}

/// Initialize a new multi-client hub server bundle (`hub-server.json` + TLS DER credentials).
pub fn init_hub_bundle(req: &HubInitRequest) -> io::Result<HubInitResult> {
    fs::create_dir_all(&req.output_dir)?;
    let secret = random_32()?;
    let pub_key = LocalSecret::new(secret.clone()).public_key();

    let (tls_cert_der, tls_key_der, pin_hex) = if req.tcp_bind.is_some()
        || req.https_bind.is_some()
        || req.quic_bind.is_some()
        || req.raw_bind.is_some()
    {
        let cert = rcgen::generate_simple_self_signed(vec!["hub.l2tunnel.internal".to_owned()])
            .map_err(|e| io::Error::other(format!("TLS cert generation failed: {e}")))?;
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let pin = encode_hex(digest(&SHA256, &cert_der).as_ref());
        let cert_name = PathBuf::from("server.cert.der");
        let key_name = PathBuf::from("server.key.der");
        fs::write(req.output_dir.join(&cert_name), &cert_der)?;
        write_secret_file(&req.output_dir.join(&key_name), &key_der)?;
        (Some(cert_name), Some(key_name), Some(pin))
    } else {
        (None, None, None)
    };

    let udp_obfs_key_hex = if req.udp_obfs_bind.is_some() {
        Some(encode_hex(&*random_32()?))
    } else {
        None
    };

    let cfg = HubServerFileConfig {
        version: HUB_CONFIG_VERSION,
        mode: req.mode.clone(),
        client_to_client: req.client_to_client.clone(),
        noise_profile: req.noise_profile.clone(),
        server_noise_secret_hex: encode_hex(&*secret),
        udp_bind: req.udp_bind,
        tcp_bind: req.tcp_bind,
        quic_bind: req.quic_bind,
        raw_bind: req.raw_bind,
        raw_mark: default_raw_mark(),
        raw_tls_like_cover: false,
        udp_obfs_bind: req.udp_obfs_bind,
        udp_obfs_key_hex,
        https_bind: req.https_bind,
        https_authority: default_https_authority(),
        https_path: default_https_path(),
        https_decoy_upstream: None,
        https_decoy_status: default_https_decoy_status(),
        https_decoy_body: None,
        quic_disguise: default_quic_disguise(),
        quic_wire_defense: default_quic_wire_defense(),
        quic_obfs_key_hex: None,
        tcp_raw_capsule: default_tcp_raw_capsule(),
        udp_replay_window_secs: default_udp_replay_window_secs(),
        require_m1_timestamp: false,
        tls_cert_der,
        tls_key_der,
        vxlan_bind: req.vxlan_bind,
        max_sessions: default_max_sessions(),
        handshake_timeout_secs: default_timeout_secs(),
        quic_cc: default_quic_cc(),
        allow_quic_datagram: true,
        allow_swift: true,
        allow_outer_aead_only: true,
        allow_lz4: true,
        allow_paired_lanes: true,
        allow_record_catalog: true,
        max_device_mtu: default_max_device_mtu(),
        max_path_mtu: default_max_path_mtu(),
        default_rate_budget_bps: 0,
        domains: req.domains.clone(),
        host_tuns: req.host_tuns.clone(),
        peers: Vec::new(),
    };
    cfg.validate()?;

    let server_path = req.output_dir.join("hub-server.json");
    let encoded = serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?;
    write_secret_file(&server_path, &encoded)?;

    Ok(HubInitResult {
        server_config: server_path,
        server_noise_public_hex: encode_hex(&pub_key.0),
        server_pin_sha256: pin_hex,
        mode: cfg.mode,
        client_to_client: cfg.client_to_client,
    })
}

/// Request parameters for `l2tunnelctl hub add-peer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubAddPeerRequest {
    /// Directory containing `hub-server.json`.
    pub hub_dir: PathBuf,
    /// Human-readable peer name.
    pub name: String,
    /// Client carrier (`quic-like`, `media-like`, `tls-like`, `tcp`).
    pub carrier: String,
    /// Server endpoint address for the client config.
    pub remote: SocketAddr,
    /// Optional client local TAP/TUN device name.
    pub device: Option<String>,
    /// Optional server-side L2 policy.
    pub l2: Option<HubPeerL2Config>,
    /// Optional server-side L3 policy.
    pub l3: Option<HubPeerL3Config>,
    /// Optional dedicated per-peer server TAP/TUN device (`l2-per-peer-tap` / `l3-per-peer-tun`).
    pub per_peer_device: Option<String>,
    /// Optional cover SNI for `tcp` clients (e.g. `google.com`).
    pub sni: Option<String>,
}

/// Summary returned by [`add_hub_peer`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubAddPeerResult {
    /// Assigned numeric peer ID.
    pub peer_id: u32,
    /// Peer name.
    pub name: String,
    /// Path to generated `client-<name>.json`.
    pub client_config: PathBuf,
    /// Updated `hub-server.json` path.
    pub server_config: PathBuf,
}

/// Provision a new authenticated peer into `hub-server.json` and emit `client-<name>.json`.
pub fn add_hub_peer(req: &HubAddPeerRequest) -> io::Result<HubAddPeerResult> {
    prepare_hub_peer(req, |_| Ok(())).map(|(result, ())| result)
}

/// Validate optional provisioning output before persisting either configuration.
pub(crate) fn prepare_hub_peer<T>(
    req: &HubAddPeerRequest,
    prepare: impl FnOnce(&HubClientFileConfig) -> io::Result<T>,
) -> io::Result<(HubAddPeerResult, T)> {
    let server_path = req.hub_dir.join("hub-server.json");
    let mut server_cfg = HubServerFileConfig::load(&server_path)?;
    let (mode, profile, _) = server_cfg.validate()?;

    let next_id = server_cfg
        .peers
        .iter()
        .map(|p| p.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| invalid("peer ID space exhausted"))?;
    let client_noise_secret = random_32()?;
    let client_noise_pub = LocalSecret::new(client_noise_secret.clone()).public_key();
    let server_noise_secret = Zeroizing::new(decode_hex_32(
        &server_cfg.server_noise_secret_hex,
        "server_noise_secret_hex",
    )?);
    let server_noise_pub = LocalSecret::new(server_noise_secret).public_key();

    let member_pkcs8 = Zeroizing::new(
        MemberKey::generate_pkcs8()
            .map_err(|e| io::Error::other(format!("Ed25519 keygen failed: {e:?}")))?,
    );
    let member_pub = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::other(format!("Ed25519 parse failed: {e:?}")))?
        .public_key();

    let psk_hex = if matches!(profile, NoiseProfile::IkPsk2) {
        Some(encode_hex(&*random_32()?))
    } else {
        None
    };

    server_cfg.peers.push(HubPeerFileConfig {
        id: next_id,
        name: req.name.clone(),
        noise_public_hex: encode_hex(&client_noise_pub.0),
        member_public_hex: encode_hex(&member_pub.0),
        psk_hex: psk_hex.clone(),
        l2: req.l2.clone(),
        l3: req.l3.clone(),
        per_peer_device: req.per_peer_device.clone(),
        max_bps: None,
    });
    server_cfg.validate()?;

    let requires_ca = carrier_profile(&req.carrier)?.hub_requires_ca();
    let (tls_ca_der, server_pin_sha256) = if requires_ca {
        let cert_rel = server_cfg.tls_cert_der.clone().ok_or_else(|| {
            invalid("hub-server.json has no tls_cert_der for tcp/https/quic/raw-packet client")
        })?;
        let cert_bytes = read_bounded(&resolve_path(&req.hub_dir, &cert_rel), MAX_CERT_DER_BYTES)?;
        let pin = encode_hex(digest(&SHA256, &cert_bytes).as_ref());
        (Some(cert_rel), Some(pin))
    } else {
        (None, None)
    };
    let obfs_key_hex = if req.carrier == "udp-obfs" {
        server_cfg.udp_obfs_key_hex.clone()
    } else if req.carrier == "quic" && server_cfg.quic_wire_defense == "obfs" {
        server_cfg
            .quic_obfs_key_hex
            .clone()
            .or_else(|| server_cfg.udp_obfs_key_hex.clone())
    } else {
        None
    };

    let layer = match mode.packet_layer() {
        PacketLayer::Ethernet => "tap",
        PacketLayer::Ip => "tun",
    };
    let client_cfg = HubClientFileConfig {
        version: HUB_CONFIG_VERSION,
        layer: layer.to_owned(),
        carrier: req.carrier.clone(),
        remote: req.remote,
        device: req.device.clone(),
        noise_profile: server_cfg.noise_profile.clone(),
        client_noise_secret_hex: encode_hex(&*client_noise_secret),
        server_noise_public_hex: encode_hex(&server_noise_pub.0),
        psk_hex,
        member_pkcs8_hex: encode_hex(&member_pkcs8),
        tls_ca_der,
        server_name: if requires_ca {
            Some("hub.l2tunnel.internal".to_owned())
        } else {
            None
        },
        sni: req.sni.clone(),
        server_pin_sha256,
        handshake_timeout_secs: server_cfg.handshake_timeout_secs,
        engine: default_engine(),
        fec: None,
        compression: default_compression(),
        protection: None,
        device_mtu: default_device_mtu(),
        path_mtu: default_path_mtu(),
        rate_budget_bps: 0,
        keepalive_secs: default_keepalive_secs(),
        idle_timeout_secs: default_idle_timeout_secs(),
        quic_datagram: true,
        quic_cc: server_cfg.quic_cc.clone(),
        raw_tls_like_cover: server_cfg.raw_tls_like_cover,
        raw_mark: default_raw_mark(),
        vxlan_bind: None,
        vxlan_peer: None,
        vni: None,
        socks_bind: None,
        auto_reconnect: false,
        obfs_key_hex,
        https_authority: if matches!(req.carrier.as_str(), "https" | "quic") {
            Some(server_cfg.https_authority.clone())
        } else {
            None
        },
        https_path: if matches!(req.carrier.as_str(), "https" | "quic") {
            Some(server_cfg.https_path.clone())
        } else {
            None
        },
        tls_fragment_hello: false,
        quic_disguise: server_cfg.quic_disguise.clone(),
        quic_wire_defense: if server_cfg.quic_wire_defense == "stun-auto" {
            "stun-prelude".to_owned()
        } else {
            server_cfg.quic_wire_defense.clone()
        },
        quic_prefer_low_sport: false,
        tcp_raw_capsule: server_cfg.tcp_raw_capsule.clone(),
        tx_mux_channels: 1,
        rx_mux_channels: 1,
        mux_mapping: default_mux_mapping(),
        paired_downlink_carrier: None,
        paired_downlink_remote: None,
    };
    client_cfg.validate()?;
    let output = prepare(&client_cfg)?;

    let server_bytes = serde_json::to_vec_pretty(&server_cfg).map_err(io::Error::other)?;
    write_secret_file(&server_path, &server_bytes)?;
    let client_path = req.hub_dir.join(format!("client-{}.json", req.name));
    let client_bytes = serde_json::to_vec_pretty(&client_cfg).map_err(io::Error::other)?;
    write_secret_file(&client_path, &client_bytes)?;

    Ok((
        HubAddPeerResult {
            peer_id: next_id,
            name: req.name.clone(),
            client_config: client_path,
            server_config: server_path,
        },
        output,
    ))
}

/// Summary returned by [`remove_hub_peer`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubRemovePeerResult {
    /// Removed numeric peer ID.
    pub peer_id: u32,
    /// Removed peer name.
    pub name: String,
    /// Updated `hub-server.json` path.
    pub server_config: PathBuf,
    /// Whether `client-<name>.json` was also removed from `hub_dir`.
    pub client_config_removed: bool,
}

/// Remove a peer by name from `hub-server.json` and delete its `client-<name>.json` if present.
pub fn remove_hub_peer(hub_dir: &Path, name: &str) -> io::Result<HubRemovePeerResult> {
    let server_path = hub_dir.join("hub-server.json");
    let mut server_cfg = HubServerFileConfig::load(&server_path)?;
    let idx = server_cfg
        .peers
        .iter()
        .position(|p| p.name == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("peer '{name}' not found in hub-server.json"),
            )
        })?;
    let removed = server_cfg.peers.remove(idx);
    server_cfg.validate()?;
    let server_bytes = serde_json::to_vec_pretty(&server_cfg).map_err(io::Error::other)?;
    write_secret_file(&server_path, &server_bytes)?;
    let client_path = hub_dir.join(format!("client-{name}.json"));
    let client_config_removed = if client_path.exists() {
        fs::remove_file(&client_path)?;
        true
    } else {
        false
    };
    Ok(HubRemovePeerResult {
        peer_id: removed.id,
        name: removed.name,
        server_config: server_path,
        client_config_removed,
    })
}

const HUB_CONNECT_PROFILE_OPTIONS: &[&str] = &[
    "--config",
    "--device",
    "--carrier",
    "--remote",
    "--engine",
    "--fec",
    "--compression",
    "--protection",
    "--device-mtu",
    "--path-mtu",
    "--rate-budget-bps",
    "--sni",
    "--quic-cc",
    "--quic-datagram",
    "--raw-tls-like-cover",
    "--vxlan-bind",
    "--vxlan-peer",
    "--vni",
    "--socks-bind",
    "--obfs-key-hex",
    "--https-authority",
    "--https-path",
    "--tls-fragment-hello",
    "--quic-disguise",
    "--quic-wire-defense",
    "--quic-prefer-low-sport",
    "--tcp-raw-capsule",
    "--tx-mux-channels",
    "--rx-mux-channels",
    "--mux-mapping",
    "--paired-downlink-carrier",
    "--paired-downlink-remote",
];

const HUB_SERVE_PROFILE_OPTIONS: &[&str] = &["--config", "--mode", "--hub-control-socket"];

/// Build a Hub client or Hub server [`crate::service::Prepared`] plan from a daemon
/// [`crate::local::ProfileDocument`]. Shared across Linux (`l2tunneld daemon`) and
/// Windows (`l2tunnel-windows` service) hosts.
pub fn prepare_hub_profile(
    document: &crate::local::ProfileDocument,
) -> io::Result<crate::service::Prepared> {
    prepare_hub_profile_with_attachment(document, None)
}

/// Build a Hub client or Hub server [`crate::service::Prepared`] plan with an optional
/// platform-specific [`crate::service::Attachment`] (used on Windows for Wintun adapters).
pub fn prepare_hub_profile_with_attachment(
    document: &crate::local::ProfileDocument,
    custom_attachment: Option<crate::service::Attachment>,
) -> io::Result<crate::service::Prepared> {
    use crate::local::{ProfileRole, SERVICE_OPTIONS};
    use crate::service::hub_backend::{HubClientPlan, HubServerPlan};

    document.validate().map_err(invalid)?;
    let options = &document.options;
    match document.role {
        ProfileRole::HubConnect => {
            if let Some(key) = options.keys().find(|k| {
                SERVICE_OPTIONS.contains(&k.as_str())
                    || !HUB_CONNECT_PROFILE_OPTIONS.contains(&k.as_str())
            }) {
                return Err(invalid(format!(
                    "{key} is not a hub-connect profile option"
                )));
            }
            let cfg_path = options
                .get("--config")
                .ok_or_else(|| invalid("hub-connect profile requires --config FILE"))?;
            let path = Path::new(cfg_path);
            let base_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let mut cfg = HubClientFileConfig::load(path)?;
            if let Some(dev) = options.get("--device") {
                cfg.device = Some(dev.clone());
            }
            if let Some(carrier) = options.get("--carrier") {
                cfg.carrier = carrier.clone();
            }
            if let Some(remote) = options.get("--remote") {
                cfg.remote = remote
                    .parse()
                    .map_err(|_| invalid("invalid --remote IP:PORT"))?;
            }
            if let Some(engine) = options.get("--engine") {
                cfg.engine = engine.clone();
            }
            if let Some(fec) = options.get("--fec") {
                cfg.fec = Some(fec.clone());
            }
            if let Some(comp) = options.get("--compression") {
                cfg.compression = comp.clone();
            }
            if let Some(prot) = options.get("--protection") {
                cfg.protection = Some(prot.clone());
            }
            if let Some(mtu) = options.get("--device-mtu") {
                cfg.device_mtu = mtu.parse().map_err(|_| invalid("invalid --device-mtu"))?;
            }
            if let Some(pmtu) = options.get("--path-mtu") {
                cfg.path_mtu = pmtu.parse().map_err(|_| invalid("invalid --path-mtu"))?;
            }
            if let Some(rate) = options.get("--rate-budget-bps") {
                cfg.rate_budget_bps = rate
                    .parse()
                    .map_err(|_| invalid("invalid --rate-budget-bps"))?;
            }
            if let Some(sni) = options.get("--sni") {
                cfg.sni = Some(sni.clone());
            }
            if let Some(cc) = options.get("--quic-cc") {
                cfg.quic_cc = cc.clone();
            }
            if let Some(dg) = options.get("--quic-datagram") {
                cfg.quic_datagram = matches!(dg.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(tls_cover) = options.get("--raw-tls-like-cover") {
                cfg.raw_tls_like_cover = matches!(tls_cover.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(bind) = options.get("--vxlan-bind") {
                cfg.vxlan_bind = Some(
                    bind.parse()
                        .map_err(|_| invalid("invalid --vxlan-bind IP:PORT"))?,
                );
            }
            if let Some(peer) = options.get("--vxlan-peer") {
                cfg.vxlan_peer = Some(
                    peer.parse()
                        .map_err(|_| invalid("invalid --vxlan-peer IP:PORT"))?,
                );
            }
            if let Some(vni) = options.get("--vni") {
                cfg.vni = Some(vni.parse().map_err(|_| invalid("invalid --vni"))?);
            }
            if let Some(socks) = options.get("--socks-bind") {
                cfg.socks_bind = Some(
                    socks
                        .parse()
                        .map_err(|_| invalid("invalid --socks-bind IP:PORT"))?,
                );
            }
            if let Some(key) = options.get("--obfs-key-hex") {
                cfg.obfs_key_hex = Some(key.clone());
            }
            if let Some(auth) = options.get("--https-authority") {
                cfg.https_authority = Some(auth.clone());
            }
            if let Some(p) = options.get("--https-path") {
                cfg.https_path = Some(p.clone());
            }
            if let Some(frag) = options.get("--tls-fragment-hello") {
                cfg.tls_fragment_hello = matches!(frag.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(d) = options.get("--quic-disguise") {
                cfg.quic_disguise = d.clone();
            }
            if let Some(def) = options.get("--quic-wire-defense") {
                cfg.quic_wire_defense = def.clone();
            }
            if let Some(ls) = options.get("--quic-prefer-low-sport") {
                cfg.quic_prefer_low_sport = matches!(ls.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(cap) = options.get("--tcp-raw-capsule") {
                cfg.tcp_raw_capsule = cap.clone();
            }
            if let Some(tx) = options.get("--tx-mux-channels") {
                cfg.tx_mux_channels = tx
                    .parse()
                    .map_err(|_| invalid("invalid --tx-mux-channels"))?;
            }
            if let Some(rx) = options.get("--rx-mux-channels") {
                cfg.rx_mux_channels = rx
                    .parse()
                    .map_err(|_| invalid("invalid --rx-mux-channels"))?;
            }
            if let Some(map) = options.get("--mux-mapping") {
                cfg.mux_mapping = map.clone();
            }
            if let Some(dn_c) = options.get("--paired-downlink-carrier") {
                cfg.paired_downlink_carrier = Some(dn_c.clone());
            }
            if let Some(dn_r) = options.get("--paired-downlink-remote") {
                cfg.paired_downlink_remote = Some(
                    dn_r.parse()
                        .map_err(|_| invalid("invalid --paired-downlink-remote IP:PORT"))?,
                );
            }
            let (layer, _) = cfg.validate()?;
            let attachment = custom_attachment.unwrap_or_else(|| {
                crate::service::Attachment::new(layer, move || {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "hub-connect owns its device attachment",
                    ))
                })
            });
            crate::service::Prepared::hub_client(
                HubClientPlan {
                    base_dir,
                    config: cfg,
                },
                attachment,
            )
        }
        ProfileRole::HubServe => {
            if let Some(key) = options.keys().find(|k| {
                SERVICE_OPTIONS.contains(&k.as_str())
                    || !HUB_SERVE_PROFILE_OPTIONS.contains(&k.as_str())
            }) {
                return Err(invalid(format!("{key} is not a hub-serve profile option")));
            }
            let cfg_path = options
                .get("--config")
                .ok_or_else(|| invalid("hub-serve profile requires --config FILE"))?;
            let path = Path::new(cfg_path);
            let base_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let cfg = HubServerFileConfig::load(path)?;
            let control_socket = options.get("--hub-control-socket").map(PathBuf::from);
            crate::service::Prepared::hub_server(HubServerPlan {
                base_dir,
                config: cfg,
                control_socket,
            })
        }
        _ => Err(invalid("not a hub profile role")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> io::Result<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("l2t-hub-cfg-{tag}-{nanos}"));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn hub_init_and_add_peer_mixed_carriers_and_forced_vni() -> io::Result<()> {
        let dir = temp_dir("vxlan")?;
        let init = init_hub_bundle(&HubInitRequest {
            output_dir: dir.clone(),
            mode: "l2-vxlan".to_owned(),
            client_to_client: "disabled".to_owned(),
            noise_profile: "ikpsk2".to_owned(),
            udp_bind: Some("127.0.0.1:4433".parse().map_err(io::Error::other)?),
            tcp_bind: Some("127.0.0.1:8443".parse().map_err(io::Error::other)?),
            quic_bind: Some("127.0.0.1:8444".parse().map_err(io::Error::other)?),
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: Some("127.0.0.1:4789".parse().map_err(io::Error::other)?),
            domains: vec![
                HubDomainConfig {
                    domain_id: 10,
                    vni: Some(10010),
                    stp: "bpdu-guard".to_owned(),
                    reject_recursive_vxlan: true,
                    igmp_mld_snooping: false,
                    max_frame_bytes: 1518,
                    host_tap: None,
                    external_vteps: Vec::new(),
                },
                HubDomainConfig {
                    domain_id: 20,
                    vni: Some(20020),
                    stp: "bpdu-guard".to_owned(),
                    reject_recursive_vxlan: true,
                    igmp_mld_snooping: false,
                    max_frame_bytes: 1518,
                    host_tap: None,
                    external_vteps: Vec::new(),
                },
            ],
            host_tuns: Vec::new(),
        })?;
        assert!(init.server_pin_sha256.is_some());

        let alice = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "alice".to_owned(),
            carrier: "quic-like".to_owned(),
            remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
            device: Some("l2t-alice".to_owned()),
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::ForcedVni {
                    domain_id: 10,
                    vni: 10010,
                },
                client_isolation: false,
                max_macs: 32,
                allowed_macs: vec!["02:aa:00:00:00:01".to_owned()],
            }),
            l3: None,
            per_peer_device: None,
            sni: None,
        })?;
        assert_eq!(alice.peer_id, 1);

        let bob = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "bob".to_owned(),
            carrier: "tcp".to_owned(),
            remote: "127.0.0.1:8443".parse().map_err(io::Error::other)?,
            device: Some("l2t-bob".to_owned()),
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::ForcedVni {
                    domain_id: 10,
                    vni: 10010,
                },
                client_isolation: false,
                max_macs: 32,
                allowed_macs: Vec::new(),
            }),
            l3: None,
            per_peer_device: None,
            sni: Some("google.com".to_owned()),
        })?;
        assert_eq!(bob.peer_id, 2);

        // Add a VLAN-to-VNI trunk peer mapped cleanly to both configured domains.
        let mut trunk_map = BTreeMap::new();
        trunk_map.insert(100, (10, 10010));
        trunk_map.insert(200, (20, 20020));
        let trunk = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "trunk1".to_owned(),
            carrier: "quic".to_owned(),
            remote: "127.0.0.1:8444".parse().map_err(io::Error::other)?,
            device: None,
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::VlanTrunkToVni {
                    vlan_map: trunk_map,
                    strip_outer_vlan: true,
                },
                client_isolation: false,
                max_macs: 64,
                allowed_macs: Vec::new(),
            }),
            l3: None,
            per_peer_device: None,
            sni: None,
        })?;
        assert_eq!(trunk.peer_id, 3);

        // Reject peer with mismatched forced VNI.
        let bad = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "mallory".to_owned(),
            carrier: "tls-like".to_owned(),
            remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
            device: None,
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::ForcedVni {
                    domain_id: 10,
                    vni: 99999,
                },
                client_isolation: false,
                max_macs: 16,
                allowed_macs: Vec::new(),
            }),
            l3: None,
            per_peer_device: None,
            sni: None,
        });
        assert!(bad.is_err());

        // Reject peer with invalid MAC syntax.
        let bad_mac = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "badmac".to_owned(),
            carrier: "quic-like".to_owned(),
            remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
            device: None,
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::ForcedVni {
                    domain_id: 10,
                    vni: 10010,
                },
                client_isolation: false,
                max_macs: 16,
                allowed_macs: vec!["not-a-mac".to_owned()],
            }),
            l3: None,
            per_peer_device: None,
            sni: None,
        });
        assert!(bad_mac.is_err());

        let loaded_srv = HubServerFileConfig::load(&init.server_config)?;
        assert_eq!(loaded_srv.peers.len(), 3);
        let (_, _, reg) = loaded_srv.validate()?;
        let alice_rec = reg
            .get(HubPeerId(1))
            .ok_or_else(|| io::Error::other("missing alice"))?;
        assert!(
            alice_rec
                .l2
                .as_ref()
                .and_then(|l| l.allowed_macs.as_ref())
                .is_some_and(|s| s.contains(&Mac([0x02, 0xaa, 0, 0, 0, 1])))
        );

        // Remove trunk1 cleanly and confirm both hub-server.json and client-trunk1.json updated.
        let rem = remove_hub_peer(&dir, "trunk1")?;
        assert_eq!(rem.peer_id, 3);
        assert!(rem.client_config_removed);
        assert!(!trunk.client_config.exists());
        assert_eq!(
            HubServerFileConfig::load(&init.server_config)?.peers.len(),
            2
        );

        let loaded_bob = HubClientFileConfig::load(&bob.client_config)?;
        assert_eq!(loaded_bob.sni.as_deref(), Some("google.com"));
        assert!(loaded_bob.server_pin_sha256.is_some());
        for carrier in crate::carriers::CARRIERS {
            let mut cfg = loaded_bob.clone();
            cfg.carrier = carrier.id.to_owned();
            cfg.obfs_key_hex = (carrier.hub == ActiveCarrier::UdpObfs).then(|| "aa".repeat(32));
            let built = cfg.build_client_config(&dir)?;
            assert_eq!(built.carrier.active_carrier(), carrier.hub);
            cfg.tls_ca_der = None;
            assert_eq!(cfg.validate().is_err(), carrier.hub_requires_ca());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn l3_shared_tun_defaults_to_disabled_client_to_client() -> io::Result<()> {
        let dir = temp_dir("l3")?;
        let init = init_hub_bundle(&HubInitRequest {
            output_dir: dir.clone(),
            mode: "l3-shared-tun".to_owned(),
            client_to_client: "disabled".to_owned(),
            noise_profile: "ik".to_owned(),
            udp_bind: Some("127.0.0.1:4434".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: Vec::new(),
            host_tuns: Vec::new(),
        })?;
        let loaded = HubServerFileConfig::load(&init.server_config)?;
        let (mode, _, _) = loaded.validate()?;
        assert_eq!(
            mode,
            HubFabricMode::L3SharedTun(ClientToClientMode::Disabled)
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn daemon_service_local_api_v5_drives_hub_server_and_hub_client() -> io::Result<()> {
        use crate::local::tunnel_test::{Direction, TestPhase, TestRequest};
        use crate::local::{
            OPERATIONS_VERSION, OperationAction, OperationRequest, PROFILE_VERSION,
            ProfileDocument, ProfileRole, TuningSetting,
        };
        use crate::service;

        let dir = temp_dir("daemon-v5")?;
        let init = init_hub_bundle(&HubInitRequest {
            output_dir: dir.clone(),
            mode: "l3-shared-tun".to_owned(),
            client_to_client: "hairpin".to_owned(),
            noise_profile: "ik".to_owned(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: Vec::new(),
            host_tuns: Vec::new(),
        })?;
        let alice = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "alice".to_owned(),
            carrier: "quic-like".to_owned(),
            remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
            device: None,
            l2: None,
            l3: Some(HubPeerL3Config {
                allowed_ips: vec!["10.231.9.10/32".to_owned()],
                assigned_ipv4: Some(Ipv4Addr::new(10, 231, 9, 10)),
                assigned_ipv6: None,
                vrf_id: 0,
                routing_link_local_allow: false,
            }),
            per_peer_device: None,
            sni: None,
        })?;

        // 1. Start HubServer inside a unified daemon `service::channel()`!
        let mut srv_opts = BTreeMap::new();
        srv_opts.insert(
            "--config".to_owned(),
            init.server_config.to_string_lossy().into_owned(),
        );
        let srv_doc = ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubServe,
            options: srv_opts,
        };
        let srv_plan = prepare_hub_profile(&srv_doc)?;
        let (srv_handle, srv_run) = service::channel();
        let srv_task = tokio::spawn(srv_run);
        let srv_key = srv_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let srv_acc = srv_handle
            .connect(srv_plan, srv_key)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = srv_handle.wait(srv_acc.operation).await;
        let srv_status = srv_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        assert!(srv_status.ok);
        let listen_addr = srv_status
            .status
            .as_ref()
            .and_then(|s| s.listening.clone())
            .ok_or_else(|| io::Error::other("hub-serve missing listening addr"))?;

        // 2. Connect HubClient inside a second unified daemon `service::channel()`!
        let mut cli_opts = BTreeMap::new();
        cli_opts.insert(
            "--config".to_owned(),
            alice.client_config.to_string_lossy().into_owned(),
        );
        cli_opts.insert("--remote".to_owned(), listen_addr);
        let cli_doc = ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubConnect,
            options: cli_opts,
        };
        let cli_plan = prepare_hub_profile(&cli_doc)?;
        let (cli_handle, cli_run) = service::channel();
        let cli_task = tokio::spawn(cli_run);
        let cli_key = cli_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let cli_acc = cli_handle
            .connect(cli_plan, cli_key)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = cli_handle.wait(cli_acc.operation).await;

        // Verify Local API v5 status (HubStatusSnapshot), metrics, local + remote meters,
        // live carrier cover switch, live tuning, rate budget, and in-band ping + speed test!
        let st = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        assert!(st.ok);
        let hub_obs = st
            .status
            .as_ref()
            .and_then(|s| s.observation.as_ref())
            .and_then(|o| o.hub.as_ref())
            .ok_or_else(|| io::Error::other("missing hub observation"))?;
        assert_eq!(hub_obs.peer_name.as_deref(), Some("alice"));
        assert_eq!(hub_obs.assigned_ipv4.as_deref(), Some("10.231.9.10"));

        let sw = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::CarrierSwitch {
                    target: "media-like".to_owned(),
                },
            })
            .await;
        assert!(sw.ok, "carrier switch failed: {sw:?}");
        let view = sw
            .carrier_switch
            .ok_or_else(|| io::Error::other("missing carrier choices"))?;
        assert_eq!(view.current_cover.as_deref(), Some("media-like"));
        assert_eq!(view.choices.len(), CARRIER_IDS.len());
        assert_eq!(view.choices.iter().filter(|c| c.available).count(), 4);

        let tune_key = cli_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .value();
        let tuned = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::TuningSwitch {
                    request_key: tune_key,
                    setting: TuningSetting {
                        repair: "1/4".to_owned(),
                        device_mtu: 4096,
                        path_mtu: 1400,
                    },
                },
            })
            .await;
        assert!(tuned.ok, "live tuning failed: {tuned:?}");

        let rb = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::RateBudgetSet {
                    send_rate: 12_500_000,
                    receive_rate: 12_500_000,
                },
            })
            .await;
        assert!(rb.ok, "rate budget failed: {rb:?}");

        let rm = cli_handle
            .meters_remote("", None, 32)
            .await
            .map_err(|e| io::Error::other(format!("remote meters failed: {e}")))?;
        assert!(!rm.entries.is_empty());

        let ping_start = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::TestStart {
                    test: TestRequest::Ping {
                        count: 3,
                        interval_ms: 100,
                    },
                },
            })
            .await;
        assert!(ping_start.ok);
        let ping_id = ping_start
            .test
            .as_ref()
            .and_then(|t| t.test.as_ref())
            .map(|s| s.id);
        let ping_done = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::TestGet {
                    id: ping_id,
                    timeout_ms: 5_000,
                },
            })
            .await;
        assert_eq!(
            ping_done
                .test
                .as_ref()
                .and_then(|t| t.test.as_ref())
                .map(|s| s.state),
            Some(TestPhase::Completed)
        );

        let spd_start = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::TestStart {
                    test: TestRequest::Speed {
                        direction: Direction::Upload,
                        streams: 1,
                        duration_ms: 1_000,
                    },
                },
            })
            .await;
        assert!(spd_start.ok);
        let spd_id = spd_start
            .test
            .as_ref()
            .and_then(|t| t.test.as_ref())
            .map(|s| s.id);
        let spd_done = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::TestGet {
                    id: spd_id,
                    timeout_ms: 5_000,
                },
            })
            .await;
        assert!(
            spd_done
                .test
                .as_ref()
                .and_then(|t| t.test.as_ref())
                .is_some_and(|s| s.state == TestPhase::Completed && s.bytes > 0)
        );

        let dkey = cli_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = cli_handle.disconnect(dkey);
        let skey = srv_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = srv_handle.disconnect(skey);
        cli_task.abort();
        srv_task.abort();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn daemon_local_api_v5_asymmetric_rate_budget_directional_mux_and_paired_bindings()
    -> io::Result<()> {
        use crate::local::{
            OPERATIONS_VERSION, OperationAction, OperationRequest, PROFILE_VERSION,
            ProfileDocument, ProfileRole,
        };
        use crate::service;

        let dir = temp_dir("daemon-v5-parity")?;
        let init = init_hub_bundle(&HubInitRequest {
            output_dir: dir.clone(),
            mode: "l3-shared-tun".to_owned(),
            client_to_client: "hairpin".to_owned(),
            noise_profile: "ik".to_owned(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: Vec::new(),
            host_tuns: Vec::new(),
        })?;
        let alice = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "alice".to_owned(),
            carrier: "quic-like".to_owned(),
            remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
            device: None,
            l2: None,
            l3: Some(HubPeerL3Config {
                allowed_ips: vec!["10.232.9.10/32".to_owned()],
                assigned_ipv4: Some(Ipv4Addr::new(10, 232, 9, 10)),
                assigned_ipv6: None,
                vrf_id: 0,
                routing_link_local_allow: false,
            }),
            per_peer_device: None,
            sni: None,
        })?;

        // 1. Start HubServer inside a unified daemon `service::channel()`.
        let mut srv_opts = BTreeMap::new();
        srv_opts.insert(
            "--config".to_owned(),
            init.server_config.to_string_lossy().into_owned(),
        );
        let srv_plan = prepare_hub_profile(&ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubServe,
            options: srv_opts,
        })?;
        let (srv_handle, srv_run) = service::channel();
        let srv_task = tokio::spawn(srv_run);
        let srv_key = srv_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let srv_acc = srv_handle
            .connect(srv_plan, srv_key)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = srv_handle.wait(srv_acc.operation).await;
        let srv_status = srv_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        assert!(srv_status.ok);
        let listen_addr = srv_status
            .status
            .as_ref()
            .and_then(|s| s.listening.clone())
            .ok_or_else(|| io::Error::other("hub-serve missing listening addr"))?;

        // 2. Connect paired two-connection HubClient with asymmetric logical MUX channels (4 tx / 2 rx).
        let mut cli_opts = BTreeMap::new();
        cli_opts.insert(
            "--config".to_owned(),
            alice.client_config.to_string_lossy().into_owned(),
        );
        cli_opts.insert("--remote".to_owned(), listen_addr.clone());
        cli_opts.insert(
            "--paired-downlink-carrier".to_owned(),
            "quic-like".to_owned(),
        );
        cli_opts.insert("--paired-downlink-remote".to_owned(), listen_addr);
        cli_opts.insert("--tx-mux-channels".to_owned(), "4".to_owned());
        cli_opts.insert("--rx-mux-channels".to_owned(), "2".to_owned());
        cli_opts.insert("--mux-mapping".to_owned(), "round-robin".to_owned());
        let cli_plan = prepare_hub_profile(&ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubConnect,
            options: cli_opts,
        })?;
        let (cli_handle, cli_run) = service::channel();
        let cli_task = tokio::spawn(cli_run);
        let cli_key = cli_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let cli_acc = cli_handle
            .connect(cli_plan, cli_key)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = cli_handle.wait(cli_acc.operation).await;

        // Verify explicit outer connections (2), lane states (active), and logical MUX counts (4/2).
        let st = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        assert!(st.ok);
        let hub_obs = st
            .status
            .as_ref()
            .and_then(|s| s.observation.as_ref())
            .and_then(|o| o.hub.as_ref())
            .ok_or_else(|| io::Error::other("missing hub client observation"))?;
        assert_eq!(hub_obs.outer_connections, Some(2));
        assert_eq!(hub_obs.tx_mux_channels, Some(4));
        assert_eq!(hub_obs.rx_mux_channels, Some(2));
        assert_eq!(
            hub_obs.mux_mapping.as_deref(),
            Some("connection-round-robin")
        );
        assert_eq!(hub_obs.control_lane_state.as_deref(), Some("active"));
        assert_eq!(hub_obs.uplink_lane_state.as_deref(), Some("active"));
        assert_eq!(hub_obs.downlink_lane_state.as_deref(), Some("active"));

        // Verify independent live send/receive RateBudgetSet (20 Mbps send / 80 Mbps receive).
        let rb = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::RateBudgetSet {
                    send_rate: 2_500_000,
                    receive_rate: 10_000_000,
                },
            })
            .await;
        assert!(rb.ok, "asymmetric rate budget failed: {rb:?}");

        let metrics_rep = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Metrics {},
            })
            .await;
        assert!(metrics_rep.ok);
        let metrics = metrics_rep
            .metrics
            .as_ref()
            .ok_or_else(|| io::Error::other("missing metrics"))?;
        assert_eq!(metrics.selected_send_rate, Some(2_500_000));
        assert_eq!(metrics.selected_receive_rate, Some(10_000_000));
        // Logical MUX channels (4/2) are distinct from outer connections (lanes.len() == 2).
        assert_eq!(metrics.send_channels, Some(4));
        assert_eq!(metrics.receive_channels, Some(2));
        assert_eq!(metrics.lanes.len(), 2);

        let st_after = cli_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        let hub_after = st_after
            .status
            .as_ref()
            .and_then(|s| s.observation.as_ref())
            .and_then(|o| o.hub.as_ref())
            .ok_or_else(|| io::Error::other("missing hub status after budget"))?;
        assert_eq!(hub_after.rate_budget_bps, 20_000_000);
        assert_eq!(hub_after.receive_rate_budget_bps, 80_000_000);

        // Server sees 1 distinct logical peer with 2 active outer lane sessions once its snapshot ticks.
        let srv_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let srv_hub = loop {
            let srv_st = srv_handle
                .operations_request(OperationRequest {
                    version: OPERATIONS_VERSION,
                    action: OperationAction::Status {},
                })
                .await;
            let hub = srv_st
                .status
                .as_ref()
                .and_then(|s| s.observation.as_ref())
                .and_then(|o| o.hub.as_ref())
                .cloned()
                .ok_or_else(|| io::Error::other("missing hub server status"))?;
            if hub.active_peers == 1 && hub.outer_connections == Some(2) {
                break hub;
            }
            if tokio::time::Instant::now() >= srv_deadline {
                break hub;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(srv_hub.active_peers, 1);
        assert_eq!(srv_hub.outer_connections, Some(2));

        let srv_sessions = srv_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::SessionList {},
            })
            .await;
        assert!(srv_sessions.ok);
        assert_eq!(
            srv_sessions.sessions.as_ref().map(Vec::len),
            Some(2),
            "server sessions list should expose both paired outer lanes"
        );

        let dkey = cli_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = cli_handle.disconnect(dkey);
        let skey = srv_handle
            .next_key()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let _ = srv_handle.disconnect(skey);
        cli_task.abort();
        srv_task.abort();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn drive_hub_client_session_exit_reasons_and_proxy_scope_validation() -> io::Result<()> {
        let dir = temp_dir("exit-reasons")?;
        let init = init_hub_bundle(&HubInitRequest {
            output_dir: dir.clone(),
            mode: "l3-shared-tun".to_owned(),
            client_to_client: "hairpin".to_owned(),
            noise_profile: "ik".to_owned(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: Vec::new(),
            host_tuns: Vec::new(),
        })?;
        let alice = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.clone(),
            name: "alice".to_owned(),
            carrier: "quic-like".to_owned(),
            remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
            device: None,
            l2: None,
            l3: Some(HubPeerL3Config {
                allowed_ips: vec!["10.233.9.10/32".to_owned()],
                assigned_ipv4: Some(Ipv4Addr::new(10, 233, 9, 10)),
                assigned_ipv6: None,
                vrf_id: 0,
                routing_link_local_allow: false,
            }),
            per_peer_device: None,
            sni: None,
        })?;

        // 1. Validate TCP-proxy record-profile scope rejection and catalog engine acceptance.
        let base_cli = HubClientFileConfig::load(&alice.client_config)?;
        for rejected in ["proxy", "tcp-proxy", "measured-proxy", "new_proxy"] {
            let mut bad = base_cli.clone();
            bad.engine = rejected.to_owned();
            let err = match bad.validate() {
                Err(err) => err,
                Ok(_) => {
                    return Err(io::Error::other(
                        "TCP-proxy engine must be explicitly rejected in Hub config",
                    ));
                }
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        for accepted in ["aligned", "packed", "swift-fec", "swift-arq", "direct"] {
            let mut good = base_cli.clone();
            good.engine = accepted.to_owned();
            good.tx_mux_channels = 4;
            good.rx_mux_channels = 2;
            good.validate()?;
        }

        // 2. Start HubServer with fast idle timeout for deterministic exit-reason verification.
        let srv_file = HubServerFileConfig::load(&init.server_config)?;
        let (mut srv_cfg, fabric) = srv_file.build_runtime(&dir)?;
        srv_cfg.transport_policy.default_keepalive_secs = 0;
        srv_cfg.transport_policy.default_idle_timeout_secs = 1;
        let server = HubServer::start(srv_cfg, fabric).await?;
        let udp_addr = server
            .udp_addr()
            .ok_or_else(|| io::Error::other("missing udp_addr"))?;

        let make_client = |keepalive: u16, idle: u16| -> io::Result<HubClientConfig> {
            let mut f = base_cli.clone();
            f.remote = udp_addr;
            let mut cfg = f.build_client_config(&dir)?;
            if let Some(offer) = cfg.transport_offer.as_mut() {
                offer.keepalive_secs = keepalive;
                offer.idle_timeout_secs = idle;
            }
            Ok(cfg)
        };

        // Case A: Idle expiry -> single hub_disconnected event + non-zero TimedOut Err.
        let cli_idle = HubClient::connect(make_client(0, 1)?).await?;
        let (_sd_tx_a, sd_rx_a) = tokio::sync::watch::channel(false);
        let (term_a, ev_a, res_a) = tokio::time::timeout(
            Duration::from_secs(4),
            drive_hub_client_session(cli_idle, None, None, sd_rx_a),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle driver timeout"))?;
        assert_eq!(term_a.reason.code(), "idle_timeout");
        assert!(term_a.since_last_authenticated_rx_micros >= 1_000_000);
        assert_eq!(ev_a["event"], "hub_disconnected");
        assert_eq!(ev_a["reason"], "idle_timeout");
        let err_a = match res_a {
            Err(err) => err,
            Ok(()) => return Err(io::Error::other("idle expiry must return Err")),
        };
        assert_eq!(err_a.kind(), io::ErrorKind::TimedOut);

        // Case B: Local device closure -> single hub_disconnected event + non-zero BrokenPipe Err.
        let cli_dev = HubClient::connect(make_client(5, 30)?).await?;
        let (dev_in_tx, dev_in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (_sd_tx_b, sd_rx_b) = tokio::sync::watch::channel(false);
        drop(dev_in_tx);
        let (term_b, ev_b, res_b) = tokio::time::timeout(
            Duration::from_secs(3),
            drive_hub_client_session(cli_dev, Some(dev_in_rx), None, sd_rx_b),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "device-closed driver timeout"))?;
        assert_eq!(term_b.reason, HubSessionExitReason::DeviceClosed);
        assert_eq!(ev_b["event"], "hub_disconnected");
        assert_eq!(ev_b["reason"], "device_closed");
        let err_b = match res_b {
            Err(err) => err,
            Ok(()) => return Err(io::Error::other("device closure must return Err")),
        };
        assert_eq!(err_b.kind(), io::ErrorKind::BrokenPipe);

        // Case C: Intentional shutdown -> single hub_disconnected event + Ok(()).
        let cli_sd = HubClient::connect(make_client(5, 30)?).await?;
        let (sd_tx_c, sd_rx_c) = tokio::sync::watch::channel(false);
        let driver = tokio::spawn(drive_hub_client_session(cli_sd, None, None, sd_rx_c));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = sd_tx_c.send(true);
        let (term_c, ev_c, res_c) = tokio::time::timeout(Duration::from_secs(3), driver)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shutdown driver timeout"))?
            .map_err(|e| io::Error::other(format!("driver panicked: {e}")))?;
        assert_eq!(term_c.reason, HubSessionExitReason::Shutdown);
        assert_eq!(ev_c["event"], "hub_disconnected");
        assert_eq!(ev_c["reason"], "shutdown");
        assert!(res_c.is_ok(), "intentional shutdown must return Ok(())");

        server.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
