//! Pure, bounded multi-client server peer registry, policy model, session demux
//! table, and read-only server-assigned debug metadata codec.
//!
//! No sockets, Tokio, OS handles, or real clocks live here. All tables enforce
//! explicit finite bounds and return typed errors instead of panicking.

pub mod control;
pub mod transport_profile;

pub use transport_profile::{
    HUB_CLIENT_OFFER_BYTES, HUB_CLIENT_OFFER_MAGIC, HUB_CLIENT_OFFER_V2_BYTES,
    HUB_CLIENT_OFFER_VERSION, HUB_CLIENT_OFFER_VERSION_V2, HUB_NEGOTIATED_PROFILE_BYTES,
    HUB_NEGOTIATED_PROFILE_MAGIC, HUB_NEGOTIATED_PROFILE_VERSION, HubClientOffer, HubCompression,
    HubDataPlaneMode, HubLaneRole, HubMuxMapping, HubNegotiatedProfile, HubProtectionSuite,
    HubServerTransportPolicy, MAX_HUB_DEVICE_MTU, MAX_HUB_FEC_DENOMINATOR, MAX_HUB_LANES_PER_PEER,
    MAX_HUB_MUX_CHANNELS, MAX_HUB_PATH_MTU, MAX_HUB_RATE_BUDGET_BPS, MIN_HUB_MTU,
    TcpRawCapsuleMode, capabilities,
};

use l2tunnel_identity::MemberPublicKey;
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::{DomainId, Mac};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Maximum configured peers in one server hub registry.
pub const MAX_HUB_PEERS: usize = 1024;
/// Maximum concurrent active sessions in one server hub.
pub const MAX_ACTIVE_SESSIONS: usize = 1024;
/// Maximum peer display name length in UTF-8 bytes.
pub const MAX_PEER_NAME_BYTES: usize = 64;
/// Maximum AllowedIPs prefixes per peer.
pub const MAX_ALLOWED_IPS_PER_PEER: usize = 64;
/// Maximum VLAN-to-VNI trunk mappings per peer.
pub const MAX_TRUNK_MAPPINGS_PER_PEER: usize = 64;
/// Wire magic for [`AssignedDebugInfo`] encrypted inside Noise M2.
pub const ASSIGNED_DEBUG_MAGIC: [u8; 4] = *b"L2HD";
/// Wire version for [`AssignedDebugInfo`].
pub const ASSIGNED_DEBUG_VERSION: u8 = 1;

/// Unique server-assigned logical peer identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HubPeerId(pub u32);

/// Authenticated outer-connection lane index within one logical Hub peer (`0` or `1`).
///
/// Distinct from logical inner MUX channels (`1..=16` per direction).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HubLaneId(pub u8);

impl HubLaneId {
    /// Primary outer lane (`0`: FullDuplex, or PairedUplink + Control).
    pub const PRIMARY: Self = Self(0);
    /// Secondary outer lane (`1`: PairedDownlink).
    pub const SECONDARY: Self = Self(1);
}

/// Server-assigned 64-bit UDP connection identifier for O(1) established demux.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionCid(pub u64);

/// Server-assigned 32-bit RTP SSRC for `media-like` UDP established demux.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionSsrc(pub u32);

/// Peer's static X25519 Noise public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NoiseKey(pub [u8; 32]);

/// Explicit CIDR IPv4/IPv6 prefix for L3 cryptokey routing and anti-spoofing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IpPrefix {
    /// IPv4 network prefix (`prefix_len` in `0..=32`).
    V4 {
        /// Masked network address.
        addr: Ipv4Addr,
        /// Prefix length (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`prefix_len` in `0..=128`).
    V6 {
        /// Masked network address.
        addr: Ipv6Addr,
        /// Prefix length (`0..=128`).
        prefix_len: u8,
    },
}

impl IpPrefix {
    /// Construct and canonicalize an IPv4 CIDR prefix (zeroing host bits).
    pub fn v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, HubError> {
        if prefix_len > 32 {
            return Err(HubError::InvalidPrefix);
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        Ok(Self::V4 {
            addr: Ipv4Addr::from(u32::from(addr) & mask),
            prefix_len,
        })
    }

    /// Construct and canonicalize an IPv6 CIDR prefix (zeroing host bits).
    pub fn v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, HubError> {
        if prefix_len > 128 {
            return Err(HubError::InvalidPrefix);
        }
        let mask = if prefix_len == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix_len)
        };
        Ok(Self::V6 {
            addr: Ipv6Addr::from(u128::from(addr) & mask),
            prefix_len,
        })
    }

    /// Test whether `ip` falls inside this prefix.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, prefix_len }, IpAddr::V4(v4)) => {
                if prefix_len == 0 {
                    true
                } else {
                    let mask = !0u32 << (32 - prefix_len);
                    (u32::from(v4) & mask) == u32::from(addr)
                }
            }
            (Self::V6 { addr, prefix_len }, IpAddr::V6(v6)) => {
                if prefix_len == 0 {
                    true
                } else {
                    let mask = !0u128 << (128 - prefix_len);
                    (u128::from(v6) & mask) == u128::from(addr)
                }
            }
            _ => false,
        }
    }
}

/// Server-enforced L2 VLAN / VXLAN placement policy for a peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerVxlanPlacement {
    /// Plain L2 switch domain without external VXLAN encapsulation.
    BridgeDomain(DomainId),
    /// Server forces all frames from this plain-TAP client into one exact VNI (zero client trust).
    ForcedVni {
        /// Bridge domain owning this VNI.
        domain: DomainId,
        /// Server-forced 24-bit VNI.
        vni: Vni,
    },
    /// Authorized multi-tenant trunk mapping client 802.1Q VLAN IDs (`1..=4094`) to exact VNIs.
    VlanTrunkToVni {
        /// Allowed VLAN ID → `(DomainId, Vni)` map; any unmapped VLAN is dropped.
        vlan_map: BTreeMap<u16, (DomainId, Vni)>,
        /// Strip the client's outer 802.1Q tag on ingress and push it on egress.
        strip_outer_vlan: bool,
    },
}

/// Per-port STP / BPDU handling mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StpPortMode {
    /// Default for multi-client hubs: drop IEEE 802.1D/1w & Cisco PVST+ BPDUs from clients.
    #[default]
    BpduGuard,
    /// Only permitted on explicit 2-port L2 pseudowires; pass BPDUs transparently.
    PseudowireTransparent,
}

/// Server-enforced L2 policy for one peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerL2Policy {
    /// Forced domain/VNI placement (never selectable by the client).
    pub placement: PeerVxlanPlacement,
    /// When true (PVLAN / hub-and-spoke), client may only talk to uplink ports, not other clients.
    pub client_isolation: bool,
    /// Maximum dynamically learned MAC addresses permitted behind this client (`1..=4096`).
    pub max_macs: usize,
    /// Optional explicit source MAC allowlist.
    pub allowed_macs: Option<BTreeSet<Mac>>,
    /// Per-port STP/BPDU guard policy.
    pub stp_mode: StpPortMode,
}

impl PeerL2Policy {
    /// Construct a default forced-VNI access policy (`BpduGuard`, 16 MACs, no isolation).
    pub fn forced_vni(domain: DomainId, vni: Vni) -> Self {
        Self {
            placement: PeerVxlanPlacement::ForcedVni { domain, vni },
            client_isolation: false,
            max_macs: 16,
            allowed_macs: None,
            stp_mode: StpPortMode::BpduGuard,
        }
    }

    /// Primary forced VNI for read-only debug reporting, if single-VNI forced.
    pub fn primary_forced_vni(&self) -> Option<Vni> {
        match &self.placement {
            PeerVxlanPlacement::ForcedVni { vni, .. } => Some(*vni),
            PeerVxlanPlacement::BridgeDomain(_) | PeerVxlanPlacement::VlanTrunkToVni { .. } => None,
        }
    }

    /// Primary bridge domain ID for read-only debug reporting, if single-domain.
    pub fn primary_domain(&self) -> Option<DomainId> {
        match &self.placement {
            PeerVxlanPlacement::BridgeDomain(d)
            | PeerVxlanPlacement::ForcedVni { domain: d, .. } => Some(*d),
            PeerVxlanPlacement::VlanTrunkToVni { .. } => None,
        }
    }
}

/// Server-enforced L3 routing policy for one peer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerL3Policy {
    /// Allowed source/routed prefixes (strict RPF + LPM routing).
    pub allowed_ips: Vec<IpPrefix>,
    /// Optional informational IPv4 address assigned to this client.
    pub assigned_ipv4: Option<Ipv4Addr>,
    /// Optional informational IPv6 address assigned to this client.
    pub assigned_ipv6: Option<Ipv6Addr>,
    /// VRF/tenant ID (peers in different VRFs never share routes).
    pub vrf_id: u32,
    /// Permit link-local/routing multicast (`fe80::/10`, `224.0.0.0/24`, `ff02::/16`) on P2P TUN.
    pub routing_link_local_allow: bool,
}

/// Per-peer resource and rate quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerQuotas {
    /// Maximum sustained transmit/receive bit rate (`> 0`).
    pub max_bps: u64,
    /// Maximum queued bytes in this peer's virtual port (`>= 4096`).
    pub max_port_queue_bytes: usize,
    /// Maximum queued packets in this peer's virtual port (`>= 16`).
    pub max_port_queue_packets: usize,
}

impl Default for PeerQuotas {
    fn default() -> Self {
        Self {
            max_bps: MAX_HUB_RATE_BUDGET_BPS,
            max_port_queue_bytes: 4 * 1024 * 1024,
            max_port_queue_packets: 2048,
        }
    }
}

/// Complete server-side record for one authorized client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerRecord {
    /// Unique server-assigned peer ID.
    pub id: HubPeerId,
    /// Human-readable peer label (`1..=64` ASCII/UTF-8 bytes).
    pub name: String,
    /// Pinned client X25519 Noise public key.
    pub noise_key: NoiseKey,
    /// Pinned client Ed25519 member public key (strictly bound 1:1 with `noise_key`).
    pub member_key: MemberPublicKey,
    /// Optional per-peer L2/VXLAN placement policy.
    pub l2: Option<PeerL2Policy>,
    /// Optional per-peer L3 policy.
    pub l3: Option<PeerL3Policy>,
    /// Resource quotas.
    pub quotas: PeerQuotas,
}

/// Read-only server-assigned tenancy/routing debug metadata echoed to the client
/// encrypted inside Noise M2.
///
/// The client has zero authority to choose or alter these fields; they exist
/// strictly for operator visibility and client CLI/GUI diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssignedDebugInfo {
    /// Server-assigned peer ID.
    pub peer_id: HubPeerId,
    /// Server-assigned 64-bit UDP demux ConnectionId.
    pub assigned_cid: SessionCid,
    /// Server-assigned 32-bit media-like SSRC.
    pub assigned_ssrc: SessionSsrc,
    /// Server-forced VXLAN VNI, if applicable.
    pub forced_vni: Option<Vni>,
    /// Server-assigned bridge domain ID, if applicable.
    pub domain_id: Option<DomainId>,
    /// Server-assigned L3 VRF ID.
    pub vrf_id: u32,
    /// Server-assigned informational IPv4 address, if any.
    pub assigned_ipv4: Option<Ipv4Addr>,
    /// Server-assigned informational IPv6 address, if any.
    pub assigned_ipv6: Option<Ipv6Addr>,
    /// Client-to-client isolation flag (true when isolated).
    pub isolated: bool,
    /// Peer display name (truncated/validated to `<= 64` bytes).
    pub peer_name: String,
    /// Optional server-authoritative negotiated transport profile (`None` for legacy v0.3.0 clients).
    pub negotiated: Option<HubNegotiatedProfile>,
}

impl AssignedDebugInfo {
    /// Encode into a compact deterministic binary payload (`<= 320` bytes for Noise M2).
    ///
    /// When `negotiated` is `None`, the emitted bytes are byte-for-byte identical
    /// to `v0.3.0` (flag bits `0..=4` only). When `negotiated` is `Some`, flag bit
    /// `0x20` is set and the 40-byte `L2HP` block is appended after `peer_name`.
    pub fn encode(&self) -> Result<Vec<u8>, HubError> {
        let name_bytes = self.peer_name.as_bytes();
        if name_bytes.len() > MAX_PEER_NAME_BYTES {
            return Err(HubError::InvalidConfig);
        }
        let mut flags = 0u8;
        if self.forced_vni.is_some() {
            flags |= 0x01;
        }
        if self.domain_id.is_some() {
            flags |= 0x02;
        }
        if self.assigned_ipv4.is_some() {
            flags |= 0x04;
        }
        if self.assigned_ipv6.is_some() {
            flags |= 0x08;
        }
        if self.isolated {
            flags |= 0x10;
        }
        if self.negotiated.is_some() {
            flags |= 0x20;
        }
        let extra = if self.negotiated.is_some() {
            HUB_NEGOTIATED_PROFILE_BYTES
        } else {
            0
        };
        let mut out = Vec::with_capacity(48 + name_bytes.len() + extra);
        out.extend_from_slice(&ASSIGNED_DEBUG_MAGIC);
        out.push(ASSIGNED_DEBUG_VERSION);
        out.push(flags);
        out.extend_from_slice(&self.peer_id.0.to_be_bytes());
        out.extend_from_slice(&self.assigned_cid.0.to_be_bytes());
        out.extend_from_slice(&self.assigned_ssrc.0.to_be_bytes());
        out.extend_from_slice(&self.vrf_id.to_be_bytes());
        if let Some(vni) = self.forced_vni {
            out.extend_from_slice(&vni.get().to_be_bytes());
        }
        if let Some(domain) = self.domain_id {
            out.extend_from_slice(&domain.0.to_be_bytes());
        }
        if let Some(v4) = self.assigned_ipv4 {
            out.extend_from_slice(&v4.octets());
        }
        if let Some(v6) = self.assigned_ipv6 {
            out.extend_from_slice(&v6.octets());
        }
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        if let Some(neg) = &self.negotiated {
            let encoded = neg.encode()?;
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }

    /// Decode a bounded [`AssignedDebugInfo`] received from an authenticated server.
    pub fn decode(input: &[u8]) -> Result<Self, HubError> {
        if input.len() < 27
            || input[0..4] != ASSIGNED_DEBUG_MAGIC
            || input[4] != ASSIGNED_DEBUG_VERSION
        {
            return Err(HubError::MalformedMetadata);
        }
        let flags = input[5];
        if flags & !0x3f != 0 {
            return Err(HubError::MalformedMetadata);
        }
        let mut cur = 6usize;
        fn take<'a>(slice: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], HubError> {
            let end = pos.checked_add(n).ok_or(HubError::MalformedMetadata)?;
            let out = slice.get(*pos..end).ok_or(HubError::MalformedMetadata)?;
            *pos = end;
            Ok(out)
        }
        let peer_id = HubPeerId(u32::from_be_bytes(
            take(input, &mut cur, 4)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?,
        ));
        let assigned_cid = SessionCid(u64::from_be_bytes(
            take(input, &mut cur, 8)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?,
        ));
        let assigned_ssrc = SessionSsrc(u32::from_be_bytes(
            take(input, &mut cur, 4)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?,
        ));
        let vrf_id = u32::from_be_bytes(
            take(input, &mut cur, 4)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?,
        );
        let forced_vni = if (flags & 0x01) != 0 {
            let raw = u32::from_be_bytes(
                take(input, &mut cur, 4)?
                    .try_into()
                    .map_err(|_| HubError::MalformedMetadata)?,
            );
            Some(Vni::new(raw).map_err(|_| HubError::MalformedMetadata)?)
        } else {
            None
        };
        let domain_id = if (flags & 0x02) != 0 {
            let raw = u32::from_be_bytes(
                take(input, &mut cur, 4)?
                    .try_into()
                    .map_err(|_| HubError::MalformedMetadata)?,
            );
            Some(DomainId(raw))
        } else {
            None
        };
        let assigned_ipv4 = if (flags & 0x04) != 0 {
            let octets: [u8; 4] = take(input, &mut cur, 4)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?;
            Some(Ipv4Addr::from(octets))
        } else {
            None
        };
        let assigned_ipv6 = if (flags & 0x08) != 0 {
            let octets: [u8; 16] = take(input, &mut cur, 16)?
                .try_into()
                .map_err(|_| HubError::MalformedMetadata)?;
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };
        let name_len = usize::from(take(input, &mut cur, 1)?[0]);
        if name_len > MAX_PEER_NAME_BYTES {
            return Err(HubError::MalformedMetadata);
        }
        let name_slice = take(input, &mut cur, name_len)?;
        let negotiated = if (flags & 0x20) != 0 {
            let neg_slice = take(input, &mut cur, HUB_NEGOTIATED_PROFILE_BYTES)?;
            Some(HubNegotiatedProfile::decode(neg_slice)?)
        } else {
            None
        };
        if cur != input.len() {
            return Err(HubError::MalformedMetadata);
        }
        let peer_name = std::str::from_utf8(name_slice)
            .map_err(|_| HubError::MalformedMetadata)?
            .to_owned();
        Ok(Self {
            peer_id,
            assigned_cid,
            assigned_ssrc,
            forced_vni,
            domain_id,
            vrf_id,
            assigned_ipv4,
            assigned_ipv6,
            isolated: (flags & 0x10) != 0,
            peer_name,
            negotiated,
        })
    }
}

/// Structured hub registry & session-table errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubError {
    /// Configuration or policy field failed validation.
    InvalidConfig,
    /// Invalid CIDR prefix length.
    InvalidPrefix,
    /// Maximum capacity exceeded.
    Capacity,
    /// Duplicate peer ID, name, Noise key, member key, CID, or SSRC.
    Conflict,
    /// Unknown peer or session identifier.
    NotFound,
    /// Malformed wire debug metadata.
    MalformedMetadata,
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hub error: {self:?}")
    }
}
impl std::error::Error for HubError {}

/// Bounded multi-client peer registry enforcing 1:1 Noise-to-Ed25519 identity binding.
#[derive(Clone, Debug)]
pub struct PeerRegistry {
    max_peers: usize,
    by_id: BTreeMap<HubPeerId, PeerRecord>,
    by_noise: BTreeMap<NoiseKey, HubPeerId>,
    by_member: BTreeMap<MemberPublicKey, HubPeerId>,
    by_name: BTreeMap<String, HubPeerId>,
}

impl PeerRegistry {
    /// Create a bounded registry (`1..=MAX_HUB_PEERS`).
    pub fn new(max_peers: usize) -> Result<Self, HubError> {
        if max_peers == 0 || max_peers > MAX_HUB_PEERS {
            return Err(HubError::InvalidConfig);
        }
        Ok(Self {
            max_peers,
            by_id: BTreeMap::new(),
            by_noise: BTreeMap::new(),
            by_member: BTreeMap::new(),
            by_name: BTreeMap::new(),
        })
    }

    /// Insert a validated peer record, rejecting duplicates across ID, name, Noise key, and member key.
    pub fn insert(&mut self, record: PeerRecord) -> Result<(), HubError> {
        validate_peer_record(&record)?;
        if self.by_id.len() >= self.max_peers {
            return Err(HubError::Capacity);
        }
        if self.by_id.contains_key(&record.id)
            || self.by_noise.contains_key(&record.noise_key)
            || self.by_member.contains_key(&record.member_key)
            || self.by_name.contains_key(&record.name)
        {
            return Err(HubError::Conflict);
        }
        let id = record.id;
        self.by_noise.insert(record.noise_key, id);
        self.by_member.insert(record.member_key, id);
        self.by_name.insert(record.name.clone(), id);
        self.by_id.insert(id, record);
        Ok(())
    }

    /// Remove a peer record by ID.
    pub fn remove(&mut self, id: HubPeerId) -> Result<PeerRecord, HubError> {
        let record = self.by_id.remove(&id).ok_or(HubError::NotFound)?;
        self.by_noise.remove(&record.noise_key);
        self.by_member.remove(&record.member_key);
        self.by_name.remove(&record.name);
        Ok(record)
    }

    /// Look up peer by ID.
    pub fn get(&self, id: HubPeerId) -> Option<&PeerRecord> {
        self.by_id.get(&id)
    }

    /// Look up peer by static X25519 Noise key (called during Noise M1 responder lookup).
    pub fn lookup_by_noise(&self, key: NoiseKey) -> Option<&PeerRecord> {
        self.by_noise.get(&key).and_then(|id| self.by_id.get(id))
    }

    /// Verify that an Ed25519 member identity belongs to the exact same peer authenticated via Noise.
    pub fn verify_member_binding(&self, id: HubPeerId, member: MemberPublicKey) -> bool {
        self.by_id
            .get(&id)
            .is_some_and(|record| record.member_key == member)
    }

    /// Number of registered peers.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Iterate over all registered peers in deterministic ID order.
    pub fn iter(&self) -> impl Iterator<Item = &PeerRecord> {
        self.by_id.values()
    }
}

fn validate_peer_record(record: &PeerRecord) -> Result<(), HubError> {
    if record.name.is_empty() || record.name.len() > MAX_PEER_NAME_BYTES {
        return Err(HubError::InvalidConfig);
    }
    if record.quotas.max_bps == 0
        || record.quotas.max_port_queue_bytes < 4096
        || record.quotas.max_port_queue_packets < 16
    {
        return Err(HubError::InvalidConfig);
    }
    if let Some(l2) = &record.l2 {
        if l2.max_macs == 0 || l2.max_macs > 4096 {
            return Err(HubError::InvalidConfig);
        }
        if let PeerVxlanPlacement::VlanTrunkToVni { vlan_map, .. } = &l2.placement {
            if vlan_map.is_empty() || vlan_map.len() > MAX_TRUNK_MAPPINGS_PER_PEER {
                return Err(HubError::InvalidConfig);
            }
            if vlan_map.keys().any(|&vid| vid == 0 || vid > 4094) {
                return Err(HubError::InvalidConfig);
            }
        }
    }
    if let Some(l3) = &record.l3
        && l3.allowed_ips.len() > MAX_ALLOWED_IPS_PER_PEER
    {
        return Err(HubError::InvalidConfig);
    }
    Ok(())
}

/// Active carrier kind tracked for one connected hub session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveCarrier {
    /// Direct UDP with QUIC-like cover (`ConnectionId` demux).
    QuicLike,
    /// Direct UDP with media-like cover (`Ssrc` demux).
    MediaLike,
    /// Direct UDP with TLS-like cover (`ConnectionId` demux).
    TlsLike,
    /// Direct UDP with RFC 8489 STUN-like cover (`ConnectionId` demux).
    StunLike,
    /// UDP OpenVPN-like outer handshake (`session_id` demux).
    OpenVpnLike,
    /// Maintained TCP/TLS 1.3 connection.
    TcpTls,
    /// Genuine Quinn QUIC connection.
    Quic,
    /// Raw-packet TCP-to-raw connection.
    RawPacket,
    /// Fully obfuscated UDP (`UdpObfs` ChaCha20 XOR with zero cleartext header bytes).
    UdpObfs,
    /// Genuine HTTPS / HTTP/2 (`l2tunnel-https` over TLS 1.3 + `h2`).
    HttpsH2,
}

/// Transport channel used on one outer Hub lane for post-handshake control/data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubLaneTransportChannel {
    /// Bare UDP socket with appearance cover (`quic-like`, `media-like`, `tls-like`, `stun-like`).
    UdpDatagram,
    /// OpenVPN-like UDP outer encapsulation (`P_DATA_V2`).
    OpenVpnDatagram,
    /// Full-packet ChaCha20-XOR obfuscated UDP.
    UdpObfsDatagram,
    /// RFC 9221 QUIC `DATAGRAM` frames (in-band control and payload share datagrams).
    QuicDatagram,
    /// Reliable QUIC bidirectional stream (legacy/fallback mode).
    QuicStream,
    /// Maintained kernel TCP / TLS 1.3 stream.
    TcpTlsStream,
    /// Single-connection BPF-silenced raw TCP capsule with TLS 1.3 Application Data cover.
    TcpRawCapsule,
    /// Genuine HTTPS / HTTP/2 streaming (`h2` DATA frames).
    HttpsH2Stream,
    /// Fake TCP (`raw-packet`) userspace TCP-to-raw packet phase.
    RawPacket,
}

impl HubLaneTransportChannel {
    /// Canonical string label for JSON/API inspection.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UdpDatagram => "udp-datagram",
            Self::OpenVpnDatagram => "openvpn-datagram",
            Self::UdpObfsDatagram => "udp-obfs-datagram",
            Self::QuicDatagram => "quic-datagram",
            Self::QuicStream => "quic-stream",
            Self::TcpTlsStream => "tcp-tls-stream",
            Self::TcpRawCapsule => "tcp-raw-capsule",
            Self::HttpsH2Stream => "https-h2-stream",
            Self::RawPacket => "raw-packet",
        }
    }

    /// Default transport channel for `carrier` when no upgraded negotiation flags override it.
    pub const fn default_for_carrier(carrier: ActiveCarrier) -> Self {
        match carrier {
            ActiveCarrier::QuicLike
            | ActiveCarrier::MediaLike
            | ActiveCarrier::TlsLike
            | ActiveCarrier::StunLike => Self::UdpDatagram,
            ActiveCarrier::OpenVpnLike => Self::OpenVpnDatagram,
            ActiveCarrier::UdpObfs => Self::UdpObfsDatagram,
            ActiveCarrier::Quic => Self::QuicStream,
            ActiveCarrier::TcpTls => Self::TcpTlsStream,
            ActiveCarrier::HttpsH2 => Self::HttpsH2Stream,
            ActiveCarrier::RawPacket => Self::RawPacket,
        }
    }

    /// Resolve effective transport channel from `carrier` and optional [`HubNegotiatedProfile`].
    pub const fn for_negotiated(
        carrier: ActiveCarrier,
        negotiated: Option<&HubNegotiatedProfile>,
    ) -> Self {
        match carrier {
            ActiveCarrier::Quic => {
                if let Some(n) = negotiated
                    && n.use_quic_datagram
                {
                    Self::QuicDatagram
                } else {
                    Self::QuicStream
                }
            }
            ActiveCarrier::TcpTls => {
                if let Some(n) = negotiated
                    && (n.capabilities & capabilities::TCP_RAW_CAPSULE) != 0
                {
                    Self::TcpRawCapsule
                } else {
                    Self::TcpTlsStream
                }
            }
            other => Self::default_for_carrier(other),
        }
    }
}

/// Observable operational state of one bound control or data lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubLaneState {
    /// Lane is authenticated and actively serving traffic.
    Active,
    /// Lane was previously bound for this paired peer but has disconnected or been interrupted.
    Interrupted,
    /// No outer connection is currently bound to this directional role.
    Unbound,
}

impl HubLaneState {
    /// Canonical string label for JSON/API inspection.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Interrupted => "interrupted",
            Self::Unbound => "unbound",
        }
    }
}

/// Explicit observable binding for one authenticated control or data lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubLaneBinding {
    /// Outer lane identifier (`0` primary, `1` secondary downlink).
    pub lane_id: HubLaneId,
    /// Negotiated outer lane role.
    pub role: HubLaneRole,
    /// Outer carrier kind.
    pub carrier: ActiveCarrier,
    /// Post-handshake transport channel used by this lane.
    pub channel: HubLaneTransportChannel,
    /// Current operational state of this lane.
    pub state: HubLaneState,
    /// Monotonic server generation assigned to this outer connection.
    pub generation: u64,
    /// Last authenticated remote outer endpoint.
    pub remote_addr: SocketAddr,
    /// Server-assigned 64-bit UDP demux CID.
    pub cid: SessionCid,
    /// Server-assigned 32-bit media SSRC.
    pub ssrc: SessionSsrc,
    /// Last authenticated packet timestamp in monotonic microseconds.
    pub last_authenticated_micros: u64,
}

/// Complete observable control and data lane binding snapshot for one logical Hub peer.
///
/// Explicitly separates the peer's outer control/data bindings from inner logical MUX channels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubPeerBindingSnapshot {
    /// Logical peer identifier.
    pub peer_id: HubPeerId,
    /// True when the peer uses opt-in paired directional outer connections; false for single-connection full-duplex.
    pub paired: bool,
    /// Number of currently active authenticated outer connections for this peer (`0`, `1`, or `2`).
    pub active_outer_connections: u8,
    /// Explicit primary control lane binding (shared with data in single-connection mode, or lane 0 in paired mode).
    pub control_lane: Option<HubLaneBinding>,
    /// Explicit client->hub uplink data lane binding.
    pub uplink_data_lane: Option<HubLaneBinding>,
    /// Explicit hub->client downlink data lane binding.
    pub downlink_data_lane: Option<HubLaneBinding>,
    /// Whether post-handshake in-band control shares the same transport channel as data on the control lane.
    pub control_shares_data_channel: bool,
}

/// Active session entry inside [`SessionTable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveSession {
    /// Peer owning this session.
    pub peer_id: HubPeerId,
    /// Outer lane identifier (`0` for FullDuplex / PairedUplink, `1` for PairedDownlink).
    pub lane_id: HubLaneId,
    /// Negotiated outer lane role.
    pub lane_role: HubLaneRole,
    /// Unique monotonic session generation assigned by the server.
    pub generation: u64,
    /// Server-assigned 64-bit UDP demux CID.
    pub cid: SessionCid,
    /// Server-assigned 32-bit media SSRC.
    pub ssrc: SessionSsrc,
    /// Carrier used by this session.
    pub carrier: ActiveCarrier,
    /// Post-handshake transport channel used on this outer connection.
    pub channel: HubLaneTransportChannel,
    /// Last authenticated remote endpoint address (updated only after AEAD open).
    pub remote_addr: SocketAddr,
    /// Activation timestamp in monotonic microseconds.
    pub activated_micros: u64,
    /// Last authenticated packet timestamp in monotonic microseconds.
    pub last_authenticated_micros: u64,
}

impl ActiveSession {
    /// Convert this session entry into an explicit [`HubLaneBinding`] with `state`.
    pub const fn to_lane_binding(self, state: HubLaneState) -> HubLaneBinding {
        HubLaneBinding {
            lane_id: self.lane_id,
            role: self.lane_role,
            carrier: self.carrier,
            channel: self.channel,
            state,
            generation: self.generation,
            remote_addr: self.remote_addr,
            cid: self.cid,
            ssrc: self.ssrc,
            last_authenticated_micros: self.last_authenticated_micros,
        }
    }
}

/// Bounded multi-client session demultiplexer supporting O(1) CID/SSRC lookup,
/// atomic single-session-per-peer replacement, opt-in two-lane directional pairing,
/// explicit lane-binding inspection, and authenticated NAT roaming.
#[derive(Debug)]
pub struct SessionTable {
    max_sessions: usize,
    next_generation: u64,
    by_peer_lane: BTreeMap<(HubPeerId, HubLaneId), ActiveSession>,
    /// Last known lane snapshot retained for a paired peer while its companion lane stays active,
    /// so peer inspection explicitly shows the interrupted lane instead of silently hiding it.
    interrupted_paired_lanes: BTreeMap<(HubPeerId, HubLaneId), ActiveSession>,
    by_cid: BTreeMap<SessionCid, (HubPeerId, HubLaneId)>,
    by_ssrc: BTreeMap<SessionSsrc, (HubPeerId, HubLaneId)>,
    by_addr: BTreeMap<SocketAddr, (HubPeerId, HubLaneId)>,
}

impl SessionTable {
    /// Create a bounded session table (`1..=MAX_ACTIVE_SESSIONS` logical peers).
    pub fn new(max_sessions: usize) -> Result<Self, HubError> {
        if max_sessions == 0 || max_sessions > MAX_ACTIVE_SESSIONS {
            return Err(HubError::InvalidConfig);
        }
        Ok(Self {
            max_sessions,
            next_generation: 1,
            by_peer_lane: BTreeMap::new(),
            interrupted_paired_lanes: BTreeMap::new(),
            by_cid: BTreeMap::new(),
            by_ssrc: BTreeMap::new(),
            by_addr: BTreeMap::new(),
        })
    }

    /// Number of distinct logical peers currently connected.
    pub fn peer_count(&self) -> usize {
        let mut last: Option<HubPeerId> = None;
        let mut count = 0usize;
        for &(pid, _) in self.by_peer_lane.keys() {
            if last != Some(pid) {
                count += 1;
                last = Some(pid);
            }
        }
        count
    }

    fn has_peer(&self, peer_id: HubPeerId) -> bool {
        self.by_peer_lane
            .contains_key(&(peer_id, HubLaneId::PRIMARY))
            || self
                .by_peer_lane
                .contains_key(&(peer_id, HubLaneId::SECONDARY))
    }

    /// Activate a standard single-connection (`FullDuplex`) authenticated session for `peer_id`.
    ///
    /// If `peer_id` already has any active session(s), they are atomically replaced and the
    /// primary displaced session is returned so the supervisor can drain/close cleanly.
    pub fn activate(
        &mut self,
        peer_id: HubPeerId,
        cid: SessionCid,
        ssrc: SessionSsrc,
        carrier: ActiveCarrier,
        remote_addr: SocketAddr,
        now_micros: u64,
    ) -> Result<(ActiveSession, Option<ActiveSession>), HubError> {
        let (session, displaced) = self.activate_lane(
            peer_id,
            HubLaneRole::FullDuplex,
            cid,
            ssrc,
            carrier,
            HubLaneTransportChannel::default_for_carrier(carrier),
            remote_addr,
            now_micros,
        )?;
        Ok((session, displaced.into_iter().next()))
    }

    /// Activate an authenticated outer connection for `peer_id` with explicit [`HubLaneRole`]
    /// and [`HubLaneTransportChannel`].
    ///
    /// - [`HubLaneRole::FullDuplex`] replaces all existing lanes for `peer_id` (preserving ordinary
    ///   single-connection reconnect/replacement).
    /// - [`HubLaneRole::PairedUplink`] (lane 0) and [`HubLaneRole::PairedDownlink`] (lane 1)
    ///   coexist simultaneously for one logical peer while replacing only a conflicting same-lane
    ///   or prior `FullDuplex` session.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_lane(
        &mut self,
        peer_id: HubPeerId,
        lane_role: HubLaneRole,
        cid: SessionCid,
        ssrc: SessionSsrc,
        carrier: ActiveCarrier,
        channel: HubLaneTransportChannel,
        remote_addr: SocketAddr,
        now_micros: u64,
    ) -> Result<(ActiveSession, Vec<ActiveSession>), HubError> {
        let lane_id = lane_role.lane_id();
        let peer_exists = self.has_peer(peer_id);
        if !peer_exists && self.peer_count() >= self.max_sessions {
            return Err(HubError::Capacity);
        }
        if let Some(&(owner_peer, owner_lane)) = self.by_cid.get(&cid) {
            let will_displace = owner_peer == peer_id
                && (!lane_role.is_paired()
                    || owner_lane == lane_id
                    || self
                        .by_peer_lane
                        .get(&(owner_peer, owner_lane))
                        .is_some_and(|s| !s.lane_role.is_paired()));
            if !will_displace {
                return Err(HubError::Conflict);
            }
        }
        if let Some(&(owner_peer, owner_lane)) = self.by_ssrc.get(&ssrc) {
            let will_displace = owner_peer == peer_id
                && (!lane_role.is_paired()
                    || owner_lane == lane_id
                    || self
                        .by_peer_lane
                        .get(&(owner_peer, owner_lane))
                        .is_some_and(|s| !s.lane_role.is_paired()));
            if !will_displace {
                return Err(HubError::Conflict);
            }
        }

        let mut displaced = Vec::new();
        if !lane_role.is_paired() {
            // Single-connection FullDuplex atomically replaces all prior lanes for this peer.
            displaced = self.remove_all_peer_lanes(peer_id);
        } else {
            // Paired lane replaces any existing FullDuplex session AND any prior session on the same lane,
            // while preserving the complementary paired lane.
            if self
                .by_peer_lane
                .get(&(peer_id, HubLaneId::PRIMARY))
                .is_some_and(|s| !s.lane_role.is_paired())
            {
                displaced.extend(self.remove_all_peer_lanes(peer_id));
            } else if let Some(old) = self.remove_lane_entry(peer_id, lane_id) {
                displaced.push(old);
            }
            self.interrupted_paired_lanes.remove(&(peer_id, lane_id));
        }

        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        let session = ActiveSession {
            peer_id,
            lane_id,
            lane_role,
            generation,
            cid,
            ssrc,
            carrier,
            channel,
            remote_addr,
            activated_micros: now_micros,
            last_authenticated_micros: now_micros,
        };
        let key = (peer_id, lane_id);
        self.by_peer_lane.insert(key, session);
        self.by_cid.insert(cid, key);
        self.by_ssrc.insert(ssrc, key);
        self.by_addr.insert(remote_addr, key);
        Ok((session, displaced))
    }

    fn remove_lane_entry(
        &mut self,
        peer_id: HubPeerId,
        lane_id: HubLaneId,
    ) -> Option<ActiveSession> {
        let key = (peer_id, lane_id);
        let removed = self.by_peer_lane.remove(&key)?;
        if self.by_cid.get(&removed.cid) == Some(&key) {
            self.by_cid.remove(&removed.cid);
        }
        if self.by_ssrc.get(&removed.ssrc) == Some(&key) {
            self.by_ssrc.remove(&removed.ssrc);
        }
        if self.by_addr.get(&removed.remote_addr) == Some(&key) {
            self.by_addr.remove(&removed.remote_addr);
        }
        Some(removed)
    }

    /// Remove a specific outer lane if its `generation` matches.
    ///
    /// Returns `(removed_session, peer_has_remaining_active_lanes)`. When a paired peer loses
    /// one lane while its companion lane remains active, the removed lane is retained in
    /// `interrupted_paired_lanes` so [`Self::peer_binding`] reports `HubLaneState::Interrupted`.
    pub fn remove_lane(
        &mut self,
        peer_id: HubPeerId,
        lane_id: HubLaneId,
        generation: u64,
    ) -> (Option<ActiveSession>, bool) {
        let key = (peer_id, lane_id);
        if self
            .by_peer_lane
            .get(&key)
            .is_none_or(|s| s.generation != generation)
        {
            return (None, self.has_peer(peer_id));
        }
        let removed = self.remove_lane_entry(peer_id, lane_id);
        let remaining = self.has_peer(peer_id);
        if let Some(sess) = removed {
            if remaining && sess.lane_role.is_paired() {
                self.interrupted_paired_lanes.insert(key, sess);
            } else {
                self.interrupted_paired_lanes
                    .remove(&(peer_id, HubLaneId::PRIMARY));
                self.interrupted_paired_lanes
                    .remove(&(peer_id, HubLaneId::SECONDARY));
            }
        }
        (removed, remaining)
    }

    /// O(1) demux lookup by 64-bit `ConnectionId` (`quic-like`, `tls-like`, `stun-like`, `openvpn-like`).
    pub fn lookup_by_cid(&self, cid: SessionCid) -> Option<ActiveSession> {
        self.by_cid
            .get(&cid)
            .and_then(|key| self.by_peer_lane.get(key))
            .copied()
    }

    /// O(1) demux lookup by 32-bit `Ssrc` (`media-like`).
    pub fn lookup_by_ssrc(&self, ssrc: SessionSsrc) -> Option<ActiveSession> {
        self.by_ssrc
            .get(&ssrc)
            .and_then(|key| self.by_peer_lane.get(key))
            .copied()
    }

    /// Fallback demux lookup by last authenticated remote `SocketAddr`.
    pub fn lookup_by_addr(&self, addr: SocketAddr) -> Option<ActiveSession> {
        self.by_addr
            .get(&addr)
            .and_then(|key| self.by_peer_lane.get(key))
            .copied()
    }

    /// Lookup primary (or sole) active session for a peer.
    pub fn get_peer(&self, peer_id: HubPeerId) -> Option<ActiveSession> {
        self.by_peer_lane
            .get(&(peer_id, HubLaneId::PRIMARY))
            .or_else(|| self.by_peer_lane.get(&(peer_id, HubLaneId::SECONDARY)))
            .copied()
    }

    /// Lookup a specific outer lane for `peer_id`.
    pub fn get_peer_lane(&self, peer_id: HubPeerId, lane_id: HubLaneId) -> Option<ActiveSession> {
        self.by_peer_lane.get(&(peer_id, lane_id)).copied()
    }

    /// Return all active outer sessions for `peer_id` in deterministic lane order (`0`, `1`).
    pub fn peer_lanes(&self, peer_id: HubPeerId) -> Vec<ActiveSession> {
        let mut out = Vec::with_capacity(2);
        if let Some(s) = self.by_peer_lane.get(&(peer_id, HubLaneId::PRIMARY)) {
            out.push(*s);
        }
        if let Some(s) = self.by_peer_lane.get(&(peer_id, HubLaneId::SECONDARY)) {
            out.push(*s);
        }
        out
    }

    /// Build the explicit control and data lane binding snapshot for `peer_id`.
    pub fn peer_binding(&self, peer_id: HubPeerId) -> Option<HubPeerBindingSnapshot> {
        let primary = self
            .by_peer_lane
            .get(&(peer_id, HubLaneId::PRIMARY))
            .copied();
        let secondary = self
            .by_peer_lane
            .get(&(peer_id, HubLaneId::SECONDARY))
            .copied();
        if primary.is_none() && secondary.is_none() {
            return None;
        }
        let interrupted_primary = self
            .interrupted_paired_lanes
            .get(&(peer_id, HubLaneId::PRIMARY))
            .copied();
        let interrupted_secondary = self
            .interrupted_paired_lanes
            .get(&(peer_id, HubLaneId::SECONDARY))
            .copied();
        let active_outer_connections = u8::from(primary.is_some()) + u8::from(secondary.is_some());
        if let Some(p) = primary
            && !p.lane_role.is_paired()
        {
            let binding = p.to_lane_binding(HubLaneState::Active);
            return Some(HubPeerBindingSnapshot {
                peer_id,
                paired: false,
                active_outer_connections,
                control_lane: Some(binding),
                uplink_data_lane: Some(binding),
                downlink_data_lane: Some(binding),
                control_shares_data_channel: true,
            });
        }
        let primary_binding = primary
            .map(|s| s.to_lane_binding(HubLaneState::Active))
            .or_else(|| interrupted_primary.map(|s| s.to_lane_binding(HubLaneState::Interrupted)));
        let secondary_binding = secondary
            .map(|s| s.to_lane_binding(HubLaneState::Active))
            .or_else(|| {
                interrupted_secondary.map(|s| s.to_lane_binding(HubLaneState::Interrupted))
            });
        Some(HubPeerBindingSnapshot {
            peer_id,
            paired: true,
            active_outer_connections,
            control_lane: primary_binding,
            uplink_data_lane: primary_binding,
            downlink_data_lane: secondary_binding,
            control_shares_data_channel: true,
        })
    }

    /// Snapshot explicit lane bindings for every currently active logical peer.
    pub fn all_peer_bindings(&self) -> BTreeMap<HubPeerId, HubPeerBindingSnapshot> {
        let mut out = BTreeMap::new();
        for &(pid, _) in self.by_peer_lane.keys() {
            if !out.contains_key(&pid)
                && let Some(binding) = self.peer_binding(pid)
            {
                out.insert(pid, binding);
            }
        }
        out
    }

    /// Record a committed cover change for the authenticated ordinary UDP lane.
    /// The channel, demultiplexing keys, generation and remote endpoint stay fixed.
    pub fn record_udp_cover_lane(
        &mut self,
        peer_id: HubPeerId,
        lane_id: HubLaneId,
        generation: u64,
        target: ActiveCarrier,
    ) -> Result<(), HubError> {
        let entry = self
            .by_peer_lane
            .get_mut(&(peer_id, lane_id))
            .ok_or(HubError::NotFound)?;
        if entry.generation != generation {
            return Err(HubError::NotFound);
        }
        if entry.channel != HubLaneTransportChannel::UdpDatagram
            || HubLaneTransportChannel::default_for_carrier(entry.carrier)
                != HubLaneTransportChannel::UdpDatagram
            || HubLaneTransportChannel::default_for_carrier(target)
                != HubLaneTransportChannel::UdpDatagram
        {
            return Err(HubError::InvalidConfig);
        }
        entry.carrier = target;
        Ok(())
    }

    /// Record an authenticated packet arrival on a specific outer lane and atomically update its
    /// NAT endpoint (authenticated NAT roaming — must only be called AFTER AEAD decryption succeeds).
    pub fn record_authenticated_roam_lane(
        &mut self,
        peer_id: HubPeerId,
        lane_id: HubLaneId,
        generation: u64,
        new_addr: SocketAddr,
        now_micros: u64,
    ) -> Result<bool, HubError> {
        let key = (peer_id, lane_id);
        let entry = self.by_peer_lane.get_mut(&key).ok_or(HubError::NotFound)?;
        if entry.generation != generation {
            return Err(HubError::NotFound);
        }
        entry.last_authenticated_micros = now_micros;
        if entry.remote_addr == new_addr {
            return Ok(false);
        }
        let old_addr = entry.remote_addr;
        entry.remote_addr = new_addr;
        if self.by_addr.get(&old_addr) == Some(&key) {
            self.by_addr.remove(&old_addr);
        }
        self.by_addr.insert(new_addr, key);
        Ok(true)
    }

    /// Record an authenticated packet arrival and atomically update the peer's NAT endpoint
    /// (locates whichever outer lane matches `(peer_id, generation)`).
    pub fn record_authenticated_roam(
        &mut self,
        peer_id: HubPeerId,
        generation: u64,
        new_addr: SocketAddr,
        now_micros: u64,
    ) -> Result<bool, HubError> {
        let lane_id = [HubLaneId::PRIMARY, HubLaneId::SECONDARY]
            .into_iter()
            .find(|&lid| {
                self.by_peer_lane
                    .get(&(peer_id, lid))
                    .is_some_and(|s| s.generation == generation)
            })
            .ok_or(HubError::NotFound)?;
        self.record_authenticated_roam_lane(peer_id, lane_id, generation, new_addr, now_micros)
    }

    /// Remove all active lanes for `peer_id`, returning them in lane order.
    pub fn remove_all_peer_lanes(&mut self, peer_id: HubPeerId) -> Vec<ActiveSession> {
        let mut removed = Vec::with_capacity(2);
        if let Some(s) = self.remove_lane_entry(peer_id, HubLaneId::PRIMARY) {
            removed.push(s);
        }
        if let Some(s) = self.remove_lane_entry(peer_id, HubLaneId::SECONDARY) {
            removed.push(s);
        }
        self.interrupted_paired_lanes
            .remove(&(peer_id, HubLaneId::PRIMARY));
        self.interrupted_paired_lanes
            .remove(&(peer_id, HubLaneId::SECONDARY));
        removed
    }

    /// Remove a peer's active session(s) and return the primary removed session, if any.
    pub fn remove_peer(&mut self, peer_id: HubPeerId) -> Option<ActiveSession> {
        self.remove_all_peer_lanes(peer_id).into_iter().next()
    }

    /// Number of active outer sessions across all peers.
    pub fn len(&self) -> usize {
        self.by_peer_lane.len()
    }

    /// Whether there are zero active sessions.
    pub fn is_empty(&self) -> bool {
        self.by_peer_lane.is_empty()
    }

    /// Snapshot of all active outer sessions in deterministic `(peer_id, lane_id)` order.
    pub fn iter(&self) -> impl Iterator<Item = ActiveSession> + '_ {
        self.by_peer_lane.values().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer(id: u32, name: &str, vni: u32) -> PeerRecord {
        PeerRecord {
            id: HubPeerId(id),
            name: name.to_owned(),
            noise_key: NoiseKey([id as u8; 32]),
            member_key: MemberPublicKey([(id as u8).wrapping_add(0x80); 32]),
            l2: Some(PeerL2Policy::forced_vni(
                DomainId(vni),
                match Vni::new(vni) {
                    Ok(v) => v,
                    Err(_) => return sample_peer(id, name, 1),
                },
            )),
            l3: None,
            quotas: PeerQuotas::default(),
        }
    }

    #[test]
    fn registry_enforces_unique_keys_and_strict_member_binding() -> Result<(), HubError> {
        let mut reg = PeerRegistry::new(4)?;
        let alice = sample_peer(1, "alice", 10010);
        let bob = sample_peer(2, "bob", 20020);
        reg.insert(alice.clone())?;
        reg.insert(bob.clone())?;

        assert_eq!(
            reg.lookup_by_noise(alice.noise_key).map(|p| p.id),
            Some(HubPeerId(1))
        );
        assert!(reg.verify_member_binding(HubPeerId(1), alice.member_key));
        // Cross-peer credential mix-and-match is rejected.
        assert!(!reg.verify_member_binding(HubPeerId(1), bob.member_key));

        // Duplicate Noise key refused.
        let mut dup = sample_peer(3, "mallory", 10010);
        dup.noise_key = alice.noise_key;
        assert_eq!(reg.insert(dup), Err(HubError::Conflict));
        Ok(())
    }

    #[test]
    fn session_table_handles_demux_replacement_and_authenticated_roaming() -> Result<(), HubError> {
        let mut table = SessionTable::new(2)?;
        let addr1: SocketAddr = "198.51.100.10:50001"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;
        let addr2: SocketAddr = "198.51.100.20:50002"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;
        let addr_roamed: SocketAddr = "203.0.113.9:61234"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;

        let (s1, displaced) = table.activate(
            HubPeerId(1),
            SessionCid(0x1111_2222_3333_4444),
            SessionSsrc(0xaaaa_bbbb),
            ActiveCarrier::QuicLike,
            addr1,
            100,
        )?;
        assert!(displaced.is_none());
        assert_eq!(table.lookup_by_cid(s1.cid), Some(s1));
        assert_eq!(table.lookup_by_ssrc(s1.ssrc), Some(s1));

        let (s2, _) = table.activate(
            HubPeerId(2),
            SessionCid(0x5555_6666_7777_8888),
            SessionSsrc(0xcccc_dddd),
            ActiveCarrier::TcpTls,
            addr2,
            200,
        )?;
        assert_eq!(table.len(), 2);

        // Capacity bound enforced for a third distinct peer.
        assert_eq!(
            table.activate(
                HubPeerId(3),
                SessionCid(9),
                SessionSsrc(9),
                ActiveCarrier::Quic,
                addr_roamed,
                250,
            ),
            Err(HubError::Capacity)
        );

        // Authenticated NAT roaming updates endpoint cleanly.
        let roamed =
            table.record_authenticated_roam(HubPeerId(1), s1.generation, addr_roamed, 300)?;
        assert!(roamed);
        assert_eq!(
            table.lookup_by_addr(addr_roamed).map(|s| s.peer_id),
            Some(HubPeerId(1))
        );
        assert!(table.lookup_by_addr(addr1).is_none());

        // Atomic replacement of peer 1 succeeds even when table is at capacity.
        let (s1_new, old) = table.activate(
            HubPeerId(1),
            SessionCid(0x9999_0000_1111_2222),
            SessionSsrc(0x1234_5678),
            ActiveCarrier::MediaLike,
            addr1,
            400,
        )?;
        assert_eq!(old.map(|o| o.generation), Some(s1.generation));
        assert!(table.lookup_by_cid(s1.cid).is_none());
        assert_eq!(table.lookup_by_cid(s1_new.cid), Some(s1_new));
        assert_eq!(table.get_peer(HubPeerId(2)), Some(s2));
        Ok(())
    }

    #[test]
    fn assigned_debug_info_round_trips_and_rejects_truncation() -> Result<(), HubError> {
        let info = AssignedDebugInfo {
            peer_id: HubPeerId(7),
            assigned_cid: SessionCid(0x0102_0304_0506_0708),
            assigned_ssrc: SessionSsrc(0xdead_beef),
            forced_vni: Some(Vni::new(10010).map_err(|_| HubError::InvalidConfig)?),
            domain_id: Some(DomainId(10)),
            vrf_id: 3,
            assigned_ipv4: Some(Ipv4Addr::new(10, 231, 0, 10)),
            assigned_ipv6: Some(Ipv6Addr::new(0xfd42, 1, 0, 0, 0, 0, 0, 0x10)),
            isolated: true,
            peer_name: "alice-branch".to_owned(),
            negotiated: None,
        };
        let encoded = info.encode()?;
        assert!(encoded.len() <= 192);
        let decoded = AssignedDebugInfo::decode(&encoded)?;
        assert_eq!(decoded, info);
        assert_eq!(
            AssignedDebugInfo::decode(&encoded[..encoded.len() - 1]),
            Err(HubError::MalformedMetadata)
        );
        Ok(())
    }

    #[test]
    fn client_offer_and_negotiated_profile_round_trip_and_respect_policy() -> Result<(), HubError> {
        let offer = HubClientOffer::for_carrier(ActiveCarrier::Quic);
        let raw_offer = offer.encode()?;
        assert_eq!(HubClientOffer::decode(&raw_offer)?, offer);

        let policy = HubServerTransportPolicy::default();
        let negotiated = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            500_000_000,
            ActiveCarrier::Quic,
            Some(1310),
        )
        .ok_or(HubError::InvalidConfig)?;
        assert!(negotiated.use_quic_datagram);
        assert_eq!(negotiated.mode, HubDataPlaneMode::SwiftFec);
        assert_eq!(
            negotiated.protection,
            HubProtectionSuite::OuterTransportOnly
        );
        assert_eq!(negotiated.rate_budget_bps, 500_000_000);
        assert!(negotiated.max_datagram_payload <= 1306);

        // Legacy client (None offer) yields None negotiated profile.
        assert!(
            HubNegotiatedProfile::negotiate(None, &policy, 0, ActiveCarrier::Quic, Some(1310))
                .is_none()
        );

        let info = AssignedDebugInfo {
            peer_id: HubPeerId(42),
            assigned_cid: SessionCid(0x1122_3344_5566_7788),
            assigned_ssrc: SessionSsrc(0xfeed_face),
            forced_vni: None,
            domain_id: Some(DomainId(1)),
            vrf_id: 0,
            assigned_ipv4: Some(Ipv4Addr::new(192, 168, 211, 90)),
            assigned_ipv6: None,
            isolated: false,
            peer_name: "quic-swift-peer".to_owned(),
            negotiated: Some(negotiated),
        };
        let encoded = info.encode()?;
        assert!(encoded.len() <= 320);
        let decoded = AssignedDebugInfo::decode(&encoded)?;
        assert_eq!(decoded, info);

        // TCP raw capsule defaults to Off (kernel TLS Direct + OuterTransportOnly) and, when
        // explicitly opted in via Auto/On, requires inner Noise AEAD (never OuterTransportOnly).
        let tcp_offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
        let tcp_default = HubNegotiatedProfile::negotiate(
            Some(&tcp_offer),
            &policy,
            0,
            ActiveCarrier::TcpTls,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_eq!(tcp_default.capabilities & capabilities::TCP_RAW_CAPSULE, 0);
        assert_eq!(tcp_default.mode, HubDataPlaneMode::Direct);
        assert_eq!(
            tcp_default.protection,
            HubProtectionSuite::OuterTransportOnly
        );

        let mut capsule_policy = policy;
        capsule_policy.tcp_raw_capsule = TcpRawCapsuleMode::Auto;
        let tcp_capsule = HubNegotiatedProfile::negotiate(
            Some(&tcp_offer),
            &capsule_policy,
            0,
            ActiveCarrier::TcpTls,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_ne!(tcp_capsule.capabilities & capabilities::TCP_RAW_CAPSULE, 0);
        assert_eq!(tcp_capsule.mode, HubDataPlaneMode::SwiftFec);
        assert_eq!(tcp_capsule.protection, HubProtectionSuite::ChaCha20Poly1305);

        let mut unpriv_policy = capsule_policy;
        unpriv_policy.allowed_capabilities &= !capabilities::TCP_RAW_CAPSULE;
        let tcp_fallback = HubNegotiatedProfile::negotiate(
            Some(&tcp_offer),
            &unpriv_policy,
            0,
            ActiveCarrier::TcpTls,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_eq!(tcp_fallback.capabilities & capabilities::TCP_RAW_CAPSULE, 0);
        assert_eq!(tcp_fallback.mode, HubDataPlaneMode::Direct);
        assert_eq!(
            tcp_fallback.protection,
            HubProtectionSuite::OuterTransportOnly
        );

        // UdpObfs negotiates SwiftFec + ChaCha20Poly1305 with extra 8-byte obfs overhead.
        let obfs_offer = HubClientOffer::for_carrier(ActiveCarrier::UdpObfs);
        let obfs_neg = HubNegotiatedProfile::negotiate(
            Some(&obfs_offer),
            &policy,
            0,
            ActiveCarrier::UdpObfs,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_eq!(obfs_neg.mode, HubDataPlaneMode::SwiftFec);
        assert_eq!(obfs_neg.protection, HubProtectionSuite::ChaCha20Poly1305);
        assert_eq!(obfs_neg.capabilities & capabilities::TCP_RAW_CAPSULE, 0);
        assert_eq!(obfs_neg.max_datagram_payload, 1350 - 104);

        // HttpsH2 stays on Direct + OuterTransportOnly and never enables TCP_RAW_CAPSULE.
        let https_offer = HubClientOffer::for_carrier(ActiveCarrier::HttpsH2);
        let https_neg = HubNegotiatedProfile::negotiate(
            Some(&https_offer),
            &policy,
            0,
            ActiveCarrier::HttpsH2,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_eq!(https_neg.mode, HubDataPlaneMode::Direct);
        assert_eq!(https_neg.protection, HubProtectionSuite::OuterTransportOnly);
        assert_eq!(https_neg.capabilities & capabilities::TCP_RAW_CAPSULE, 0);
        Ok(())
    }

    #[test]
    fn cover_commit_is_scoped_to_one_udp_lane_and_generation() -> Result<(), HubError> {
        let mut table = SessionTable::new(1)?;
        let peer = HubPeerId(1);
        let mut activate = |role, id: u16, carrier| {
            table
                .activate_lane(
                    peer,
                    role,
                    SessionCid(u64::from(id)),
                    SessionSsrc(u32::from(id)),
                    carrier,
                    HubLaneTransportChannel::default_for_carrier(carrier),
                    SocketAddr::from(([127, 0, 0, 1], id)),
                    100,
                )
                .map(|(lane, _)| lane)
        };
        let old = activate(HubLaneRole::PairedUplink, 1001, ActiveCarrier::QuicLike)?;
        let down = activate(HubLaneRole::PairedDownlink, 1002, ActiveCarrier::UdpObfs)?;
        let up = activate(HubLaneRole::PairedUplink, 1003, ActiveCarrier::QuicLike)?;
        for (source, target) in [
            (old, ActiveCarrier::MediaLike),
            (down, ActiveCarrier::MediaLike),
            (up, ActiveCarrier::TcpTls),
            (up, ActiveCarrier::OpenVpnLike),
        ] {
            assert!(
                table
                    .record_udp_cover_lane(peer, source.lane_id, source.generation, target)
                    .is_err()
            );
        }
        assert_eq!(table.lookup_by_cid(up.cid), Some(up));
        table.record_udp_cover_lane(peer, up.lane_id, up.generation, ActiveCarrier::MediaLike)?;
        let expected = ActiveSession {
            carrier: ActiveCarrier::MediaLike,
            ..up
        };
        assert_eq!(table.lookup_by_cid(up.cid), Some(expected));
        assert_eq!(table.lookup_by_ssrc(up.ssrc), Some(expected));
        assert_eq!(table.lookup_by_cid(down.cid), Some(down));
        let binding = table.peer_binding(peer).ok_or(HubError::NotFound)?;
        assert_eq!(binding.control_lane, binding.uplink_data_lane);
        assert_eq!(
            binding.control_lane.map(|b| b.carrier),
            Some(expected.carrier)
        );
        assert_eq!(
            binding.downlink_data_lane.map(|b| b.carrier),
            Some(down.carrier)
        );
        Ok(())
    }

    #[test]
    fn session_table_supports_opt_in_paired_lanes_and_preserves_full_duplex_replacement()
    -> Result<(), HubError> {
        let mut table = SessionTable::new(1)?;
        let addr_up: SocketAddr = "198.51.100.10:50001"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;
        let addr_dn: SocketAddr = "198.51.100.10:50002"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;
        let addr_full: SocketAddr = "198.51.100.10:50003"
            .parse()
            .map_err(|_| HubError::InvalidConfig)?;

        // Opt-in paired lanes share ONE logical peer capacity slot.
        let (up, disp_up) = table.activate_lane(
            HubPeerId(1),
            HubLaneRole::PairedUplink,
            SessionCid(0x1001),
            SessionSsrc(0x2001),
            ActiveCarrier::Quic,
            HubLaneTransportChannel::QuicDatagram,
            addr_up,
            100,
        )?;
        assert!(disp_up.is_empty());
        let (dn, disp_dn) = table.activate_lane(
            HubPeerId(1),
            HubLaneRole::PairedDownlink,
            SessionCid(0x1002),
            SessionSsrc(0x2002),
            ActiveCarrier::Quic,
            HubLaneTransportChannel::QuicDatagram,
            addr_dn,
            120,
        )?;
        assert!(disp_dn.is_empty());
        assert_eq!(table.peer_count(), 1);
        assert_eq!(table.len(), 2);
        assert_eq!(table.peer_lanes(HubPeerId(1)).len(), 2);
        assert_eq!(table.lookup_by_cid(up.cid), Some(up));
        assert_eq!(table.lookup_by_cid(dn.cid), Some(dn));

        let binding = table.peer_binding(HubPeerId(1)).ok_or(HubError::NotFound)?;
        assert!(binding.paired);
        assert_eq!(binding.active_outer_connections, 2);
        assert_eq!(
            binding.control_lane.map(|l| (l.lane_id, l.state)),
            Some((HubLaneId::PRIMARY, HubLaneState::Active))
        );
        assert_eq!(
            binding.downlink_data_lane.map(|l| (l.lane_id, l.state)),
            Some((HubLaneId::SECONDARY, HubLaneState::Active))
        );

        // Removing only the downlink lane leaves primary control + uplink active and marks downlink Interrupted.
        let (removed, remaining) =
            table.remove_lane(HubPeerId(1), HubLaneId::SECONDARY, dn.generation);
        assert_eq!(removed, Some(dn));
        assert!(remaining);
        let degraded = table.peer_binding(HubPeerId(1)).ok_or(HubError::NotFound)?;
        assert!(degraded.paired);
        assert_eq!(degraded.active_outer_connections, 1);
        assert_eq!(
            degraded.control_lane.map(|l| l.state),
            Some(HubLaneState::Active)
        );
        assert_eq!(
            degraded.downlink_data_lane.map(|l| l.state),
            Some(HubLaneState::Interrupted)
        );

        // Re-activating FullDuplex atomically replaces all paired lanes for that peer.
        let (full, disp_full) = table.activate_lane(
            HubPeerId(1),
            HubLaneRole::FullDuplex,
            SessionCid(0x1003),
            SessionSsrc(0x2003),
            ActiveCarrier::QuicLike,
            HubLaneTransportChannel::UdpDatagram,
            addr_full,
            200,
        )?;
        assert_eq!(disp_full, vec![up]);
        assert_eq!(table.len(), 1);
        let single_binding = table.peer_binding(HubPeerId(1)).ok_or(HubError::NotFound)?;
        assert!(!single_binding.paired);
        assert_eq!(single_binding.active_outer_connections, 1);
        assert_eq!(
            single_binding.control_lane.map(|l| l.generation),
            Some(full.generation)
        );
        Ok(())
    }

    #[test]
    fn offer_and_negotiated_profile_encode_paired_lanes_and_directional_mux() -> Result<(), HubError>
    {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
        offer.preferred_mode = HubDataPlaneMode::Packed;
        offer.lane_role = HubLaneRole::PairedUplink;
        offer.tx_mux_channels = 6;
        offer.rx_mux_channels = 3;
        offer.mux_mapping = HubMuxMapping::ConnectionRoundRobin;

        let encoded = offer.encode()?;
        assert_eq!(HubClientOffer::decode(&encoded)?, offer);

        let policy = HubServerTransportPolicy::default();
        let neg = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &policy,
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or(HubError::InvalidConfig)?;
        assert_eq!(neg.mode, HubDataPlaneMode::Packed);
        assert_eq!(neg.lane_role, HubLaneRole::PairedUplink);
        assert_eq!(neg.tx_mux_channels, 6);
        assert_eq!(neg.rx_mux_channels, 3);
        assert_eq!(neg.mux_mapping, HubMuxMapping::ConnectionRoundRobin);
        let raw_neg = neg.encode()?;
        assert_eq!(HubNegotiatedProfile::decode(&raw_neg)?, neg);

        // Disabling paired lanes on server policy fails closed (`None`).
        let mut no_pair_policy = policy;
        no_pair_policy.allow_paired_lanes = false;
        assert!(
            HubNegotiatedProfile::negotiate(
                Some(&offer),
                &no_pair_policy,
                0,
                ActiveCarrier::QuicLike,
                None,
            )
            .is_none()
        );
        Ok(())
    }
}
