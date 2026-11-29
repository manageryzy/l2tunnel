//! Pure, bounded dual-stack IPv4/IPv6 L3 multi-client cryptokey router.
//!
//! Features:
//! - Strict Longest-Prefix-Match (LPM) lookup per VRF (IPv4 & IPv6).
//! - Strict source-IP Reverse Path Filtering (RPF) against each peer's `AllowedIPs`.
//! - Default `ClientToClientMode::Disabled` (hub-and-spoke isolation) with opt-in
//!   `Kernel` (hairpin through OS TUN for nftables/iptables) or `UserspaceHairpin`.
//! - Explicit `routing_link_local_allow` for P2P dynamic routing protocols
//!   (OSPFv2/v3, BGP unnumbered, Babel, RIPng, BFD) permitting `fe80::/10`,
//!   `224.0.0.0/24`, and `ff02::/16` without weakening unicast RPF or mutating TTL.
//!
//! No sockets, Tokio, clocks, or OS handles live here.

use l2tunnel_hub::{HubPeerId, IpPrefix};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum total route prefixes across all VRFs.
pub const MAX_ROUTES: usize = 16_384;
/// Minimum IPv4 header length.
pub const IPV4_MIN_HEADER: usize = 20;
/// Fixed IPv6 base header length.
pub const IPV6_HEADER_LEN: usize = 40;

/// Policy for IP packets sent by one client targeting another client's `AllowedIPs`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientToClientMode {
    /// Strict hub-and-spoke isolation (default): drop client-to-client traffic.
    #[default]
    Disabled,
    /// Deliver to the server's OS TUN interface so host `nftables`/`iptables` controls forwarding.
    Kernel,
    /// Forward directly between client ports in userspace (lowest latency).
    UserspaceHairpin,
}

/// Extracted immutable IPv4/IPv6 header summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpPacketInfo {
    /// Source IP address.
    pub src: IpAddr,
    /// Destination IP address.
    pub dst: IpAddr,
    /// IP protocol (IPv4) or Next Header (IPv6).
    pub proto: u8,
    /// IPv4 TTL or IPv6 Hop Limit (preserved untouched for OSPF TTL=1 / BGP GTSM TTL=255).
    pub ttl: u8,
}

/// Forwarding decision returned by [`Router::route_from_peer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngressRouteAction {
    /// Deliver packet to the VRF's host TUN interface (server/Internet/kernel routing).
    ToHostTun {
        /// VRF owning this host TUN.
        vrf_id: u32,
    },
    /// Hairpin directly to another peer in userspace (`ClientToClientMode::UserspaceHairpin`).
    ToPeer {
        /// Target peer ID.
        peer: HubPeerId,
    },
    /// Drop packet with structured reason.
    Drop(DropReason),
}

/// Forwarding decision returned by [`Router::route_from_host`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressRouteAction {
    /// Deliver packet to the owning peer's virtual port.
    ToPeer {
        /// Target peer ID.
        peer: HubPeerId,
    },
    /// Drop packet with structured reason.
    Drop(DropReason),
}

/// Explicit drop reasons for router observability and security auditing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropReason {
    /// Truncated, non-IP, or length-mismatched packet.
    MalformedPacket,
    /// Peer is not registered in the router.
    UnknownPeer,
    /// Source IP violated the peer's `AllowedIPs` (anti-spoofing RPF).
    SpoofedSource,
    /// Client-to-client traffic blocked by `ClientToClientMode::Disabled`.
    ClientToClientDisabled,
    /// No peer in this VRF owns the destination IP.
    NoRoute,
}

/// Saturating router counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RouterStats {
    /// Packets forwarded from clients to host TUN.
    pub forwarded_to_host: u64,
    /// Packets forwarded from host TUN to clients.
    pub forwarded_to_peer: u64,
    /// Packets hairpinned directly between clients in userspace.
    pub hairpinned_client_to_client: u64,
    /// Link-local / routing multicast packets admitted via `routing_link_local_allow`.
    pub routing_link_local_admitted: u64,
    /// Malformed IP packets dropped.
    pub dropped_malformed: u64,
    /// Packets dropped for source-IP spoofing (RPF).
    pub dropped_spoofed_source: u64,
    /// Packets dropped by `ClientToClientMode::Disabled`.
    pub dropped_client_to_client: u64,
    /// Packets dropped with no matching route.
    pub dropped_no_route: u64,
}

/// Router configuration errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterError {
    /// Zero or excessive route capacity.
    InvalidConfig,
    /// Prefix capacity exhausted.
    Capacity,
    /// Exact duplicate prefix registered in the same VRF.
    DuplicatePrefix,
    /// Peer already registered.
    DuplicatePeer,
    /// Peer not found.
    UnknownPeer,
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "router error: {self:?}")
    }
}
impl std::error::Error for RouterError {}

/// Parse and validate an IPv4 or IPv6 packet header without mutating payload bytes.
pub fn parse_ip_packet(packet: &[u8]) -> Option<IpPacketInfo> {
    let version = packet.first().map(|b| b >> 4)?;
    match version {
        4 => {
            if packet.len() < IPV4_MIN_HEADER {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if ihl < IPV4_MIN_HEADER || ihl > total_len || total_len != packet.len() {
                return None;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Some(IpPacketInfo {
                src: IpAddr::V4(src),
                dst: IpAddr::V4(dst),
                proto: packet[9],
                ttl: packet[8],
            })
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len.checked_add(IPV6_HEADER_LEN)? != packet.len() {
                return None;
            }
            let src_octets: [u8; 16] = packet[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpPacketInfo {
                src: IpAddr::V6(Ipv6Addr::from(src_octets)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_octets)),
                proto: packet[6],
                ttl: packet[7],
            })
        }
        _ => None,
    }
}

/// Whether an IP address is link-local unicast (`fe80::/10`) or link-local routing multicast
/// (`224.0.0.0/24`, `ff02::/16`) used by OSPF, BGP unnumbered, Babel, and RIPng.
pub fn is_routing_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 224 && oct[1] == 0 && oct[2] == 0
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xffc0) == 0xfe80 || seg[0] == 0xff02
        }
    }
}

#[derive(Clone, Debug)]
struct PeerRouteEntry {
    vrf_id: u32,
    allowed_ips: Vec<IpPrefix>,
    routing_link_local_allow: bool,
}

#[derive(Clone, Debug, Default)]
struct VrfTable {
    v4: BTreeMap<(u8, u32), HubPeerId>,
    v6: BTreeMap<(u8, u128), HubPeerId>,
}

impl VrfTable {
    fn lookup(&self, ip: IpAddr) -> Option<HubPeerId> {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                for len in (0u8..=32).rev() {
                    let mask = if len == 0 { 0u32 } else { !0u32 << (32 - len) };
                    if let Some(&peer) = self.v4.get(&(len, raw & mask)) {
                        return Some(peer);
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                for len in (0u8..=128).rev() {
                    let mask = if len == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - len)
                    };
                    if let Some(&peer) = self.v6.get(&(len, raw & mask)) {
                        return Some(peer);
                    }
                }
                None
            }
        }
    }

    fn insert(&mut self, prefix: IpPrefix, peer: HubPeerId) -> Result<(), RouterError> {
        match prefix {
            IpPrefix::V4 { addr, prefix_len } => {
                let key = (prefix_len, u32::from(addr));
                if self.v4.contains_key(&key) {
                    return Err(RouterError::DuplicatePrefix);
                }
                self.v4.insert(key, peer);
            }
            IpPrefix::V6 { addr, prefix_len } => {
                let key = (prefix_len, u128::from(addr));
                if self.v6.contains_key(&key) {
                    return Err(RouterError::DuplicatePrefix);
                }
                self.v6.insert(key, peer);
            }
        }
        Ok(())
    }

    fn remove_peer(&mut self, peer: HubPeerId) -> usize {
        let before = self.v4.len() + self.v6.len();
        self.v4.retain(|_, &mut p| p != peer);
        self.v6.retain(|_, &mut p| p != peer);
        before.saturating_sub(self.v4.len() + self.v6.len())
    }
}

/// Pure, bounded multi-VRF L3 cryptokey router.
#[derive(Debug)]
pub struct Router {
    max_routes: usize,
    total_routes: usize,
    client_to_client: ClientToClientMode,
    peers: BTreeMap<HubPeerId, PeerRouteEntry>,
    vrfs: BTreeMap<u32, VrfTable>,
    stats: RouterStats,
}

impl Router {
    /// Construct a router with bounded total prefix count and explicit client-to-client mode.
    pub fn new(
        max_routes: usize,
        client_to_client: ClientToClientMode,
    ) -> Result<Self, RouterError> {
        if max_routes == 0 || max_routes > MAX_ROUTES {
            return Err(RouterError::InvalidConfig);
        }
        Ok(Self {
            max_routes,
            total_routes: 0,
            client_to_client,
            peers: BTreeMap::new(),
            vrfs: BTreeMap::new(),
            stats: RouterStats::default(),
        })
    }

    /// Current client-to-client forwarding mode.
    pub const fn client_to_client(&self) -> ClientToClientMode {
        self.client_to_client
    }

    /// Register a peer with its VRF, allowed prefixes, and link-local routing allowance.
    pub fn add_peer(
        &mut self,
        peer: HubPeerId,
        vrf_id: u32,
        allowed_ips: Vec<IpPrefix>,
        routing_link_local_allow: bool,
    ) -> Result<(), RouterError> {
        if self.peers.contains_key(&peer) {
            return Err(RouterError::DuplicatePeer);
        }
        if self.total_routes.saturating_add(allowed_ips.len()) > self.max_routes {
            return Err(RouterError::Capacity);
        }
        // Validate all prefixes before mutating table (atomic insert).
        let vrf = self.vrfs.entry(vrf_id).or_default();
        for (idx, &prefix) in allowed_ips.iter().enumerate() {
            if allowed_ips[..idx].contains(&prefix) {
                return Err(RouterError::DuplicatePrefix);
            }
            let conflict = match prefix {
                IpPrefix::V4 { addr, prefix_len } => {
                    vrf.v4.contains_key(&(prefix_len, u32::from(addr)))
                }
                IpPrefix::V6 { addr, prefix_len } => {
                    vrf.v6.contains_key(&(prefix_len, u128::from(addr)))
                }
            };
            if conflict {
                return Err(RouterError::DuplicatePrefix);
            }
        }
        for &prefix in &allowed_ips {
            vrf.insert(prefix, peer)?;
        }
        self.total_routes = self.total_routes.saturating_add(allowed_ips.len());
        self.peers.insert(
            peer,
            PeerRouteEntry {
                vrf_id,
                allowed_ips,
                routing_link_local_allow,
            },
        );
        Ok(())
    }

    /// Remove a peer and all its prefixes from its VRF.
    pub fn remove_peer(&mut self, peer: HubPeerId) -> Result<(), RouterError> {
        let entry = self.peers.remove(&peer).ok_or(RouterError::UnknownPeer)?;
        if let Some(vrf) = self.vrfs.get_mut(&entry.vrf_id) {
            let removed = vrf.remove_peer(peer);
            self.total_routes = self.total_routes.saturating_sub(removed);
        }
        Ok(())
    }

    /// Route an IP packet arriving from authenticated client `src_peer`.
    pub fn route_from_peer(&mut self, src_peer: HubPeerId, packet: &[u8]) -> IngressRouteAction {
        let Some(info) = parse_ip_packet(packet) else {
            self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            return IngressRouteAction::Drop(DropReason::MalformedPacket);
        };
        let Some(entry) = self.peers.get(&src_peer) else {
            return IngressRouteAction::Drop(DropReason::UnknownPeer);
        };
        let vrf_id = entry.vrf_id;
        let is_ll = is_routing_link_local(info.src) || is_routing_link_local(info.dst);
        if is_ll && entry.routing_link_local_allow {
            self.stats.routing_link_local_admitted =
                self.stats.routing_link_local_admitted.saturating_add(1);
            self.stats.forwarded_to_host = self.stats.forwarded_to_host.saturating_add(1);
            return IngressRouteAction::ToHostTun { vrf_id };
        }
        // Strict Source-IP Reverse Path Filtering (anti-spoofing).
        if !entry.allowed_ips.iter().any(|p| p.contains(info.src)) {
            self.stats.dropped_spoofed_source = self.stats.dropped_spoofed_source.saturating_add(1);
            return IngressRouteAction::Drop(DropReason::SpoofedSource);
        }
        let dst_peer = self.vrfs.get(&vrf_id).and_then(|vrf| vrf.lookup(info.dst));
        if let Some(target_peer) = dst_peer
            && target_peer != src_peer
        {
            return match self.client_to_client {
                ClientToClientMode::Disabled => {
                    self.stats.dropped_client_to_client =
                        self.stats.dropped_client_to_client.saturating_add(1);
                    IngressRouteAction::Drop(DropReason::ClientToClientDisabled)
                }
                ClientToClientMode::Kernel => {
                    self.stats.forwarded_to_host = self.stats.forwarded_to_host.saturating_add(1);
                    IngressRouteAction::ToHostTun { vrf_id }
                }
                ClientToClientMode::UserspaceHairpin => {
                    self.stats.hairpinned_client_to_client =
                        self.stats.hairpinned_client_to_client.saturating_add(1);
                    IngressRouteAction::ToPeer { peer: target_peer }
                }
            };
        }
        self.stats.forwarded_to_host = self.stats.forwarded_to_host.saturating_add(1);
        IngressRouteAction::ToHostTun { vrf_id }
    }

    /// Route an IP packet read from the server host TUN belonging to `vrf_id`.
    pub fn route_from_host(&mut self, vrf_id: u32, packet: &[u8]) -> EgressRouteAction {
        let Some(info) = parse_ip_packet(packet) else {
            self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            return EgressRouteAction::Drop(DropReason::MalformedPacket);
        };
        let Some(peer) = self.vrfs.get(&vrf_id).and_then(|vrf| vrf.lookup(info.dst)) else {
            self.stats.dropped_no_route = self.stats.dropped_no_route.saturating_add(1);
            return EgressRouteAction::Drop(DropReason::NoRoute);
        };
        self.stats.forwarded_to_peer = self.stats.forwarded_to_peer.saturating_add(1);
        EgressRouteAction::ToPeer { peer }
    }

    /// Observe saturating router counters.
    pub const fn stats(&self) -> RouterStats {
        self.stats
    }

    /// Snapshot of all registered routes `(vrf_id, prefix, peer_id)`.
    pub fn routes_snapshot(&self) -> Vec<(u32, IpPrefix, HubPeerId)> {
        let mut out = Vec::with_capacity(self.total_routes);
        for (&vrf_id, vrf) in &self.vrfs {
            for (&(len, raw), &peer) in &vrf.v4 {
                out.push((
                    vrf_id,
                    IpPrefix::V4 {
                        addr: Ipv4Addr::from(raw),
                        prefix_len: len,
                    },
                    peer,
                ));
            }
            for (&(len, raw), &peer) in &vrf.v6 {
                out.push((
                    vrf_id,
                    IpPrefix::V6 {
                        addr: Ipv6Addr::from(raw),
                        prefix_len: len,
                    },
                    peer,
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, hop_limit: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = next_hdr;
        pkt[7] = hop_limit;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    #[test]
    fn default_disables_client_to_client_and_blocks_spoofed_sources() -> Result<(), RouterError> {
        let mut router = Router::new(64, ClientToClientMode::default())?;
        assert_eq!(router.client_to_client(), ClientToClientMode::Disabled);
        let p_alice = IpPrefix::v4(Ipv4Addr::new(10, 231, 0, 10), 32)
            .map_err(|_| RouterError::InvalidConfig)?;
        let p_bob = IpPrefix::v4(Ipv4Addr::new(10, 231, 0, 11), 32)
            .map_err(|_| RouterError::InvalidConfig)?;
        router.add_peer(HubPeerId(1), 0, vec![p_alice], false)?;
        router.add_peer(HubPeerId(2), 0, vec![p_bob], false)?;

        // Alice -> Internet: forwarded to host TUN.
        let to_inet = ipv4_packet(
            Ipv4Addr::new(10, 231, 0, 10),
            Ipv4Addr::new(1, 1, 1, 1),
            6,
            64,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &to_inet),
            IngressRouteAction::ToHostTun { vrf_id: 0 }
        );

        // Alice spoofing Bob's source IP: dropped by strict RPF.
        let spoof = ipv4_packet(
            Ipv4Addr::new(10, 231, 0, 11),
            Ipv4Addr::new(1, 1, 1, 1),
            6,
            64,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &spoof),
            IngressRouteAction::Drop(DropReason::SpoofedSource)
        );

        // Alice -> Bob blocked by default ClientToClientMode::Disabled.
        let c2c = ipv4_packet(
            Ipv4Addr::new(10, 231, 0, 10),
            Ipv4Addr::new(10, 231, 0, 11),
            1,
            64,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &c2c),
            IngressRouteAction::Drop(DropReason::ClientToClientDisabled)
        );

        // Host TUN -> Bob: routed via LPM.
        let reply = ipv4_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 231, 0, 11),
            6,
            55,
        );
        assert_eq!(
            router.route_from_host(0, &reply),
            EgressRouteAction::ToPeer { peer: HubPeerId(2) }
        );
        Ok(())
    }

    #[test]
    fn lpm_vrf_isolation_hairpin_and_ospf_link_local() -> Result<(), RouterError> {
        let mut router = Router::new(64, ClientToClientMode::UserspaceHairpin)?;
        let net_wide = IpPrefix::v4(Ipv4Addr::new(10, 50, 0, 0), 16)
            .map_err(|_| RouterError::InvalidConfig)?;
        let net_specific = IpPrefix::v4(Ipv4Addr::new(10, 50, 1, 0), 24)
            .map_err(|_| RouterError::InvalidConfig)?;
        router.add_peer(HubPeerId(1), 1, vec![net_wide], true)?;
        router.add_peer(HubPeerId(2), 1, vec![net_specific], false)?;
        // Same prefix in VRF 2 is completely isolated and permitted.
        router.add_peer(HubPeerId(3), 2, vec![net_specific], false)?;

        // LPM selects more specific /24 (peer 2) over /16 (peer 1).
        let to_specific = ipv4_packet(
            Ipv4Addr::new(10, 50, 99, 1),
            Ipv4Addr::new(10, 50, 1, 5),
            6,
            64,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &to_specific),
            IngressRouteAction::ToPeer { peer: HubPeerId(2) }
        );

        // OSPF AllSPFRouters multicast (224.0.0.5, TTL=1) admitted when routing_link_local_allow=true.
        let ospf_hello = ipv4_packet(
            Ipv4Addr::new(169, 254, 1, 2),
            Ipv4Addr::new(224, 0, 0, 5),
            89,
            1,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &ospf_hello),
            IngressRouteAction::ToHostTun { vrf_id: 1 }
        );
        // Same OSPF packet rejected from peer 2 (routing_link_local_allow=false).
        assert_eq!(
            router.route_from_peer(HubPeerId(2), &ospf_hello),
            IngressRouteAction::Drop(DropReason::SpoofedSource)
        );

        // IPv6 Babel/OSPFv3 link-local multicast (fe80:: -> ff02::5) admitted on peer 1.
        let ospfv3 = ipv6_packet(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5),
            89,
            1,
        );
        assert_eq!(
            router.route_from_peer(HubPeerId(1), &ospfv3),
            IngressRouteAction::ToHostTun { vrf_id: 1 }
        );
        assert_eq!(router.stats().routing_link_local_admitted, 2);
        Ok(())
    }
}
