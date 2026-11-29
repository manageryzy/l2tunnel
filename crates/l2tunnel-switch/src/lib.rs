//! Pure, clock-injected multi-client L2 Switch & Multi-VNI Tenant Bridge.
//!
//! Decoupled from VXLAN transport so plain L2 TAP bridging (`l2-switch`),
//! forced-VNI VXLAN tenant switching (`l2-vxlan`), and 802.1Q VLAN-to-VNI
//! trunks share one zero-`unsafe` switch engine:
//! - Unified port identity (`SwitchPort`): authenticated clients, optional local host
//!   TAP uplinks, and external RFC 7348 VXLAN VTEP peers.
//! - **Server-enforced Forced-VNI placement:** plain-TAP clients have zero control over
//!   their VNI; every frame is switched strictly inside their assigned `DomainId`/`Vni`
//!   and recursive nested VXLAN escape attempts are rejected.
//! - **L2 Multicast & Broadcast:** separate broadcast, multicast, and unknown-unicast
//!   accounting, per-port BUM storm policing (`per_peer_packets_per_sec`), uplink
//!   priority on replica caps, and optional IGMPv2/v3 & MLDv1/v2 snooping preserving
//!   ARP, IPv4 `224.0.0.0/24`, and IPv6 Solicited-Node NDP (`33:33:ff:*`).
//! - **STP & L2 Ring Protection:** IEEE 802.1D §7.12.6 `BpduGuard` across both clients
//!   and uplinks (blocks STP, PAUSE, LACP, EAPOL, LLDP, PVST+), RFC 7348 `RemoteVtep`
//!   split-horizon, cross-port BUM ring-echo deduplication, and MAC-flap drop +
//!   auto-recovering port quarantine.
//! - **PVLAN client isolation (`client_isolation`):** isolated client ports may only
//!   communicate with uplink ports (`HostTap` / `RemoteVtep`), never with other clients.
//!
//! No sockets, Tokio, OS handles, or real clocks live here.

use l2tunnel_vxlan::vtep::{
    BumPolicy, DomainId, ETHERNET_HEADER_BYTES, ETHERTYPE_VLAN_8021Q, FdbConfig, MAX_DOMAINS,
    MAX_TOTAL_FDB_ENTRIES, Mac, PeerId as VtepPeerId, STANDARD_VXLAN_PORT, UnknownUnicastPolicy,
    VLAN_TAG_BYTES, VlanPolicy, VtepError,
};
use l2tunnel_vxlan::{Error, HEADER_LEN, MAX_FRAME, Vni};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum ports attached to one bridge domain.
pub const MAX_PORTS_PER_DOMAIN: usize = 512;

/// Unified switch port identity inside a bridge domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SwitchPort {
    /// Authenticated `l2tunnel` client session (keyed by hub peer ID).
    Client(u32),
    /// Server-local OS TAP interface attached to this bridge domain (uplink).
    HostTap(DomainId),
    /// External RFC 7348 VXLAN VTEP peer (uplink).
    RemoteVtep(VtepPeerId),
}

impl SwitchPort {
    /// Whether this port is an uplink (non-client) port permitted to receive traffic from isolated clients.
    pub const fn is_uplink(self) -> bool {
        matches!(self, Self::HostTap(_) | Self::RemoteVtep(_))
    }
}

/// Domain-level Spanning Tree / BPDU policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SwitchStpPolicy {
    /// Drop IEEE 802.1D/1w (`01:80:c2:00:00:00..=0f`) and PVST+ (`01:00:0c:cc:cc:cd`) BPDUs from clients.
    #[default]
    BpduGuard,
    /// Pass BPDUs transparently ONLY when the domain has at most 2 ports (explicit L2 pseudowire).
    PseudowireTransparent,
}

/// Per-port policy enforced by the switch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortPolicy {
    /// Whether this client port is isolated from other client ports (PVLAN / hub-and-spoke).
    pub client_isolation: bool,
    /// Maximum dynamically learned MAC addresses permitted behind this port (`1..=4096`).
    pub max_macs: usize,
    /// Optional explicit source MAC allowlist.
    pub allowed_macs: Option<BTreeSet<Mac>>,
    /// Quarantine (errdisable) port automatically when MAC-flap or ring-echo threshold is exceeded.
    pub quarantine_on_flap: bool,
    /// Auto-recovery quarantine cooldown in microseconds (`0` = stay quarantined until reconnect/admin).
    pub quarantine_duration_micros: u64,
}

impl Default for PortPolicy {
    fn default() -> Self {
        Self {
            client_isolation: false,
            max_macs: 64,
            allowed_macs: None,
            quarantine_on_flap: false,
            quarantine_duration_micros: 30_000_000,
        }
    }
}

/// Configuration for one L2 bridge / VXLAN domain inside [`L2HubSwitch`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwitchDomainConfig {
    /// Unique bridge domain ID.
    pub domain: DomainId,
    /// Optional VXLAN Network Identifier bound to this domain (server-enforced).
    pub vni: Option<Vni>,
    /// Allowed VLAN tagging policy inside the domain.
    pub vlan: VlanPolicy,
    /// Unknown unicast handling policy.
    pub unknown_unicast: UnknownUnicastPolicy,
    /// Bounded FDB configuration.
    pub fdb: FdbConfig,
    /// Aggregate and per-port BUM rate limits.
    pub bum: BumPolicy,
    /// Maximum complete Ethernet frame bytes permitted in this domain.
    pub max_frame_bytes: usize,
    /// STP / BPDU policy for this domain.
    pub stp: SwitchStpPolicy,
    /// Drop inner Ethernet frames that appear to contain nested VXLAN UDP/4789 packets.
    pub reject_recursive_vxlan: bool,
    /// Enable IGMPv2/v3 & MLDv1/v2 multicast snooping (prunes routed IPv4/IPv6 multicast to subscribed ports + uplinks while always flooding ARP/NDP/link-local multicast).
    pub igmp_mld_snooping: bool,
}

impl SwitchDomainConfig {
    /// Validate domain configuration bounds.
    pub fn validate(&self) -> Result<(), VtepError> {
        self.vlan.validate()?;
        self.fdb.validate()?;
        self.bum.validate()?;
        if self.max_frame_bytes < ETHERNET_HEADER_BYTES || self.max_frame_bytes > MAX_FRAME {
            return Err(VtepError::PathMtuTooSmall);
        }
        Ok(())
    }
}

/// One switch egress delivery target computed by [`L2HubSwitch::forward_from_client`] or [`L2HubSwitch::forward_in_domain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwitchDelivery {
    /// Destination port.
    pub port: SwitchPort,
    /// Target bridge domain.
    pub domain: DomainId,
    /// Server-enforced VNI (present whenever the domain is bound to a VNI).
    pub vni: Option<Vni>,
    /// Exact Ethernet frame bytes to emit (may have 802.1Q tag pushed/stripped for trunk ports).
    pub frame: Vec<u8>,
}

/// Complete forwarding decision returned by [`L2HubSwitch::forward_from_client`] and [`L2HubSwitch::forward_in_domain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwitchDecision {
    /// Target deliveries (empty if dropped/filtered).
    pub deliveries: Vec<SwitchDelivery>,
    /// Whether this frame was flooded as BUM.
    pub is_bum: bool,
    /// Drop reason if `deliveries` is empty due to policy rejection.
    pub drop_reason: Option<SwitchDropReason>,
}

/// Explicit drop reasons for switch observability and security auditing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwitchDropReason {
    /// Truncated Ethernet header or oversized frame.
    MalformedOrOversized,
    /// Port is not attached or has been quarantined due to MAC flapping.
    PortUnauthorizedOrQuarantined,
    /// Unmapped 802.1Q VLAN ID on a trunk port or disallowed by domain VLAN policy.
    VlanRejected,
    /// Client attempted to send a nested VXLAN frame (recursive encapsulation escape).
    RecursiveVxlan,
    /// Client sent an IEEE 802.1D/1w or PVST+ BPDU blocked by [`SwitchStpPolicy::BpduGuard`].
    BpduGuard,
    /// Invalid (multicast/zero) or non-allowlisted source MAC.
    SourceMacRejected,
    /// Port exceeded its `max_macs` learning quota.
    PortMacLimit,
    /// Frame dropped by `UnknownUnicastPolicy::Drop`, split-horizon, or PVLAN isolation.
    FilteredNoTargets,
    /// Frame dropped by domain or per-port BUM token bucket.
    BumBudgetExceeded,
    /// Frame dropped due to L2 ring / forwarding loop detection (MAC flap or cross-port BUM echo).
    LoopDetected,
}

/// Saturating counters across all domains in [`L2HubSwitch`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SwitchStats {
    /// Total frames forwarded to at least one destination port.
    pub forwarded_frames: u64,
    /// Total known-unicast deliveries.
    pub unicast_deliveries: u64,
    /// Total BUM replica deliveries (`broadcast_deliveries + multicast_deliveries + unknown_unicast_deliveries`).
    pub bum_deliveries: u64,
    /// Broadcast (`ff:ff:ff:ff:ff:ff`) replica deliveries.
    pub broadcast_deliveries: u64,
    /// Non-broadcast L2 multicast replica deliveries.
    pub multicast_deliveries: u64,
    /// Unknown-unicast flood replica deliveries.
    pub unknown_unicast_deliveries: u64,
    /// BPDUs / IEEE 802.1D link-local control frames dropped by [`SwitchStpPolicy::BpduGuard`].
    pub bpdu_guard_drops: u64,
    /// Frames dropped for recursive VXLAN escape attempts.
    pub recursive_vxlan_drops: u64,
    /// Frames dropped for source MAC policy or per-port MAC cap.
    pub mac_policy_drops: u64,
    /// Frames dropped by PVLAN client isolation or VTEP split-horizon.
    pub isolation_drops: u64,
    /// Frames dropped by domain or per-port BUM token bucket.
    pub bum_budget_drops: u64,
    /// Frames dropped for VLAN mismatch or unmapped trunk VLAN.
    pub vlan_drops: u64,
    /// Frames dropped due to L2 ring / loop detection (MAC flap or cross-port BUM echo).
    pub loop_drops: u64,
    /// Routed multicast frames pruned by IGMP/MLD snooping (zero non-uplink targets or subset delivered).
    pub mcast_snooping_pruned: u64,
    /// Ports quarantined after exceeding MAC-flap or ring-echo threshold.
    pub flap_quarantines: u64,
}

/// One learned FDB entry snapshot for CLI/API observability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchFdbSnapshot {
    /// Bridge domain.
    pub domain: DomainId,
    /// Optional VNI bound to this domain.
    pub vni: Option<Vni>,
    /// Optional 802.1Q VLAN context.
    pub vlan: Option<u16>,
    /// Learned MAC address.
    pub mac: Mac,
    /// Owning port.
    pub port: SwitchPort,
    /// Last seen timestamp in monotonic microseconds.
    pub last_seen_micros: u64,
}

/// Check if `dst` is an IEEE 802.1D/1w reserved bridge control MAC (`01:80:c2:00:00:00..=0f`)
/// or Cisco PVST+ BPDU MAC (`01:00:0c:cc:cc:cd`).
pub const fn is_bpdu_mac(dst: Mac) -> bool {
    let b = dst.0;
    (b[0] == 0x01 && b[1] == 0x80 && b[2] == 0xc2 && b[3] == 0x00 && b[4] == 0x00 && b[5] <= 0x0f)
        || (b[0] == 0x01
            && b[1] == 0x00
            && b[2] == 0x0c
            && b[3] == 0xcc
            && b[4] == 0xcc
            && b[5] == 0xcd)
}

/// Detect whether an inner Ethernet frame carries IPv4/IPv6 UDP targeted at VXLAN port 4789.
pub fn looks_like_nested_vxlan(frame: &[u8]) -> bool {
    if frame.len() < ETHERNET_HEADER_BYTES {
        return false;
    }
    let mut offset = 12usize;
    let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;
    if ethertype == ETHERTYPE_VLAN_8021Q {
        if frame.len() < offset + 4 {
            return false;
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }
    let ip = &frame[offset..];
    match ethertype {
        0x0800 if ip.len() >= 28 => {
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ip.len() < ihl + 8 || ip[9] != 17 {
                return false;
            }
            let dport = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
            dport == STANDARD_VXLAN_PORT
        }
        0x86dd if ip.len() >= 48 && ip[6] == 17 => {
            let dport = u16::from_be_bytes([ip[42], ip[43]]);
            dport == STANDARD_VXLAN_PORT
        }
        _ => false,
    }
}

/// Strip an outer 802.1Q VLAN tag from `frame`, returning `(vlan_id, untagged_frame)`.
pub fn strip_8021q_tag(frame: &[u8]) -> Option<(u16, Vec<u8>)> {
    if frame.len() < ETHERNET_HEADER_BYTES + VLAN_TAG_BYTES {
        return None;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    if et != ETHERTYPE_VLAN_8021Q {
        return None;
    }
    let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
    if vid == 0 || vid == 4095 {
        return None;
    }
    let mut out = Vec::with_capacity(frame.len() - VLAN_TAG_BYTES);
    out.extend_from_slice(&frame[0..12]);
    out.extend_from_slice(&frame[16..]);
    Some((vid, out))
}

/// Push an 802.1Q VLAN tag `vid` (`1..=4094`) into an untagged Ethernet frame.
pub fn push_8021q_tag(frame: &[u8], vid: u16) -> Result<Vec<u8>, VtepError> {
    if frame.len() < ETHERNET_HEADER_BYTES || vid == 0 || vid > 4094 {
        return Err(VtepError::InvalidVlan);
    }
    if frame.len().saturating_add(VLAN_TAG_BYTES) > MAX_FRAME {
        return Err(VtepError::Codec(Error::FrameTooLarge));
    }
    let mut out = Vec::with_capacity(frame.len() + VLAN_TAG_BYTES);
    out.extend_from_slice(&frame[0..12]);
    out.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
    out.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
    out.extend_from_slice(&frame[12..]);
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
struct FdbRecord {
    port: SwitchPort,
    last_seen_micros: u64,
    move_window_start_micros: u64,
    moves_in_window: u32,
}

struct SwitchBumBucket {
    policy: BumPolicy,
    byte_tokens: u64,
    packet_tokens: u64,
    last_refill_micros: u64,
}

impl SwitchBumBucket {
    fn new(policy: BumPolicy) -> Self {
        Self {
            policy,
            byte_tokens: policy.burst_bytes,
            packet_tokens: policy.burst_packets,
            last_refill_micros: 0,
        }
    }

    fn refill(&mut self, now_micros: u64) {
        if now_micros > self.last_refill_micros {
            let elapsed = now_micros - self.last_refill_micros;
            let add_bytes = u64::try_from(
                u128::from(elapsed) * u128::from(self.policy.bytes_per_sec) / 1_000_000,
            )
            .unwrap_or(u64::MAX);
            let add_pkts = u64::try_from(
                u128::from(elapsed) * u128::from(self.policy.packets_per_sec) / 1_000_000,
            )
            .unwrap_or(u64::MAX);
            self.byte_tokens = self
                .byte_tokens
                .saturating_add(add_bytes)
                .min(self.policy.burst_bytes);
            self.packet_tokens = self
                .packet_tokens
                .saturating_add(add_pkts)
                .min(self.policy.burst_packets);
            self.last_refill_micros = now_micros;
        }
    }

    fn try_charge(&mut self, replicas: usize, per_replica_bytes: usize) -> bool {
        let Ok(r) = u64::try_from(replicas) else {
            return false;
        };
        let Some(total_bytes) = u64::try_from(per_replica_bytes)
            .ok()
            .and_then(|b| b.checked_mul(r))
        else {
            return false;
        };
        if self.packet_tokens < r || self.byte_tokens < total_bytes {
            return false;
        }
        self.packet_tokens -= r;
        self.byte_tokens -= total_bytes;
        true
    }
}

const BUM_DEDUP_CAPACITY: usize = 256;
const BUM_DEDUP_WINDOW_MICROS: u64 = 500_000;
const MAX_MCAST_GROUPS_PER_DOMAIN: usize = 256;
const MCAST_MEMBERSHIP_TTL_MICROS: u64 = 260_000_000;
static EMPTY_PORT_MAP: BTreeMap<SwitchPort, u64> = BTreeMap::new();

fn fnv1a_64(vlan: Option<u16>, frame: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    if let Some(v) = vlan {
        for b in v.to_be_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    for &b in frame {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Whether `dst` is a routed IPv4 (`01:00:5e:*`) or IPv6 (`33:33:*`) multicast MAC that is
/// eligible for IGMP/MLD snooping pruning (always returns `false` for broadcast, IPv4
/// `224.0.0.0/24` link-local control, IPv6 NDP Solicited-Node `33:33:ff:*`, IPv6 link-local
/// control `33:33:00:00:00:01..=16` / mDNS `33:33:00:00:00:fb`, and non-IP L2 multicast).
fn is_snoopable_ip_multicast(dst: Mac) -> bool {
    let b = dst.0;
    if b[0] == 0x01 && b[1] == 0x00 && b[2] == 0x5e && (b[3] & 0x80) == 0 {
        // 224.0.0.0/24 maps to 01:00:5e:00:00:xx (OSPF, RIP, VRRP, mDNS, IGMP) -> always flood.
        return !(b[3] == 0x00 && b[4] == 0x00);
    }
    if b[0] == 0x33 && b[1] == 0x33 {
        // IPv6 Solicited-Node NDP (33:33:ff:xx:xx:xx) -> always flood.
        if b[2] == 0xff {
            return false;
        }
        // Well-known IPv6 link-local control (all-nodes, all-routers, OSPFv3, MLDv2, mDNS).
        if b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 && (b[5] <= 0x16 || b[5] == 0xfb) {
            return false;
        }
        return true;
    }
    false
}

fn ipv4_group_to_mac(group: [u8; 4]) -> Option<Mac> {
    if (group[0] & 0xf0) != 0xe0 {
        return None;
    }
    Some(Mac([0x01, 0x00, 0x5e, group[1] & 0x7f, group[2], group[3]]))
}

fn ipv6_group_to_mac(group: [u8; 16]) -> Option<Mac> {
    if group[0] != 0xff {
        return None;
    }
    Some(Mac([
        0x33, 0x33, group[12], group[13], group[14], group[15],
    ]))
}

#[derive(Clone, Copy, Debug)]
enum McastSnoopEvent {
    Join(Mac),
    Leave(Mac),
}

/// Extract IGMPv2/v3 or ICMPv6 MLDv1/v2 group membership events from an Ethernet frame.
fn parse_igmp_mld_events(frame: &[u8]) -> Vec<McastSnoopEvent> {
    let mut events = Vec::new();
    if frame.len() < ETHERNET_HEADER_BYTES {
        return events;
    }
    let mut offset = 12usize;
    let mut et = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;
    if et == ETHERTYPE_VLAN_8021Q {
        if frame.len() < offset + 4 {
            return events;
        }
        et = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }
    let ip = &frame[offset..];
    match et {
        0x0800 if ip.len() >= 20 => {
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ip.len() < ihl + 8 || ip[9] != 2 {
                return events;
            }
            let igmp = &ip[ihl..];
            match igmp[0] {
                0x12 | 0x16 => {
                    // IGMPv1/v2 Membership Report.
                    if let Some(mac) = ipv4_group_to_mac([igmp[4], igmp[5], igmp[6], igmp[7]]) {
                        events.push(McastSnoopEvent::Join(mac));
                    }
                }
                0x17 => {
                    // IGMPv2 Leave Group.
                    if let Some(mac) = ipv4_group_to_mac([igmp[4], igmp[5], igmp[6], igmp[7]]) {
                        events.push(McastSnoopEvent::Leave(mac));
                    }
                }
                0x22 if igmp.len() >= 8 => {
                    // IGMPv3 Membership Report.
                    let num_records = usize::from(u16::from_be_bytes([igmp[6], igmp[7]])).min(32);
                    let mut pos = 8usize;
                    for _ in 0..num_records {
                        if pos + 8 > igmp.len() {
                            break;
                        }
                        let rec_type = igmp[pos];
                        let aux_words = usize::from(igmp[pos + 1]);
                        let num_srcs =
                            usize::from(u16::from_be_bytes([igmp[pos + 2], igmp[pos + 3]]));
                        if let Some(mac) = ipv4_group_to_mac([
                            igmp[pos + 4],
                            igmp[pos + 5],
                            igmp[pos + 6],
                            igmp[pos + 7],
                        ]) {
                            // MODE_IS_INCLUDE(1)/CHANGE_TO_INCLUDE(3) with 0 sources = Leave;
                            // MODE_IS_EXCLUDE(2)/CHANGE_TO_EXCLUDE(4)/ALLOW_NEW(5) = Join.
                            if matches!(rec_type, 1 | 3) && num_srcs == 0 {
                                events.push(McastSnoopEvent::Leave(mac));
                            } else if matches!(rec_type, 2 | 4 | 5)
                                || (matches!(rec_type, 1 | 3) && num_srcs > 0)
                            {
                                events.push(McastSnoopEvent::Join(mac));
                            }
                        }
                        let Some(next) = pos
                            .checked_add(8)
                            .and_then(|p| p.checked_add(num_srcs.saturating_mul(4)))
                            .and_then(|p| p.checked_add(aux_words.saturating_mul(4)))
                        else {
                            break;
                        };
                        pos = next;
                    }
                }
                _ => {}
            }
        }
        0x86dd if ip.len() >= 48 => {
            // Walk optional Hop-by-Hop header (Next Header 0) to reach ICMPv6 (58).
            let mut next_hdr = ip[6];
            let mut pos = 40usize;
            if next_hdr == 0 {
                if ip.len() < pos + 8 {
                    return events;
                }
                next_hdr = ip[pos];
                let ext_len = (usize::from(ip[pos + 1]) + 1) * 8;
                pos = pos.saturating_add(ext_len);
            }
            if next_hdr != 58 || ip.len() < pos + 8 {
                return events;
            }
            let icmp6 = &ip[pos..];
            match icmp6[0] {
                131 if icmp6.len() >= 24 => {
                    // MLDv1 Multicast Listener Report.
                    if let Ok(grp) = <[u8; 16]>::try_from(&icmp6[8..24])
                        && let Some(mac) = ipv6_group_to_mac(grp)
                    {
                        events.push(McastSnoopEvent::Join(mac));
                    }
                }
                132 if icmp6.len() >= 24 => {
                    // MLDv1 Multicast Listener Done.
                    if let Ok(grp) = <[u8; 16]>::try_from(&icmp6[8..24])
                        && let Some(mac) = ipv6_group_to_mac(grp)
                    {
                        events.push(McastSnoopEvent::Leave(mac));
                    }
                }
                143 if icmp6.len() >= 8 => {
                    // MLDv2 Multicast Listener Report.
                    let num_records = usize::from(u16::from_be_bytes([icmp6[6], icmp6[7]])).min(32);
                    let mut rpos = 8usize;
                    for _ in 0..num_records {
                        if rpos + 20 > icmp6.len() {
                            break;
                        }
                        let rec_type = icmp6[rpos];
                        let aux_words = usize::from(icmp6[rpos + 1]);
                        let num_srcs =
                            usize::from(u16::from_be_bytes([icmp6[rpos + 2], icmp6[rpos + 3]]));
                        if let Ok(grp) = <[u8; 16]>::try_from(&icmp6[rpos + 4..rpos + 20])
                            && let Some(mac) = ipv6_group_to_mac(grp)
                        {
                            if matches!(rec_type, 1 | 3) && num_srcs == 0 {
                                events.push(McastSnoopEvent::Leave(mac));
                            } else if matches!(rec_type, 2 | 4 | 5)
                                || (matches!(rec_type, 1 | 3) && num_srcs > 0)
                            {
                                events.push(McastSnoopEvent::Join(mac));
                            }
                        }
                        let Some(next) = rpos
                            .checked_add(20)
                            .and_then(|p| p.checked_add(num_srcs.saturating_mul(16)))
                            .and_then(|p| p.checked_add(aux_words.saturating_mul(4)))
                        else {
                            break;
                        };
                        rpos = next;
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
    events
}

#[derive(Clone, Copy, Debug)]
struct BumDedupEntry {
    origin_port: SwitchPort,
    last_seen_micros: u64,
}

/// Deterministically select at most ONE port `(victim, survivor)` to quarantine when two ports
/// form an external L2 ring. Never double-quarantines if either port is already quarantined,
/// prefers quarantining a client over an uplink, and breaks client-vs-client ties by higher port
/// ID so the lower-ID leg stays active and continues carrying traffic cleanly.
fn choose_ring_quarantine_victim(
    a: SwitchPort,
    b: SwitchPort,
    ports: &BTreeMap<SwitchPort, AttachedPort>,
) -> Option<(SwitchPort, SwitchPort)> {
    let pa = ports.get(&a)?;
    let pb = ports.get(&b)?;
    if pa.quarantined || pb.quarantined {
        return None;
    }
    let a_q = pa.policy.quarantine_on_flap;
    let b_q = pb.policy.quarantine_on_flap;
    match (a_q, b_q) {
        (false, false) => None,
        (true, false) => Some((a, b)),
        (false, true) => Some((b, a)),
        (true, true) => {
            if a >= b {
                Some((a, b))
            } else {
                Some((b, a))
            }
        }
    }
}

#[derive(Clone, Debug)]
struct AttachedPort {
    policy: PortPolicy,
    quarantined: bool,
    quarantine_until_micros: Option<u64>,
    /// Optional 802.1Q VLAN ID pushed on egress when this port joined via a VLAN-to-VNI trunk.
    egress_push_vlan: Option<u16>,
    /// Per-port BUM packet tokens enforcing `BumPolicy::per_peer_packets_per_sec`.
    bum_pkt_tokens: u64,
    bum_last_refill_micros: u64,
    /// Cross-port ring echo count in current flap window.
    loop_window_start_micros: u64,
    loop_echoes_in_window: u32,
}

impl AttachedPort {
    fn new(policy: PortPolicy, egress_push_vlan: Option<u16>, per_peer_pps: u64) -> Self {
        Self {
            policy,
            quarantined: false,
            quarantine_until_micros: None,
            egress_push_vlan,
            bum_pkt_tokens: per_peer_pps.max(1),
            bum_last_refill_micros: 0,
            loop_window_start_micros: 0,
            loop_echoes_in_window: 0,
        }
    }

    fn is_quarantined_at(&mut self, now_micros: u64) -> bool {
        if !self.quarantined {
            return false;
        }
        if let Some(until) = self.quarantine_until_micros
            && now_micros >= until
        {
            self.quarantined = false;
            self.quarantine_until_micros = None;
            self.loop_echoes_in_window = 0;
            return false;
        }
        true
    }

    fn quarantine(&mut self, now_micros: u64) {
        self.quarantined = true;
        self.quarantine_until_micros = if self.policy.quarantine_duration_micros > 0 {
            Some(now_micros.saturating_add(self.policy.quarantine_duration_micros))
        } else {
            None
        };
    }

    fn try_charge_bum_packet(&mut self, now_micros: u64, per_peer_pps: u64) -> bool {
        let cap = per_peer_pps.max(1);
        if now_micros > self.bum_last_refill_micros {
            let elapsed = now_micros - self.bum_last_refill_micros;
            let add = u64::try_from(u128::from(elapsed) * u128::from(cap) / 1_000_000)
                .unwrap_or(u64::MAX);
            self.bum_pkt_tokens = self.bum_pkt_tokens.saturating_add(add).min(cap);
            self.bum_last_refill_micros = now_micros;
        }
        if self.bum_pkt_tokens == 0 {
            return false;
        }
        self.bum_pkt_tokens -= 1;
        true
    }
}

struct SwitchDomain {
    config: SwitchDomainConfig,
    ports: BTreeMap<SwitchPort, AttachedPort>,
    fdb: BTreeMap<(Option<u16>, Mac), FdbRecord>,
    bum: SwitchBumBucket,
    /// Bounded cross-port BUM ring-echo deduplication table: `(hash, frame_len) -> entry`.
    bum_dedup: BTreeMap<(u64, usize), BumDedupEntry>,
    /// Bounded IGMP/MLD snooping group table: `(vlan, group_mac) -> { port -> expires_micros }`.
    mcast_groups: BTreeMap<(Option<u16>, Mac), BTreeMap<SwitchPort, u64>>,
}

#[derive(Clone, Debug)]
enum ClientAttachment {
    /// Forced into one exact bridge domain (and its VNI, if any).
    SingleDomain(DomainId),
    /// Trunk port mapping client 802.1Q VLAN IDs to distinct bridge domains / VNIs.
    VlanTrunk {
        vlan_to_domain: BTreeMap<u16, DomainId>,
        strip_outer_vlan: bool,
    },
}

/// Pure multi-client L2 switch & multi-VNI forced-VXLAN tenant fabric.
pub struct L2HubSwitch {
    domains: BTreeMap<DomainId, SwitchDomain>,
    vni_to_domain: BTreeMap<Vni, DomainId>,
    client_attachments: BTreeMap<u32, ClientAttachment>,
    max_total_fdb: usize,
    stats: SwitchStats,
}

impl L2HubSwitch {
    /// Construct a bounded multi-domain switch (`1..=MAX_TOTAL_FDB_ENTRIES`).
    pub fn new(max_total_fdb: usize) -> Result<Self, VtepError> {
        if max_total_fdb == 0 || max_total_fdb > MAX_TOTAL_FDB_ENTRIES {
            return Err(VtepError::InvalidConfig);
        }
        Ok(Self {
            domains: BTreeMap::new(),
            vni_to_domain: BTreeMap::new(),
            client_attachments: BTreeMap::new(),
            max_total_fdb,
            stats: SwitchStats::default(),
        })
    }

    /// Add a new bridge domain (optionally bound to a unique 24-bit VXLAN VNI).
    pub fn add_domain(&mut self, config: SwitchDomainConfig) -> Result<(), VtepError> {
        config.validate()?;
        if self.domains.len() >= MAX_DOMAINS {
            return Err(VtepError::Capacity);
        }
        if self.domains.contains_key(&config.domain) {
            return Err(VtepError::Conflict);
        }
        if let Some(vni) = config.vni
            && self.vni_to_domain.contains_key(&vni)
        {
            return Err(VtepError::Conflict);
        }
        let domain = config.domain;
        let vni = config.vni;
        let bum = SwitchBumBucket::new(config.bum);
        self.domains.insert(
            domain,
            SwitchDomain {
                config,
                ports: BTreeMap::new(),
                fdb: BTreeMap::new(),
                bum,
                bum_dedup: BTreeMap::new(),
                mcast_groups: BTreeMap::new(),
            },
        );
        if let Some(v) = vni {
            self.vni_to_domain.insert(v, domain);
        }
        Ok(())
    }

    /// Look up the bridge domain bound to `vni`.
    pub fn domain_for_vni(&self, vni: Vni) -> Option<DomainId> {
        self.vni_to_domain.get(&vni).copied()
    }

    /// Attach an uplink port (`HostTap` or `RemoteVtep`) to a bridge domain.
    pub fn attach_uplink(&mut self, domain: DomainId, port: SwitchPort) -> Result<(), VtepError> {
        if !port.is_uplink() {
            return Err(VtepError::InvalidConfig);
        }
        let state = self
            .domains
            .get_mut(&domain)
            .ok_or(VtepError::UnknownDomain)?;
        if state.config.stp == SwitchStpPolicy::PseudowireTransparent
            && !state.ports.contains_key(&port)
            && state.ports.len() >= 2
        {
            return Err(VtepError::LoopConfiguration);
        }
        if !state.ports.contains_key(&port) && state.ports.len() >= MAX_PORTS_PER_DOMAIN {
            return Err(VtepError::Capacity);
        }
        let per_peer_pps = state.config.bum.per_peer_packets_per_sec;
        state.ports.insert(
            port,
            AttachedPort::new(
                PortPolicy {
                    client_isolation: false,
                    max_macs: 4096,
                    allowed_macs: None,
                    quarantine_on_flap: false,
                    quarantine_duration_micros: 0,
                },
                None,
                per_peer_pps,
            ),
        );
        Ok(())
    }

    /// Manually clear a quarantined port (e.g. via operator CLI after fixing a physical loop).
    pub fn unquarantine_port(&mut self, domain: DomainId, port: SwitchPort) -> bool {
        if let Some(state) = self.domains.get_mut(&domain)
            && let Some(att) = state.ports.get_mut(&port)
            && att.quarantined
        {
            att.quarantined = false;
            att.quarantine_until_micros = None;
            att.loop_echoes_in_window = 0;
            return true;
        }
        false
    }

    /// Server-enforced forced-VNI (or forced-domain) attachment for a plain-TAP client.
    ///
    /// Every frame from `client_id` is unconditionally placed into `domain` (and tagged with
    /// that domain's VNI on VXLAN egress).
    pub fn attach_client_forced_domain(
        &mut self,
        client_id: u32,
        domain: DomainId,
        policy: PortPolicy,
    ) -> Result<(), VtepError> {
        if policy.max_macs == 0 || policy.max_macs > 4096 {
            return Err(VtepError::InvalidConfig);
        }
        if self.client_attachments.contains_key(&client_id) {
            return Err(VtepError::Conflict);
        }
        let state = self
            .domains
            .get_mut(&domain)
            .ok_or(VtepError::UnknownDomain)?;
        if state.config.stp == SwitchStpPolicy::PseudowireTransparent && state.ports.len() >= 2 {
            return Err(VtepError::LoopConfiguration);
        }
        if state.ports.len() >= MAX_PORTS_PER_DOMAIN {
            return Err(VtepError::Capacity);
        }
        let per_peer_pps = state.config.bum.per_peer_packets_per_sec;
        state.ports.insert(
            SwitchPort::Client(client_id),
            AttachedPort::new(policy, None, per_peer_pps),
        );
        self.client_attachments
            .insert(client_id, ClientAttachment::SingleDomain(domain));
        Ok(())
    }

    /// Convenience helper forcing a client directly into the domain owning `vni`.
    pub fn attach_client_forced_vni(
        &mut self,
        client_id: u32,
        vni: Vni,
        policy: PortPolicy,
    ) -> Result<DomainId, VtepError> {
        let domain = self
            .vni_to_domain
            .get(&vni)
            .copied()
            .ok_or(VtepError::UnauthorizedVni)?;
        self.attach_client_forced_domain(client_id, domain, policy)?;
        Ok(domain)
    }

    /// Attach an authorized multi-tenant trunk client mapping 802.1Q VLAN IDs to distinct VNIs.
    pub fn attach_client_vlan_trunk(
        &mut self,
        client_id: u32,
        vlan_to_vni: &BTreeMap<u16, Vni>,
        strip_outer_vlan: bool,
        policy: PortPolicy,
    ) -> Result<(), VtepError> {
        if vlan_to_vni.is_empty() || policy.max_macs == 0 || policy.max_macs > 4096 {
            return Err(VtepError::InvalidConfig);
        }
        if self.client_attachments.contains_key(&client_id) {
            return Err(VtepError::Conflict);
        }
        let mut vlan_to_domain = BTreeMap::new();
        for (&vid, &vni) in vlan_to_vni {
            if vid == 0 || vid > 4094 {
                return Err(VtepError::InvalidVlan);
            }
            let domain = self
                .vni_to_domain
                .get(&vni)
                .copied()
                .ok_or(VtepError::UnauthorizedVni)?;
            let state = self.domains.get(&domain).ok_or(VtepError::UnknownDomain)?;
            if state.config.stp == SwitchStpPolicy::PseudowireTransparent && state.ports.len() >= 2
            {
                return Err(VtepError::LoopConfiguration);
            }
            if state.ports.len() >= MAX_PORTS_PER_DOMAIN {
                return Err(VtepError::Capacity);
            }
            vlan_to_domain.insert(vid, domain);
        }
        for (&vid, &domain) in &vlan_to_domain {
            if let Some(state) = self.domains.get_mut(&domain) {
                let per_peer_pps = state.config.bum.per_peer_packets_per_sec;
                state.ports.insert(
                    SwitchPort::Client(client_id),
                    AttachedPort::new(
                        policy.clone(),
                        strip_outer_vlan.then_some(vid),
                        per_peer_pps,
                    ),
                );
            }
        }
        self.client_attachments.insert(
            client_id,
            ClientAttachment::VlanTrunk {
                vlan_to_domain,
                strip_outer_vlan,
            },
        );
        Ok(())
    }

    /// Detach a client from all domains and purge its dynamically learned FDB entries.
    pub fn detach_client(&mut self, client_id: u32) -> usize {
        let port = SwitchPort::Client(client_id);
        let mut purged = 0usize;
        if let Some(att) = self.client_attachments.remove(&client_id) {
            let domain_ids: Vec<DomainId> = match att {
                ClientAttachment::SingleDomain(d) => vec![d],
                ClientAttachment::VlanTrunk { vlan_to_domain, .. } => {
                    vlan_to_domain.values().copied().collect()
                }
            };
            for domain_id in domain_ids {
                if let Some(state) = self.domains.get_mut(&domain_id) {
                    state.ports.remove(&port);
                    let before = state.fdb.len();
                    state.fdb.retain(|_, rec| rec.port != port);
                    purged = purged.saturating_add(before.saturating_sub(state.fdb.len()));
                    for members in state.mcast_groups.values_mut() {
                        members.remove(&port);
                    }
                    state.mcast_groups.retain(|_, members| !members.is_empty());
                }
            }
        }
        purged
    }

    /// Forward an Ethernet frame received from an authenticated client session.
    pub fn forward_from_client(
        &mut self,
        client_id: u32,
        frame: &[u8],
        now_micros: u64,
    ) -> SwitchDecision {
        let Some(att) = self.client_attachments.get(&client_id).cloned() else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
            };
        };
        let (domain_id, inner_frame) = match att {
            ClientAttachment::SingleDomain(d) => (d, frame.to_vec()),
            ClientAttachment::VlanTrunk {
                vlan_to_domain,
                strip_outer_vlan,
            } => {
                let Some((vid, untagged)) = strip_8021q_tag(frame) else {
                    self.stats.vlan_drops = self.stats.vlan_drops.saturating_add(1);
                    return SwitchDecision {
                        deliveries: Vec::new(),
                        is_bum: false,
                        drop_reason: Some(SwitchDropReason::VlanRejected),
                    };
                };
                let Some(&d) = vlan_to_domain.get(&vid) else {
                    self.stats.vlan_drops = self.stats.vlan_drops.saturating_add(1);
                    return SwitchDecision {
                        deliveries: Vec::new(),
                        is_bum: false,
                        drop_reason: Some(SwitchDropReason::VlanRejected),
                    };
                };
                (
                    d,
                    if strip_outer_vlan {
                        untagged
                    } else {
                        frame.to_vec()
                    },
                )
            }
        };
        self.forward_in_domain(
            domain_id,
            SwitchPort::Client(client_id),
            &inner_frame,
            now_micros,
        )
    }

    /// Forward an Ethernet frame received from a local host TAP or an authorized external VXLAN VTEP.
    pub fn forward_in_domain(
        &mut self,
        domain_id: DomainId,
        ingress_port: SwitchPort,
        frame: &[u8],
        now_micros: u64,
    ) -> SwitchDecision {
        let Some(state) = self.domains.get_mut(&domain_id) else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
            };
        };
        let Some(ingress_att) = state.ports.get_mut(&ingress_port) else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
            };
        };
        if ingress_att.is_quarantined_at(now_micros) {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
            };
        }
        let ingress_policy = ingress_att.policy.clone();
        if frame.len() < ETHERNET_HEADER_BYTES || frame.len() > state.config.max_frame_bytes {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::MalformedOrOversized),
            };
        }
        let Ok(dst_mac) = Mac::ethernet_dst(frame) else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::MalformedOrOversized),
            };
        };
        let Ok(src_mac) = Mac::ethernet_src(frame) else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::MalformedOrOversized),
            };
        };
        if src_mac.is_zero() || src_mac.is_multicast() {
            self.stats.mac_policy_drops = self.stats.mac_policy_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::SourceMacRejected),
            };
        }
        if let Some(allow) = &ingress_policy.allowed_macs
            && !allow.contains(&src_mac)
        {
            self.stats.mac_policy_drops = self.stats.mac_policy_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::SourceMacRejected),
            };
        }
        // IEEE 802.1D §7.12.6 BPDU & Link-Local Control Guard: drop STP, PAUSE, LACP, EAPOL, LLDP,
        // and PVST+ on ALL ports (clients AND uplinks) unless explicit 2-port PseudowireTransparent.
        if is_bpdu_mac(dst_mac) && state.config.stp == SwitchStpPolicy::BpduGuard {
            self.stats.bpdu_guard_drops = self.stats.bpdu_guard_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::BpduGuard),
            };
        }
        // Recursive VXLAN escape guard.
        if state.config.reject_recursive_vxlan && looks_like_nested_vxlan(frame) {
            self.stats.recursive_vxlan_drops = self.stats.recursive_vxlan_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::RecursiveVxlan),
            };
        }
        // VLAN policy admission.
        let Ok(vlan) = state.config.vlan.admit(frame) else {
            self.stats.vlan_drops = self.stats.vlan_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::VlanRejected),
            };
        };

        // Refresh expired port quarantines before loop/FDB evaluation.
        for att in state.ports.values_mut() {
            let _ = att.is_quarantined_at(now_micros);
        }

        // Cross-port L2 ring / BUM echo suppression runs BEFORE FDB learning for
        // multicast/broadcast frames so a looped echo can NEVER poison the FDB or
        // trigger double-quarantine of both ports in a symmetric 2-tunnel ring.
        if dst_mac.is_multicast() {
            state.bum_dedup.retain(|_, e| {
                now_micros.saturating_sub(e.last_seen_micros) < BUM_DEDUP_WINDOW_MICROS
            });
            let dedup_key = (fnv1a_64(vlan, frame), frame.len());
            if let Some(&prev) = state.bum_dedup.get(&dedup_key) {
                if prev.origin_port != ingress_port {
                    self.stats.loop_drops = self.stats.loop_drops.saturating_add(1);
                    let mut triggered_threshold = false;
                    if let Some(p) = state.ports.get_mut(&ingress_port) {
                        if now_micros.saturating_sub(p.loop_window_start_micros)
                            >= state.config.fdb.move_window_micros
                        {
                            p.loop_window_start_micros = now_micros;
                            p.loop_echoes_in_window = 0;
                        }
                        p.loop_echoes_in_window = p.loop_echoes_in_window.saturating_add(1);
                        triggered_threshold =
                            p.loop_echoes_in_window >= state.config.fdb.max_moves_per_window;
                    }
                    if triggered_threshold
                        && let Some((victim, _survivor)) = choose_ring_quarantine_victim(
                            ingress_port,
                            prev.origin_port,
                            &state.ports,
                        )
                    {
                        if let Some(vp) = state.ports.get_mut(&victim) {
                            vp.quarantine(now_micros);
                        }
                        state.fdb.retain(|_, rec| rec.port != victim);
                        self.stats.flap_quarantines = self.stats.flap_quarantines.saturating_add(1);
                        return SwitchDecision {
                            deliveries: Vec::new(),
                            is_bum: true,
                            drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
                        };
                    }
                    return SwitchDecision {
                        deliveries: Vec::new(),
                        is_bum: true,
                        drop_reason: Some(SwitchDropReason::LoopDetected),
                    };
                }
            } else {
                if state.bum_dedup.len() >= BUM_DEDUP_CAPACITY
                    && let Some(oldest) = state
                        .bum_dedup
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen_micros)
                        .map(|(k, _)| *k)
                {
                    state.bum_dedup.remove(&oldest);
                }
                state.bum_dedup.insert(
                    dedup_key,
                    BumDedupEntry {
                        origin_port: ingress_port,
                        last_seen_micros: now_micros,
                    },
                );
            }
        }

        // Age expired FDB entries in this domain.
        let ttl = state.config.fdb.aging_ttl_micros;
        state
            .fdb
            .retain(|_, rec| now_micros.saturating_sub(rec.last_seen_micros) < ttl);

        // Learn source MAC with per-port MAC cap & L2 ring / MAC-flap protection.
        let fdb_key = (vlan, src_mac);
        let mut flap_action: Option<(SwitchPort, SwitchPort)> = None;
        if let Some(existing) = state.fdb.get_mut(&fdb_key) {
            if existing.port == ingress_port {
                existing.last_seen_micros = now_micros;
            } else {
                if now_micros.saturating_sub(existing.move_window_start_micros)
                    >= state.config.fdb.move_window_micros
                {
                    existing.move_window_start_micros = now_micros;
                    existing.moves_in_window = 0;
                }
                if existing.moves_in_window >= state.config.fdb.max_moves_per_window {
                    flap_action = Some((ingress_port, existing.port));
                } else {
                    existing.port = ingress_port;
                    existing.last_seen_micros = now_micros;
                    existing.moves_in_window = existing.moves_in_window.saturating_add(1);
                }
            }
        } else {
            let port_macs = state
                .fdb
                .values()
                .filter(|r| r.port == ingress_port)
                .count();
            if port_macs >= ingress_policy.max_macs {
                self.stats.mac_policy_drops = self.stats.mac_policy_drops.saturating_add(1);
                return SwitchDecision {
                    deliveries: Vec::new(),
                    is_bum: false,
                    drop_reason: Some(SwitchDropReason::PortMacLimit),
                };
            }
            if state.fdb.len() >= state.config.fdb.max_entries {
                // Evict oldest dynamic entry.
                if let Some(oldest_key) = state
                    .fdb
                    .iter()
                    .min_by_key(|(_, rec)| rec.last_seen_micros)
                    .map(|(k, _)| *k)
                {
                    state.fdb.remove(&oldest_key);
                }
            }
            state.fdb.insert(
                fdb_key,
                FdbRecord {
                    port: ingress_port,
                    last_seen_micros: now_micros,
                    move_window_start_micros: now_micros,
                    moves_in_window: 0,
                },
            );
        }
        if let Some((ing_p, prev_p)) = flap_action {
            self.stats.loop_drops = self.stats.loop_drops.saturating_add(1);
            if let Some((victim, survivor)) =
                choose_ring_quarantine_victim(ing_p, prev_p, &state.ports)
            {
                if let Some(vp) = state.ports.get_mut(&victim) {
                    vp.quarantine(now_micros);
                }
                state.fdb.retain(|_, rec| rec.port != victim);
                state.fdb.insert(
                    fdb_key,
                    FdbRecord {
                        port: survivor,
                        last_seen_micros: now_micros,
                        move_window_start_micros: now_micros,
                        moves_in_window: 0,
                    },
                );
                self.stats.flap_quarantines = self.stats.flap_quarantines.saturating_add(1);
                if victim == ingress_port {
                    return SwitchDecision {
                        deliveries: Vec::new(),
                        is_bum: false,
                        drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
                    };
                }
            } else if state.ports.get(&prev_p).is_some_and(|p| p.quarantined) {
                // Partner port is already quarantined; re-pin FDB cleanly to the surviving port.
                state.fdb.insert(
                    fdb_key,
                    FdbRecord {
                        port: ingress_port,
                        last_seen_micros: now_micros,
                        move_window_start_micros: now_micros,
                        moves_in_window: 0,
                    },
                );
            } else {
                // Neither port can be quarantined (e.g. uplinks): never flood a flapping loop frame!
                return SwitchDecision {
                    deliveries: Vec::new(),
                    is_bum: false,
                    drop_reason: Some(SwitchDropReason::LoopDetected),
                };
            }
        }

        // Update IGMPv2/v3 & MLDv1/v2 snooping membership table when enabled.
        if state.config.igmp_mld_snooping {
            for members in state.mcast_groups.values_mut() {
                members.retain(|_, exp| *exp > now_micros);
            }
            state.mcast_groups.retain(|_, members| !members.is_empty());
            for ev in parse_igmp_mld_events(frame) {
                match ev {
                    McastSnoopEvent::Join(group_mac) => {
                        let key = (vlan, group_mac);
                        if !state.mcast_groups.contains_key(&key)
                            && state.mcast_groups.len() >= MAX_MCAST_GROUPS_PER_DOMAIN
                            && let Some(first) = state.mcast_groups.keys().next().copied()
                        {
                            state.mcast_groups.remove(&first);
                        }
                        state.mcast_groups.entry(key).or_default().insert(
                            ingress_port,
                            now_micros.saturating_add(MCAST_MEMBERSHIP_TTL_MICROS),
                        );
                    }
                    McastSnoopEvent::Leave(group_mac) => {
                        if let Some(members) = state.mcast_groups.get_mut(&(vlan, group_mac)) {
                            members.remove(&ingress_port);
                            if members.is_empty() {
                                state.mcast_groups.remove(&(vlan, group_mac));
                            }
                        }
                    }
                }
            }
        }

        // Enforce global FDB cap lazily across domains.
        let total_fdb: usize = self.domains.values().map(|d| d.fdb.len()).sum();
        if total_fdb > self.max_total_fdb
            && let Some(d) = self.domains.get_mut(&domain_id)
            && let Some(oldest_key) = d
                .fdb
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen_micros)
                .map(|(k, _)| *k)
        {
            d.fdb.remove(&oldest_key);
        }

        let Some(state) = self.domains.get_mut(&domain_id) else {
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: false,
                drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
            };
        };

        // Refresh expired port quarantines before target evaluation.
        for att in state.ports.values_mut() {
            let _ = att.is_quarantined_at(now_micros);
        }

        let port_allows_pair = |dst_port: SwitchPort, dst_att: &AttachedPort| -> bool {
            if dst_port == ingress_port || dst_att.quarantined {
                return false;
            }
            // RFC 7348 / EVPN split-horizon: NEVER reflect RemoteVtep -> RemoteVtep!
            if matches!(ingress_port, SwitchPort::RemoteVtep(_))
                && matches!(dst_port, SwitchPort::RemoteVtep(_))
            {
                return false;
            }
            // PVLAN client isolation: isolated clients may only communicate with uplinks.
            if (!ingress_port.is_uplink()
                && ingress_policy.client_isolation
                && !dst_port.is_uplink())
                || (!dst_port.is_uplink()
                    && dst_att.policy.client_isolation
                    && !ingress_port.is_uplink())
            {
                return false;
            }
            true
        };

        let make_delivery =
            |dst_port: SwitchPort, dst_att: &AttachedPort| -> Option<SwitchDelivery> {
                let out_frame = if let Some(vid) = dst_att.egress_push_vlan {
                    push_8021q_tag(frame, vid).ok()?
                } else {
                    frame.to_vec()
                };
                Some(SwitchDelivery {
                    port: dst_port,
                    domain: domain_id,
                    vni: state.config.vni,
                    frame: out_frame,
                })
            };

        // Unicast lookup vs BUM flood.
        let is_broadcast = dst_mac.is_broadcast();
        let is_multicast = dst_mac.is_multicast() && !is_broadcast;
        let mut is_unknown_unicast = false;
        if !dst_mac.is_multicast() {
            if let Some(target) = state.fdb.get(&(vlan, dst_mac)).copied() {
                if let Some(dst_att) = state.ports.get(&target.port) {
                    if !port_allows_pair(target.port, dst_att) {
                        self.stats.isolation_drops = self.stats.isolation_drops.saturating_add(1);
                        return SwitchDecision {
                            deliveries: Vec::new(),
                            is_bum: false,
                            drop_reason: Some(SwitchDropReason::FilteredNoTargets),
                        };
                    }
                    if let Some(delivery) = make_delivery(target.port, dst_att) {
                        self.stats.forwarded_frames = self.stats.forwarded_frames.saturating_add(1);
                        self.stats.unicast_deliveries =
                            self.stats.unicast_deliveries.saturating_add(1);
                        return SwitchDecision {
                            deliveries: vec![delivery],
                            is_bum: false,
                            drop_reason: None,
                        };
                    }
                }
            } else if state.config.unknown_unicast == UnknownUnicastPolicy::Drop {
                return SwitchDecision {
                    deliveries: Vec::new(),
                    is_bum: false,
                    drop_reason: Some(SwitchDropReason::FilteredNoTargets),
                };
            } else {
                is_unknown_unicast = true;
            }
        }

        // Cross-port L2 ring / BUM loop echo suppression for unknown-unicast floods
        // (multicast/broadcast frames were already checked before FDB learning above).
        if !dst_mac.is_multicast() {
            state.bum_dedup.retain(|_, e| {
                now_micros.saturating_sub(e.last_seen_micros) < BUM_DEDUP_WINDOW_MICROS
            });
            let dedup_key = (fnv1a_64(vlan, frame), frame.len());
            if let Some(&prev) = state.bum_dedup.get(&dedup_key) {
                if prev.origin_port != ingress_port {
                    self.stats.loop_drops = self.stats.loop_drops.saturating_add(1);
                    let mut triggered_threshold = false;
                    if let Some(p) = state.ports.get_mut(&ingress_port) {
                        if now_micros.saturating_sub(p.loop_window_start_micros)
                            >= state.config.fdb.move_window_micros
                        {
                            p.loop_window_start_micros = now_micros;
                            p.loop_echoes_in_window = 0;
                        }
                        p.loop_echoes_in_window = p.loop_echoes_in_window.saturating_add(1);
                        triggered_threshold =
                            p.loop_echoes_in_window >= state.config.fdb.max_moves_per_window;
                    }
                    if triggered_threshold
                        && let Some((victim, _survivor)) = choose_ring_quarantine_victim(
                            ingress_port,
                            prev.origin_port,
                            &state.ports,
                        )
                    {
                        if let Some(vp) = state.ports.get_mut(&victim) {
                            vp.quarantine(now_micros);
                        }
                        state.fdb.retain(|_, rec| rec.port != victim);
                        self.stats.flap_quarantines = self.stats.flap_quarantines.saturating_add(1);
                        return SwitchDecision {
                            deliveries: Vec::new(),
                            is_bum: true,
                            drop_reason: Some(SwitchDropReason::PortUnauthorizedOrQuarantined),
                        };
                    }
                    return SwitchDecision {
                        deliveries: Vec::new(),
                        is_bum: true,
                        drop_reason: Some(SwitchDropReason::LoopDetected),
                    };
                }
            } else {
                if state.bum_dedup.len() >= BUM_DEDUP_CAPACITY
                    && let Some(oldest) = state
                        .bum_dedup
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen_micros)
                        .map(|(k, _)| *k)
                {
                    state.bum_dedup.remove(&oldest);
                }
                state.bum_dedup.insert(
                    dedup_key,
                    BumDedupEntry {
                        origin_port: ingress_port,
                        last_seen_micros: now_micros,
                    },
                );
            }
        }

        // Per-port BUM storm policing BEFORE charging domain-wide bucket so one looping/chatty
        // port cannot starve ARP/NDP for healthy peers in the same domain.
        let per_peer_pps = state.config.bum.per_peer_packets_per_sec;
        if let Some(ing_mut) = state.ports.get_mut(&ingress_port)
            && !ing_mut.try_charge_bum_packet(now_micros, per_peer_pps)
        {
            self.stats.bum_budget_drops = self.stats.bum_budget_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: true,
                drop_reason: Some(SwitchDropReason::BumBudgetExceeded),
            };
        }

        // Optional IGMP/MLD snooping pruning for routed IPv4/IPv6 multicast (never prunes broadcast,
        // IPv4 224.0.0.0/24 link-local control, IPv6 NDP 33:33:ff:*, or non-IP L2 multicast).
        let snooped_members: Option<&BTreeMap<SwitchPort, u64>> =
            if state.config.igmp_mld_snooping && is_multicast && is_snoopable_ip_multicast(dst_mac)
            {
                Some(
                    state
                        .mcast_groups
                        .get(&(vlan, dst_mac))
                        .map_or(&EMPTY_PORT_MAP, |m| m),
                )
            } else {
                None
            };

        // BUM replication with uplink priority (uplinks never starved by max_replicas_per_frame),
        // split-horizon, PVLAN isolation, IGMP/MLD pruning, and aggregate token bucket.
        let mut deliveries = Vec::new();
        let mut pruned_any = false;
        let max_replicas = state.config.bum.max_replicas_per_frame;
        for uplink_pass in [true, false] {
            for (&dst_port, dst_att) in &state.ports {
                if dst_port.is_uplink() != uplink_pass {
                    continue;
                }
                if !port_allows_pair(dst_port, dst_att) {
                    continue;
                }
                if let Some(members) = snooped_members
                    && !dst_port.is_uplink()
                    && !members.contains_key(&dst_port)
                {
                    pruned_any = true;
                    continue;
                }
                if deliveries.len() >= max_replicas {
                    break;
                }
                if let Some(delivery) = make_delivery(dst_port, dst_att) {
                    deliveries.push(delivery);
                }
            }
        }
        if pruned_any {
            self.stats.mcast_snooping_pruned = self.stats.mcast_snooping_pruned.saturating_add(1);
        }
        if deliveries.is_empty() {
            return SwitchDecision {
                deliveries,
                is_bum: true,
                drop_reason: Some(SwitchDropReason::FilteredNoTargets),
            };
        }
        state.bum.refill(now_micros);
        let wire_charge = frame.len().saturating_add(if state.config.vni.is_some() {
            HEADER_LEN
        } else {
            0
        });
        if !state.bum.try_charge(deliveries.len(), wire_charge) {
            self.stats.bum_budget_drops = self.stats.bum_budget_drops.saturating_add(1);
            return SwitchDecision {
                deliveries: Vec::new(),
                is_bum: true,
                drop_reason: Some(SwitchDropReason::BumBudgetExceeded),
            };
        }
        let count = deliveries.len() as u64;
        self.stats.forwarded_frames = self.stats.forwarded_frames.saturating_add(1);
        self.stats.bum_deliveries = self.stats.bum_deliveries.saturating_add(count);
        if is_broadcast {
            self.stats.broadcast_deliveries = self.stats.broadcast_deliveries.saturating_add(count);
        } else if is_multicast {
            self.stats.multicast_deliveries = self.stats.multicast_deliveries.saturating_add(count);
        } else if is_unknown_unicast {
            self.stats.unknown_unicast_deliveries =
                self.stats.unknown_unicast_deliveries.saturating_add(count);
        }
        SwitchDecision {
            deliveries,
            is_bum: true,
            drop_reason: None,
        }
    }

    /// Observe switch statistics.
    pub const fn stats(&self) -> SwitchStats {
        self.stats
    }

    /// Snapshot all FDB entries across domains (for `l2tunnelctl hub fdb`).
    pub fn fdb_snapshot(&self) -> Vec<SwitchFdbSnapshot> {
        let mut out = Vec::new();
        for (&domain, state) in &self.domains {
            for (&(vlan, mac), rec) in &state.fdb {
                out.push(SwitchFdbSnapshot {
                    domain,
                    vni: state.config.vni,
                    vlan,
                    mac,
                    port: rec.port,
                    last_seen_micros: rec.last_seen_micros,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain_cfg(id: u32, vni: Option<u32>, stp: SwitchStpPolicy) -> SwitchDomainConfig {
        SwitchDomainConfig {
            domain: DomainId(id),
            vni: vni.and_then(|v| Vni::new(v).ok()),
            vlan: VlanPolicy::PreserveAll,
            unknown_unicast: UnknownUnicastPolicy::Flood,
            fdb: FdbConfig {
                max_entries: 128,
                aging_ttl_micros: 60_000_000,
                move_window_micros: 1_000_000,
                max_moves_per_window: 3,
            },
            bum: BumPolicy {
                bytes_per_sec: 10_000_000,
                burst_bytes: 1_000_000,
                packets_per_sec: 10_000,
                burst_packets: 1_000,
                max_replicas_per_frame: 64,
                per_peer_packets_per_sec: 1_000,
            },
            max_frame_bytes: 1518,
            stp,
            reject_recursive_vxlan: true,
            igmp_mld_snooping: false,
        }
    }

    fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(14 + payload.len());
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn forced_vni_isolates_tenants_and_blocks_nested_vxlan_escape() -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        let vni10 = Vni::new(10010)?;
        let vni20 = Vni::new(20020)?;
        sw.add_domain(domain_cfg(10, Some(10010), SwitchStpPolicy::BpduGuard))?;
        sw.add_domain(domain_cfg(20, Some(20020), SwitchStpPolicy::BpduGuard))?;
        sw.attach_uplink(DomainId(10), SwitchPort::RemoteVtep(VtepPeerId(1)))?;
        sw.attach_uplink(DomainId(20), SwitchPort::RemoteVtep(VtepPeerId(2)))?;

        // Server forces Alice & Bob into VNI 10010 and Carol into VNI 20020.
        sw.attach_client_forced_vni(1, vni10, PortPolicy::default())?;
        sw.attach_client_forced_vni(2, vni10, PortPolicy::default())?;
        sw.attach_client_forced_vni(3, vni20, PortPolicy::default())?;

        let arp_bcast = eth_frame([0xff; 6], [0x02, 0, 0, 0, 0, 1], 0x0806, &[0u8; 28]);
        let dec = sw.forward_from_client(1, &arp_bcast, 1000);
        // Only VNI 10010's RemoteVtep (uplink-priority) and Bob (client 2) receive it — Carol (VNI 20020) gets ZERO!
        let ports: Vec<SwitchPort> = dec.deliveries.iter().map(|d| d.port).collect();
        assert_eq!(
            ports,
            vec![SwitchPort::RemoteVtep(VtepPeerId(1)), SwitchPort::Client(2)]
        );
        assert!(dec.deliveries.iter().all(|d| d.vni == Some(vni10)));

        // Alice crafts a nested VXLAN UDP/4789 packet trying to escape into VNI 20020 -> DROPPED!
        let mut ip_udp = vec![0u8; 36];
        ip_udp[0] = 0x45;
        ip_udp[2..4].copy_from_slice(&36u16.to_be_bytes());
        ip_udp[9] = 17; // UDP
        ip_udp[22..24].copy_from_slice(&4789u16.to_be_bytes());
        let nested = eth_frame(
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 1],
            0x0800,
            &ip_udp,
        );
        let esc = sw.forward_from_client(1, &nested, 2000);
        assert!(esc.deliveries.is_empty());
        assert_eq!(esc.drop_reason, Some(SwitchDropReason::RecursiveVxlan));
        assert_eq!(sw.stats().recursive_vxlan_drops, 1);
        Ok(())
    }

    #[test]
    fn bpdu_guard_drops_client_stp_and_pvlan_isolates_clients() -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        sw.add_domain(domain_cfg(1, None, SwitchStpPolicy::BpduGuard))?;
        sw.attach_uplink(DomainId(1), SwitchPort::HostTap(DomainId(1)))?;
        let iso = PortPolicy {
            client_isolation: true,
            ..PortPolicy::default()
        };
        sw.attach_client_forced_domain(1, DomainId(1), iso.clone())?;
        sw.attach_client_forced_domain(2, DomainId(1), iso)?;

        // Client 1 sends IEEE 802.1D BPDU -> dropped by BpduGuard.
        let bpdu = eth_frame(
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
            [0x02, 0, 0, 0, 0, 1],
            0x0026,
            &[0u8; 38],
        );
        let r_bpdu = sw.forward_from_client(1, &bpdu, 1000);
        assert!(r_bpdu.deliveries.is_empty());
        assert_eq!(r_bpdu.drop_reason, Some(SwitchDropReason::BpduGuard));
        assert_eq!(sw.stats().bpdu_guard_drops, 1);

        // Isolated client 1 broadcast only reaches HostTap uplink, NOT isolated client 2!
        let bcast = eth_frame([0xff; 6], [0x02, 0, 0, 0, 0, 1], 0x0806, &[0u8; 28]);
        let r_iso = sw.forward_from_client(1, &bcast, 2000);
        assert_eq!(r_iso.deliveries.len(), 1);
        assert_eq!(r_iso.deliveries[0].port, SwitchPort::HostTap(DomainId(1)));
        Ok(())
    }

    #[test]
    fn vlan_trunk_maps_vlans_to_distinct_vnis_and_drops_unmapped() -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        let vni10 = Vni::new(10010)?;
        let vni20 = Vni::new(20020)?;
        sw.add_domain(domain_cfg(10, Some(10010), SwitchStpPolicy::BpduGuard))?;
        sw.add_domain(domain_cfg(20, Some(20020), SwitchStpPolicy::BpduGuard))?;
        sw.attach_uplink(DomainId(10), SwitchPort::HostTap(DomainId(10)))?;
        sw.attach_uplink(DomainId(20), SwitchPort::HostTap(DomainId(20)))?;

        let mut map = BTreeMap::new();
        map.insert(10u16, vni10);
        map.insert(20u16, vni20);
        sw.attach_client_vlan_trunk(7, &map, true, PortPolicy::default())?;

        // VLAN 10 frame -> stripped and delivered into Domain 10 / VNI 10010.
        let untagged = eth_frame([0xff; 6], [0x02, 0, 0, 0, 0, 7], 0x0806, &[0u8; 28]);
        let vlan10 = push_8021q_tag(&untagged, 10)?;
        let dec = sw.forward_from_client(7, &vlan10, 1000);
        assert_eq!(dec.deliveries.len(), 1);
        assert_eq!(dec.deliveries[0].vni, Some(vni10));
        assert_eq!(dec.deliveries[0].frame, untagged);

        // Return traffic from HostTap(10) -> re-tagged with VLAN 10 for trunk client 7.
        let reply = eth_frame(
            [0x02, 0, 0, 0, 0, 7],
            [0x02, 0, 0, 0, 0, 99],
            0x0806,
            &[0u8; 28],
        );
        let dec_back = sw.forward_in_domain(
            DomainId(10),
            SwitchPort::HostTap(DomainId(10)),
            &reply,
            2000,
        );
        assert_eq!(dec_back.deliveries.len(), 1);
        assert_eq!(dec_back.deliveries[0].port, SwitchPort::Client(7));
        assert_eq!(
            strip_8021q_tag(&dec_back.deliveries[0].frame).map(|(v, _)| v),
            Some(10)
        );

        // Unmapped VLAN 99 -> rejected!
        let vlan99 = push_8021q_tag(&untagged, 99)?;
        let dec_drop = sw.forward_from_client(7, &vlan99, 3000);
        assert!(dec_drop.deliveries.is_empty());
        assert_eq!(dec_drop.drop_reason, Some(SwitchDropReason::VlanRejected));
        Ok(())
    }

    #[test]
    fn vxlan_split_horizon_and_link_local_bpdu_guard_prevent_vtep_and_uplink_loops()
    -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        sw.add_domain(domain_cfg(10, Some(10010), SwitchStpPolicy::BpduGuard))?;
        sw.attach_uplink(DomainId(10), SwitchPort::RemoteVtep(VtepPeerId(1)))?;
        sw.attach_uplink(DomainId(10), SwitchPort::RemoteVtep(VtepPeerId(2)))?;
        sw.attach_uplink(DomainId(10), SwitchPort::HostTap(DomainId(10)))?;
        sw.attach_client_forced_domain(1, DomainId(10), PortPolicy::default())?;

        // 1. Broadcast from RemoteVtep(1) MUST reach HostTap and Client(1), NEVER RemoteVtep(2) (RFC 7348 split-horizon)!
        let bcast = eth_frame([0xff; 6], [0x02, 0xaa, 0, 0, 0, 1], 0x0806, &[0u8; 28]);
        let dec = sw.forward_in_domain(
            DomainId(10),
            SwitchPort::RemoteVtep(VtepPeerId(1)),
            &bcast,
            1_000,
        );
        let targets: Vec<SwitchPort> = dec.deliveries.iter().map(|d| d.port).collect();
        assert_eq!(
            targets,
            vec![SwitchPort::HostTap(DomainId(10)), SwitchPort::Client(1)]
        );
        assert_eq!(sw.stats().broadcast_deliveries, 2);

        // 2. IEEE 802.1D reserved control frames (STP, PAUSE, LACP, LLDP, PVST+) blocked from BOTH clients AND uplinks under BpduGuard!
        for reserved_dst in [
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00], // STP BPDU
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x01], // IEEE 802.3x PAUSE
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02], // LACP
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e], // LLDP
            [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd], // Cisco PVST+
        ] {
            let f = eth_frame(reserved_dst, [0x02, 0xbb, 0, 0, 0, 1], 0x88cc, &[0u8; 24]);
            let r_up =
                sw.forward_in_domain(DomainId(10), SwitchPort::HostTap(DomainId(10)), &f, 2_000);
            assert!(r_up.deliveries.is_empty());
            assert_eq!(r_up.drop_reason, Some(SwitchDropReason::BpduGuard));
        }
        assert_eq!(sw.stats().bpdu_guard_drops, 5);
        Ok(())
    }

    #[test]
    fn l2_ring_echo_dedup_mac_flap_quarantine_and_per_port_bum_isolation() -> Result<(), VtepError>
    {
        let mut sw = L2HubSwitch::new(512)?;
        let mut cfg = domain_cfg(1, None, SwitchStpPolicy::BpduGuard);
        cfg.bum.per_peer_packets_per_sec = 4;
        cfg.fdb.max_moves_per_window = 2;
        sw.add_domain(cfg)?;

        let pol = PortPolicy {
            quarantine_on_flap: true,
            quarantine_duration_micros: 10_000_000,
            ..PortPolicy::default()
        };
        sw.attach_client_forced_domain(1, DomainId(1), pol.clone())?;
        sw.attach_client_forced_domain(2, DomainId(1), pol.clone())?;
        sw.attach_client_forced_domain(3, DomainId(1), pol)?;

        // 1. Simulate external L2 ring: Client 1 sends ARP broadcast -> forwarded to Client 2 & 3.
        let arp = eth_frame(
            [0xff; 6],
            [0x02, 0x11, 0, 0, 0, 1],
            0x0806,
            b"arp-who-has-10.0.0.99",
        );
        let d1 = sw.forward_from_client(1, &arp, 1_000);
        assert_eq!(d1.deliveries.len(), 2);

        // External switch reflects the EXACT same ARP back into Client 2 -> dropped immediately by BUM echo dedup!
        let d_echo = sw.forward_from_client(2, &arp, 2_000);
        assert!(d_echo.deliveries.is_empty());
        assert_eq!(d_echo.drop_reason, Some(SwitchDropReason::LoopDetected));
        assert_eq!(sw.stats().loop_drops, 1);

        // Same port (Client 1) legitimately retrying its own ARP is NOT blocked by cross-port echo dedup!
        let d_retry = sw.forward_from_client(1, &arp, 3_000);
        assert_eq!(d_retry.deliveries.len(), 2);

        // Second cross-port ring echo on Client 2 triggers automatic port quarantine!
        let arp2 = eth_frame(
            [0xff; 6],
            [0x02, 0x11, 0, 0, 0, 2],
            0x0806,
            b"arp-who-has-10.0.0.98",
        );
        assert_eq!(sw.forward_from_client(1, &arp2, 4_000).deliveries.len(), 2);
        let d_q = sw.forward_from_client(2, &arp2, 5_000);
        assert!(d_q.deliveries.is_empty());
        assert_eq!(
            d_q.drop_reason,
            Some(SwitchDropReason::PortUnauthorizedOrQuarantined)
        );
        assert_eq!(sw.stats().flap_quarantines, 1);

        // Quarantined Client 2 is blocked during cooldown, while healthy Client 3 keeps working!
        let healthy = eth_frame(
            [0xff; 6],
            [0x02, 0x33, 0, 0, 0, 3],
            0x0806,
            b"healthy-client-3",
        );
        let d_c3 = sw.forward_from_client(3, &healthy, 6_000);
        // Only Client 1 receives it (Client 2 is quarantined).
        assert_eq!(d_c3.deliveries.len(), 1);
        assert_eq!(d_c3.deliveries[0].port, SwitchPort::Client(1));

        // After quarantine cooldown (10s) expires, Client 2 automatically recovers!
        let recovered = eth_frame(
            [0xff; 6],
            [0x02, 0x22, 0, 0, 0, 2],
            0x0806,
            b"client-2-fixed",
        );
        let d_rec = sw.forward_from_client(2, &recovered, 15_000_000);
        assert_eq!(d_rec.deliveries.len(), 2);

        // 2. Per-port BUM storm policing: Client 1 floods > per_peer_packets_per_sec without starving Client 3!
        let mut drops = 0usize;
        for seq in 0u8..8 {
            let storm = eth_frame([0xff; 6], [0x02, 0x11, 0, 0, 0, 1], 0x0806, &[seq; 28]);
            if sw
                .forward_from_client(1, &storm, 16_000_000 + u64::from(seq))
                .drop_reason
                == Some(SwitchDropReason::BumBudgetExceeded)
            {
                drops += 1;
            }
        }
        assert!(drops >= 4);
        let c3_ok = eth_frame(
            [0xff; 6],
            [0x02, 0x33, 0, 0, 0, 3],
            0x0806,
            b"not-starved!!",
        );
        assert_eq!(
            sw.forward_from_client(3, &c3_ok, 16_000_050)
                .deliveries
                .len(),
            2
        );
        Ok(())
    }

    #[test]
    fn igmp_and_mld_snooping_prunes_routed_multicast_while_flooding_ndp_and_link_local()
    -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        let mut cfg = domain_cfg(1, None, SwitchStpPolicy::BpduGuard);
        cfg.igmp_mld_snooping = true;
        sw.add_domain(cfg)?;
        sw.attach_uplink(DomainId(1), SwitchPort::HostTap(DomainId(1)))?;
        sw.attach_client_forced_domain(1, DomainId(1), PortPolicy::default())?;
        sw.attach_client_forced_domain(2, DomainId(1), PortPolicy::default())?;
        sw.attach_client_forced_domain(3, DomainId(1), PortPolicy::default())?;

        // Client 2 sends IGMPv2 Membership Report (0x16) for 239.1.2.3 (MAC 01:00:5e:01:02:03).
        let mut igmp_ip = vec![0u8; 28];
        igmp_ip[0] = 0x45;
        igmp_ip[9] = 2; // IGMP
        igmp_ip[12..16].copy_from_slice(&[10, 0, 0, 2]);
        igmp_ip[16..20].copy_from_slice(&[239, 1, 2, 3]);
        igmp_ip[20] = 0x16; // IGMPv2 Membership Report
        igmp_ip[24..28].copy_from_slice(&[239, 1, 2, 3]);
        let igmp_frame = eth_frame(
            [0x01, 0x00, 0x5e, 0x01, 0x02, 0x03],
            [0x02, 0, 0, 0, 0, 2],
            0x0800,
            &igmp_ip,
        );
        let _ = sw.forward_from_client(2, &igmp_frame, 1_000);

        // Client 1 sends IPv4 multicast data to 239.1.2.3 -> ONLY HostTap uplink + subscribed Client 2 receive it (Client 3 pruned)!
        let mcast_data = eth_frame(
            [0x01, 0x00, 0x5e, 0x01, 0x02, 0x03],
            [0x02, 0, 0, 0, 0, 1],
            0x0800,
            &[0x45u8; 32],
        );
        let d_mc = sw.forward_from_client(1, &mcast_data, 2_000);
        let ports: Vec<SwitchPort> = d_mc.deliveries.iter().map(|d| d.port).collect();
        assert_eq!(
            ports,
            vec![SwitchPort::HostTap(DomainId(1)), SwitchPort::Client(2)]
        );
        // 1 multicast delivery for the IGMPv2 Report (-> HostTap) + 2 for the multicast data (-> HostTap + Client 2).
        assert_eq!(sw.stats().multicast_deliveries, 3);
        assert!(sw.stats().mcast_snooping_pruned >= 1);

        // IPv6 Solicited-Node NDP (33:33:ff:00:00:03) MUST ALWAYS flood to ALL clients even with snooping enabled!
        let ndp = eth_frame(
            [0x33, 0x33, 0xff, 0x00, 0x00, 0x03],
            [0x02, 0, 0, 0, 0, 1],
            0x86dd,
            &[0x60u8; 48],
        );
        let d_ndp = sw.forward_from_client(1, &ndp, 3_000);
        assert_eq!(d_ndp.deliveries.len(), 3); // HostTap + Client 2 + Client 3!

        // Client 2 sends IGMPv2 Leave (0x17) for 239.1.2.3 -> subsequent multicast goes ONLY to HostTap uplink!
        igmp_ip[20] = 0x17; // IGMPv2 Leave
        let leave_frame = eth_frame(
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02],
            [0x02, 0, 0, 0, 0, 2],
            0x0800,
            &igmp_ip,
        );
        let _ = sw.forward_from_client(2, &leave_frame, 4_000);
        let mcast_after = eth_frame(
            [0x01, 0x00, 0x5e, 0x01, 0x02, 0x03],
            [0x02, 0, 0, 0, 0, 1],
            0x0800,
            &[0x46u8; 32],
        );
        let d_after = sw.forward_from_client(1, &mcast_after, 5_000);
        assert_eq!(d_after.deliveries.len(), 1);
        assert_eq!(d_after.deliveries[0].port, SwitchPort::HostTap(DomainId(1)));
        Ok(())
    }

    #[test]
    fn symmetric_alternating_two_port_ring_quarantines_only_one_port_and_preserves_traffic()
    -> Result<(), VtepError> {
        let mut sw = L2HubSwitch::new(512)?;
        let mut cfg = domain_cfg(10, Some(10010), SwitchStpPolicy::BpduGuard);
        cfg.fdb.max_moves_per_window = 3;
        sw.add_domain(cfg)?;
        let pol = PortPolicy {
            quarantine_on_flap: true,
            quarantine_duration_micros: 30_000_000,
            ..PortPolicy::default()
        };
        sw.attach_client_forced_domain(1, DomainId(10), pol.clone())?;
        sw.attach_client_forced_domain(2, DomainId(10), pol.clone())?;
        sw.attach_client_forced_domain(3, DomainId(10), pol)?;

        // Simulate a 50/50 microsecond race on an un-STP'd 2-tunnel bridge (Client 1 & Client 2):
        // alternate which tunnel wins each broadcast frame, while the other echoes it immediately.
        let site_mac = [0x02, 0x99, 0, 0, 0, 1];
        for seq in 0u8..12 {
            let f = eth_frame(
                [0x01, 0x00, 0x5e, 0x0a, 0x14, 0x1e],
                site_mac,
                0x0800,
                &[seq; 32],
            );
            let t = 1_000 + u64::from(seq) * 500;
            let (first, second) = if seq % 2 == 0 { (1, 2) } else { (2, 1) };
            let _ = sw.forward_from_client(first, &f, t);
            let _ = sw.forward_from_client(second, &f, t + 50);
        }

        // Exactly ONE port (Client 2, higher ID) is quarantined; Client 1 stays UP and delivers to Client 3!
        assert_eq!(sw.stats().flap_quarantines, 1);
        let probe = eth_frame(
            [0x01, 0x00, 0x5e, 0x0a, 0x14, 0x1e],
            site_mac,
            0x0800,
            b"post-ring-multicast-survivor!!",
        );
        let d_c1 = sw.forward_from_client(1, &probe, 20_000);
        assert_eq!(d_c1.deliveries.len(), 1);
        assert_eq!(d_c1.deliveries[0].port, SwitchPort::Client(3));
        // Client 2 is cleanly quarantined until cooldown or explicit unquarantine.
        let d_c2 = sw.forward_from_client(2, &probe, 20_100);
        assert!(d_c2.deliveries.is_empty());
        assert_eq!(
            d_c2.drop_reason,
            Some(SwitchDropReason::PortUnauthorizedOrQuarantined)
        );
        Ok(())
    }
}
