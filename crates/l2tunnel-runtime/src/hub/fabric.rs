//! Pluggable multi-client server data-plane fabric supporting:
//! - `L2Switch`: userspace multi-domain L2 switch (`L2HubSwitch`, `BpduGuard`, PVLAN).
//! - `L2Vxlan`: userspace multi-VNI forced-VXLAN switch + shared UDP/4789 `MultiVniVtepHost`.
//! - `L2PerPeerTap`: per-client dedicated OS TAP interface (for Linux bridge RSTP/MSTP/OVS).
//! - `L3SharedTun`: dual-stack LPM + strict RPF router (`ClientToClientMode::Disabled` default).
//! - `L3PerPeerTun`: per-client dedicated P2P TUN (for native FRR/BIRD OSPF, BGP, Babel, BFD).

use crate::hub::{
    LaneKey,
    terminal::{Outcome, Ticket},
    virtual_port::{FabricPortSender, PortAdmission},
};
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_hub::{HubLaneRole, HubPeerId, PeerRecord, PeerVxlanPlacement};
use l2tunnel_platform_vxlan::MultiVniVtepHost;
use l2tunnel_qos::routing::classify_ip_routing_control;
use l2tunnel_router::{
    ClientToClientMode, EgressRouteAction, IngressRouteAction, Router, RouterStats,
};
use l2tunnel_switch::{
    L2HubSwitch, PortPolicy, SwitchDecision, SwitchDomainConfig, SwitchFdbSnapshot, SwitchPort,
    SwitchStats,
};
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::{DomainId, PeerId as VtepPeerId};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::time::Instant;

/// Selected server hub data-plane fabric mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubFabricMode {
    /// Built-in userspace L2 switch (`BpduGuard` default, PVLAN isolation, optional host TAP).
    L2Switch,
    /// Built-in multi-VNI L2 switch + shared UDP/4789 VXLAN VTEP with server-forced VNI placement.
    L2Vxlan,
    /// Dedicated per-client OS TAP interface (Linux bridge + native kernel RSTP/MSTP/OVS).
    L2PerPeerTap,
    /// Shared host TUN per VRF with userspace LPM + strict RPF (`ClientToClientMode::Disabled` default).
    L3SharedTun(ClientToClientMode),
    /// Dedicated per-client P2P TUN interface (native FRR/BIRD OSPF/BGP/Babel/BFD).
    L3PerPeerTun,
}

impl HubFabricMode {
    /// Whether this mode builds bridge domains in the userspace switch.
    pub const fn uses_l2_switch(self) -> bool {
        matches!(self, Self::L2Switch | Self::L2Vxlan)
    }

    /// Whether each peer can own a dedicated host interface.
    pub const fn uses_per_peer_devices(self) -> bool {
        matches!(self, Self::L2PerPeerTap | Self::L3PerPeerTun)
    }

    /// Required inner packet layer for this hub fabric mode.
    pub const fn packet_layer(self) -> PacketLayer {
        match self {
            Self::L2Switch | Self::L2Vxlan | Self::L2PerPeerTap => PacketLayer::Ethernet,
            Self::L3SharedTun(_) | Self::L3PerPeerTun => PacketLayer::Ip,
        }
    }
}

type HostDevice = Box<dyn PacketDevice<Error = io::Error> + Send>;

/// Listener-lifetime TAP/TUN outcomes across shared and dedicated devices.
/// Routing decisions and virtual-port admission are counted separately.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HostDeviceStats {
    /// Current number of TAP/TUN attachments, excluding VXLAN sockets.
    pub attached: u64,
    /// Complete packets returned before routing or filtering.
    pub read_packets: u64,
    /// Failed reads or invalid lengths, excluding idle polls.
    pub read_errors: u64,
    /// Complete packets accepted by a device.
    pub written_packets: u64,
    /// Nonblocking device writes refused due to queue pressure.
    pub backpressure_drops: u64,
    /// Other device write failures.
    pub write_errors: u64,
    /// Deliveries with no device attached at the selected destination.
    pub unattached_drops: u64,
}

impl HostDeviceStats {
    fn read<'a>(&mut self, device: &mut HostDevice, buffer: &'a mut [u8]) -> Option<&'a [u8]> {
        match device.receive(buffer) {
            Ok(Some(n)) if n > 0 && n <= buffer.len() => {
                self.read_packets = self.read_packets.saturating_add(1);
                Some(&buffer[..n])
            }
            Ok(None) => None,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            _ => {
                self.read_errors = self.read_errors.saturating_add(1);
                None
            }
        }
    }

    // One nonblocking attempt per delivery. A slow device must not hold up
    // the next peer or retain bytes across a change of attachment.
    fn write(&mut self, device: Option<&mut HostDevice>, packet: &[u8]) -> Outcome {
        let (counter, outcome) = match device.map(|d| d.transmit(packet)) {
            Some(Ok(())) => (&mut self.written_packets, Outcome::NativeWritten),
            Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                (&mut self.backpressure_drops, Outcome::NativeFull)
            }
            Some(Err(_)) => (&mut self.write_errors, Outcome::NativeError),
            None => (&mut self.unattached_drops, Outcome::NativeMissing),
        };
        *counter = counter.saturating_add(1);
        outcome
    }
}

/// Listener-lifetime destination queue outcomes for L3 userspace hairpins.
/// Each router ToPeer decision contributes once. No packet is retained here.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HairpinHandoffStats {
    /// Admitted to the intended peer's queue. Device completion is separate.
    pub accepted: u64,
    /// Refused by the destination packet queue or byte quota.
    pub full: u64,
    /// No downlink was attached, or the destination receiver had closed.
    pub unavailable: u64,
}

impl HairpinHandoffStats {
    fn record(&mut self, outcome: PortAdmission) -> Outcome {
        let (counter, terminal) = match outcome {
            PortAdmission::Accepted => (&mut self.accepted, Outcome::ForwardAccepted),
            PortAdmission::Full => (&mut self.full, Outcome::ForwardFull),
            PortAdmission::ByteLimit => (&mut self.full, Outcome::ForwardBytes),
            PortAdmission::Closed => (&mut self.unavailable, Outcome::ForwardClosed),
            PortAdmission::Unavailable => (&mut self.unavailable, Outcome::ForwardMissing),
        };
        *counter = counter.saturating_add(1);
        terminal
    }
}

/// Snapshot of fabric statistics for CLI/API observability.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FabricStatsSnapshot {
    /// L2 switch / VXLAN counters when running in `L2Switch` / `L2Vxlan`.
    pub l2: Option<SwitchStats>,
    /// L3 router counters when running in `L3SharedTun`.
    pub l3: Option<RouterStats>,
    /// Routing control-plane packets observed (BGP/OSPF/Babel/BFD/ICMPv6 ND).
    pub routing_control_packets: u64,
    /// Host TAP and TUN traffic and failed deliveries.
    pub host_device: HostDeviceStats,
    /// Current L2 FDB entries (empty in L3 modes).
    pub fdb: Vec<SwitchFdbSnapshot>,
}

#[derive(Clone, Copy)]
enum HostUplink {
    Vxlan,
    Tap(DomainId),
    Tun(u32),
    Peer(HubPeerId),
}

/// Synchronous, nonblocking hub fabric core driven by the server's Tokio event loop.
///
/// Owns all L2/VXLAN/L3 tables, optional host TUN/TAP devices, optional shared
/// UDP/4789 `MultiVniVtepHost`, and nonblocking drop-tail handles to every connected client.
pub struct HubFabric {
    mode: HubFabricMode,
    clock_origin: Instant,
    clients: BTreeMap<HubPeerId, FabricPortSender>,
    attached_peers: BTreeSet<HubPeerId>,
    l2_switch: Option<L2HubSwitch>,
    vxlan_host: Option<MultiVniVtepHost>,
    l3_router: Option<Router>,
    /// Per-domain host TAP devices (`L2Switch` / `L2Vxlan`).
    host_taps: BTreeMap<DomainId, HostDevice>,
    /// Per-VRF host TUN devices (`L3SharedTun`).
    host_tuns: BTreeMap<u32, HostDevice>,
    /// Dedicated per-peer TAP/TUN devices (`L2PerPeerTap` / `L3PerPeerTun`).
    per_peer_devices: BTreeMap<HubPeerId, HostDevice>,
    /// Per-peer `routing_link_local_allow` cache for `L3PerPeerTun`.
    peer_link_local: BTreeMap<HubPeerId, bool>,
    routing_control_packets: u64,
    host_device: HostDeviceStats,
    hairpin: HairpinHandoffStats,
    io_buf: Vec<u8>,
    // Device replacement keeps its original slot. The server owns these
    // attachments independently of virtual port reconnects.
    uplinks: Vec<HostUplink>,
    next_uplink: usize,
    busy: Vec<HostUplink>,
}

impl HubFabric {
    /// Construct a hub fabric for `mode`.
    pub fn new(mode: HubFabricMode) -> io::Result<Self> {
        let l2_switch = match mode {
            HubFabricMode::L2Switch | HubFabricMode::L2Vxlan => Some(
                L2HubSwitch::new(65_536)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
            ),
            _ => None,
        };
        let l3_router = match mode {
            HubFabricMode::L3SharedTun(c2c) => Some(
                Router::new(16_384, c2c)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
            ),
            _ => None,
        };
        Ok(Self {
            mode,
            clock_origin: Instant::now(),
            clients: BTreeMap::new(),
            attached_peers: BTreeSet::new(),
            l2_switch,
            vxlan_host: None,
            l3_router,
            host_taps: BTreeMap::new(),
            host_tuns: BTreeMap::new(),
            per_peer_devices: BTreeMap::new(),
            peer_link_local: BTreeMap::new(),
            routing_control_packets: 0,
            host_device: HostDeviceStats::default(),
            hairpin: HairpinHandoffStats::default(),
            io_buf: vec![0u8; l2tunnel_device::READ_BUFFER_BYTES],
            uplinks: Vec::new(),
            next_uplink: 0,
            busy: Vec::new(),
        })
    }

    /// Active fabric mode.
    pub const fn mode(&self) -> HubFabricMode {
        self.mode
    }

    /// Observe queue handoffs after L3 routing, excluding host writes and policy drops.
    pub const fn hairpin_handoff_stats(&self) -> HairpinHandoffStats {
        self.hairpin
    }

    /// Returns `true` if any host TAP/TUN, per-peer TAP/TUN, or external VXLAN VTEP socket is attached.
    pub fn has_host_uplinks(&self) -> bool {
        !self.uplinks.is_empty()
    }

    /// Clear an active MAC-flap quarantine on client `peer_id` inside L2/VXLAN `domain`.
    pub fn unquarantine_client(&mut self, domain: DomainId, peer_id: HubPeerId) -> bool {
        self.l2_switch
            .as_mut()
            .is_some_and(|sw| sw.unquarantine_port(domain, SwitchPort::Client(peer_id.0)))
    }

    fn now_micros(&self) -> u64 {
        u64::try_from(self.clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// Attach a shared UDP/4789 multi-VNI VXLAN host socket (`L2Vxlan` mode).
    pub fn set_vxlan_host(&mut self, host: MultiVniVtepHost) -> io::Result<()> {
        if self.mode != HubFabricMode::L2Vxlan {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VXLAN host socket requires L2Vxlan fabric mode",
            ));
        }
        if self.vxlan_host.replace(host).is_none() {
            self.uplinks.push(HostUplink::Vxlan);
        }
        Ok(())
    }

    /// Register an L2 / VXLAN bridge domain.
    pub fn add_l2_domain(&mut self, config: SwitchDomainConfig) -> io::Result<()> {
        let domain = config.domain;
        let vni = config.vni;
        let sw = self.l2_switch.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "fabric is not in L2 mode")
        })?;
        sw.add_domain(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        if let (Some(v), Some(host)) = (vni, self.vxlan_host.as_mut()) {
            host.register_domain(domain, v)?;
        }
        Ok(())
    }

    /// Register an authorized external RFC 7348 VXLAN VTEP peer on `domain`.
    pub fn add_vxlan_peer(
        &mut self,
        domain: DomainId,
        peer: VtepPeerId,
        addr: SocketAddr,
    ) -> io::Result<()> {
        let sw = self.l2_switch.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "fabric is not in L2 mode")
        })?;
        let host = self.vxlan_host.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "external VTEP requires a VXLAN host",
            )
        })?;
        // Reject malformed or conflicting registrations before changing the
        // switch. The host stays exclusively borrowed until both steps finish.
        let commit = host.prepare_peer(domain, peer, addr)?;
        sw.attach_uplink(domain, SwitchPort::RemoteVtep(peer))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        commit();
        Ok(())
    }

    /// Attach a local host TAP device as uplink for L2/VXLAN `domain`.
    pub fn attach_host_tap(
        &mut self,
        domain: DomainId,
        device: Box<dyn PacketDevice<Error = io::Error> + Send>,
    ) -> io::Result<()> {
        if device.layer() != PacketLayer::Ethernet {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host TAP attachment requires Ethernet PacketLayer",
            ));
        }
        let sw = self.l2_switch.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "fabric is not in L2 mode")
        })?;
        sw.attach_uplink(domain, SwitchPort::HostTap(domain))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        if self.host_taps.insert(domain, device).is_none() {
            self.uplinks.push(HostUplink::Tap(domain));
        }
        Ok(())
    }

    /// Attach a local host TUN device for `vrf_id` (`L3SharedTun` mode).
    pub fn attach_host_tun(
        &mut self,
        vrf_id: u32,
        device: Box<dyn PacketDevice<Error = io::Error> + Send>,
    ) -> io::Result<()> {
        if device.layer() != PacketLayer::Ip {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host TUN attachment requires IP PacketLayer",
            ));
        }
        if !matches!(self.mode, HubFabricMode::L3SharedTun(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host TUN attachment requires L3SharedTun fabric mode",
            ));
        }
        if self.host_tuns.insert(vrf_id, device).is_none() {
            self.uplinks.push(HostUplink::Tun(vrf_id));
        }
        Ok(())
    }

    /// Attach a dedicated per-peer OS TAP (`L2PerPeerTap`) or P2P TUN (`L3PerPeerTun`).
    pub fn attach_per_peer_device(
        &mut self,
        peer_id: HubPeerId,
        device: Box<dyn PacketDevice<Error = io::Error> + Send>,
    ) -> io::Result<()> {
        if !self.mode.uses_per_peer_devices() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dedicated device requires a per-peer fabric mode",
            ));
        }
        if device.layer() != self.mode.packet_layer() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "per-peer device layer mismatch",
            ));
        }
        if self.per_peer_devices.insert(peer_id, device).is_none() {
            self.uplinks.push(HostUplink::Peer(peer_id));
        }
        Ok(())
    }

    /// Attach an authenticated client session's virtual port to the fabric according to its server policy.
    ///
    /// Replaces any previous binding for `record.id` cleanly (atomic session replacement).
    pub fn attach_client(
        &mut self,
        record: &PeerRecord,
        sender: FabricPortSender,
    ) -> io::Result<()> {
        self.attach_client_lane(record, HubLaneRole::FullDuplex, Some(sender), false)
    }

    /// Attach one outer lane for an authenticated peer without disrupting a live companion lane.
    ///
    /// - `FullDuplex` (or any lane with `keep_companion == false`) performs full atomic replacement.
    /// - `PairedUplink` with `keep_companion == true` preserves the companion downlink's egress sender
    ///   and learned L2/L3 policy/FDB state.
    /// - `PairedDownlink` with `keep_companion == true` preserves the companion uplink's learned
    ///   L2/L3 policy/FDB state while installing/updating the peer's downlink egress sender.
    pub fn attach_client_lane(
        &mut self,
        record: &PeerRecord,
        lane_role: HubLaneRole,
        sender: Option<FabricPortSender>,
        keep_companion: bool,
    ) -> io::Result<()> {
        if lane_role == HubLaneRole::FullDuplex || !keep_companion {
            self.detach_client(record.id);
        }
        if !self.attached_peers.contains(&record.id) {
            self.install_peer_policy(record)?;
            self.attached_peers.insert(record.id);
        }
        if lane_role.carries_downlink_data()
            && let Some(tx) = sender
        {
            self.clients.insert(record.id, tx);
        }
        Ok(())
    }

    fn install_peer_policy(&mut self, record: &PeerRecord) -> io::Result<()> {
        match self.mode {
            HubFabricMode::L2Switch | HubFabricMode::L2Vxlan => {
                let l2 = record.l2.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "peer missing L2 policy for L2/VXLAN hub",
                    )
                })?;
                let sw = self
                    .l2_switch
                    .as_mut()
                    .ok_or_else(|| io::Error::other("missing L2 switch state"))?;
                let port_pol = PortPolicy {
                    client_isolation: l2.client_isolation,
                    max_macs: l2.max_macs,
                    allowed_macs: l2.allowed_macs.clone(),
                    quarantine_on_flap: true,
                    quarantine_duration_micros: 30_000_000,
                };
                match &l2.placement {
                    PeerVxlanPlacement::BridgeDomain(domain) => {
                        sw.attach_client_forced_domain(record.id.0, *domain, port_pol)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
                            })?;
                    }
                    PeerVxlanPlacement::ForcedVni { vni, .. } => {
                        sw.attach_client_forced_vni(record.id.0, *vni, port_pol)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
                            })?;
                    }
                    PeerVxlanPlacement::VlanTrunkToVni {
                        vlan_map,
                        strip_outer_vlan,
                    } => {
                        let simple_map: BTreeMap<u16, Vni> = vlan_map
                            .iter()
                            .map(|(&vid, &(_, vni))| (vid, vni))
                            .collect();
                        sw.attach_client_vlan_trunk(
                            record.id.0,
                            &simple_map,
                            *strip_outer_vlan,
                            port_pol,
                        )
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
                        })?;
                    }
                }
            }
            HubFabricMode::L3SharedTun(_) => {
                let l3 = record.l3.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "peer missing L3 policy for L3SharedTun hub",
                    )
                })?;
                let router = self
                    .l3_router
                    .as_mut()
                    .ok_or_else(|| io::Error::other("missing L3 router state"))?;
                router
                    .add_peer(
                        record.id,
                        l3.vrf_id,
                        l3.allowed_ips.clone(),
                        l3.routing_link_local_allow,
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            }
            HubFabricMode::L2PerPeerTap => {}
            HubFabricMode::L3PerPeerTun => {
                let allow_ll = record
                    .l3
                    .as_ref()
                    .is_some_and(|l3| l3.routing_link_local_allow);
                self.peer_link_local.insert(record.id, allow_ll);
            }
        }
        Ok(())
    }

    /// Drop only the downlink egress sender when a paired downlink lane disconnects while
    /// the companion uplink/control lane remains active.
    pub fn detach_client_downlink(&mut self, peer_id: HubPeerId) {
        self.clients.remove(&peer_id);
    }

    /// Detach a client session and purge its FDB / route entries.
    pub fn detach_client(&mut self, peer_id: HubPeerId) {
        self.clients.remove(&peer_id);
        self.attached_peers.remove(&peer_id);
        self.peer_link_local.remove(&peer_id);
        if let Some(sw) = self.l2_switch.as_mut() {
            let _ = sw.detach_client(peer_id.0);
        }
        if let Some(router) = self.l3_router.as_mut() {
            let _ = router.remove_peer(peer_id);
        }
    }

    /// Process one packet arriving from authenticated client `peer_id`.
    pub fn handle_client_packet(&mut self, peer_id: HubPeerId, packet: &[u8]) {
        self.route_client_packet(peer_id, packet);
    }

    pub(super) fn settle_client_packet(
        &mut self,
        source: LaneKey,
        packet: &[u8],
        current: bool,
        terminal: Option<Ticket>,
    ) {
        let outcome = if current {
            self.route_client_packet(source.peer_id, packet)
        } else {
            Outcome::Stale
        };
        if let Some(ticket) = terminal {
            ticket.finish(outcome);
        }
    }

    fn route_client_packet(&mut self, peer_id: HubPeerId, packet: &[u8]) -> Outcome {
        let now = self.now_micros();
        match self.mode {
            HubFabricMode::L2Switch | HubFabricMode::L2Vxlan => {
                let Some(sw) = self.l2_switch.as_mut() else {
                    return Outcome::PolicyDrop;
                };
                let dec = sw.forward_from_client(peer_id.0, packet, now);
                self.emit_l2(dec);
                // L2 fanout has no single terminal and never carries a ticket.
                Outcome::PolicyDrop
            }
            HubFabricMode::L3SharedTun(_) => {
                if classify_ip_routing_control(packet).is_some() {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                let Some(router) = self.l3_router.as_mut() else {
                    return Outcome::PolicyDrop;
                };
                match router.route_from_peer(peer_id, packet) {
                    IngressRouteAction::ToHostTun { vrf_id } => self
                        .host_device
                        .write(self.host_tuns.get_mut(&vrf_id), packet),
                    IngressRouteAction::ToPeer { peer } => {
                        let outcome = if let Some(tx) = self.clients.get(&peer) {
                            tx.try_send_outcome(packet.to_vec())
                        } else {
                            PortAdmission::Unavailable
                        };
                        self.hairpin.record(outcome)
                    }
                    IngressRouteAction::Drop(_) => Outcome::PolicyDrop,
                }
            }
            HubFabricMode::L2PerPeerTap | HubFabricMode::L3PerPeerTun => {
                if self.mode == HubFabricMode::L3PerPeerTun
                    && classify_ip_routing_control(packet).is_some()
                {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                self.host_device
                    .write(self.per_peer_devices.get_mut(&peer_id), packet)
            }
        }
    }

    /// Share a packet budget across ready TAP, TUN and VXLAN sources.
    /// A full egress queue still consumes a read. When the budget is
    /// smaller than the source count, resume at the next source next time.
    pub fn poll_host_uplinks(&mut self, budget: usize) -> usize {
        let count = self.uplinks.len();
        if budget == 0 || count == 0 {
            return 0;
        }
        let now = self.now_micros();
        if count == 1 {
            return self.poll_source(self.uplinks[0], budget, now);
        }

        let share = (budget / count).max(1);
        let mut processed = 0;
        self.busy.clear();
        for _ in 0..count {
            let source = self.uplinks[self.next_uplink];
            self.next_uplink = (self.next_uplink + 1) % count;
            let used = self.poll_source(source, share, now);
            processed += used;
            if processed == budget {
                return processed;
            }
            if used == share {
                self.busy.push(source);
            }
        }

        // Reuse idle capacity without polling idle devices twice. Rotate
        // the first claimant for spare reads after a complete traversal.
        self.next_uplink = (self.next_uplink + 1) % count;
        for idx in 0..self.busy.len() {
            processed += self.poll_source(self.busy[idx], budget - processed, now);
            if processed == budget {
                break;
            }
        }
        processed
    }

    fn poll_source(&mut self, source: HostUplink, budget: usize, now: u64) -> usize {
        for used in 0..budget {
            if self.poll_packet(source, now).is_none() {
                return used;
            }
        }
        budget
    }

    // None ends this source's turn. A filtered or dropped packet consumes
    // the same read budget as one forwarded to a client.
    fn poll_packet(&mut self, source: HostUplink, now: u64) -> Option<()> {
        let (peer, packet) = match source {
            HostUplink::Vxlan => {
                let ingress = self.vxlan_host.as_mut()?.try_recv().ok()??;
                let decision = self.l2_switch.as_mut()?.forward_in_domain(
                    ingress.domain,
                    SwitchPort::RemoteVtep(ingress.peer),
                    &ingress.frame,
                    now,
                );
                self.emit_l2(decision);
                return Some(());
            }
            HostUplink::Tap(domain) => {
                let device = self.host_taps.get_mut(&domain)?;
                let packet = self.host_device.read(device, &mut self.io_buf)?;
                let decision = self.l2_switch.as_mut()?.forward_in_domain(
                    domain,
                    SwitchPort::HostTap(domain),
                    packet,
                    now,
                );
                self.emit_l2(decision);
                return Some(());
            }
            HostUplink::Tun(vrf) => {
                let device = self.host_tuns.get_mut(&vrf)?;
                let packet = self.host_device.read(device, &mut self.io_buf)?;
                if classify_ip_routing_control(packet).is_some() {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                let EgressRouteAction::ToPeer { peer } =
                    self.l3_router.as_mut()?.route_from_host(vrf, packet)
                else {
                    return Some(());
                };
                (peer, packet)
            }
            HostUplink::Peer(id) => {
                let device = self.per_peer_devices.get_mut(&id)?;
                let packet = self.host_device.read(device, &mut self.io_buf)?;
                if self.mode == HubFabricMode::L3PerPeerTun
                    && classify_ip_routing_control(packet).is_some()
                {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                (id, packet)
            }
        };
        if let Some(tx) = self.clients.get(&peer) {
            let _ = tx.try_send(packet.to_vec());
        }
        Some(())
    }

    fn emit_l2(&mut self, decision: SwitchDecision) {
        for delivery in decision.deliveries {
            self.emit_l2_delivery(delivery.port, delivery.vni, delivery.frame);
        }
    }

    fn emit_l2_delivery(&mut self, port: SwitchPort, vni: Option<Vni>, frame: Vec<u8>) {
        match port {
            SwitchPort::Client(id) => {
                if let Some(tx) = self.clients.get(&HubPeerId(id)) {
                    let _ = tx.try_send(frame);
                }
            }
            SwitchPort::HostTap(domain) => {
                self.host_device
                    .write(self.host_taps.get_mut(&domain), &frame);
            }
            SwitchPort::RemoteVtep(vtep_peer) => {
                if let (Some(v), Some(host)) = (vni, self.vxlan_host.as_mut()) {
                    let _ = host.send_to_peer(v, vtep_peer, &frame);
                }
            }
        }
    }

    /// Capture fabric counters & FDB snapshot.
    pub fn stats_snapshot(&self) -> FabricStatsSnapshot {
        FabricStatsSnapshot {
            l2: self.l2_switch.as_ref().map(|s| s.stats()),
            l3: self.l3_router.as_ref().map(|r| r.stats()),
            routing_control_packets: self.routing_control_packets,
            host_device: HostDeviceStats {
                attached: (self.host_taps.len()
                    + self.host_tuns.len()
                    + self.per_peer_devices.len()) as u64,
                ..self.host_device
            },
            fdb: self
                .l2_switch
                .as_ref()
                .map(|s| s.fdb_snapshot())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod hairpin_tests;
#[cfg(test)]
mod tests;
