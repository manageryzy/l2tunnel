//! Pluggable multi-client server data-plane fabric supporting:
//! - `L2Switch`: userspace multi-domain L2 switch (`L2HubSwitch`, `BpduGuard`, PVLAN).
//! - `L2Vxlan`: userspace multi-VNI forced-VXLAN switch + shared UDP/4789 `MultiVniVtepHost`.
//! - `L2PerPeerTap`: per-client dedicated OS TAP interface (for Linux bridge RSTP/MSTP/OVS).
//! - `L3SharedTun`: dual-stack LPM + strict RPF router (`ClientToClientMode::Disabled` default).
//! - `L3PerPeerTun`: per-client dedicated P2P TUN (for native FRR/BIRD OSPF, BGP, Babel, BFD).

use crate::hub::virtual_port::FabricPortSender;
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_hub::{HubLaneRole, HubPeerId, PeerRecord, PeerVxlanPlacement};
use l2tunnel_platform_vxlan::MultiVniVtepHost;
use l2tunnel_qos::routing::classify_ip_routing_control;
use l2tunnel_router::{
    ClientToClientMode, EgressRouteAction, IngressRouteAction, Router, RouterStats,
};
use l2tunnel_switch::{
    L2HubSwitch, PortPolicy, SwitchDomainConfig, SwitchFdbSnapshot, SwitchPort, SwitchStats,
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
    /// Required inner packet layer for this hub fabric mode.
    pub const fn packet_layer(self) -> PacketLayer {
        match self {
            Self::L2Switch | Self::L2Vxlan | Self::L2PerPeerTap => PacketLayer::Ethernet,
            Self::L3SharedTun(_) | Self::L3PerPeerTun => PacketLayer::Ip,
        }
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
    /// Current L2 FDB entries (empty in L3 modes).
    pub fdb: Vec<SwitchFdbSnapshot>,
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
    host_taps: BTreeMap<DomainId, Box<dyn PacketDevice<Error = io::Error> + Send>>,
    /// Per-VRF host TUN devices (`L3SharedTun`).
    host_tuns: BTreeMap<u32, Box<dyn PacketDevice<Error = io::Error> + Send>>,
    /// Dedicated per-peer TAP/TUN devices (`L2PerPeerTap` / `L3PerPeerTun`).
    per_peer_devices: BTreeMap<HubPeerId, Box<dyn PacketDevice<Error = io::Error> + Send>>,
    /// Per-peer `routing_link_local_allow` cache for `L3PerPeerTun`.
    peer_link_local: BTreeMap<HubPeerId, bool>,
    routing_control_packets: u64,
    io_buf: Vec<u8>,
    /// Reusable scratch key buffers eliminating per-tick heap allocations in `poll_host_uplinks`.
    scratch_tap_domains: Vec<DomainId>,
    scratch_vrfs: Vec<u32>,
    scratch_peer_ids: Vec<HubPeerId>,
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
            io_buf: vec![0u8; l2tunnel_device::READ_BUFFER_BYTES],
            scratch_tap_domains: Vec::with_capacity(8),
            scratch_vrfs: Vec::with_capacity(8),
            scratch_peer_ids: Vec::with_capacity(64),
        })
    }

    /// Active fabric mode.
    pub const fn mode(&self) -> HubFabricMode {
        self.mode
    }

    /// Returns `true` if any host TAP/TUN, per-peer TAP/TUN, or external VXLAN VTEP socket is attached.
    pub fn has_host_uplinks(&self) -> bool {
        self.vxlan_host.is_some()
            || !self.host_taps.is_empty()
            || !self.host_tuns.is_empty()
            || !self.per_peer_devices.is_empty()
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
        self.vxlan_host = Some(host);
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
        sw.attach_uplink(domain, SwitchPort::RemoteVtep(peer))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        if let Some(host) = self.vxlan_host.as_mut() {
            host.register_peer(domain, peer, addr)?;
        }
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
        self.host_taps.insert(domain, device);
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
        self.host_tuns.insert(vrf_id, device);
        Ok(())
    }

    /// Attach a dedicated per-peer OS TAP (`L2PerPeerTap`) or P2P TUN (`L3PerPeerTun`).
    pub fn attach_per_peer_device(
        &mut self,
        peer_id: HubPeerId,
        device: Box<dyn PacketDevice<Error = io::Error> + Send>,
    ) -> io::Result<()> {
        if device.layer() != self.mode.packet_layer() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "per-peer device layer mismatch",
            ));
        }
        self.per_peer_devices.insert(peer_id, device);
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
        let now = self.now_micros();
        match self.mode {
            HubFabricMode::L2Switch | HubFabricMode::L2Vxlan => {
                let Some(sw) = self.l2_switch.as_mut() else {
                    return;
                };
                let dec = sw.forward_from_client(peer_id.0, packet, now);
                for delivery in dec.deliveries {
                    self.emit_l2_delivery(delivery.port, delivery.vni, delivery.frame);
                }
            }
            HubFabricMode::L2PerPeerTap => {
                if let Some(dev) = self.per_peer_devices.get_mut(&peer_id) {
                    let _ = dev.transmit(packet);
                }
            }
            HubFabricMode::L3SharedTun(_) => {
                if classify_ip_routing_control(packet).is_some() {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                let Some(router) = self.l3_router.as_mut() else {
                    return;
                };
                match router.route_from_peer(peer_id, packet) {
                    IngressRouteAction::ToHostTun { vrf_id } => {
                        if let Some(dev) = self.host_tuns.get_mut(&vrf_id) {
                            let _ = dev.transmit(packet);
                        }
                    }
                    IngressRouteAction::ToPeer { peer } => {
                        if let Some(tx) = self.clients.get(&peer) {
                            let _ = tx.try_send(packet.to_vec());
                        }
                    }
                    IngressRouteAction::Drop(_) => {}
                }
            }
            HubFabricMode::L3PerPeerTun => {
                if classify_ip_routing_control(packet).is_some() {
                    self.routing_control_packets = self.routing_control_packets.saturating_add(1);
                }
                if let Some(dev) = self.per_peer_devices.get_mut(&peer_id) {
                    let _ = dev.transmit(packet);
                }
            }
        }
    }

    /// Poll all nonblocking host uplinks (shared VXLAN UDP/4789 socket, host TAPs, host TUNs,
    /// and per-peer TAP/TUN devices) with bounded work per turn.
    pub fn poll_host_uplinks(&mut self, budget: usize) -> usize {
        let mut processed = 0usize;
        let now = self.now_micros();

        // 1. Poll shared multi-VNI VXLAN UDP/4789 socket.
        if self.vxlan_host.is_some() {
            while processed < budget {
                let ingress = match self.vxlan_host.as_mut().map(|h| h.try_recv()) {
                    Some(Ok(Some(msg))) => msg,
                    _ => break,
                };
                processed += 1;
                if let Some(sw) = self.l2_switch.as_mut() {
                    let dec = sw.forward_in_domain(
                        ingress.domain,
                        SwitchPort::RemoteVtep(ingress.peer),
                        &ingress.frame,
                        now,
                    );
                    for delivery in dec.deliveries {
                        self.emit_l2_delivery(delivery.port, delivery.vni, delivery.frame);
                    }
                }
            }
        }

        // 2. Poll per-domain host TAP uplinks (zero per-tick key allocation).
        if !self.host_taps.is_empty() {
            self.scratch_tap_domains.clear();
            self.scratch_tap_domains
                .extend(self.host_taps.keys().copied());
            for idx in 0..self.scratch_tap_domains.len() {
                let domain = self.scratch_tap_domains[idx];
                while processed < budget {
                    let len = match self
                        .host_taps
                        .get_mut(&domain)
                        .map(|dev| dev.receive(&mut self.io_buf))
                    {
                        Some(Ok(Some(n))) => n,
                        _ => break,
                    };
                    processed += 1;
                    let frame = self.io_buf[..len].to_vec();
                    if let Some(sw) = self.l2_switch.as_mut() {
                        let dec =
                            sw.forward_in_domain(domain, SwitchPort::HostTap(domain), &frame, now);
                        for delivery in dec.deliveries {
                            self.emit_l2_delivery(delivery.port, delivery.vni, delivery.frame);
                        }
                    }
                }
            }
        }

        // 3. Poll per-VRF host TUN uplinks (`L3SharedTun`, zero per-tick key allocation).
        if !self.host_tuns.is_empty() {
            self.scratch_vrfs.clear();
            self.scratch_vrfs.extend(self.host_tuns.keys().copied());
            for idx in 0..self.scratch_vrfs.len() {
                let vrf_id = self.scratch_vrfs[idx];
                while processed < budget {
                    let len = match self
                        .host_tuns
                        .get_mut(&vrf_id)
                        .map(|dev| dev.receive(&mut self.io_buf))
                    {
                        Some(Ok(Some(n))) => n,
                        _ => break,
                    };
                    processed += 1;
                    let pkt = self.io_buf[..len].to_vec();
                    if classify_ip_routing_control(&pkt).is_some() {
                        self.routing_control_packets =
                            self.routing_control_packets.saturating_add(1);
                    }
                    if let Some(router) = self.l3_router.as_mut()
                        && let EgressRouteAction::ToPeer { peer } =
                            router.route_from_host(vrf_id, &pkt)
                        && let Some(tx) = self.clients.get(&peer)
                    {
                        let _ = tx.try_send(pkt);
                    }
                }
            }
        }

        // 4. Poll dedicated per-peer OS TAP/TUN devices (`L2PerPeerTap` / `L3PerPeerTun`).
        if !self.per_peer_devices.is_empty() {
            self.scratch_peer_ids.clear();
            self.scratch_peer_ids
                .extend(self.per_peer_devices.keys().copied());
            for idx in 0..self.scratch_peer_ids.len() {
                let peer_id = self.scratch_peer_ids[idx];
                while processed < budget {
                    let len = match self
                        .per_peer_devices
                        .get_mut(&peer_id)
                        .map(|dev| dev.receive(&mut self.io_buf))
                    {
                        Some(Ok(Some(n))) => n,
                        _ => break,
                    };
                    processed += 1;
                    let pkt = self.io_buf[..len].to_vec();
                    if self.mode == HubFabricMode::L3PerPeerTun
                        && classify_ip_routing_control(&pkt).is_some()
                    {
                        self.routing_control_packets =
                            self.routing_control_packets.saturating_add(1);
                    }
                    if let Some(tx) = self.clients.get(&peer_id) {
                        let _ = tx.try_send(pkt);
                    }
                }
            }
        }

        processed
    }

    fn emit_l2_delivery(&mut self, port: SwitchPort, vni: Option<Vni>, frame: Vec<u8>) {
        match port {
            SwitchPort::Client(id) => {
                if let Some(tx) = self.clients.get(&HubPeerId(id)) {
                    let _ = tx.try_send(frame);
                }
            }
            SwitchPort::HostTap(domain) => {
                if let Some(dev) = self.host_taps.get_mut(&domain) {
                    let _ = dev.transmit(&frame);
                }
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
            fdb: self
                .l2_switch
                .as_ref()
                .map(|s| s.fdb_snapshot())
                .unwrap_or_default(),
        }
    }
}
