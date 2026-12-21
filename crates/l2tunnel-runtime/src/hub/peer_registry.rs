//! The fabric owner serializes registration, revocation and generation-scoped
//! cleanup. A listener may confirm a handshake only after successful attachment.

use super::*;
use std::sync::{OnceLock, Weak};
use tokio::sync::oneshot;

#[derive(Clone, Copy)]
pub(crate) struct LaneKey {
    pub(super) peer_id: HubPeerId,
    pub(super) lane_id: HubLaneId,
    pub(super) generation: u64,
}

impl From<ActiveSession> for LaneKey {
    fn from(s: ActiveSession) -> Self {
        Self {
            peer_id: s.peer_id,
            lane_id: s.lane_id,
            generation: s.generation,
        }
    }
}

pub(super) struct LaneEndpoint {
    pub cid: SessionCid,
    pub ssrc: SessionSsrc,
    pub carrier: ActiveCarrier,
    pub remote_addr: SocketAddr,
    pub now_micros: u64,
}

pub(crate) struct LaneRequest {
    endpoint: LaneEndpoint,
    lease: PeerLease,
    role: HubLaneRole,
    link: session_pipeline::PeerLink,
    channel: HubLaneTransportChannel,
    sender: Option<FabricPortSender>,
    telemetry: SharedPeerTelemetry,
    ready: oneshot::Sender<io::Result<RegisteredLane>>,
}

pub(super) struct RegisteredLane {
    pub guard: LaneGuard,
    pub cancel_rx: watch::Receiver<bool>,
    pub telemetry: SharedPeerTelemetry,
}

// Reserve exactly one cleanup command before activation. Dropping the setup
// future, a lost reply, a failed confirmation write and worker termination all
// follow the same path even when the data inbox is full.
pub(super) struct LaneGuard {
    pub key: LaneKey,
    cleanup: Option<mpsc::OwnedPermit<FabricCommand>>,
    confirmed: Arc<OnceLock<Connections>>,
}

// While a handshake is provisional the cell is empty. The guard owns the
// publication, so even a delayed cleanup cannot keep a dead lane counted.
enum Connections {
    Single,
    Bundle(crate::bundle::Monitor),
}

impl LaneGuard {
    pub fn confirmed(&self, bundle: Option<crate::bundle::Monitor>) {
        self.confirmed
            .get_or_init(|| bundle.map_or(Connections::Single, Connections::Bundle));
    }
}

impl Drop for LaneGuard {
    fn drop(&mut self) {
        if let Some(permit) = self.cleanup.take() {
            permit.send(FabricCommand::FinishLane(self.key));
        }
    }
}

pub(super) async fn register_lane(
    tx: &mpsc::Sender<FabricCommand>,
    lease: PeerLease,
    pipeline: &mut HubSessionPipeline,
    endpoint: LaneEndpoint,
) -> io::Result<(VirtualPort, RegisteredLane)> {
    let (vport, sender) = VirtualPort::for_peer(pipeline.layer(), lease.quotas)?;
    let role = pipeline.lane_role();
    let (ready, reply) = oneshot::channel();
    let request = LaneRequest {
        channel: HubLaneTransportChannel::for_negotiated(
            endpoint.carrier,
            pipeline.negotiated().as_ref(),
        ),
        endpoint,
        lease,
        role,
        link: pipeline.pair_link(),
        sender: role.carries_downlink_data().then_some(sender),
        telemetry: SharedPeerTelemetry::for_port(pipeline, &vport),
        ready,
    };
    tx.send(FabricCommand::AttachClientLane(Box::new(request)))
        .await
        .map_err(|_| io::Error::other("hub fabric task stopped"))?;
    let lane = reply
        .await
        .map_err(|_| io::Error::other("hub attachment reply dropped"))??;
    Ok((vport, lane))
}

struct ActiveLane {
    link: session_pipeline::PeerLink,
    generation: u64,
    cancel: watch::Sender<bool>,
    telemetry: SharedPeerTelemetry,
    confirmed: Weak<OnceLock<Connections>>,
}

impl ActiveLane {
    fn connections(&self) -> usize {
        let Some(confirmed) = self.confirmed.upgrade() else {
            return 0;
        };
        if self.telemetry.termination().is_some() {
            return 0;
        }
        match confirmed.get() {
            None => 0,
            Some(Connections::Single) => 1,
            Some(Connections::Bundle(monitor)) => monitor.slots().len(),
        }
    }
}

impl Drop for ActiveLane {
    fn drop(&mut self) {
        self.link.disconnect();
    }
}

pub(crate) struct LaneSnapshot {
    pub(super) connections: usize,
    pub(super) active_sessions: Vec<ActiveSession>,
    pub(super) peer_bindings: BTreeMap<HubPeerId, HubPeerBindingSnapshot>,
    pub(super) peer_metrics: BTreeMap<HubPeerId, HubPeerMetrics>,
    pub(super) swift_lanes:
        BTreeMap<(HubPeerId, HubLaneId, u64), l2tunnel_swift::SenderObservation>,
    pub(super) quic_lanes: BTreeMap<(HubPeerId, HubLaneId, u64), QuicLaneSample>,
}

pub(super) struct LaneRegistry {
    sessions: Arc<Mutex<SessionTable>>,
    registry: SharedRegistry,
    inbox: mpsc::WeakSender<FabricCommand>,
    active: BTreeMap<(HubPeerId, HubLaneId), ActiveLane>,
}

impl LaneRegistry {
    pub fn new(
        sessions: &Arc<Mutex<SessionTable>>,
        registry: &SharedRegistry,
        inbox: &mpsc::Sender<FabricCommand>,
    ) -> Self {
        Self {
            sessions: Arc::clone(sessions),
            registry: Arc::clone(registry),
            inbox: inbox.downgrade(),
            active: BTreeMap::new(),
        }
    }

    pub fn is_current(&self, key: LaneKey) -> bool {
        self.active
            .get(&(key.peer_id, key.lane_id))
            .is_some_and(|lane| lane.generation == key.generation)
    }

    pub fn snapshot(&self) -> io::Result<LaneSnapshot> {
        let (active_sessions, peer_bindings) = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| io::Error::other("session lock poisoned"))?;
            (sessions.iter().collect(), sessions.all_peer_bindings())
        };
        let mut peer_metrics = BTreeMap::new();
        let mut swift_lanes = BTreeMap::new();
        let mut quic_lanes = BTreeMap::new();
        let mut connections = 0usize;
        for (&(id, lane_id), lane) in &self.active {
            connections = connections.saturating_add(lane.connections());
            let (m, quic, swift) = lane.telemetry.snapshot();
            if let Some(sample) = swift {
                swift_lanes.insert((id, lane_id, lane.generation), sample);
            }
            if let Some(sample) = quic {
                quic_lanes.insert((id, lane_id, lane.generation), sample);
            }
            peer_metrics
                .entry(id)
                .and_modify(|cur| *cur = merge_lane_metrics(*cur, m))
                .or_insert(m);
        }
        Ok(LaneSnapshot {
            connections,
            active_sessions,
            peer_bindings,
            peer_metrics,
            swift_lanes,
            quic_lanes,
        })
    }

    pub fn attach(&mut self, fabric: &mut HubFabric, request: LaneRequest) {
        let LaneRequest {
            endpoint,
            lease,
            role,
            link,
            channel,
            sender,
            telemetry,
            ready,
        } = request;
        if ready.is_closed() {
            return;
        }
        let result = (|| {
            let cleanup = self
                .inbox
                .upgrade()
                .ok_or_else(|| io::Error::other("hub fabric stopped"))?
                .try_reserve_owned()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "no slot for lane cleanup")
                })?;
            let registry = self
                .registry
                .read()
                .map_err(|_| io::Error::other("registry poisoned"))?;
            let id = lease.id;
            let record = registry.current(lease).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "peer changed during setup")
            })?;
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| io::Error::other("session lock poisoned"))?;
            let (session, displaced) = sessions
                .activate_lane(
                    id,
                    role,
                    endpoint.cid,
                    endpoint.ssrc,
                    endpoint.carrier,
                    channel,
                    endpoint.remote_addr,
                    endpoint.now_micros,
                )
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            for old in &displaced {
                let key = (old.peer_id, old.lane_id);
                if let Some(lane) = self.active.remove(&key) {
                    let _ = lane.cancel.send(true);
                }
            }
            let companion = sessions.peer_lanes(id).len() > 1;
            if let Err(error) = fabric.attach_client_lane(record, role, sender, companion) {
                sessions.remove_lane(id, session.lane_id, session.generation);
                if !companion {
                    fabric.detach_client(id);
                }
                return Err(error);
            }
            let (cancel, cancel_rx) = watch::channel(false);
            if companion && role.is_paired() {
                let other = if session.lane_id == HubLaneId::PRIMARY {
                    HubLaneId::SECONDARY
                } else {
                    HubLaneId::PRIMARY
                };
                if let Some(sibling) = self.active.get(&(id, other)) {
                    sibling.link.bind(&link);
                }
            }
            let confirmed = Arc::new(OnceLock::new());
            self.active.insert(
                (id, session.lane_id),
                ActiveLane {
                    link,
                    generation: session.generation,
                    cancel,
                    telemetry: telemetry.clone(),
                    confirmed: Arc::downgrade(&confirmed),
                },
            );
            Ok(RegisteredLane {
                guard: LaneGuard {
                    key: session.into(),
                    cleanup: Some(cleanup),
                    confirmed,
                },
                cancel_rx,
                telemetry,
            })
        })();
        let _ = ready.send(result);
    }

    pub fn finish(&mut self, fabric: &mut HubFabric, key: LaneKey) {
        if !self.is_current(key) {
            return;
        }
        let LaneKey {
            peer_id,
            lane_id,
            generation,
        } = key;
        self.active.remove(&(peer_id, lane_id));
        if let Ok(mut sessions) = self.sessions.lock() {
            let (_, remaining) = sessions.remove_lane(peer_id, lane_id, generation);
            if !remaining {
                fabric.detach_client(peer_id);
            } else if lane_id == HubLaneId::SECONDARY {
                fabric.detach_client_downlink(peer_id);
            }
        }
    }

    // Membership removal and lane cleanup share a fabric turn. No later
    // admission can attach between the two and be kicked by an old request.
    pub fn revoke(&mut self, fabric: &mut HubFabric, id: HubPeerId) -> io::Result<bool> {
        let existed = self
            .registry
            .write()
            .map_err(|_| io::Error::other("registry poisoned"))?
            .revoke(id)?;
        self.kick(fabric, id)?;
        Ok(existed)
    }

    pub fn kick(&mut self, fabric: &mut HubFabric, id: HubPeerId) -> io::Result<bool> {
        let removed = self
            .sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?
            .remove_all_peer_lanes(id);
        for session in &removed {
            let key = (id, session.lane_id);
            if let Some(lane) = self.active.remove(&key) {
                let _ = lane.cancel.send(true);
            }
        }
        fabric.detach_client(id);
        Ok(!removed.is_empty())
    }
}
