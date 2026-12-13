//! The fabric owner serializes registration, revocation and generation-scoped
//! cleanup. A listener may confirm a handshake only after successful attachment.

use super::*;
use tokio::sync::oneshot;

pub(crate) type SharedRegistry = Arc<RwLock<PeerRegistry>>;
pub(crate) type SharedPeerPsks = Arc<RwLock<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>>;
pub(crate) type SharedAllowlist = Arc<RwLock<Arc<MemberAllowlist>>>;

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
    record: PeerRecord,
    role: HubLaneRole,
    channel: HubLaneTransportChannel,
    sender: Option<FabricPortSender>,
    telemetry: SharedPeerTelemetry,
    ready: oneshot::Sender<io::Result<RegisteredLane>>,
}

pub(super) struct RegisteredLane {
    pub guard: LaneGuard,
    pub displaced: Vec<ActiveSession>,
    pub cancel_rx: watch::Receiver<bool>,
    pub telemetry: SharedPeerTelemetry,
}

// Reserve exactly one cleanup command before activation. Dropping the setup
// future, a lost reply, a failed confirmation write and worker termination all
// follow the same path even when the data inbox is full.
pub(super) struct LaneGuard {
    pub key: LaneKey,
    cleanup: Option<mpsc::OwnedPermit<FabricCommand>>,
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
    record: PeerRecord,
    pipeline: &mut HubSessionPipeline,
    endpoint: LaneEndpoint,
) -> io::Result<(VirtualPort, RegisteredLane)> {
    let (vport, sender) = VirtualPort::for_peer(pipeline.layer(), record.quotas)?;
    let role = pipeline.lane_role();
    let (ready, reply) = oneshot::channel();
    let request = LaneRequest {
        channel: HubLaneTransportChannel::for_negotiated(
            endpoint.carrier,
            pipeline.negotiated().as_ref(),
        ),
        endpoint,
        record,
        role,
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
    generation: u64,
    cancel: watch::Sender<bool>,
    telemetry: SharedPeerTelemetry,
}

pub(crate) struct LaneSnapshot {
    pub(super) active_sessions: Vec<ActiveSession>,
    pub(super) peer_bindings: BTreeMap<HubPeerId, HubPeerBindingSnapshot>,
    pub(super) peer_metrics: BTreeMap<HubPeerId, HubPeerMetrics>,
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
        for (&(id, _), lane) in &self.active {
            let m = lane.telemetry.metrics();
            peer_metrics
                .entry(id)
                .and_modify(|cur| *cur = merge_lane_metrics(*cur, m))
                .or_insert(m);
        }
        Ok(LaneSnapshot {
            active_sessions,
            peer_bindings,
            peer_metrics,
        })
    }

    pub fn attach(&mut self, fabric: &mut HubFabric, request: LaneRequest) {
        let LaneRequest {
            endpoint,
            record,
            role,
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
            let id = record.id;
            if registry.get(id) != Some(&record) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer changed during setup",
                ));
            }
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
            if let Err(error) = fabric.attach_client_lane(&record, role, sender, companion) {
                sessions.remove_lane(id, session.lane_id, session.generation);
                if !companion {
                    fabric.detach_client(id);
                }
                return Err(error);
            }
            let (cancel, cancel_rx) = watch::channel(false);
            self.active.insert(
                (id, session.lane_id),
                ActiveLane {
                    generation: session.generation,
                    cancel,
                    telemetry: telemetry.clone(),
                },
            );
            Ok(RegisteredLane {
                guard: LaneGuard {
                    key: session.into(),
                    cleanup: Some(cleanup),
                },
                displaced,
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

pub(super) fn rebuild_allowlist(registry: &PeerRegistry) -> io::Result<Arc<MemberAllowlist>> {
    let members: Vec<MemberPublicKey> = registry.iter().map(|p| p.member_key).collect();
    if members.is_empty() {
        // Keep a dummy zero allowlist if the last peer was revoked; lookups still fail closed.
        return Ok(Arc::new(
            MemberAllowlist::new(&[MemberPublicKey([0u8; 32])])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?,
        ));
    }
    Ok(Arc::new(MemberAllowlist::new(&members).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
    })?))
}
