//! Generation-scoped lane registration, cancellation and removal.

use super::*;

pub(crate) type PeerCancelMap =
    Arc<Mutex<BTreeMap<(HubPeerId, HubLaneId), (u64, watch::Sender<bool>)>>>;
pub(crate) type PeerTelemetryMap =
    Arc<Mutex<BTreeMap<(HubPeerId, HubLaneId), (u64, SharedPeerTelemetry)>>>;
pub(crate) type SharedRegistry = Arc<RwLock<PeerRegistry>>;
pub(crate) type SharedPeerPsks = Arc<RwLock<BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>>>;
pub(crate) type SharedAllowlist = Arc<RwLock<Arc<MemberAllowlist>>>;

pub(crate) fn register_peer_telemetry_lane(
    map: &PeerTelemetryMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
    telemetry: SharedPeerTelemetry,
    displaced: &[ActiveSession],
) {
    if let Ok(mut guard) = map.lock() {
        for old in displaced {
            if guard
                .get(&(old.peer_id, old.lane_id))
                .is_some_and(|(g, _)| *g == old.generation)
            {
                guard.remove(&(old.peer_id, old.lane_id));
            }
        }
        guard.insert((peer_id, lane_id), (generation, telemetry));
    }
}

fn clear_peer_telemetry_if_gen(
    map: &PeerTelemetryMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    if let Ok(mut guard) = map.lock()
        && guard
            .get(&(peer_id, lane_id))
            .is_some_and(|(gen_id, _)| *gen_id == generation)
    {
        guard.remove(&(peer_id, lane_id));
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

pub(crate) fn register_peer_cancel_lane(
    cancels: &PeerCancelMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
    displaced: &[ActiveSession],
) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    if let Ok(mut guard) = cancels.lock() {
        for old in displaced {
            if let Some((gen_id, old_tx)) = guard.get(&(old.peer_id, old.lane_id))
                && *gen_id == old.generation
            {
                let _ = old_tx.send(true);
                guard.remove(&(old.peer_id, old.lane_id));
            }
        }
        if let Some((_, old_tx)) = guard.insert((peer_id, lane_id), (generation, tx)) {
            let _ = old_tx.send(true);
        }
    }
    rx
}

pub(super) fn cancel_peer(cancels: &PeerCancelMap, peer_id: HubPeerId) {
    if let Ok(mut guard) = cancels.lock() {
        for lane_id in [HubLaneId::PRIMARY, HubLaneId::SECONDARY] {
            if let Some((_, tx)) = guard.remove(&(peer_id, lane_id)) {
                let _ = tx.send(true);
            }
        }
    }
}

fn clear_peer_cancel_if_gen(
    cancels: &PeerCancelMap,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    if let Ok(mut guard) = cancels.lock()
        && guard
            .get(&(peer_id, lane_id))
            .is_some_and(|(gen_id, _)| *gen_id == generation)
    {
        guard.remove(&(peer_id, lane_id));
    }
}

pub(crate) async fn finish_server_lane_cleanup(
    sessions: &Arc<Mutex<SessionTable>>,
    peer_cancels: &PeerCancelMap,
    peer_telemetry: &PeerTelemetryMap,
    fabric_tx: &mpsc::Sender<FabricCommand>,
    peer_id: HubPeerId,
    lane_id: HubLaneId,
    generation: u64,
) {
    clear_peer_cancel_if_gen(peer_cancels, peer_id, lane_id, generation);
    clear_peer_telemetry_if_gen(peer_telemetry, peer_id, lane_id, generation);
    let cleanup = sessions
        .lock()
        .ok()
        .map(|mut guard| guard.remove_lane(peer_id, lane_id, generation));
    if let Some((Some(_removed), remaining)) = cleanup {
        if !remaining {
            let _ = fabric_tx
                .send(FabricCommand::DetachClient { peer_id })
                .await;
        } else if lane_id == HubLaneId::SECONDARY {
            let _ = fabric_tx
                .send(FabricCommand::DetachClientDownlink { peer_id })
                .await;
        }
    }
}
