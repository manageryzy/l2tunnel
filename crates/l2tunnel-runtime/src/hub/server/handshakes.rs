//! Bounded handshake state for each UDP wire format. Replay the original
//! carrier bytes without re-encoding or activating a second session.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Request {
    id: [u8; 16],
    pub source: SocketAddr,
    pub digest: [u8; 32],
}

impl Request {
    pub fn session(self) -> SessionId {
        SessionId(self.id)
    }

    pub fn response(self, tag: u8, payload: &[u8]) -> Vec<u8> {
        transcript::datagram(self.session(), tag, payload)
    }

    pub fn new(id: [u8; 16], source: SocketAddr, payload: &[u8]) -> Self {
        Self {
            id,
            source,
            digest: policy_digest_from_metadata(payload),
        }
    }
}

struct Cached<T> {
    request: Request,
    wire: Vec<u8>,
    created: Instant,
    state: T,
}

enum Stage {
    M2,
    Confirmation,
}

impl Stage {
    async fn send(
        &self,
        socket: &UdpSocket,
        stats: &HubUdpStats,
        source: SocketAddr,
        wire: &[u8],
        replay: bool,
    ) {
        if socket.send_to(wire, source).await.is_err() {
            stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (sent, repeated) = match self {
            Self::M2 => (&stats.m2_sent, &stats.m1_replayed),
            Self::Confirmation => (&stats.s_conf_sent, &stats.s_conf_replayed),
        };
        sent.fetch_add(1, Ordering::Relaxed);
        if replay {
            repeated.fetch_add(1, Ordering::Relaxed);
        }
        HubUdpStats::observe_max(&stats.tx_max_datagram_bytes, wire.len());
    }
}

pub(super) struct Handshakes<'a, T> {
    pending: BTreeMap<[u8; 16], Cached<T>>,
    completed: BTreeMap<[u8; 16], Cached<LaneKey>>,
    socket: &'a UdpSocket,
    stats: &'a HubUdpStats,
    sessions: &'a Mutex<SessionTable>,
    timeout: Duration,
}

impl<'a, T> Handshakes<'a, T> {
    pub fn new(
        socket: &'a UdpSocket,
        stats: &'a HubUdpStats,
        sessions: &'a Mutex<SessionTable>,
        timeout: Duration,
    ) -> Self {
        Self {
            pending: BTreeMap::new(),
            completed: BTreeMap::new(),
            socket,
            stats,
            sessions,
            timeout,
        }
    }

    pub fn pending(&self) -> impl Iterator<Item = &T> {
        self.pending.values().map(|entry| &entry.state)
    }

    pub fn expire(&mut self, now: Instant) {
        let before = self.pending.len();
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.created) < self.timeout);
        self.completed
            .retain(|_, c| now.saturating_duration_since(c.created) < self.timeout);
        let expired = before - self.pending.len();
        if expired != 0 {
            self.stats
                .handshakes_expired
                .fetch_add(expired as u64, Ordering::Relaxed);
        }
    }

    // Called sequentially by the listener. The only insertion follows an
    // admitted request and precedes processing the next datagram.
    pub async fn begin(&mut self, req: Request) -> bool {
        self.expire(Instant::now());
        self.stats.m1_received.fetch_add(1, Ordering::Relaxed);
        if let Some(entry) = self.pending.get(&req.id) {
            if entry.request == req {
                Stage::M2
                    .send(self.socket, self.stats, req.source, &entry.wire, true)
                    .await;
                return false;
            }
        } else if !self.completed.contains_key(&req.id)
            && self.pending.len() < MAX_PENDING_HANDSHAKES_TOTAL
            && self
                .pending
                .values()
                .filter(|p| p.request.source.ip() == req.source.ip())
                .count()
                < MAX_PENDING_HANDSHAKES_PER_IP
        {
            return true;
        }
        self.stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
        false
    }

    pub async fn respond(&mut self, request: Request, wire: Vec<u8>, state: T) {
        let created = Instant::now();
        Stage::M2
            .send(self.socket, self.stats, request.source, &wire, false)
            .await;
        self.pending.insert(
            request.id,
            Cached {
                request,
                wire,
                created,
                state,
            },
        );
    }

    pub async fn confirm(&mut self, req: Request) -> Option<(T, Instant)> {
        self.expire(Instant::now());
        self.stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
        if let Some(done) = self.completed.get(&req.id) {
            let key = done.state;
            if done.request == req
                && self.sessions.lock().ok().is_some_and(|sessions| {
                    sessions
                        .get_peer_lane(key.peer_id, key.lane_id)
                        .is_some_and(|s| s.generation == key.generation)
                })
            {
                Stage::Confirmation
                    .send(self.socket, self.stats, req.source, &done.wire, true)
                    .await;
                return None;
            }
        } else if let Some(entry) = self.pending.remove(&req.id) {
            // Only the responder's cryptographic confirmation may authorize
            // a new session. Its caller still verifies the entire message.
            return Some((entry.state, entry.created));
        }
        self.stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
        None
    }

    // A delayed C_CONF from an abandoned attempt must not replace its
    // successor. Preserve newer handshakes and the other lane of a pair.
    pub fn retire_older(&mut self, created: Instant, same_lane: impl Fn(&T) -> bool) {
        self.pending
            .retain(|_, p| p.created >= created || !same_lane(&p.state));
    }

    pub async fn complete(&mut self, request: Request, wire: Vec<u8>, state: LaneKey) {
        let created = Instant::now();
        self.completed
            .retain(|_, c| (c.state.peer_id, c.state.lane_id) != (state.peer_id, state.lane_id));
        if self.completed.len() >= MAX_PENDING_HANDSHAKES_TOTAL
            && let Some(oldest) = self
                .completed
                .iter()
                .min_by_key(|(_, v)| v.created)
                .map(|(id, _)| *id)
        {
            self.completed.remove(&oldest);
        }
        Stage::Confirmation
            .send(self.socket, self.stats, request.source, &wire, false)
            .await;
        self.completed.insert(
            request.id,
            Cached {
                request,
                wire,
                created,
                state,
            },
        );
    }
}

#[cfg(test)]
mod tests;
