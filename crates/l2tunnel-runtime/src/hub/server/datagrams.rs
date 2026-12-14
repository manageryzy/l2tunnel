//! Established datagrams are routed by the listening socket without locking
//! the session table. Only an authenticated lane registration binds a worker.

use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum DatagramId {
    Cid(u64),
    Ssrc(u32),
    OpenVpn(u32),
}

type Datagram = (SocketAddr, Vec<u8>);

struct Worker {
    tx: mpsc::Sender<Datagram>,
    cancel: watch::Receiver<bool>,
}

impl Worker {
    fn live(&self) -> bool {
        // The registry publishes only cancellation. Closure also retires
        // the route, even when the old receiver task has not run yet.
        matches!(self.cancel.has_changed(), Ok(false)) && !self.tx.is_closed()
    }
}

#[derive(Default)]
pub(super) struct DatagramRoutes {
    active: HashMap<DatagramId, Worker>,
}

impl DatagramRoutes {
    pub(super) fn bind(
        &mut self,
        ids: impl IntoIterator<Item = DatagramId>,
        cancel: &watch::Receiver<bool>,
        capacity: usize,
    ) -> mpsc::Receiver<Datagram> {
        // Replacement can arrive on another listener. Prune on registration
        // so the index is bounded by live lanes, independent of peer churn.
        self.active.retain(|_, worker| worker.live());
        let (tx, rx) = mpsc::channel(capacity);
        for id in ids {
            self.active.insert(
                id,
                Worker {
                    tx: tx.clone(),
                    cancel: cancel.clone(),
                },
            );
        }
        rx
    }

    pub(super) fn forward(
        &self,
        id: DatagramId,
        source: SocketAddr,
        payload: &[u8],
        stats: &HubUdpStats,
    ) {
        let Some(worker) = self.active.get(&id).filter(|w| w.live()) else {
            stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Do not copy an encrypted datagram destined for a full worker.
        // Failure here is local to this peer and never blocks the listener.
        match worker.tx.try_reserve() {
            Ok(slot) => slot.send((source, payload.to_vec())),
            Err(mpsc::error::TrySendError::Full(())) => {
                stats.rx_worker_queue_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    // The session table checks full SSRCs. The OpenVPN data header only
    // carries 24 bits, so choose an unused projection before signing M2.
    pub(super) fn openvpn_ssrc(
        &self,
        mut candidate: impl FnMut() -> io::Result<[u8; 4]>,
        pending: impl Fn(u32) -> bool,
    ) -> io::Result<(SessionSsrc, u32)> {
        for _ in 0..8 {
            let ssrc = SessionSsrc(u32::from_be_bytes(candidate()?).max(1));
            let pid = openvpn_carrier::ovpn_peer_id24(ssrc.0);
            if !self
                .active
                .get(&DatagramId::OpenVpn(pid))
                .is_some_and(Worker::live)
                && !pending(pid)
            {
                return Ok((ssrc, pid));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no unused OpenVPN peer ID in 8 draws",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DatagramId::{Cid, OpenVpn, Ssrc};

    #[test]
    fn plain_replacement_cannot_erase_a_neighbor_with_same_low_bits() -> io::Result<()> {
        let addr = "127.0.0.1:8100".parse().map_err(io::Error::other)?;
        let mut routes = DatagramRoutes::default();
        let stats = HubUdpStats::default();
        let (_alice, a) = watch::channel(false);
        let (bob, b) = watch::channel(false);
        let (_next, c) = watch::channel(false);
        let mut alice = routes.bind([OpenVpn(0x12_3456)], &a, 1);
        let mut old = routes.bind([Cid(78), Ssrc(0x2212_3456)], &b, 1);
        routes.forward(Cid(78), addr, b"first", &stats);
        routes.forward(Ssrc(0x2212_3456), addr, b"full", &stats);
        assert_eq!(stats.snapshot().rx_worker_queue_full, 1);
        assert_eq!(stats.snapshot().rx_unknown_session, 0);
        routes.forward(OpenVpn(0x12_3456), addr, b"alice", &stats);
        assert_eq!(old.try_recv().ok(), Some((addr, b"first".to_vec())));
        assert_eq!(alice.try_recv().ok(), Some((addr, b"alice".to_vec())));
        bob.send(true).map_err(io::Error::other)?;
        routes.forward(Cid(78), addr, b"retired", &stats);
        let mut new = routes.bind([Cid(79), Ssrc(0x2212_3456)], &c, 1);
        routes.forward(Cid(78), addr, b"retired", &stats);
        routes.forward(Ssrc(0x2212_3456), addr, b"successor", &stats);
        routes.forward(OpenVpn(0x12_3456), addr, b"still here", &stats);
        assert!(old.is_closed());
        assert!(old.is_empty());
        assert_eq!(stats.snapshot().rx_unknown_session, 2);
        assert_eq!(new.try_recv().ok(), Some((addr, b"successor".to_vec())));
        assert_eq!(alice.try_recv().ok(), Some((addr, b"still here".to_vec())));
        assert_eq!(routes.active.len(), 3);
        drop(new);
        routes.forward(Cid(79), addr, b"closed", &stats);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.rx_unknown_session, 3);
        assert_eq!(snapshot.rx_worker_queue_full, 1);
        assert_eq!(snapshot.rx_forwarded_to_fabric, 0);
        Ok(())
    }

    #[test]
    fn openvpn_retries_active_and_pending_collisions_and_stops_at_limit() -> io::Result<()> {
        let mut routes = DatagramRoutes::default();
        let (_owner, cancel) = watch::channel(false);
        let rx = routes.bind([OpenVpn(1)], &cancel, 1);
        let mut candidates = [0x1100_0000u32, 0x2200_0001, 0x3300_0002, 0x4400_0003].into_iter();
        assert_eq!(
            routes.openvpn_ssrc(
                || candidates
                    .next()
                    .map(u32::to_be_bytes)
                    .ok_or_else(|| io::Error::other("no candidate")),
                |id| id == 2,
            )?,
            (SessionSsrc(0x4400_0003), 3)
        );
        let mut draws = 0;
        let exhausted = routes.openvpn_ssrc(
            || {
                draws += 1;
                Ok(1u32.to_be_bytes())
            },
            |_| false,
        );
        assert_eq!(draws, 8);
        assert_eq!(
            exhausted.err().map(|e| e.kind()),
            Some(io::ErrorKind::AddrInUse)
        );
        drop(rx);
        assert_eq!(
            routes.openvpn_ssrc(|| Ok(1u32.to_be_bytes()), |_| false)?.1,
            1
        );
        Ok(())
    }
}
