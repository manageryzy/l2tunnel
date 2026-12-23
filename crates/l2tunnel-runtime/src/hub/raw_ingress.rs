//! Client-local RawPacket ingress observations. Neither the timestamps nor the
//! counters participate in record processing or travel over the wire.

use super::VirtualPort;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// One host packet, optionally stamped at admission to the client ingress FIFO.
/// Other users of the packet session can continue to submit plain byte vectors.
pub(super) struct RawSessionPacket {
    pub(super) bytes: Vec<u8>,
    pub(super) admitted: Option<Instant>,
}

impl From<Vec<u8>> for RawSessionPacket {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            admitted: None,
        }
    }
}

/// Raw socket observations for one client connection, starting at the packet phase.
/// The socket may also receive unrelated TCP traffic addressed to this machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawSocketStats {
    /// Additional kernel address filter on the dedicated client socket.
    pub address_bound: bool,
    /// Successful socket reads in the packet phase, including unrelated traffic.
    pub received: u64,
    /// Socket read errors other than WouldBlock.
    pub errors: u64,
    /// Malformed IPv4 or TCP headers.
    pub malformed: u64,
    /// Valid headers for another endpoint pair.
    pub unmatched: u64,
    /// Matched packets without a payload, including bare ACKs.
    pub empty: u64,
    /// Packets accepted by the client FIFO.
    pub enqueued: u64,
    /// Queue capacity exhausted, including any non-dropping waits.
    pub full: u64,
    /// Total time waiting for a free FIFO slot.
    pub full_wait_us: u64,
    /// Longest wait for a free FIFO slot.
    pub max_full_wait_us: u64,
    /// Packets rejected because the session ended (including shutdown).
    pub closed: u64,
    /// Largest observed number of occupied FIFO slots.
    pub peak_depth: usize,
}

/// Packet-session observations for one RawPacket client connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawDrainStats {
    /// All packets removed from the FIFO.
    pub dequeued: u64,
    /// Empty TCP payloads, including bare ACKs, removed from the FIFO.
    pub empty: u64,
    /// Unexpectedly invalid headers or tuple after dequeue.
    pub invalid: u64,
    /// Non-empty records with invalid cover framing.
    pub invalid_cover: u64,
    /// Failed record opens, including replay rejections.
    pub open_failed: u64,
    /// Successfully opened records offered to the packet pipeline.
    pub opened: u64,
    /// Inner packets decoded by the pipeline before virtual port admission.
    pub decoded: u64,
    /// Inner packets accepted by the virtual port.
    pub accepted: u64,
    /// Inner packets dropped because the virtual port had no capacity.
    pub port_full: u64,
    /// Maximum sampled decoded-packet backlog at the virtual port.
    pub port_peak: usize,
    /// Turns voluntarily given to the client device under pressure.
    pub port_yields: u64,
    /// Times the device had less space than the next handoff chunk.
    pub port_waits: u64,
    /// Delivery turns that exhausted their one-millisecond wait budget.
    pub port_timeouts: u64,
    /// Longest observed wait for port capacity, including scheduler delay.
    pub max_port_wait_us: u64,
    /// Suspend further waits after a timeout until the port drains below half.
    pub port_stalled: bool,
    /// Largest delay between FIFO admission and removal.
    pub max_wait_us: u64,
    /// Queue residence histogram. Bucket i covers [2^i, 2^(i+1)) microseconds,
    /// with zero in bucket zero and all larger values in the last bucket.
    pub wait_us_log2: [u64; 24],
    /// Longest gap between drains when the previous drain left queued work.
    pub max_backlogged_gap_us: u64,
}

impl RawDrainStats {
    // A single recovered symbol can unblock a large in-order prefix. Hand
    // it off in chunks no larger than the native client's write budget.
    // Allow one shared deadline per turn, only on imminent overflow. After
    // a timeout, do not wait again until the device drains. Keep the
    // existing accounting and never retry an already submitted packet.
    pub(super) async fn deliver(
        &mut self,
        port: &VirtualPort,
        packets: &mut Vec<Vec<u8>>,
        submit: &mut impl FnMut(Vec<u8>),
    ) {
        const CHUNK: usize = 64;
        const BUDGET: std::time::Duration = std::time::Duration::from_millis(1);
        let mut deadline = None;
        self.decoded = self.decoded.saturating_add(packets.len() as u64);
        let mut batch = packets.drain(..);
        while !batch.as_slice().is_empty() {
            let (depth, limit) = port.ingress_occupancy();
            self.port_peak = self.port_peak.max(depth);
            let take = CHUNK.min(limit.div_ceil(2)).min(batch.len());
            if depth < limit.div_ceil(2) {
                self.port_stalled = false;
            } else {
                self.port_yields = self.port_yields.saturating_add(1);
                tokio::task::yield_now().await;
                if !self.port_stalled && port.ingress_occupancy().0 > limit - take {
                    self.port_waits = self.port_waits.saturating_add(1);
                    let start = tokio::time::Instant::now();
                    let end = *deadline.get_or_insert(start + BUDGET);
                    if start >= end
                        || tokio::time::timeout_at(end, port.wait_for_ingress(take))
                            .await
                            .is_err()
                    {
                        self.port_timeouts = self.port_timeouts.saturating_add(1);
                        self.port_stalled = true;
                    }
                    self.max_port_wait_us = self
                        .max_port_wait_us
                        .max(elapsed_us(Instant::now(), start.into_std()));
                }
            }
            for pkt in batch.by_ref().take(take) {
                submit(pkt);
            }
        }
        self.port_peak = self.port_peak.max(port.ingress_occupancy().0);
        let counts = port.stats();
        self.accepted = counts.rx_from_client_packets;
        self.port_full = counts.dropped_ingress_full;
    }

    pub(super) fn remove(&mut self, now: Instant, admitted: Instant) {
        self.dequeued = self.dequeued.saturating_add(1);
        let wait = elapsed_us(now, admitted);
        self.max_wait_us = self.max_wait_us.max(wait);
        let slot = (wait.max(1).ilog2() as usize).min(self.wait_us_log2.len() - 1);
        self.wait_us_log2[slot] = self.wait_us_log2[slot].saturating_add(1);
    }
}

pub(super) fn elapsed_us(now: Instant, start: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(start).as_micros()).unwrap_or(u64::MAX)
}

/// Each task publishes its cumulative copy at batch boundaries. A concurrent
/// read can see a partially drained FIFO. Compare settled deltas per connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawIngressSnapshot {
    /// Producer counters.
    pub socket: RawSocketStats,
    /// Consumer counters.
    pub drain: RawDrainStats,
}

#[derive(Clone, Default)]
pub(super) struct RawIngress(Arc<Mutex<RawIngressSnapshot>>);

impl RawIngress {
    pub(super) fn snapshot(&self) -> RawIngressSnapshot {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn publish_socket(&self, stats: RawSocketStats) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .socket = stats;
    }

    pub(super) fn publish_drain(&self, stats: RawDrainStats) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain = stats;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RawSocketStats {
    // This reader owns a dedicated client socket. Leave later packets in
    // the kernel while the session catches up. Never wait on the shared
    // multi-peer server listener. The outstanding packet stays in rx_buf.
    pub(super) async fn admit(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<RawSessionPacket>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        packet: &[u8],
        stats: &RawIngress,
    ) -> bool {
        use tokio::sync::mpsc::error::TrySendError;
        let permit = match tx.try_reserve() {
            Ok(permit) => Some(permit),
            Err(TrySendError::Closed(())) => None,
            Err(TrySendError::Full(())) => {
                self.full = self.full.saturating_add(1);
                stats.publish_socket(*self);
                let start = Instant::now();
                let slot = tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|&stop| stop) => None,
                    slot = tx.reserve() => slot.ok(),
                };
                let waited = elapsed_us(Instant::now(), start);
                self.max_full_wait_us = self.max_full_wait_us.max(waited);
                self.full_wait_us = self.full_wait_us.saturating_add(waited);
                slot
            }
        };
        let Some(permit) = permit else {
            self.closed = self.closed.saturating_add(1);
            stats.publish_socket(*self);
            return false;
        };
        self.peak_depth = self.peak_depth.max(tx.max_capacity() - tx.capacity());
        permit.send(RawSessionPacket {
            bytes: packet.to_vec(),
            admitted: Some(Instant::now()),
        });
        self.enqueued = self.enqueued.saturating_add(1);
        true
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};

    #[tokio::test]
    async fn decoder_burst_gives_a_ready_device_time_to_drain_in_order() -> std::io::Result<()> {
        let (port, mut receiver) =
            crate::hub::virtual_port::virtual_port_pair(l2tunnel_device::PacketLayer::Ip, 128)?;
        let mut batch = (0..512_u16).map(|n| n.to_be_bytes().to_vec()).collect();
        let mut drain = RawDrainStats::default();
        let mut deliver = port.client_delivery();
        let reader = async {
            let mut received = Vec::new();
            while received.len() < 512 {
                if receiver.recv_many_from_client(&mut received, 64).await == 0 {
                    break;
                }
            }
            received
        };
        let (_, received) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(drain.deliver(&port, &mut batch, &mut deliver), reader)
        })
        .await
        .map_err(std::io::Error::other)?;
        assert!(batch.is_empty());
        assert!(drain.port_yields > 0);
        assert_eq!(
            (drain.decoded, drain.accepted, drain.port_full),
            (512, 512, 0)
        );
        for (n, pkt) in (0..512_u16).zip(received) {
            assert_eq!(pkt, n.to_be_bytes());
        }
        Ok(())
    }

    #[tokio::test]
    async fn stalled_device_cannot_park_client_control() -> std::io::Result<()> {
        let (port, mut receiver) =
            crate::hub::virtual_port::virtual_port_pair(l2tunnel_device::PacketLayer::Ip, 128)?;
        let mut batch = vec![vec![0]; 512];
        let mut drain = RawDrainStats::default();
        let mut deliver = port.client_delivery();
        tokio::time::timeout(
            Duration::from_secs(2),
            drain.deliver(&port, &mut batch, &mut deliver),
        )
        .await
        .map_err(std::io::Error::other)?;
        assert_eq!(
            (drain.accepted, drain.port_full, drain.port_peak),
            (128, 384, 128)
        );
        assert!(drain.port_yields <= 8);
        assert_eq!((drain.port_waits, drain.port_timeouts), (1, 1));
        assert!(drain.port_stalled);
        batch.push(vec![1]);
        drain.deliver(&port, &mut batch, &mut deliver).await;
        assert_eq!((drain.port_waits, drain.port_full), (1, 385));
        let mut read = Vec::new();
        assert_eq!(receiver.recv_many_from_client(&mut read, 128).await, 128);
        batch.push(vec![2]);
        drain.deliver(&port, &mut batch, &mut deliver).await;
        assert!(!drain.port_stalled);
        assert_eq!((drain.accepted, drain.port_full), (129, 385));
        assert_eq!(receiver.recv_many_from_client(&mut read, 1).await, 1);
        assert_eq!(read.last(), Some(&vec![2]));
        Ok(())
    }

    #[tokio::test]
    async fn full_port_can_wake_client_without_dropping_the_pending_chunk() -> std::io::Result<()> {
        let (port, mut rx) =
            crate::hub::virtual_port::virtual_port_pair(l2tunnel_device::PacketLayer::Ip, 128)?;
        let mut submit = port.client_delivery();
        for _ in 0..128 {
            submit(vec![0]);
        }
        let mut drain = RawDrainStats::default();
        let mut batch = vec![vec![1]; 64];
        let mut read = Vec::new();
        let reader = async {
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            rx.recv_many_from_client(&mut read, 64).await
        };
        let (_, n) = tokio::join!(biased; drain.deliver(&port, &mut batch, &mut submit), reader);
        assert_eq!(n, 64);
        assert_eq!((drain.port_waits, drain.port_timeouts), (1, 0));
        assert_eq!((drain.accepted, drain.port_full), (192, 0));
        assert_eq!(rx.recv_many_from_client(&mut read, 128).await, 128);
        assert!(read[..128].iter().all(|p| p == &[0]));
        assert!(read[128..].iter().all(|p| p == &[1]));
        Ok(())
    }

    #[test]
    fn wait_histogram_includes_zero_and_saturates_the_last_bucket() {
        let mut sample = RawDrainStats::default();
        let at = Instant::now();
        for micros in [0, 1, 2, 3, 4, 40_000_000] {
            sample.remove(at + Duration::from_micros(micros), at);
        }
        assert_eq!(sample.dequeued, 6);
        assert_eq!(&sample.wait_us_log2[..3], &[2, 2, 1]);
        assert_eq!(sample.wait_us_log2[23], 1);
        assert_eq!(sample.max_wait_us, 40_000_000);
    }

    #[tokio::test]
    async fn full_client_queue_resumes_in_order_and_keeps_its_limit() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_stop, mut shutdown) = watch::channel(false);
        let ingress = RawIngress::default();
        let mut counters = RawSocketStats::default();
        assert!(counters.admit(&tx, &mut shutdown, &[1], &ingress).await);
        assert_eq!(tx.capacity(), 0);
        let consumer = async {
            tokio::task::yield_now().await;
            assert_eq!(ingress.snapshot().socket.full, 1);
            assert_eq!(rx.len(), 1);
            assert_eq!(rx.recv().await.map(|p| p.bytes), Some(vec![1]));
        };
        let (ok, ()) = tokio::join!(counters.admit(&tx, &mut shutdown, &[2], &ingress), consumer);
        assert!(ok);
        assert_eq!(counters.peak_depth, 1);
        assert_eq!(counters.enqueued, 2);
        assert_eq!(counters.full, 1);
        assert_eq!(rx.recv().await.map(|p| p.bytes), Some(vec![2]));
        assert_eq!(tx.capacity(), 1);
    }

    #[tokio::test]
    async fn shutdown_and_close_interrupt_queue_reservation_without_overwrite() {
        for close_receiver in [false, true] {
            let (tx, mut rx) = mpsc::channel(1);
            let (stop, mut shutdown) = watch::channel(false);
            let ingress = RawIngress::default();
            let mut counters = RawSocketStats::default();
            assert!(counters.admit(&tx, &mut shutdown, &[1], &ingress).await);
            let close = async {
                tokio::task::yield_now().await;
                if close_receiver {
                    rx.close();
                } else {
                    stop.send_replace(true);
                }
            };
            let blocked =
                async { tokio::join!(counters.admit(&tx, &mut shutdown, &[2], &ingress), close) };
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), blocked)
                    .await
                    .ok(),
                Some((false, ()))
            );
            assert_eq!(rx.len(), 1);
            assert_eq!(rx.recv().await.map(|p| p.bytes), Some(vec![1]));
            let sample = ingress.snapshot().socket;
            assert_eq!((sample.full, sample.enqueued, sample.closed), (1, 1, 1));
        }
    }
}
